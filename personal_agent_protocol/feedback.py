# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""Feedback: telling a company what its users couldn't do through the protocol (§9.3).

A company that wants to know lists `feedback.endpoint` in its tasks response,
which the agent gets per Session from `tasks.endpoint` (§9, `TasksClient`).
When a user's task can't be done — not with the Company Agent, not with its
APIs, not on its website in a browser session — the personal agent MAY send
one `FeedbackReport` for that task, with the Session header and, signed in, the access
token:

```python
tasks = await TasksClient(transport=transport).get(company.document, session=session)
endpoint = tasks.feedback_endpoint
if endpoint is not None:
    await FeedbackClient(transport=transport).report(
        endpoint,
        FeedbackReport(task="Pay with a gift card", description="..."),
        token=token, **who,
    )
```

From 1.1 a company can list the tasks it already knows can't be done
(`SessionTasks.listed_tasks`, each an `id` and a `task` phrase). When the user's task
matches one, the agent reports its ID instead of describing it, and may gather the IDs
of a Session into one report, sent before the Session ends:

```python
matched = [listed.id for listed in tasks.listed_tasks if is_the_users_task(listed.task)]
if matched:
    await FeedbackClient(transport=transport).report(
        endpoint, FeedbackReport.listed(*matched), session=session
    )
```

A report has one form or the other, never both. A free-text report describes the
task, never the user: no names, contact details, order or account numbers (SHOULD
NOT), and never a secret (MUST NOT). The Session already tells the company which
personal agent and which user sent it. Errors are reported, never retried here: report
each task once, not once per attempt.

Implementation feedback (§3.5, from 1.1) is the other kind: a problem with the Company's
implementation as a whole, the same for every User, such as a scope description that
doesn't say what the scope allows, or a tool description too thin for an approval prompt.
It is sent outside any Session, with no User data, to
`organization.implementation_feedback_uri`, as a JWT signed with a key from the agent's
`jwks_uri`:

```python
target = company.implementation_feedback      # None: no URL listed, or not at 1.1
if target is not None:
    reports.note(target.domain, ImplementationFinding(
        summary="orders:write doesn't mention cancellations",
        references=(ImplementationReference.poppy(
            company.discovery_url, "/auth/scopes/orders:write"),),
    ))
    await ImplementationFeedbackClient(
        reactor=reactor, http_client=http, client_id=client_id
    ).flush(target, reports)
```

`ImplementationReports` keeps what was reported: each problem once, not again to the same
Company within 30 days, at most one report a day for each Company, each report within
the size a Company reads. A Personal Agent whose keys sign blindly, or whose `client_id`
stands for a single User, sends none.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import re
import secrets
from collections.abc import Callable, Iterable, Sequence
from datetime import datetime, timedelta, timezone
from typing import cast

import httpx
from pydantic import (
    ConfigDict,
    Field,
    SerializerFunctionWrapHandler,
    field_validator,
    model_serializer,
    model_validator,
)
from reactor import PluginPlatform  # type: ignore[import-untyped]

from .errors import DiscoveryError, PersonalAgentProtocolError
from .json import loads_strict
from .models import (
    IMPLEMENTATION_FEEDBACK_SINCE,
    LISTED_TASK_ID,
    LISTED_TASKS_SINCE,
    Alternative,
    DiscoveredCompany,
    ImplementationFeedbackTarget,
    ProtocolModel,
    version_defines,
)
from .reactor import (
    CLOCKS,
    RANDOM_SOURCES,
    SIGNERS,
    URL_SAFETY_POLICIES,
    ApprovedUrl,
    Clock,
    RandomSource,
    Signer,
    SystemClock,
    UrlSafetyPolicy,
    first_contribution,
    optional_contribution,
    pin_connections,
    pinned,
    send_bounded,
)
from .refusals import refusal_code, refusal_details, refuse_redirect
from .sessions import AccessToken, PapSession
from .transport import SessionHttpClient
from .urls import browser_safe

#: The longest `task` a report carries (§8).
FEEDBACK_TASK_MAX_LENGTH = 200
#: The longest `description` a report carries (§8).
FEEDBACK_DESCRIPTION_MAX_LENGTH = 2000


class FeedbackError(PersonalAgentProtocolError):
    """The company refused a feedback report: `invalid_request`, `rate_limited`, a token error."""


class FeedbackReport(ProtocolModel):
    """One report of what the company offers no way to do through the protocol (§9.3).

    In one of two forms, never both: `task` and `description`, a task in free text
    (nothing about the user, no identifiers, no secret), or, from 1.1, `task_ids`, the
    IDs of one or more tasks the company lists in `feedback.tasks`, each once
    (`FeedbackReport.listed`).
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    task: str | None = Field(default=None, min_length=1, max_length=FEEDBACK_TASK_MAX_LENGTH)
    description: str | None = Field(
        default=None, min_length=1, max_length=FEEDBACK_DESCRIPTION_MAX_LENGTH
    )
    task_ids: tuple[str, ...] | None = None

    @model_validator(mode="after")
    def validate_form(self) -> FeedbackReport:
        free_text = self.task is not None or self.description is not None
        if self.task_ids is None:
            if self.task is None or self.description is None:
                raise ValueError("a report has task_ids, or task and description")
            return self
        if free_text:
            raise ValueError("a report has task_ids, or task and description, not both")
        if not self.task_ids:
            raise ValueError("task_ids names at least one listed task")
        if len(set(self.task_ids)) != len(self.task_ids):
            raise ValueError("task_ids names each listed task once")
        if any(not LISTED_TASK_ID.fullmatch(task_id) for task_id in self.task_ids):
            raise ValueError("a listed task's ID is lowercase letters, digits, - and _")
        return self

    @classmethod
    def listed(cls, *task_ids: str) -> FeedbackReport:
        """A report of listed tasks, by their IDs from `SessionTasks.listed_tasks` (§9.3)."""

        return cls(task_ids=tuple(task_ids))

    @model_serializer(mode="wrap")
    def _one_form(self, handler: SerializerFunctionWrapHandler) -> dict[str, object]:
        # The one form the report has, and nothing of the other: `model_dump` is the body.
        return {name: value for name, value in handler(self).items() if value is not None}

    def body(self) -> dict[str, object]:
        """The request body: the one form the report has, and nothing else."""

        return self.model_dump(mode="json")


class FeedbackClient:
    """Send feedback reports in a Session, signed in or out."""

    def __init__(
        self, *, transport: SessionHttpClient, max_response_bytes: int = 16 * 1024
    ) -> None:
        if max_response_bytes <= 0:
            raise ValueError("max_response_bytes must be positive")
        self.transport = transport
        self.max_response_bytes = max_response_bytes

    async def report(
        self,
        endpoint: str,
        report: FeedbackReport,
        *,
        session: PapSession,
        token: AccessToken | None = None,
    ) -> Alternative | None:
        """`POST {feedback.endpoint}`: accepted, or answered with a way to do it (§9.3).

        `202` with no body returns `None`; `200` with an alternative (§9.2) returns it,
        as content from the company, its references for the caller to filter with
        `Alternative.usable_references`. Anything else is a `FeedbackError`. Don't
        report a task the company lists as excluded (§9.1).

        A report of listed tasks (`task_ids`) is 1.1's: `ValueError` in a Session that
        names an earlier version, which sends a Company nothing its version doesn't
        define (§3.4). The company answers it with `202`, and ignores IDs it no longer
        lists.

        A refusal is never retried here: a 429 carries its `Retry-After` in
        `details["retry_after"]`, and the caller waits at least that long (§5.6).
        """

        if report.task_ids is not None and not version_defines(
            session.protocol_version, LISTED_TASKS_SINCE
        ):
            raise ValueError(
                f"listed tasks are reported by ID from {LISTED_TASKS_SINCE}: this Session "
                f"names {session.protocol_version}"
            )

        response = await self.transport.request(
            "POST",
            endpoint,
            session=session,
            token=token,
            headers={"Content-Type": "application/json", "Accept": "application/json"},
            content=json.dumps(report.body(), separators=(",", ":")).encode(),
        )
        if response.status_code == 202:
            return None
        payload = self._payload(response)
        if response.status_code == 200:
            try:
                return Alternative.model_validate(payload)
            except ValueError as exc:
                raise FeedbackError(
                    "invalid_alternative",
                    "the company answered with a malformed alternative",
                    status_code=200,
                ) from exc
        # In the JSON body, or a token error in WWW-Authenticate (§3.3, §7).
        code = refusal_code(response, payload, "feedback_request_failed")
        raise FeedbackError(
            code if isinstance(code, str) else "feedback_request_failed",
            "the company refused the feedback report",
            status_code=response.status_code,
            details=refusal_details(response, payload) or None,
        )

    def _payload(self, response: httpx.Response) -> object:
        if not response.content or len(response.content) > self.max_response_bytes:
            return None
        try:
            return loads_strict(response.content)
        except (ValueError, PersonalAgentProtocolError):
            return None


# Implementation feedback (§3.5, from 1.1) ------------------------------------------------

#: The most findings one implementation report holds (§3.5).
IMPLEMENTATION_REPORT_MAX_FINDINGS = 50
#: The longest `summary` and `description` of a finding, and the most references (§3.5).
IMPLEMENTATION_FINDING_SUMMARY_MAX_LENGTH = 200
IMPLEMENTATION_FINDING_DESCRIPTION_MAX_LENGTH = 4000
IMPLEMENTATION_FINDING_MAX_REFERENCES = 10
#: A Personal Agent sends a Company at most one report in this long, and doesn't report
#: the same problem to it again within `IMPLEMENTATION_FINDING_INTERVAL` (§3.5, SHOULD).
IMPLEMENTATION_REPORT_INTERVAL = timedelta(days=1)
IMPLEMENTATION_FINDING_INTERVAL = timedelta(days=30)
#: The most bytes the `findings` of one report take, counted as compact JSON with every
#: non-ASCII character escaped (`\uXXXX`), the longest form a signer writes them in. A
#: Company reads a report of at most 512 KiB in JWT compact serialization, base64url
#: making four bytes of three: 352 KiB of findings leave about 32 KiB for the header, the
#: other claims and the signature. A finding always fits in a report alone
#: (`ImplementationFinding` refuses one that wouldn't), so none waits forever.
IMPLEMENTATION_REPORT_FINDINGS_MAX_BYTES = 352 * 1024
#: The media type of the request body: the report in JWT compact serialization (§3.5).
IMPLEMENTATION_REPORT_CONTENT_TYPE = "application/jwt"
#: The longest a report is valid for: as a client assertion, at most 5 minutes (§3.5, §4.1).
IMPLEMENTATION_REPORT_MAX_LIFETIME_SECONDS = 300

#: The member of a `domain_not_authorized` error's `details` that holds the target (§3).
_TARGET_DETAIL = "implementation_feedback"
#: What a reference of each type has (§9.2, and `poppy`, §3.5).
_REFERENCE_FIELDS = {
    "openapi": ("url", "operation_id"),
    "mcp": ("url", "tool"),
    "web": ("url",),
    "poppy": ("url", "pointer"),
}
#: A JSON Pointer (RFC 6901): empty, or `/`-led tokens whose `~` is `~0` or `~1`.
_JSON_POINTER = re.compile(r"^(/([^~]|~[01])*)*$")
#: Something that reads as a JWT in compact serialization: a Session JWT, a token.
_COMPACT_JWT = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*")
#: Headers an implementation report never carries (§3.5).
_NEVER_SENT = ("cookie", "authorization", "dpop", "poppy-session", "poppy-version")
#: Sent in place of the host client's `auth`, which would add `Authorization` back to a
#: request built without it: this one adds nothing.
_NO_AUTH = httpx.Auth()


class ImplementationReference(ProtocolModel):
    """Where a problem is (§3.5): an OpenAPI operation, an MCP tool or a page, as in §9.2,
    or a field of a Company document, a `poppy` reference with the `url` of the document
    the Personal Agent read and a JSON Pointer into it.

    A reference can carry User data too: a page whose URL identifies a User, account,
    order or Session is never linked. Link a page that shows the same problem without
    identifying anyone, or leave the reference out.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    type: str = Field(min_length=1)
    url: str
    operation_id: str | None = Field(default=None, min_length=1)
    tool: str | None = Field(default=None, min_length=1)
    pointer: str | None = None

    @field_validator("url")
    @classmethod
    def validate_url(cls, value: str) -> str:
        try:
            parsed = httpx.URL(value) if browser_safe(value) else None
        except httpx.InvalidURL:
            parsed = None
        if parsed is None or parsed.scheme != "https" or not parsed.host or parsed.userinfo:
            raise ValueError("a reference URL must be an HTTPS URL without user information")
        return value

    @model_validator(mode="after")
    def validate_fields(self) -> ImplementationReference:
        fields = _REFERENCE_FIELDS.get(self.type)
        if fields is None:
            raise ValueError("a reference is of type openapi, mcp, web or poppy")
        for name in ("operation_id", "tool", "pointer"):
            if (getattr(self, name) is not None) != (name in fields):
                raise ValueError(f"a {self.type} reference has {', '.join(fields)}")
        if self.pointer is not None and not _JSON_POINTER.fullmatch(self.pointer):
            raise ValueError("pointer is a JSON Pointer (RFC 6901)")
        return self

    @classmethod
    def poppy(cls, url: str, pointer: str) -> ImplementationReference:
        """A field of a Company document: the document's URL as read, and a JSON Pointer."""

        return cls(type="poppy", url=url, pointer=pointer)

    @classmethod
    def openapi(cls, url: str, operation_id: str) -> ImplementationReference:
        """An operation of an OpenAPI API the Company's `poppy.json` lists."""

        return cls(type="openapi", url=url, operation_id=operation_id)

    @classmethod
    def mcp(cls, url: str, tool: str) -> ImplementationReference:
        """A tool of an MCP server the Company's `poppy.json` lists."""

        return cls(type="mcp", url=url, tool=tool)

    @classmethod
    def web(cls, url: str) -> ImplementationReference:
        """A page that shows the problem and identifies no one."""

        return cls(type="web", url=url)

    def body(self) -> dict[str, object]:
        return {
            name: value for name, value in self.model_dump(mode="json").items() if value is not None
        }


class ImplementationFinding(ProtocolModel):
    """One problem with a Company's implementation of the protocol (§3.5).

    `summary` is the problem in a short phrase; `description` what the Personal Agent
    expected, what it found, and what would fix it; `references` where it is. Nothing
    about a User: no personal data, account or order identifiers, content from a User's
    requests or conversations, User ID, Agent ID, `sid` or Session JWT, and no secret. A
    request or response it quotes has its values replaced with placeholders.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    summary: str = Field(min_length=1, max_length=IMPLEMENTATION_FINDING_SUMMARY_MAX_LENGTH)
    description: str | None = Field(
        default=None, min_length=1, max_length=IMPLEMENTATION_FINDING_DESCRIPTION_MAX_LENGTH
    )
    references: tuple[ImplementationReference, ...] = Field(
        default=(), max_length=IMPLEMENTATION_FINDING_MAX_REFERENCES
    )

    @model_validator(mode="after")
    def validate_size(self) -> ImplementationFinding:
        # Whatever its references hold, a finding fits in a report alone.
        if implementation_findings_bytes((self,)) > IMPLEMENTATION_REPORT_FINDINGS_MAX_BYTES:
            raise ValueError(
                f"a finding takes at most {IMPLEMENTATION_REPORT_FINDINGS_MAX_BYTES} bytes"
                " in a report"
            )
        return self

    @property
    def size(self) -> int:
        """The bytes the finding takes in a report, as `implementation_findings_bytes`
        counts them."""

        return len(json.dumps(self.body(), separators=(",", ":")))

    def body(self) -> dict[str, object]:
        """The finding as the report carries it: only the fields it has."""

        body: dict[str, object] = {"summary": self.summary}
        if self.description is not None:
            body["description"] = self.description
        if self.references:
            body["references"] = [reference.body() for reference in self.references]
        return body

    @property
    def key(self) -> str:
        """What makes it the same problem (§3.5): its summary and where it is, whatever
        the description says. `ImplementationReports` reports a key once in 30 days."""

        told = {
            "summary": " ".join(self.summary.casefold().split()),
            "references": sorted(
                json.dumps(reference.body(), sort_keys=True) for reference in self.references
            ),
        }
        canonical = json.dumps(told, sort_keys=True, separators=(",", ":")).encode()
        return hashlib.sha256(canonical).hexdigest()

    def strings(self) -> tuple[str, ...]:
        """Every string the finding carries, for the checks on what a report holds."""

        values = [self.summary, self.description or ""]
        for reference in self.references:
            values.extend(str(value) for value in reference.body().values())
        return tuple(values)


def implementation_findings_bytes(findings: Iterable[ImplementationFinding]) -> int:
    """The bytes `findings` take in a report: the `findings` array as compact JSON with
    every non-ASCII character escaped, the longest form a signer writes it in. A report
    holds at most `IMPLEMENTATION_REPORT_FINDINGS_MAX_BYTES` of them."""

    sizes = [finding.size for finding in findings]
    return 2 + sum(sizes) + max(len(sizes) - 1, 0)


def implementation_report_target(
    source: DiscoveredCompany | DiscoveryError | ImplementationFeedbackTarget,
) -> ImplementationFeedbackTarget | None:
    """Where to send implementation reports about what discovery found (§3, §3.5), or `None`.

    A discovered Company's `implementation_feedback`; or, from a `domain_not_authorized`
    error, the target of a document that passed the host check and failed the issuer
    check, which is used for this and nothing else. Any other discovery error gives
    `None`: a document that failed the host check speaks for no one.
    """

    if isinstance(source, ImplementationFeedbackTarget):
        return source
    if isinstance(source, DiscoveredCompany):
        return source.implementation_feedback
    detail = source.details.get(_TARGET_DETAIL)
    if source.code != "domain_not_authorized" or not isinstance(detail, dict):
        return None
    return ImplementationFeedbackTarget.model_validate(detail)


def implementation_report_claims(
    *,
    client_id: str,
    target: ImplementationFeedbackTarget,
    findings: Sequence[ImplementationFinding],
    now: datetime | None = None,
    lifetime_seconds: int = 60,
    random_bytes: Callable[[int], bytes] = secrets.token_bytes,
) -> dict[str, object]:
    """The unsigned claims of an implementation report (§3.5): no `sub`, so no token
    endpoint takes it for a client assertion.

    `iss` is the Personal Agent's `client_id`; `aud` `https://{organization.domain}` of
    the document the report is about, one string; `iat`, `exp` and `jti` as in a client
    assertion, the `jti` drawn here; `protocol_version` the version the agent implements
    that is compatible with the document's; `findings`, one to 50, of at most
    `IMPLEMENTATION_REPORT_FINDINGS_MAX_BYTES` together: more would make a report longer
    than a Company reads.
    """

    if not 0 < lifetime_seconds <= IMPLEMENTATION_REPORT_MAX_LIFETIME_SECONDS:
        raise ValueError("a report's lifetime is between 1 and 300 seconds")
    if not 0 < len(findings) <= IMPLEMENTATION_REPORT_MAX_FINDINGS:
        raise ValueError(f"a report holds one to {IMPLEMENTATION_REPORT_MAX_FINDINGS} findings")
    if implementation_findings_bytes(findings) > IMPLEMENTATION_REPORT_FINDINGS_MAX_BYTES:
        raise ValueError(
            f"a report's findings take at most {IMPLEMENTATION_REPORT_FINDINGS_MAX_BYTES} bytes"
        )
    issued = now or datetime.now(timezone.utc)
    if issued.tzinfo is None:
        raise ValueError("a report's time must include a timezone")
    entropy = random_bytes(16)
    if len(entropy) < 16:
        raise ValueError("a report's jti needs at least 128 random bits")
    issued_at = int(issued.timestamp())
    return {
        "iss": client_id,
        "aud": target.audience,
        "iat": issued_at,
        "exp": issued_at + lifetime_seconds,
        "jti": base64.urlsafe_b64encode(entropy).decode().rstrip("="),
        "protocol_version": target.protocol_version,
        "findings": [finding.body() for finding in findings],
    }


def check_implementation_findings(
    target: ImplementationFeedbackTarget,
    findings: Sequence[ImplementationFinding],
    *,
    withheld: Iterable[str] = (),
) -> None:
    """What a Personal Agent checks before it signs a report (§3.5): `ValueError` otherwise.

    An `openapi` or `mcp` reference names an API of that type the Company's `poppy.json`
    lists, and a `poppy` reference a document the agent read. No string holds anything
    that reads as a JWT (a Session JWT, a token), nor one of `withheld`: the values the
    caller knows identify a User or a Session, such as User IDs, Agent IDs, `sid`s,
    account and order identifiers. What else is User data only the caller can tell.
    """

    listed = set(target.apis)
    secrets_ = [value for value in withheld if value]
    for finding in findings:
        for reference in finding.references:
            if reference.type in {"openapi", "mcp"} and (reference.type, reference.url) not in (
                listed
            ):
                raise ValueError(
                    f"an {reference.type} reference names an API the Company's poppy.json lists"
                )
            if reference.type == "poppy" and reference.url not in target.document_urls:
                raise ValueError(
                    "a poppy reference names the URL of the document the Personal Agent read"
                )
        for value in finding.strings():
            if _COMPACT_JWT.search(value):
                raise ValueError("an implementation report carries no token or Session JWT")
            if any(secret in value for secret in secrets_):
                raise ValueError(
                    "an implementation report carries nothing that identifies a User or a Session"
                )


class ImplementationReports:
    """What a Personal Agent found and reported, for every Company (§3.5): in one process.

    `note` keeps a finding for a Company's next report, unless the same problem (its
    `key`) is waiting already or was reported to that Company within 30 days: each problem
    once, not once for each User, Session, or attempt. `due` gives the findings to send
    now, the oldest first, at most 50 and at most `IMPLEMENTATION_REPORT_FINDINGS_MAX_BYTES`
    of them, and none when a report went to the Company within a day; `sent` records that
    they went; `exclusive` is held from `due` to `sent`, so two flushes at once send a
    Company one report, not the same findings twice. Kept by domain, with nothing about a
    User. A Personal Agent with more than one process keeps the same four methods over its
    own storage, `exclusive` then excluding its other processes too.
    """

    def __init__(self) -> None:
        self._sending: dict[str, asyncio.Lock] = {}
        self._waiting: dict[str, dict[str, ImplementationFinding]] = {}
        self._reported: dict[str, dict[str, datetime]] = {}
        self._last_report: dict[str, datetime] = {}

    def note(self, domain: str, finding: ImplementationFinding, *, now: datetime) -> bool:
        """Keep `finding` for the next report about `domain`: `False` when the same
        problem is waiting already or was reported within 30 days."""

        reported = self._reported.get(domain, {}).get(finding.key)
        if reported is not None and now - reported < IMPLEMENTATION_FINDING_INTERVAL:
            return False
        waiting = self._waiting.setdefault(domain, {})
        if finding.key in waiting:
            return False
        waiting[finding.key] = finding
        return True

    def due(self, domain: str, *, now: datetime) -> tuple[ImplementationFinding, ...]:
        """The findings to send `domain` now: none within a day of the last report.

        The oldest first, as many as one report holds: at most 50, and at most
        `IMPLEMENTATION_REPORT_FINDINGS_MAX_BYTES` together. The rest wait for the next
        report. The first always fits, so a waiting finding is sent in the end.
        """

        last = self._last_report.get(domain)
        if last is not None and now - last < IMPLEMENTATION_REPORT_INTERVAL:
            return ()
        batch: list[ImplementationFinding] = []
        for finding in self._waiting.get(domain, {}).values():
            if (
                len(batch) == IMPLEMENTATION_REPORT_MAX_FINDINGS
                or implementation_findings_bytes((*batch, finding))
                > IMPLEMENTATION_REPORT_FINDINGS_MAX_BYTES
            ):
                break
            batch.append(finding)
        return tuple(batch)

    def exclusive(self, domain: str) -> asyncio.Lock:
        """Held (`async with`) while a report about `domain` is made and sent, from `due`
        to `sent`: one at a time for each Company, whoever flushes."""

        return self._sending.setdefault(domain, asyncio.Lock())

    def sent(
        self, domain: str, findings: Sequence[ImplementationFinding], *, now: datetime
    ) -> None:
        """A report with `findings` went to `domain`: they wait no longer."""

        waiting = self._waiting.get(domain, {})
        reported = self._reported.setdefault(domain, {})
        for finding in findings:
            waiting.pop(finding.key, None)
            reported[finding.key] = now
        self._last_report[domain] = now


class ImplementationFeedbackClient:
    """Send implementation reports to a Company, outside any Session (§3.5, from 1.1).

    `client_id` is the Personal Agent's, the report's `iss`. `single_user` says the
    `client_id` identifies a single User, as an agent that one person runs for themselves
    does: such an agent sends no implementation report, since `iss` would identify the
    User, and neither does one whose `pap.signer` signs blindly. Both report problems in
    feedback reports in a Session (`FeedbackClient`) instead.

    The report is signed by `pap.signer` with the purpose `implementation_report`: a key
    from the agent's `jwks_uri`, `ES256` or `PS384`, never a delegated key. The request
    carries no Session header, access token or cookies, goes only to a public address,
    and a redirect is refused: nothing is sent to the new URL.
    """

    def __init__(
        self,
        *,
        reactor: PluginPlatform,
        http_client: httpx.AsyncClient,
        client_id: str,
        single_user: bool = False,
        max_response_bytes: int = 16 * 1024,
    ) -> None:
        if max_response_bytes <= 0:
            raise ValueError("max_response_bytes must be positive")
        self.reactor = reactor
        self.http = pin_connections(http_client)
        self.client_id = client_id
        self.single_user = single_user
        self.max_response_bytes = max_response_bytes

    @property
    def allowed(self) -> bool:
        """Whether this Personal Agent may send implementation reports at all (§3.5): not
        with a `client_id` that identifies a single User, nor with keys that sign blindly."""

        signer = optional_contribution(self.reactor, SIGNERS, "signer")
        return not self.single_user and not getattr(signer, "signs_blindly", False)

    async def report(
        self,
        target: ImplementationFeedbackTarget,
        findings: Sequence[ImplementationFinding],
        *,
        withheld: Iterable[str] = (),
    ) -> None:
        """`POST {organization.implementation_feedback_uri}` with one report: accepted (202).

        `FeedbackError` otherwise: `implementation_reports_not_allowed` before anything
        is signed or sent when this agent sends none; the Company's `invalid_request`;
        `rate_limited` with `Retry-After` in `details["retry_after"]` (§5.6);
        `redirect_refused`. `ValueError` for findings a report can't carry
        (`check_implementation_findings`, with `withheld`). Never retried here.
        """

        if not self.allowed:
            raise FeedbackError(
                "implementation_reports_not_allowed",
                "A Personal Agent whose keys sign blindly, or whose client_id identifies a"
                " single User, sends no implementation report",
            )
        if not version_defines(target.protocol_version, IMPLEMENTATION_FEEDBACK_SINCE):
            raise ValueError(
                f"implementation reports are sent from {IMPLEMENTATION_FEEDBACK_SINCE}: this"
                f" Company is used at {target.protocol_version}"
            )
        check_implementation_findings(target, findings, withheld=withheld)
        claims = implementation_report_claims(
            client_id=self.client_id,
            target=target,
            findings=findings,
            now=self._now(),
            random_bytes=self._random_bytes,
        )
        signer = cast(Signer, first_contribution(self.reactor, SIGNERS, "signer"))
        compact = await signer.sign(claims, purpose="implementation_report")
        policy = first_contribution(self.reactor, URL_SAFETY_POLICIES, "URL safety policy")
        if not isinstance(policy, UrlSafetyPolicy):
            raise TypeError("PAP URL safety policy contribution has an invalid contract")
        try:
            approved = await policy.assert_safe(target.uri)
        except DiscoveryError as exc:
            raise FeedbackError(exc.code, "the implementation feedback URL is not used") from exc
        if not isinstance(approved, ApprovedUrl) or approved.url != target.uri:
            raise TypeError("PAP URL safety policy must return the ApprovedUrl it checked")
        request = self.http.build_request(
            "POST",
            target.uri,
            content=compact.get_secret_value().encode(),
            headers={"Content-Type": IMPLEMENTATION_REPORT_CONTENT_TYPE},
        )
        # No Session header, access token or cookies, whatever the host's client holds:
        # neither its default headers nor its `auth`, which runs when the request is sent.
        for name in _NEVER_SENT:
            if name in request.headers:
                del request.headers[name]
        try:
            async with pinned(approved):
                response = await send_bounded(
                    self.http, request, max_bytes=self.max_response_bytes, auth=_NO_AUTH
                )
        except httpx.HTTPError as exc:
            raise FeedbackError(
                "request_failed", "the implementation report could not be sent"
            ) from exc
        refuse_redirect(response, FeedbackError)
        if response.status_code == 202:
            return
        payload = self._payload(response)
        code = refusal_code(response, payload, "implementation_report_refused")
        raise FeedbackError(
            code,
            "the company refused the implementation report",
            status_code=response.status_code,
            details=refusal_details(response, payload) or None,
        )

    async def flush(
        self,
        target: ImplementationFeedbackTarget,
        reports: ImplementationReports,
        *,
        withheld: Iterable[str] = (),
    ) -> tuple[ImplementationFinding, ...]:
        """Send the findings `reports` holds for the Company as one report, and return
        them: none, and nothing sent, when none is waiting or a report went within a day.
        A refusal leaves them waiting. Flushes that share `reports` take turns for a
        Company, so the second finds what the first sent already gone."""

        async with reports.exclusive(target.domain):
            now = self._now()
            findings = reports.due(target.domain, now=now)
            if not findings:
                return ()
            await self.report(target, findings, withheld=withheld)
            reports.sent(target.domain, findings, now=now)
            return findings

    def _now(self) -> datetime:
        clock = optional_contribution(self.reactor, CLOCKS, "clock")
        return (clock if isinstance(clock, Clock) else SystemClock()).now()

    def _random_bytes(self, length: int) -> bytes:
        source = cast(RandomSource, first_contribution(self.reactor, RANDOM_SOURCES, "random"))
        return source.bytes(length)

    def _payload(self, response: httpx.Response) -> object:
        if not response.content or len(response.content) > self.max_response_bytes:
            return None
        try:
            return loads_strict(response.content)
        except (ValueError, PersonalAgentProtocolError):
            return None


__all__ = [
    "FEEDBACK_DESCRIPTION_MAX_LENGTH",
    "FEEDBACK_TASK_MAX_LENGTH",
    "IMPLEMENTATION_FINDING_DESCRIPTION_MAX_LENGTH",
    "IMPLEMENTATION_FINDING_INTERVAL",
    "IMPLEMENTATION_FINDING_MAX_REFERENCES",
    "IMPLEMENTATION_FINDING_SUMMARY_MAX_LENGTH",
    "IMPLEMENTATION_REPORT_CONTENT_TYPE",
    "IMPLEMENTATION_REPORT_FINDINGS_MAX_BYTES",
    "IMPLEMENTATION_REPORT_INTERVAL",
    "IMPLEMENTATION_REPORT_MAX_FINDINGS",
    "FeedbackClient",
    "FeedbackError",
    "FeedbackReport",
    "ImplementationFeedbackClient",
    "ImplementationFinding",
    "ImplementationReference",
    "ImplementationReports",
    "check_implementation_findings",
    "implementation_findings_bytes",
    "implementation_report_claims",
    "implementation_report_target",
]
