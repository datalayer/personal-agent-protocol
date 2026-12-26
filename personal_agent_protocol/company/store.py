# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""What a company remembers: an async keyed store of JSON records, and the records.

A `CompanyStore` (the `pap.company.store` contribution) keeps JSON objects
by kind and key, each with a version and an optional expiry. The service
never changes a record in place: every change is an explicit write, and
every transition that must not race between replicas goes through
`create` (only if absent), `take` (read and delete at once), or `replace`
(compare-and-set on the version read). An expired record reads as absent.

Any backend (a database, a key-value service) implements the seven methods;
`personal_agent_protocol.company.testing.check_store` checks one.
`MemoryCompanyStore` is the default: one process, nothing persisted.
"""

from __future__ import annotations

import itertools
import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Literal, Protocol, cast, runtime_checkable

from ..models import Operation
from ..profile import DEFAULT_PROTOCOL_VERSION, PROTOCOL_PROFILE
from ..reactor import Clock, SystemClock

#: A record as stored: a JSON object (strings, numbers, booleans, null, lists, objects).
JsonObject = dict[str, Any]

# The kinds of record a company keeps.
#: A Session by `client_id`, `sid` and User ID (§5.3), remembered a while after it ends (§5.5).
SESSION = "session"
#: An access token the company issued, by digest (§4.5).
ACCESS_TOKEN = "access_token"  # noqa: S105 - a record kind, not a secret
#: A refresh token the company issued, by digest (§4.4).
REFRESH_TOKEN = "refresh_token"  # noqa: S105 - a record kind, not a secret
ACCOUNT_FAMILY = "account_family"
ACCOUNT_AGENT = "account_agent"
CLIENT = "client"
DEVICE = "device"
USER_CODE = "user_code"
AUTHORIZATION = "authorization"
#: A Pushed Authorization Request by its `request_uri` (RFC 9126, §4.2): the parameters a
#: personal agent pushed with its client assertion, used once, briefly.
PUSHED_REQUEST = "pushed_request"
CODE = "code"
MEDIATED = "mediated"
CONVERSATION = "conversation"
REQUEST_ID = "request_id"
#: A `user_requested` event the agent accepted, by parent conversation and event ID: the
#: Direct Conversation it started, returned again on a retry, even after it closes (§8.10).
ACCEPTANCE = "acceptance"
OPERATION = "operation"
PROPOSAL = "proposal"
BROWSER_COOKIE = "browser_cookie"
JOIN_CODE = "join_code"
#: An assertion, proof, or browser-assertion ID seen once (the default replay cache).
REPLAY = "replay"
#: Failed sign-in attempts by one key, and until when it is locked out (§4.7).
SIGN_IN_ATTEMPTS = "sign_in_attempts"
#: A feedback report a personal agent sent (§8), kept for the company's operator.
FEEDBACK = "feedback"
#: An implementation report a personal agent sent outside any Session (§3.5, from 1.1),
#: kept for the people who build the company's implementation.
IMPLEMENTATION_REPORT = "implementation_report"
#: A DPoP nonce the company gave, accepted in a proof until it expires (RFC 9449 §8).
DPOP_NONCE = "dpop_nonce"
#: An API write's `Idempotency-Key` in one Session, and its original response (guides, *Retries*).
IDEMPOTENCY = "idempotency"
#: The User ID a delegated key signed for, by agent and key thumbprint, while its delegation
#: lasts: a key that signs for another User ID is refused (§5.2).
DELEGATED_KEY = "delegated_key"
#: A public client that registered itself (RFC 7591), by the `client_id` it was given: its
#: name and redirect URIs, as it stated them. Nothing verifies them.
PUBLIC_CLIENT = "public_client"
#: How many clients one address registered in the current window (RFC 7591 §5).
REGISTRATION_COUNT = "registration_count"
#: A User ID one `client_id` sent before, by agent and User ID, while it is remembered:
#: one it hasn't sent counts against `new_user_ids_per_client` (§5.1; guides, *Rate limits*).
USER_ID = "user_id"
#: How many User IDs the company hadn't seen one `client_id` sent in the current window.
NEW_USER_ID_COUNT = "new_user_id_count"

RECORD_KINDS = (
    SESSION,
    ACCESS_TOKEN,
    REFRESH_TOKEN,
    ACCOUNT_FAMILY,
    ACCOUNT_AGENT,
    CLIENT,
    DEVICE,
    USER_CODE,
    AUTHORIZATION,
    PUSHED_REQUEST,
    CODE,
    MEDIATED,
    CONVERSATION,
    REQUEST_ID,
    ACCEPTANCE,
    OPERATION,
    PROPOSAL,
    BROWSER_COOKIE,
    JOIN_CODE,
    REPLAY,
    SIGN_IN_ATTEMPTS,
    FEEDBACK,
    IMPLEMENTATION_REPORT,
    DPOP_NONCE,
    IDEMPOTENCY,
    DELEGATED_KEY,
    PUBLIC_CLIENT,
    REGISTRATION_COUNT,
    USER_ID,
    NEW_USER_ID_COUNT,
)


@dataclass(frozen=True)
class StoredRecord:
    """A record read from the store: its value, its version, and when it expires."""

    value: JsonObject
    version: str
    expires_at: datetime | None = None


@runtime_checkable
class CompanyStore(Protocol):
    """Everything a company remembers, as JSON records by kind and key.

    - `get` reads a record, or `None` when absent or expired.
    - `put` writes it unconditionally (a new version).
    - `create` writes it only if absent (or expired): `True` when written.
    - `replace` writes it only if its version is still `version`: `True` when written.
    - `take` reads and deletes it at once: exactly one caller gets it.
    - `delete` removes it, if present.
    - `records` reads every live record of one kind, in no particular order:
      what a company's owner settles and ends before taking it down
      (`CompanyService.open_work`). Only values come back, never keys — a
      backend may keep keys as digests it cannot reverse — so the records
      read this way name what they are (an operation its ID, a sign-in its
      agent and account).

    Values are JSON objects; a backend stores copies, never the caller's object.
    """

    async def get(self, kind: str, key: str) -> StoredRecord | None: ...

    async def put(
        self, kind: str, key: str, value: JsonObject, *, expires_at: datetime | None = None
    ) -> None: ...

    async def create(
        self, kind: str, key: str, value: JsonObject, *, expires_at: datetime | None = None
    ) -> bool: ...

    async def replace(
        self,
        kind: str,
        key: str,
        version: str,
        value: JsonObject,
        *,
        expires_at: datetime | None = None,
    ) -> bool: ...

    async def take(self, kind: str, key: str) -> JsonObject | None: ...

    async def delete(self, kind: str, key: str) -> None: ...

    async def records(self, kind: str) -> list[StoredRecord]: ...


#: The memory store sweeps expired records once it holds this many, then whenever it doubles.
_FIRST_SWEEP = 1024


class MemoryCompanyStore:
    """The default store: one process, nothing persisted, versions and expiry real.

    `clock` judges expiry; `build_company` binds the company's own clock.
    Expired records are swept whenever the store has doubled since the last
    sweep, so it holds about twice the records still alive, never every one
    ever written (replay IDs, sign-in attempts, pointers).
    """

    def __init__(self, clock: Clock | None = None) -> None:
        self.clock: Clock = clock or SystemClock()
        self._entries: dict[tuple[str, str], tuple[str, str, datetime | None]] = {}
        self._versions = itertools.count(1)
        self._sweep_at = _FIRST_SWEEP

    def __len__(self) -> int:
        return len(self._entries)

    def _live(self, kind: str, key: str) -> tuple[str, str, datetime | None] | None:
        entry = self._entries.get((kind, key))
        if entry is not None and entry[2] is not None and self.clock.now() >= entry[2]:
            del self._entries[(kind, key)]
            return None
        return entry

    def _write(self, kind: str, key: str, value: JsonObject, expires_at: datetime | None) -> None:
        text = json.dumps(value, allow_nan=False, separators=(",", ":"))
        self._entries[(kind, key)] = (text, str(next(self._versions)), expires_at)
        if len(self._entries) >= self._sweep_at:
            now = self.clock.now()
            self._entries = {
                at: entry
                for at, entry in self._entries.items()
                if entry[2] is None or now < entry[2]
            }
            self._sweep_at = max(_FIRST_SWEEP, 2 * len(self._entries))

    async def get(self, kind: str, key: str) -> StoredRecord | None:
        entry = self._live(kind, key)
        if entry is None:
            return None
        return StoredRecord(json.loads(entry[0]), entry[1], entry[2])

    async def put(
        self, kind: str, key: str, value: JsonObject, *, expires_at: datetime | None = None
    ) -> None:
        self._write(kind, key, value, expires_at)

    async def create(
        self, kind: str, key: str, value: JsonObject, *, expires_at: datetime | None = None
    ) -> bool:
        if self._live(kind, key) is not None:
            return False
        self._write(kind, key, value, expires_at)
        return True

    async def replace(
        self,
        kind: str,
        key: str,
        version: str,
        value: JsonObject,
        *,
        expires_at: datetime | None = None,
    ) -> bool:
        entry = self._live(kind, key)
        if entry is None or entry[1] != version:
            return False
        self._write(kind, key, value, expires_at)
        return True

    async def take(self, kind: str, key: str) -> JsonObject | None:
        entry = self._live(kind, key)
        if entry is None:
            return None
        del self._entries[(kind, key)]
        return cast(JsonObject, json.loads(entry[0]))

    async def delete(self, kind: str, key: str) -> None:
        self._entries.pop((kind, key), None)

    async def records(self, kind: str) -> list[StoredRecord]:
        found = []
        for at_kind, key in list(self._entries):
            entry = self._live(at_kind, key) if at_kind == kind else None
            if entry is not None:
                found.append(StoredRecord(json.loads(entry[0]), entry[1], entry[2]))
        return found

    def keys(self, kind: str) -> list[str]:
        """The live keys of one kind, oldest first: for tests and inspection, not the service."""

        return [key for (k, key) in list(self._entries) if k == kind and self._live(k, key)]


# Records ---------------------------------------------------------------------------


def _time(value: datetime) -> str:
    return value.isoformat()


def _maybe_time(value: datetime | None) -> str | None:
    return None if value is None else value.isoformat()


def _parse(value: str) -> datetime:
    return datetime.fromisoformat(value)


def _maybe_parse(value: str | None) -> datetime | None:
    return None if value is None else datetime.fromisoformat(value)


@dataclass(frozen=True)
class PublicClient:
    """What a sign-in by a public client carries, from its request to its tokens.

    A public client is another client than a personal agent (an MCP client): it
    authenticates with nothing but PKCE, and its tokens work at one service and never
    at the protocol's own endpoints. `verified` says its `client_id` is a client ID
    metadata document read from its own domain; a client that registered itself
    (RFC 7591) is not, and its `name` is only what it said. `resource` is the one
    service the sign-in is for; `redirect_host` where the person's browser was sent back.
    """

    name: str
    verified: bool
    resource: str
    redirect_host: str

    def to_json(self) -> JsonObject:
        return {
            "name": self.name,
            "verified": self.verified,
            "resource": self.resource,
            "redirect_host": self.redirect_host,
        }

    @classmethod
    def from_json(cls, value: JsonObject) -> PublicClient:
        return cls(
            name=value["name"],
            verified=value["verified"],
            resource=value["resource"],
            redirect_host=value["redirect_host"],
        )


def _maybe_public(value: JsonObject) -> PublicClient | None:
    public = value.get("public")
    return None if public is None else PublicClient.from_json(public)


def _with_public(record: JsonObject, public: PublicClient | None) -> JsonObject:
    """`record`, naming its public client when it has one: a personal agent's record is
    written exactly as before."""

    if public is not None:
        record["public"] = public.to_json()
    return record


@dataclass(frozen=True)
class RegisteredClient:
    """A public client that registered itself (RFC 7591): what it said, never verified."""

    client_id: str
    client_name: str
    redirect_uris: tuple[str, ...]
    registered_at: datetime

    def to_json(self) -> JsonObject:
        return {
            "client_id": self.client_id,
            "client_name": self.client_name,
            "redirect_uris": list(self.redirect_uris),
            "registered_at": _time(self.registered_at),
        }

    @classmethod
    def from_json(cls, value: JsonObject) -> RegisteredClient:
        return cls(
            client_id=value["client_id"],
            client_name=value["client_name"],
            redirect_uris=tuple(value["redirect_uris"]),
            registered_at=_parse(value["registered_at"]),
        )


@dataclass(frozen=True)
class RegistrationCount:
    """The clients one address registered in the window its record lasts."""

    count: int

    def to_json(self) -> JsonObject:
        return {"count": self.count}

    @classmethod
    def from_json(cls, value: JsonObject) -> RegistrationCount:
        return cls(count=value["count"])


@dataclass(frozen=True)
class KnownUserId:
    """A User ID a `client_id` sent before: the record is its presence, until its expiry.

    Nothing links it to an account: a User or account doesn't keep one User ID (§5.1).
    """

    def to_json(self) -> JsonObject:
        return {}

    @classmethod
    def from_json(cls, value: JsonObject) -> KnownUserId:
        if value:
            raise ValueError("a known User ID has no members")
        return cls()


@dataclass(frozen=True)
class NewUserIdCount:
    """The new User IDs one `client_id` sent in the window its record lasts."""

    count: int

    def to_json(self) -> JsonObject:
        return {"count": self.count}

    @classmethod
    def from_json(cls, value: JsonObject) -> NewUserIdCount:
        return cls(count=value["count"])


@dataclass(frozen=True)
class IssuedAccessToken:
    """An access token the company issued: for whom, which account, which service (§4.5).

    `resource` is the service it was issued for, or `None` for the default token
    that works at every service that doesn't ask for its own. `family` is the
    sign-in it comes from, whose sign-out ends it (§5.5). `dpop_jkt` is the thumbprint of
    the key it is bound to (§4.5, RFC 9449 §6), or `None` for a Bearer token.
    """

    client_id: str
    account_id: str
    scopes: tuple[str, ...]
    expires_at: datetime
    family: str
    resource: str | None = None
    dpop_jkt: str | None = None
    #: Issued to a public client (an MCP client), never a personal agent: it works at
    #: its `resource` alone, and belongs to no Session.
    public: bool = False

    def to_json(self) -> JsonObject:
        record: JsonObject = {
            "client_id": self.client_id,
            "account_id": self.account_id,
            "scopes": list(self.scopes),
            "expires_at": _time(self.expires_at),
            "family": self.family,
            "resource": self.resource,
            "dpop_jkt": self.dpop_jkt,
        }
        if self.public:
            record["public"] = True
        return record

    @classmethod
    def from_json(cls, value: JsonObject) -> IssuedAccessToken:
        return cls(
            client_id=value["client_id"],
            account_id=value["account_id"],
            scopes=tuple(value["scopes"]),
            expires_at=_parse(value["expires_at"]),
            family=value["family"],
            resource=value["resource"],
            dpop_jkt=value["dpop_jkt"],
            public=value.get("public") is True,
        )


@dataclass(frozen=True)
class StoredSession:
    """A Session, by `client_id`, `sid` and User ID (§5.3), with the Agent ID it started with.

    A request whose combination is unknown starts one, signed out; a known `sid` with
    another User ID is another Session. Once `ends_at` passes, or the company ends it
    (`ended`), the record is kept for `ended_session_memory`, so a request naming
    it gets `session_ended` instead of silently starting it again (§5.5).
    """

    client_id: str
    sid: str
    pairwise_user_id: str
    ends_at: datetime
    agent_id: str | None = None
    ended: bool = False

    def to_json(self) -> JsonObject:
        return {
            "client_id": self.client_id,
            "sid": self.sid,
            "pairwise_user_id": self.pairwise_user_id,
            "ends_at": _time(self.ends_at),
            "agent_id": self.agent_id,
            "ended": self.ended,
        }

    @classmethod
    def from_json(cls, value: JsonObject) -> StoredSession:
        return cls(
            client_id=value["client_id"],
            sid=value["sid"],
            pairwise_user_id=value["pairwise_user_id"],
            ends_at=_parse(value["ends_at"]),
            agent_id=value["agent_id"],
            ended=value["ended"],
        )


@dataclass(frozen=True)
class AccountGrant:
    """What a refresh token is: one account, one agent, some scopes (§4.4).

    Not tied to a Session or a User ID: any of the User's Sessions uses the
    access tokens it gives (§4.4, §5.4).
    """

    account_id: str
    client_id: str
    scopes: tuple[str, ...]
    expires_at: datetime
    revoked: bool = False
    #: The sign-in it comes from: every token rotated from one sign-in shares it.
    family: str = ""
    #: When that sign-in happened, carried by every token rotated from it: a
    #: sign-in from before the account's sign-ins all ended (a password reset)
    #: ends. Unknown (`None`) is taken for before any such moment.
    signed_in_at: datetime | None = None
    #: With `bind_refresh_tokens`, the thumbprint of the DPoP key of the request that
    #: issued it, carried by every token rotated from it: a refresh proves with that
    #: key, or is `invalid_grant` (§4.4). `None`: not bound.
    dpop_jkt: str | None = None
    #: The public client the sign-in is of, carried by every token rotated from it;
    #: `None` for a personal agent's.
    public: PublicClient | None = None

    def to_json(self) -> JsonObject:
        return _with_public(
            {
                "account_id": self.account_id,
                "client_id": self.client_id,
                "scopes": list(self.scopes),
                "expires_at": _time(self.expires_at),
                "revoked": self.revoked,
                "family": self.family,
                "signed_in_at": _maybe_time(self.signed_in_at),
                "dpop_jkt": self.dpop_jkt,
            },
            self.public,
        )

    @classmethod
    def from_json(cls, value: JsonObject) -> AccountGrant:
        return cls(
            account_id=value["account_id"],
            client_id=value["client_id"],
            scopes=tuple(value["scopes"]),
            expires_at=_parse(value["expires_at"]),
            revoked=value["revoked"],
            family=value["family"],
            signed_in_at=_maybe_parse(value.get("signed_in_at")),
            dpop_jkt=value.get("dpop_jkt"),
            public=_maybe_public(value),
        )


@dataclass(frozen=True)
class AccountFamily:
    """One sign-in: every refresh token rotated from it, and the access tokens it gave."""

    client_id: str
    account_id: str
    tokens: tuple[str, ...] = ()
    access_tokens: tuple[str, ...] = ()
    #: Revoked (§4.6) or disconnected: no token joins it any more.
    revoked: bool = False
    #: The public client the sign-in is of; `None` for a personal agent's.
    public: PublicClient | None = None
    #: When a public client's sign-in last got tokens: at the sign-in, then each refresh.
    last_used_at: datetime | None = None

    def to_json(self) -> JsonObject:
        record = _with_public(
            {
                "client_id": self.client_id,
                "account_id": self.account_id,
                "tokens": list(self.tokens),
                "access_tokens": list(self.access_tokens),
                "revoked": self.revoked,
            },
            self.public,
        )
        if self.last_used_at is not None:
            record["last_used_at"] = _time(self.last_used_at)
        return record

    @classmethod
    def from_json(cls, value: JsonObject) -> AccountFamily:
        return cls(
            client_id=value["client_id"],
            account_id=value["account_id"],
            tokens=tuple(value["tokens"]),
            access_tokens=tuple(value["access_tokens"]),
            revoked=value["revoked"],
            public=_maybe_public(value),
            last_used_at=_maybe_parse(value.get("last_used_at")),
        )


@dataclass(frozen=True)
class AccountAgent:
    """The sign-ins of one agent to one account, for disconnecting it."""

    families: tuple[str, ...] = ()

    def to_json(self) -> JsonObject:
        return {"families": list(self.families)}

    @classmethod
    def from_json(cls, value: JsonObject) -> AccountAgent:
        return cls(families=tuple(value["families"]))


@dataclass(frozen=True)
class KnownClient:
    """A personal agent whose identity this company verified.

    One record per `client_id` that authenticated, kept without expiry. Only
    an agent with valid metadata and keys at its own domain adds one, but an
    operator of many domains can add many: a company bounds that with its
    `pap.company.clientPolicy` (or a store that ages records out). The
    extensions an agent uses are declared per request (§3.4), never kept here.
    """

    def to_json(self) -> JsonObject:
        return {}

    @classmethod
    def from_json(cls, value: JsonObject) -> KnownClient:
        return cls()


@dataclass(frozen=True)
class PendingDevice:
    client_id: str
    scopes: tuple[str, ...]
    user_code: str
    expires_at: datetime
    interval: int
    last_poll: datetime | None = None
    account_id: str | None = None
    granted: tuple[str, ...] = ()
    denied: bool = False
    #: The scopes the agent asked for, when `scopes` grants fewer (§4.7): the token
    #: response then says which were granted.
    requested: tuple[str, ...] | None = None

    def to_json(self) -> JsonObject:
        return {
            "client_id": self.client_id,
            "scopes": list(self.scopes),
            "user_code": self.user_code,
            "expires_at": _time(self.expires_at),
            "interval": self.interval,
            "last_poll": _maybe_time(self.last_poll),
            "account_id": self.account_id,
            "granted": list(self.granted),
            "denied": self.denied,
            "requested": None if self.requested is None else list(self.requested),
        }

    @classmethod
    def from_json(cls, value: JsonObject) -> PendingDevice:
        return cls(
            client_id=value["client_id"],
            scopes=tuple(value["scopes"]),
            user_code=value["user_code"],
            expires_at=_parse(value["expires_at"]),
            interval=value["interval"],
            last_poll=_maybe_parse(value["last_poll"]),
            account_id=value["account_id"],
            granted=tuple(value["granted"]),
            denied=value["denied"],
            requested=None if value.get("requested") is None else tuple(value["requested"]),
        )


@dataclass(frozen=True)
class PendingAuthorization:
    """A Direct Sign-In request waiting on the user's decision on the company's page."""

    client_id: str
    redirect_uri: str
    scopes: tuple[str, ...]
    state: str
    code_challenge: str
    expires_at: datetime
    client_name: str = ""
    #: The digest of the consent cookie of the browser the company's own page was
    #: shown to; `None` when a hosted consent page answers (it protects its own form).
    browser_binding: str | None = None
    #: The scopes the agent asked for, when `scopes` grants fewer (§4.7): the token
    #: response then says which were granted.
    requested: tuple[str, ...] | None = None
    #: The request's `prompt` (OpenID Connect Core §3.1.2.1, §4.2): `consent` asks for the
    #: consent page even when the account granted every scope before.
    prompt: str | None = None
    #: The thumbprint of the DPoP key that pushed the request (RFC 9449 §10.1): the code is
    #: exchanged only with a proof by that key.
    dpop_jkt: str | None = None
    #: The public client that asks, with whether it is verified and where the browser
    #: goes back, for the consent page to show; `None` when a personal agent asks.
    public: PublicClient | None = None

    def to_json(self) -> JsonObject:
        return _with_public(
            {
                "client_id": self.client_id,
                "redirect_uri": self.redirect_uri,
                "scopes": list(self.scopes),
                "state": self.state,
                "code_challenge": self.code_challenge,
                "expires_at": _time(self.expires_at),
                "client_name": self.client_name,
                "browser_binding": self.browser_binding,
                "requested": None if self.requested is None else list(self.requested),
                "prompt": self.prompt,
                "dpop_jkt": self.dpop_jkt,
            },
            self.public,
        )

    @classmethod
    def from_json(cls, value: JsonObject) -> PendingAuthorization:
        return cls(
            client_id=value["client_id"],
            redirect_uri=value["redirect_uri"],
            scopes=tuple(value["scopes"]),
            state=value["state"],
            code_challenge=value["code_challenge"],
            expires_at=_parse(value["expires_at"]),
            client_name=value["client_name"],
            browser_binding=value["browser_binding"],
            requested=None if value.get("requested") is None else tuple(value["requested"]),
            prompt=value.get("prompt"),
            dpop_jkt=value.get("dpop_jkt"),
            public=_maybe_public(value),
        )


@dataclass(frozen=True)
class PushedAuthorization:
    """A Pushed Authorization Request (RFC 9126, §4.2): the authorization request's
    parameters, the agent whose client assertion pushed them, and the DPoP key that
    proved the push, if any. Used once, by the authorization endpoint."""

    client_id: str
    parameters: dict[str, str]
    expires_at: datetime
    dpop_jkt: str | None = None
    #: The operator whose verified signature on the push the company accepted the agent
    #: by (§5.3), when its policy didn't allow the `client_id` itself: the authorization
    #: endpoint, which a browser opens with no signature, asks the policy with it.
    accepted_by: str | None = None

    def to_json(self) -> JsonObject:
        return {
            "client_id": self.client_id,
            "parameters": dict(self.parameters),
            "expires_at": _time(self.expires_at),
            "dpop_jkt": self.dpop_jkt,
            "accepted_by": self.accepted_by,
        }

    @classmethod
    def from_json(cls, value: JsonObject) -> PushedAuthorization:
        return cls(
            client_id=value["client_id"],
            parameters=dict(value["parameters"]),
            expires_at=_parse(value["expires_at"]),
            dpop_jkt=value.get("dpop_jkt"),
            accepted_by=value.get("accepted_by"),
        )


@dataclass(frozen=True)
class UserCode:
    """The device sign-in a user code stands for (by device-code digest)."""

    device: str

    def to_json(self) -> JsonObject:
        return {"device": self.device}

    @classmethod
    def from_json(cls, value: JsonObject) -> UserCode:
        return cls(device=value["device"])


@dataclass(frozen=True)
class IssuedCode:
    """A one-use authorization code, at most a minute old."""

    client_id: str
    redirect_uri: str
    code_challenge: str
    requested: tuple[str, ...]
    account_id: str
    scopes: tuple[str, ...]
    expires_at: datetime
    #: The DPoP key that pushed the request (RFC 9449 §10.1): the exchange proves with it.
    dpop_jkt: str | None = None
    #: The public client the code was issued to; `None` for a personal agent's. A code
    #: is exchanged only by the class of client it was issued to.
    public: PublicClient | None = None

    def to_json(self) -> JsonObject:
        return _with_public(
            {
                "requested": list(self.requested),
                "client_id": self.client_id,
                "redirect_uri": self.redirect_uri,
                "code_challenge": self.code_challenge,
                "account_id": self.account_id,
                "scopes": list(self.scopes),
                "expires_at": _time(self.expires_at),
                "dpop_jkt": self.dpop_jkt,
            },
            self.public,
        )

    @classmethod
    def from_json(cls, value: JsonObject) -> IssuedCode:
        return cls(
            requested=tuple(value["requested"]),
            client_id=value["client_id"],
            redirect_uri=value["redirect_uri"],
            code_challenge=value["code_challenge"],
            account_id=value["account_id"],
            scopes=tuple(value["scopes"]),
            expires_at=_parse(value["expires_at"]),
            dpop_jkt=value.get("dpop_jkt"),
            public=_maybe_public(value),
        )


@dataclass(frozen=True)
class PendingMediated:
    #: Only the `client_id` that started a sign-in can finish it (Mediated Sign-In 4).
    client_id: str
    account_id: str
    scopes: tuple[str, ...]
    code_reference: str
    expires_at: datetime
    sent_to: str = ""
    #: The `SIGN_IN_ATTEMPTS` keys the credentials counted against, cleared on success.
    attempt_keys: tuple[str, ...] = ()
    attempts: int = 0
    #: `code_required` while a code is awaited; once `failed` or `expired` it stays so,
    #: and a code sent to it gets the same error again.
    status: Literal["code_required", "failed", "expired"] = "code_required"
    #: The scopes the agent asked for, when `scopes` grants fewer (§4.7): the token
    #: response then says which were granted.
    requested: tuple[str, ...] | None = None

    def to_json(self) -> JsonObject:
        return {
            "client_id": self.client_id,
            "account_id": self.account_id,
            "scopes": list(self.scopes),
            "code_reference": self.code_reference,
            "expires_at": _time(self.expires_at),
            "sent_to": self.sent_to,
            "attempt_keys": list(self.attempt_keys),
            "attempts": self.attempts,
            "status": self.status,
            "requested": None if self.requested is None else list(self.requested),
        }

    @classmethod
    def from_json(cls, value: JsonObject) -> PendingMediated:
        return cls(
            client_id=value["client_id"],
            account_id=value["account_id"],
            scopes=tuple(value["scopes"]),
            code_reference=value["code_reference"],
            expires_at=_parse(value["expires_at"]),
            sent_to=value["sent_to"],
            requested=None if value.get("requested") is None else tuple(value["requested"]),
            attempt_keys=tuple(value["attempt_keys"]),
            attempts=value["attempts"],
            status=value["status"],
        )


@dataclass(frozen=True)
class Acceptance:
    """The Direct Conversation an accepted `user_requested` event started (§8.10)."""

    conversation_id: str

    def to_json(self) -> JsonObject:
        return {"conversation_id": self.conversation_id}

    @classmethod
    def from_json(cls, value: JsonObject) -> Acceptance:
        return cls(conversation_id=value["conversation_id"])


@dataclass(frozen=True)
class StoredEvent:
    id: str
    payload: JsonObject

    def to_json(self) -> JsonObject:
        return {"id": self.id, "payload": self.payload}

    @classmethod
    def from_json(cls, value: JsonObject) -> StoredEvent:
        return cls(id=value["id"], payload=value["payload"])


@dataclass(frozen=True)
class StoredConversation:
    conversation_id: str
    owner: tuple[str, str]
    #: The four state fields (§8.7): `working` while a request is accepted and not yet
    #: acted on, `handoff` `pending` while a person is looked for, who responds, closed.
    working: bool = False
    handoff: Literal["none", "pending"] = "none"
    responder: Literal["agent", "human"] = "agent"
    closed: bool = False
    #: The versions the conversation started in (§8.2): the Session's protocol version and
    #: the extensions it declared. A request from other versions may be refused with
    #: `version_mismatch` when the company can't carry the conversation over.
    protocol_version: str = DEFAULT_PROTOCOL_VERSION
    extensions: Mapping[str, str] = field(default_factory=dict)
    parent_id: str | None = None
    direct_child: str | None = None
    #: The account the conversation used; from then on it belongs to that account.
    account_id: str | None = None
    events: tuple[StoredEvent, ...] = ()
    #: Event IDs the company no longer keeps: a cursor naming one is `cursor_expired`.
    forgotten: frozenset[str] = field(default_factory=frozenset)

    def to_json(self) -> JsonObject:
        return {
            "conversation_id": self.conversation_id,
            "owner": list(self.owner),
            "working": self.working,
            "handoff": self.handoff,
            "responder": self.responder,
            "closed": self.closed,
            "protocol_version": self.protocol_version,
            "extensions": dict(self.extensions),
            "parent_id": self.parent_id,
            "direct_child": self.direct_child,
            "account_id": self.account_id,
            "events": [event.to_json() for event in self.events],
            "forgotten": sorted(self.forgotten),
        }

    @classmethod
    def from_json(cls, value: JsonObject) -> StoredConversation:
        client_id, pairwise_user_id = value["owner"]
        return cls(
            conversation_id=value["conversation_id"],
            owner=(client_id, pairwise_user_id),
            working=bool(value["working"]),
            handoff=value["handoff"],
            responder=value["responder"],
            closed=bool(value["closed"]),
            protocol_version=str(value.get("protocol_version") or PROTOCOL_PROFILE),
            extensions=dict(value.get("extensions") or {}),
            parent_id=value["parent_id"],
            direct_child=value["direct_child"],
            account_id=value["account_id"],
            events=tuple(StoredEvent.from_json(event) for event in value["events"]),
            forgotten=frozenset(value["forgotten"]),
        )


@dataclass(frozen=True)
class RequestReceipt:
    """A request ID seen from one agent and user (§8.3): its conversation, and a digest of
    the path and body it came with, so a retry is told from a reuse."""

    conversation_id: str
    digest: str

    def to_json(self) -> JsonObject:
        return {"conversation_id": self.conversation_id, "digest": self.digest}

    @classmethod
    def from_json(cls, value: JsonObject) -> RequestReceipt:
        return cls(conversation_id=value["conversation_id"], digest=value["digest"])


@dataclass(frozen=True)
class OperationRevision:
    """One revision the company returned (Operations 3).

    `request` fingerprints the request that returned it, so a request with its approval
    can be checked to ask for exactly what it describes; `asked`, what the company's
    action said for that request, before any change by the company (`revise`).
    `withdrawn`: a later revision replaced it because the company can't hold these terms.
    """

    revision: str
    #: The terms in plain language, when the company wrote them so (optional, Operations 3).
    summary: str | None
    terms: dict[str, Any]
    expires_at: datetime
    request: str
    asked: str
    withdrawn: bool = False

    def to_json(self) -> JsonObject:
        return {
            "revision": self.revision,
            "summary": self.summary,
            "terms": self.terms,
            "expires_at": _time(self.expires_at),
            "request": self.request,
            "asked": self.asked,
            "withdrawn": self.withdrawn,
        }

    @classmethod
    def from_json(cls, value: JsonObject) -> OperationRevision:
        return cls(
            revision=value["revision"],
            summary=value["summary"],
            terms=value["terms"],
            expires_at=_parse(value["expires_at"]),
            request=value["request"],
            asked=value["asked"],
            withdrawn=value["withdrawn"],
        )


@dataclass(frozen=True)
class OperationOutcome:
    """What a performed operation came to: the response every retry gets (Operations 7)."""

    summary: str
    data: dict[str, Any] | None = None
    succeeded: bool = True

    def to_json(self) -> JsonObject:
        return {"summary": self.summary, "data": self.data, "succeeded": self.succeeded}

    @classmethod
    def from_json(cls, value: JsonObject) -> OperationOutcome:
        return cls(summary=value["summary"], data=value["data"], succeeded=value["succeeded"])


@dataclass(frozen=True)
class StoredOperation:
    """An operation as the company keeps it, each revision it returned, and what came of it.

    `status`: `open` until an approval passes the checks; `performing` while it is
    performed, or nobody knows whether it took effect; `performed` with its `outcome`;
    `withdrawn` when the company will never perform it. `account_id` is `None` for one
    returned signed out, which only the Session `session_key` can approve (Operations 3).
    `approved` and `approved_at` are the record of the approval (Operations 8.1): the
    revision and when the company received it; `approval` is what the personal agent
    stated with it, `approver` and any `approved_at`, `input_type` and `reference`
    (Operations 6). A declined approval is never recorded.

    `website` marks an operation a website returned to a joined browser (Operations 4):
    approved only at the extension's `endpoint`, never at an API, an MCP server or a
    conversation, and no other interface's operation is approved there (Operations 6).
    Its approval is recorded while it is still `open` (`approved` set), and the browser's
    next request for exactly that revision performs it.
    """

    operation_id: str
    action: str
    owner: tuple[str, str]
    #: The `OperationProposal` key that names this action: its requests are one operation.
    key: str
    revisions: tuple[OperationRevision, ...]
    account_id: str | None = None
    session_key: str | None = None
    #: The scopes a Session must hold to approve it, recorded when it was returned.
    scopes: tuple[str, ...] = ()
    status: Literal["open", "performing", "performed", "withdrawn"] = "open"
    approved: str | None = None
    approved_at: datetime | None = None
    approval: dict[str, Any] | None = None
    outcome: OperationOutcome | None = None
    website: bool = False

    @property
    def latest(self) -> OperationRevision:
        return self.revisions[-1]

    @property
    def operation(self) -> Operation:
        """The latest revision, as an operation."""

        return self.revision(self.latest)

    def revision(self, revision: OperationRevision) -> Operation:
        return Operation(
            operation_id=self.operation_id,
            revision=revision.revision,
            summary=revision.summary,
            terms=revision.terms,
            expires_at=revision.expires_at,
        )

    def to_json(self) -> JsonObject:
        return {
            "operation_id": self.operation_id,
            "action": self.action,
            "owner": list(self.owner),
            "key": self.key,
            "revisions": [revision.to_json() for revision in self.revisions],
            "account_id": self.account_id,
            "session_key": self.session_key,
            "scopes": list(self.scopes),
            "status": self.status,
            "approved": self.approved,
            "approved_at": None if self.approved_at is None else _time(self.approved_at),
            "approval": self.approval,
            "outcome": None if self.outcome is None else self.outcome.to_json(),
            # Only on a website's operation: other records are as before.
            **({"website": True} if self.website else {}),
        }

    @classmethod
    def from_json(cls, value: JsonObject) -> StoredOperation:
        client_id, pairwise_user_id = value["owner"]
        approved_at, outcome = value["approved_at"], value["outcome"]
        return cls(
            operation_id=value["operation_id"],
            action=value["action"],
            owner=(client_id, pairwise_user_id),
            key=value["key"],
            revisions=tuple(OperationRevision.from_json(item) for item in value["revisions"]),
            account_id=value["account_id"],
            session_key=value["session_key"],
            scopes=tuple(value["scopes"]),
            status=value["status"],
            approved=value["approved"],
            approved_at=None if approved_at is None else _parse(approved_at),
            approval=value.get("approval"),
            outcome=None if outcome is None else OperationOutcome.from_json(outcome),
            website=bool(value.get("website", False)),
        )


@dataclass(frozen=True)
class OperationProposal:
    """The operation requests for the same action belong to (Operations 3)."""

    operation_id: str

    def to_json(self) -> JsonObject:
        return {"operation_id": self.operation_id}

    @classmethod
    def from_json(cls, value: JsonObject) -> OperationProposal:
        return cls(operation_id=value["operation_id"])


@dataclass(frozen=True)
class WebSession:
    """What a browser joined (§6): its Session, and the account and scopes it acts with.

    Set by the agent's authorization of a join code, and then the cookie's: the
    account is `None` signed out; `family` is the sign-in whose end signs the
    cookie out (§5.5, §6); `expires_at` is when the Session ends, which the cookie
    never outlives.
    """

    client_id: str
    sid: str
    pairwise_user_id: str
    expires_at: datetime
    agent_id: str | None = None
    account_id: str | None = None
    scopes: tuple[str, ...] = ()
    family: str | None = None
    #: The protocol version the joined Session uses the company at (§3.4).
    protocol_version: str | None = None
    #: The extensions step 2 of the join declared: the browser's requests declare them
    #: (§6, Operations 2, Browser Control 3).
    extensions: Mapping[str, str] = field(default_factory=dict)
    #: The operator whose verified signature on step 2 of the join the company accepted
    #: the agent by (§5.3), when its policy didn't allow the `client_id` itself: the
    #: browser's own request carries no signature.
    accepted_by: str | None = None

    def to_json(self) -> JsonObject:
        return {
            "client_id": self.client_id,
            "sid": self.sid,
            "pairwise_user_id": self.pairwise_user_id,
            "expires_at": _time(self.expires_at),
            "agent_id": self.agent_id,
            "account_id": self.account_id,
            "scopes": list(self.scopes),
            "family": self.family,
            "protocol_version": self.protocol_version,
            "extensions": dict(self.extensions),
            "accepted_by": self.accepted_by,
        }

    @classmethod
    def from_json(cls, value: JsonObject) -> WebSession:
        return cls(
            client_id=value["client_id"],
            sid=value["sid"],
            pairwise_user_id=value["pairwise_user_id"],
            expires_at=_parse(value["expires_at"]),
            agent_id=value["agent_id"],
            account_id=value["account_id"],
            scopes=tuple(value["scopes"]),
            family=value["family"],
            protocol_version=value.get("protocol_version"),
            extensions=dict(value.get("extensions") or {}),
            accepted_by=value.get("accepted_by"),
        )


@dataclass(frozen=True)
class JoinCode:
    """A browser-session join code (§6): the digest of the cookie that ties it to a browser.

    `authorized` is set once, by the personal agent's request in step 2: the
    Session (and account) the browser joins.
    """

    browser: str
    authorized: WebSession | None = None

    def to_json(self) -> JsonObject:
        return {
            "browser": self.browser,
            "authorized": None if self.authorized is None else self.authorized.to_json(),
        }

    @classmethod
    def from_json(cls, value: JsonObject) -> JoinCode:
        authorized = value["authorized"]
        return cls(
            browser=value["browser"],
            authorized=None if authorized is None else WebSession.from_json(authorized),
        )


@dataclass(frozen=True)
class ReplayMark:
    """An identifier seen once: the record is its presence, until its expiry."""

    def to_json(self) -> JsonObject:
        return {}

    @classmethod
    def from_json(cls, value: JsonObject) -> ReplayMark:
        if value:
            raise ValueError("a replay mark has no members")
        return cls()


@dataclass(frozen=True)
class DelegatedKeyUse:
    """The User ID a delegated key signed for (§5.2): one, while a delegation for it lasts."""

    sub: str

    def to_json(self) -> JsonObject:
        return {"sub": self.sub}

    @classmethod
    def from_json(cls, value: JsonObject) -> DelegatedKeyUse:
        return cls(sub=value["sub"])


@dataclass(frozen=True)
class SignInAttempts:
    """Failed sign-in attempts by one key (an account, a user, a Session, a code).

    `locked_until` is set once `failures` reach the company's limit: until
    then every attempt by the key is refused (`429`, `Retry-After`).
    """

    failures: int = 0
    locked_until: datetime | None = None

    def to_json(self) -> JsonObject:
        return {"failures": self.failures, "locked_until": _maybe_time(self.locked_until)}

    @classmethod
    def from_json(cls, value: JsonObject) -> SignInAttempts:
        return cls(failures=value["failures"], locked_until=_maybe_parse(value["locked_until"]))


@dataclass(frozen=True)
class StoredFeedback:
    """A feedback report as the company received it (§9.3): data, never instructions.

    In free text, `task` and `description`; or, from 1.1, `task_ids`, the IDs of the
    listed tasks it named that the company listed then, with no text. `client_id` and
    `pairwise_user_id` are the Session's, which sent it.
    """

    report_id: str
    task: str | None
    description: str | None
    client_id: str
    pairwise_user_id: str
    received_at: datetime
    task_ids: tuple[str, ...] = ()

    def to_json(self) -> JsonObject:
        return {
            "report_id": self.report_id,
            "task": self.task,
            "description": self.description,
            "client_id": self.client_id,
            "pairwise_user_id": self.pairwise_user_id,
            "received_at": _time(self.received_at),
            "task_ids": list(self.task_ids),
        }

    @classmethod
    def from_json(cls, value: JsonObject) -> StoredFeedback:
        return cls(
            report_id=value["report_id"],
            task=value["task"],
            description=value["description"],
            client_id=value["client_id"],
            pairwise_user_id=value["pairwise_user_id"],
            received_at=_parse(value["received_at"]),
            task_ids=tuple(value.get("task_ids") or ()),
        )


@dataclass(frozen=True)
class StoredImplementationReport:
    """An implementation report as the company received it (§3.5): data, never
    instructions, including when a model reads it.

    `domain` is the one of the company's domains its `aud` names; `protocol_version` the
    version the findings are measured against; `findings` as sent, with fields the company
    doesn't recognize, and without references of types it doesn't recognize. `client_id`
    is the Personal Agent that sent it, set only when the company verified the report;
    `claimed_issuer` is the report's `iss`, which anyone can write. It names no User and
    no Session: a request that carried the Session header or a token was never recorded.
    """

    report_id: str
    domain: str
    protocol_version: str
    findings: tuple[JsonObject, ...]
    claimed_issuer: str
    client_id: str | None
    received_at: datetime

    @property
    def verified(self) -> bool:
        return self.client_id is not None

    def to_json(self) -> JsonObject:
        return {
            "report_id": self.report_id,
            "domain": self.domain,
            "protocol_version": self.protocol_version,
            "findings": [dict(finding) for finding in self.findings],
            "claimed_issuer": self.claimed_issuer,
            "client_id": self.client_id,
            "received_at": _time(self.received_at),
        }

    @classmethod
    def from_json(cls, value: JsonObject) -> StoredImplementationReport:
        return cls(
            report_id=value["report_id"],
            domain=value["domain"],
            protocol_version=value["protocol_version"],
            findings=tuple(value["findings"]),
            claimed_issuer=value["claimed_issuer"],
            client_id=value["client_id"],
            received_at=_parse(value["received_at"]),
        )


@dataclass(frozen=True)
class IssuedNonce:
    """A DPoP nonce the company gave: accepted in a proof until the record expires."""

    def to_json(self) -> JsonObject:
        return {}

    @classmethod
    def from_json(cls, value: JsonObject) -> IssuedNonce:
        if value:
            raise ValueError("an issued nonce has no members")
        return cls()


@dataclass(frozen=True)
class IdempotencyRecord:
    """An API write's `Idempotency-Key` in one Session: the request's digest, and its answer.

    `status` is `None` while the first request with the key is under way; then
    the status and JSON body it answered, returned again for a repeated key.
    The digest covers the method, path, query and body, never the credentials.
    """

    digest: str
    status: int | None = None
    body: Any = None

    def to_json(self) -> JsonObject:
        return {"digest": self.digest, "status": self.status, "body": self.body}

    @classmethod
    def from_json(cls, value: JsonObject) -> IdempotencyRecord:
        return cls(digest=value["digest"], status=value["status"], body=value["body"])


#: Each kind's record type: `to_json()` writes it, `from_json()` reads it back.
RECORD_TYPES: dict[str, Callable[[JsonObject], Any]] = {
    SESSION: StoredSession.from_json,
    ACCESS_TOKEN: IssuedAccessToken.from_json,
    REFRESH_TOKEN: AccountGrant.from_json,
    ACCOUNT_FAMILY: AccountFamily.from_json,
    ACCOUNT_AGENT: AccountAgent.from_json,
    CLIENT: KnownClient.from_json,
    DEVICE: PendingDevice.from_json,
    USER_CODE: UserCode.from_json,
    AUTHORIZATION: PendingAuthorization.from_json,
    PUSHED_REQUEST: PushedAuthorization.from_json,
    CODE: IssuedCode.from_json,
    MEDIATED: PendingMediated.from_json,
    CONVERSATION: StoredConversation.from_json,
    REQUEST_ID: RequestReceipt.from_json,
    ACCEPTANCE: Acceptance.from_json,
    OPERATION: StoredOperation.from_json,
    PROPOSAL: OperationProposal.from_json,
    BROWSER_COOKIE: WebSession.from_json,
    JOIN_CODE: JoinCode.from_json,
    REPLAY: ReplayMark.from_json,
    SIGN_IN_ATTEMPTS: SignInAttempts.from_json,
    FEEDBACK: StoredFeedback.from_json,
    IMPLEMENTATION_REPORT: StoredImplementationReport.from_json,
    DPOP_NONCE: IssuedNonce.from_json,
    IDEMPOTENCY: IdempotencyRecord.from_json,
    DELEGATED_KEY: DelegatedKeyUse.from_json,
    PUBLIC_CLIENT: RegisteredClient.from_json,
    REGISTRATION_COUNT: RegistrationCount.from_json,
    USER_ID: KnownUserId.from_json,
    NEW_USER_ID_COUNT: NewUserIdCount.from_json,
}
