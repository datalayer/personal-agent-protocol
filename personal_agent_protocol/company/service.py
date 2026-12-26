# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""A framework-neutral PAP company: discovery, Sessions, sign-in, conversations, operations.

`CompanyService.handle` takes a neutral request and returns a neutral
response, so any web framework can serve it (`asgi.company_app` serves it
over plain ASGI). Every part a company would replace is a Reactor
contribution (`points`): its store, accounts, agent, operation executors,
client policy and resolver, and replay cache.

What it implements of 0.4 as published (upstream 4803900) and Operations version 3:

- Discovery (`/.well-known/poppy.json`), the domain's protected resource
  metadata naming the issuer (`/.well-known/oauth-protected-resource`), and
  OAuth metadata (`/.well-known/oauth-authorization-server`), one issuer on the
  company's own domain.
- Sessions (§5): the Session header on every request, verified in the spec's
  order (delegation, delegated key, claims, access token), Sessions kept by
  `client_id` and `sid`, ended ones remembered; any failure is
  `invalid_session` (HTTP 400); one for a Session that has ended `session_ended` (§5.5).
  Its own access token without the header is refused.
- OAuth (§4): access tokens, Bearer or, with `dpop_binding`, bound with DPoP (§4.5),
  and refresh tokens, never bound; Direct Sign-In, Device
  Sign-In with `authorization_pending` and `slow_down`, refresh with rotation,
  narrower scopes and `resource` (RFC 8707: `invalid_target` for one it doesn't
  serve), and revocation (RFC 7009) whose sign-in ends whole.
- The Mediated Sign-In extension v1, an extension grant at the token endpoint, with a
  one-time code, attempt limits, and uniform failures; credentials are checked by the
  account directory and dropped.
- Conversations (§8): idempotent messages, ordered cursor events, waited
  replies, SSE, handoff, Direct Conversations, `authorization` events, and
  closing; a conversation that is not yours is `conversation_not_found`.
  Once a conversation is handed to the company's people, one of them
  answers in it (`staff_reply`), over the last event they read.
- Operations version 3: a request for an action that needs
  approval is refused with the operation (`403 approval_required`, an MCP error
  result, a company message), and the same request with the approval
  (`Poppy-Approval`, `_meta`, a message's `approval`) is checked in the extension's
  order and performed at most once; a repeat gets the original response, a request
  while it is performed `503` and `Retry-After`, and a failed check a new revision.
  With `website_operations` (and `web`), operations on the website too: a joined
  browser's request for such an action is `403` with a `Poppy-Operation` reference, the
  extension's `endpoint` (`/poppy/operations`) gives the agent the operation and records
  its approval (`204`), and the browser's next request for exactly that revision
  performs it, once (Operations 4, 6, 7). A website's operation is approved only there.
- MCP (§7), when a `pap.company.mcp` contribution is present: a Streamable HTTP
  endpoint at `/mcp` accepting the Session header and access tokens issued for
  its url (`resource` = that url), its protected resource metadata (RFC 9728),
  and tools that return operations in `structuredContent` (Operations 4).
  A token issued for another resource is `invalid_token` with `resource_metadata`.
- Feedback (§9.3), with `feedback` (the default): reports of tasks the
  protocol can't do, kept for the company's operator (`feedback_reports`).
- Implementation feedback (§3.5, from 1.1), with `implementation_feedback` (the
  default) at a company that serves 1.1: `organization.implementation_feedback_uri` in
  its 1.1 document, and reports about its implementation, sent outside any Session,
  kept for the people who build it (`implementation_reports`).
- Web browsing (§6), with `web=True`: the browser-session page with a one-time
  code, `{endpoint}/authorize` for the personal agent, and the company's own
  cookie for the Session; the join keeps the extensions step 2 declared. With a
  `pap.company.website` contribution, the company's own pages, for visitors and joined
  browsers. With `browser_control`, the Browser Control extension, version 1, is listed:
  the website marks the User's steps itself (`data-poppy-user-step`).
- Rate limits (§5.6): HTTP 429 and `Retry-After`, no body.
- Taking a company down: its owner reads what is under way (`open_work`),
  settles each open operation (`settle_open_operations`) and ends every
  sign-in (`end_sign_ins`), before its records go.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import logging
import math
import re
import time
from collections.abc import AsyncIterator, Callable, Collection, Mapping, Sequence
from contextvars import ContextVar
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from email.utils import format_datetime
from http.cookies import CookieError, SimpleCookie
from typing import Any, Literal, NoReturn, Protocol, TypeVar, cast
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit

import jwt
from pydantic import SecretStr, ValidationError
from reactor import PluginPlatform  # type: ignore[import-untyped]

from ..apis import IDEMPOTENCY_KEY, WRITE_METHODS
from ..browser_control import BROWSER_CONTROL_EXTENSION, BROWSER_CONTROL_VERSION
from ..crypto import DPOP_ALGORITHM
from ..errors import (
    PersonalAgentProtocolError,
    ProofError,
    ProtocolValidationError,
    SessionError,
)
from ..extensions import parse_extensions_header
from ..json import loads_strict
from ..mediated import MEDIATED_EXTENSION, MEDIATED_GRANT, MEDIATED_VERSION
from ..models import (
    AUTHORIZATION_CODE_GRANT,
    BROWSER_SIGN_IN_SCOPE,
    DEVICE_CODE_GRANT,
    DISCLOSURES_EXTENSION,
    DISCLOSURES_VERSION,
    IMPLEMENTATION_FEEDBACK_SINCE,
    LINKS_EXTENSION,
    LINKS_VERSION,
    LISTED_TASK_ID,
    LISTED_TASKS_SINCE,
    MAX_LISTED_TASKS,
    MEDIATED_RESERVED_FIELDS,
    OFFLINE_ACCESS_SCOPE,
    REFRESH_TOKEN_GRANT,
    SKILL_INDEX_SCHEMA,
    Approval,
    ApprovalDeclined,
    Author,
    ClientMetadata,
    ConversationEvent,
    Disclosure,
    DisclosuresContent,
    JsonWebKeySet,
    LinksContent,
    Message,
    Operation,
    PublicClientMetadata,
    _https_url,
    compatible_versions,
    domain_host,
    effective_context,
    operations_content,
    parse_version,
    protected_resource_metadata_url,
    public_client_name,
    public_redirect_uri,
    public_redirect_uri_matches,
    redirect_host,
    redirect_uri_matches,
    split_domain,
    version_defines,
)
from ..operations import (
    ACTION_FAILED,
    APPROVAL_DECLINED,
    APPROVAL_HEADER,
    OPERATION_HEADER,
    OPERATION_REFERENCE,
    OPERATIONS_EXTENSION,
    OPERATIONS_VERSION,
    OperationReference,
    approval_from_meta,
    operation_reference_header,
    parse_approval_header,
    without_satisfies,
)
from ..operator_signatures import (
    OPERATOR_SIGNATURE_REFUSED,
    accept_signature,
    verify_operator_signature,
)
from ..profile import DEFAULT_PROTOCOL_VERSION
from ..reactor import (
    CLOCKS,
    RANDOM_SOURCES,
    Clock,
    RandomSource,
    first_contribution,
    optional_contribution,
)
from ..sessions import JWT_CLIENT_ASSERTION, _opaque_id
from ..telemetry import emit, telemetry_sink
from ..ucp import (
    UCP_AGENT_HEADER,
    UCP_EXTENSION,
    UCP_IDENTITY_LINKING,
    UCP_PROFILE_PATH,
    UCP_PROFILE_VERSION,
    UCP_SHOPPING,
    UCP_VERSION,
)
from ..urls import browser_safe, host_within
from .points import (
    CLIENT_POLICIES,
    CLIENT_RESOLVERS,
    COMPANY_ACCOUNTS,
    COMPANY_AGENTS,
    COMPANY_APIS,
    COMPANY_MCP,
    COMPANY_RATE_LIMITS,
    COMPANY_STORES,
    COMPANY_WEBSITES,
    OPERATION_EXECUTORS,
    OPERATOR_DIRECTORIES,
    REPLAY_CACHES,
    AccountDirectory,
    AccountSignOuts,
    ActionResult,
    ApiCall,
    ApiResult,
    ClientPolicy,
    ClientResolver,
    CompanyAgent,
    CompanyApi,
    CompanyMcp,
    CompanyWebsite,
    Decline,
    DeclineRequest,
    OperationExecutor,
    OperationFailed,
    OperationOutcomeUnknown,
    OperatorDirectory,
    ProposedOperation,
    PublicClientResolver,
    RateLimit,
    ReplayCache,
    Reply,
    SignInContext,
    SignInRefused,
    Turn,
    WebCall,
)
from .store import (
    ACCEPTANCE,
    ACCESS_TOKEN,
    ACCOUNT_AGENT,
    ACCOUNT_FAMILY,
    AUTHORIZATION,
    BROWSER_COOKIE,
    CLIENT,
    CODE,
    CONVERSATION,
    DELEGATED_KEY,
    DEVICE,
    DPOP_NONCE,
    FEEDBACK,
    IDEMPOTENCY,
    IMPLEMENTATION_REPORT,
    JOIN_CODE,
    MEDIATED,
    NEW_USER_ID_COUNT,
    OPERATION,
    PROPOSAL,
    PUBLIC_CLIENT,
    PUSHED_REQUEST,
    REFRESH_TOKEN,
    REGISTRATION_COUNT,
    REQUEST_ID,
    SESSION,
    SIGN_IN_ATTEMPTS,
    USER_CODE,
    USER_ID,
    Acceptance,
    AccountAgent,
    AccountFamily,
    AccountGrant,
    CompanyStore,
    DelegatedKeyUse,
    IdempotencyRecord,
    IssuedAccessToken,
    IssuedCode,
    IssuedNonce,
    JoinCode,
    JsonObject,
    KnownClient,
    KnownUserId,
    NewUserIdCount,
    OperationOutcome,
    OperationProposal,
    OperationRevision,
    PendingAuthorization,
    PendingDevice,
    PendingMediated,
    PublicClient,
    PushedAuthorization,
    RegisteredClient,
    RegistrationCount,
    RequestReceipt,
    SignInAttempts,
    StoredConversation,
    StoredEvent,
    StoredFeedback,
    StoredImplementationReport,
    StoredOperation,
    StoredSession,
    UserCode,
    WebSession,
)
from .verify import (
    IMPLEMENTATION_REPORT_MAX_BYTES,
    DelegationCache,
    VerifiedSessionJwt,
    read_implementation_report,
    unverified_session_issuer,
    verify_assertion,
    verify_dpop_proof,
    verify_implementation_report,
    verify_session_jwt,
)

logger = logging.getLogger(__name__)

_PAGE = 50
#: How often a compare-and-set is retried against concurrent writers before giving up.
_CAS_ATTEMPTS = 32
#: The key prefix of a `client_id`'s Mediated Sign-In attempts: it has its own limit.
_CLIENT_ATTEMPTS = "client:"
#: How long a Mediated Sign-In's one-time code can be sent.
_MEDIATED_CODE_LIFETIME = timedelta(minutes=5)
#: The error a Mediated Sign-In that ended answers with, for good.
_MEDIATED_ENDED = {"failed": "invalid_grant", "expired": "expired_token"}
#: How long an expired device or Mediated sign-in is kept, to answer that it expired.
_KEPT_EXPIRED = timedelta(minutes=10)
#: How long the first request with an `Idempotency-Key` holds it: a repeat in that time
#: is told to wait (503, `Retry-After`); a holder that never answered lets it go then.
_IDEMPOTENCY_HELD = timedelta(minutes=1)
#: The longest `wait` the company holds a read for; a larger one is held this long (§7.5).
MAX_WAIT_SECONDS = 30


#: The `client_id` a public client gets when it registers itself (RFC 7591): never a URL,
#: so it is never taken for a client ID metadata document, or a personal agent.
_REGISTERED_CLIENT_ID = re.compile(r"mcpc_[A-Za-z0-9_-]{22}")
#: A PKCE S256 challenge: the 43 characters a SHA-256 digest encodes to (RFC 7636 §4.2).
_CODE_CHALLENGE = re.compile(r"[A-Za-z0-9_-]{43}")
#: A PKCE verifier (RFC 7636 §4.1).
_CODE_VERIFIER = re.compile(r"[A-Za-z0-9._~-]{43,128}")
#: The largest registration request read (RFC 7591), and the most redirect URIs it names.
_REGISTRATION_MAX_BYTES = 16 * 1024
_REGISTRATION_MAX_REDIRECTS = 10
#: The window `client_registrations_per_hour` counts in.
_REGISTRATION_WINDOW = timedelta(hours=1)
#: How long a registration is kept before its client first signs in: long enough to
#: register and then ask the person, short enough that clients nobody used don't pile up.
_REGISTRATION_UNUSED = timedelta(hours=1)
#: The methods a registration may ask for: each is registered as a public client, and
#: the response says so (RFC 7591 §3.2.1: the server may replace what was requested, and
#: the client uses what is returned). Left out, the same.
_REGISTERED_AS_PUBLIC = frozenset({"none", "client_secret_post", "client_secret_basic"})
#: What a registration that can't be a public client's is told: exactly what to send.
_REGISTER_AS_PUBLIC = (
    "Every client registered here is a public client: it gets no secret, whatever "
    'method it asked for, and the response says "token_endpoint_auth_method": "none". '
    'Leave the method out or send "none", with no "client_secret", "jwks" or '
    '"jwks_uri"; sign in with the authorization code grant and PKCE (S256).'
)
#: What a request that carries a client secret is told: no client here has one.
_PUBLIC_CLIENT_SENDS_NONE = (
    "This client has no secret: it was registered as a public client "
    '("token_endpoint_auth_method": "none"). Send its client_id and no client_secret, '
    "with PKCE."
)
#: What a public client asking for an action that needs approval is told: operations are
#: approved by a personal agent in its Session, and a public client has neither.
_PUBLIC_NEEDS_APPROVAL = (
    "Not done. This needs the person's approval, which only a personal agent can ask for: "
    "this client can't do it."
)


class _Record(Protocol):
    def to_json(self) -> JsonObject: ...


_R = TypeVar("_R", bound=_Record)


_OPAQUE_ID = re.compile(r"^[A-Za-z0-9_-]{1,256}$")


def _key_id(compact: str) -> str | None:
    """The `kid` a compact JWT's header names, if any (never trusted beyond key lookup)."""

    try:
        kid = jwt.get_unverified_header(compact).get("kid")
    except jwt.PyJWTError:
        return None
    return kid if isinstance(kid, str) else None


#: The consent page's cookie: `__Host-`, so no other host or path can set it.
CONSENT_COOKIE = "__Host-poppy_consent"
#: The website's cookie, standing for the agent's Session in its own browser (§5): `__Host-`
#: (Secure, Path=/, no Domain), so no other host or path can set or shadow it.
WEB_COOKIE = "__Host-poppy_session"
#: Ties a join code to the browser that loaded the join page (§5).
JOIN_COOKIE = "__Host-poppy_join"
#: A join code lives at most this long (§5: no more than 60 seconds).
_JOIN_LIFETIME = timedelta(seconds=60)


def _bound(secret: str, purpose: str) -> str:
    """A form's CSRF token: only a page whose browser holds `secret` (a cookie) can know it."""

    mac = hmac.new(secret.encode(), purpose.encode(), hashlib.sha256).digest()
    return base64.urlsafe_b64encode(mac).rstrip(b"=").decode()


def _cookie(request: CompanyRequest, name: str) -> str | None:
    cookies = SimpleCookie()
    try:
        cookies.load(request.headers.get("cookie", ""))
    except CookieError:
        return None
    morsel = cookies.get(name)
    return morsel.value if morsel is not None and morsel.value else None


def _from_this_site(request: CompanyRequest, base: str) -> bool:
    """A POST a page of this site sent: never one another site's page made the browser send.

    `Sec-Fetch-Site`, when the browser sends it, must be `same-origin`, and
    `Origin`, when sent, the company's own; the form's CSRF token is checked
    besides (Guides, consent pages).
    """

    site = request.headers.get("sec-fetch-site")
    origin = request.headers.get("origin")
    return (site is None or site == "same-origin") and (origin is None or origin == base)


@dataclass(frozen=True)
class ConsentDecision:
    """What the user decided on the company's own consent page, checked by `consent_decision`."""

    request_id: str
    allow: bool


def resource_metadata_url(resource: str) -> str:
    """Where a service's protected resource metadata is (RFC 9728 §3.1): the well-known
    path between its host and its own path.

    The URL discovery reads it at (`models.protected_resource_metadata_url`, which this
    is): what a service publishes and what a Personal Agent fetches cannot differ, a
    trailing slash on the service's `url` included.
    """

    return protected_resource_metadata_url(resource)


#: A resource server's authority: DNS labels in small ASCII letters (an
#: internationalized name as its A-labels), and a port when it is not 443.
_RESOURCE_AUTHORITY = re.compile(
    r"[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*(:[0-9]{1,5})?"
)


def _check_resource_servers(config: CompanyConfig) -> None:
    """Each of `resource_servers` is an HTTPS URL of its own, named once (§4.5).

    Checked with the rule the issuer's metadata is read with (`models._https_url`: HTTPS,
    a host, no user information), since each is published in `protected_resources` and
    one entry a Personal Agent refuses fails discovery for the whole company; then
    narrowed to what names one service: a well-formed host in small letters, no query,
    no fragment.
    """

    servers = config.resource_servers
    if not servers:
        return
    if not config.oauth:
        raise ValueError(
            "resource_servers take the issuer's tokens: a company with no issuer has none"
        )
    own = {f"https://{domain}" for domain in (config.domain, *config.aliases)}
    own |= {f"https://{config.domain}/mcp", f"https://{config.domain}/poppy/conversations"}
    for server in servers:
        _https_url(server, "a resource server")
        parts = urlsplit(server)
        # Read, so a port that is no port (above 65535) is refused here: `urlsplit`
        # checks it only when asked, and a URL parser that checks at once would refuse
        # the issuer's whole metadata over it.
        _ = parts.port
        if not _RESOURCE_AUTHORITY.fullmatch(parts.netloc):
            raise ValueError(
                "a resource server names a host in small letters, and no user information"
            )
        if parts.query or parts.fragment or "?" in server or "#" in server:
            raise ValueError("a resource server is an HTTPS URL, without query or fragment")
        if server in own:
            raise ValueError("a resource server is another service than the company's own")
    if len(set(servers)) != len(servers):
        raise ValueError("each resource server is named once")


def _check_feedback_tasks(config: CompanyConfig) -> None:
    """`feedback_tasks` as §9.3 writes them: at most 50, each an `id` and a `task`, IDs
    unique, and no task also excluded (§9.1) or answered with an alternative (§9.2)."""

    listed = config.feedback_tasks
    if not listed:
        return
    if not config.feedback:
        raise ValueError("feedback_tasks are listed with the feedback endpoint")
    if len(listed) > MAX_LISTED_TASKS:
        raise ValueError(f"a company lists at most {MAX_LISTED_TASKS} feedback tasks")
    for entry in listed:
        task_id, task = entry.get("id"), entry.get("task")
        if set(entry) != {"id", "task"}:
            raise ValueError("a feedback task has an id and a task")
        if not isinstance(task_id, str) or not LISTED_TASK_ID.fullmatch(task_id):
            raise ValueError(
                "a feedback task's id is lowercase letters, digits, - and _, at most 64"
            )
        if not isinstance(task, str) or not 0 < len(task) <= 200:
            raise ValueError("a feedback task's task is a phrase of at most 200 characters")
    if len({entry["id"] for entry in listed}) != len(listed):
        raise ValueError("each feedback task has an id of its own")
    elsewhere = {str(task.get("task", "")).casefold() for task in config.excluded_tasks}
    elsewhere |= {task.casefold() for task in config.feedback_answers}
    if any(entry["task"].casefold() in elsewhere for entry in listed):
        raise ValueError(
            "a task is listed for feedback, or excluded, or answered with an alternative: "
            "never two of them"
        )


#: The entries of `poppy.json` a terms of service link is published on (§3.1): the
#: `poppy` conversation protocol of `agent.protocols`, and the OpenAPI and MCP `apis`.
TOS_ENTRIES = ("agent", "openapi", "mcp")


def _check_tos_uris(tos_uris: Mapping[str, str]) -> None:
    """`tos_uris` keyed by `agent`, `openapi` or `mcp`, each an HTTPS URL (§3.1)."""

    for entry, url in tos_uris.items():
        if entry not in TOS_ENTRIES:
            raise ValueError(f"tos_uris are keyed by {', '.join(TOS_ENTRIES)}")
        _https_url(url, f"tos_uris[{entry}]")


def _check_aliases(domain: str, aliases: tuple[str, ...]) -> None:
    """Each alias a DNS name in small letters, another than `domain`, named once."""
    for alias in aliases:
        if alias != alias.lower().rstrip(".") or not alias or "/" in alias or ":" in alias:
            raise ValueError("an alias is a DNS domain name, in small letters")
    if domain in aliases or len(set(aliases)) != len(aliases):
        raise ValueError("each alias is another domain, named once")


def _check_positive(**lifetimes: timedelta) -> None:
    for name, lifetime in lifetimes.items():
        if lifetime <= timedelta(0):
            raise ValueError(f"{name} must be positive")


@dataclass(frozen=True)
class CompanyConfig:
    """What the company publishes and allows."""

    name: str
    domain: str
    scopes: tuple[str, ...]
    #: What the Company Agent can help with, in plain language: the `description` of its
    #: `agent.protocols` entry (§3.1, §8.1), which a 1.0 document requires. It may say the
    #: agent can help with anything.
    agent_description: str
    write_scopes: tuple[str, ...] = ()
    #: Mediated Sign-In's `fields`: `(name, label, secret)`. None, it isn't offered.
    mediated_fields: tuple[tuple[str, str, bool], ...] = ()
    #: The scopes Mediated Sign-In can grant, its `scopes`: none named, all of `scopes`.
    mediated_scopes: tuple[str, ...] = ()
    device: bool = True
    direct: bool = True
    operations: bool = True
    #: Whether the company offers personal agents no sign-in though it has an issuer
    #: (`auth.disabled`, §3.2): its identifier stays the issuer, Direct and Device Sign-In
    #: stay in the issuer's metadata for its other clients, and each grant's endpoint
    #: refuses a personal agent with `unauthorized_client`.
    sign_in_disabled: bool = False
    #: The scopes the company grants personal agents, a subset of `scopes`; None grants
    #: every scope asked for. A sign-in asking for more is granted these, the response's
    #: `scope` saying which (§4.7, RFC 6749 §3.3); one asking for none of them is
    #: `invalid_scope`.
    agent_scopes: tuple[str, ...] | None = None
    #: After this long without an event, the company closes an open Direct Conversation
    #: itself (§8.10: either party may, the Company after inactivity); None keeps it open
    #: until a party closes it. Checked when the conversation is next asked about.
    direct_conversation_inactivity: timedelta | None = None
    #: Whether the company lists the Links extension, version 1, and sends the pages a
    #: reply refers to in `extensions.links` to an agent that lists it too (Links 2, 3).
    links: bool = False
    #: Whether the company lists the Disclosures extension, version 1, and sends notices in
    #: `extensions.disclosures` to an agent that lists it too; any other agent gets them in
    #: `text` (Disclosures 2, 3).
    disclosures: bool = False
    #: Whether the company has an OAuth issuer (§3.2). Without one it runs no OAuth server:
    #: its protected resource metadata and OAuth endpoints are 404, it publishes no `auth`,
    #: `identifier` is its HTTPS domain, and every Session stays signed out.
    oauth: bool = True
    humans_available: bool = False
    #: How long a Session lasts (§5.5: the Company decides); then it has ended.
    session_lifetime: timedelta = timedelta(days=1)
    #: How long an access token works (§4.5; guides: an hour).
    access_token_lifetime: timedelta = timedelta(hours=1)
    #: How long a sign-in's refresh tokens work (§4.4).
    refresh_token_lifetime: timedelta = timedelta(days=90)
    #: Bind each refresh token to the DPoP key of the request that issued it, and the
    #: tokens rotated from it (§4.4, a MAY from 1.0): a refresh whose proof is missing or
    #: by another key is `invalid_grant`. Off by default; needs `dpop_binding`.
    bind_refresh_tokens: bool = False
    #: Whether the issuer issues a refresh token only when a sign-in request includes the
    #: `offline_access` scope (OpenID Connect Core §11, §4.4). Such a company lists it in
    #: the issuer's `scopes_supported`, where a Personal Agent reads that it includes it in
    #: every sign-in request; a sign-in that leaves it out gets an access token and no
    #: refresh token. It is no account access: it is in no consent page, `auth.scopes`,
    #: protected resource metadata, challenge or `authorization` event, and a sign-in
    #: grants at least one other scope (§4.7). Off by default: every sign-in then returns
    #: a refresh token, and `offline_access` is an unknown scope.
    offline_access: bool = False
    #: Pushed Authorization Requests for Direct Sign-In (RFC 9126, §4.2, a MAY from 1.0):
    #: `offered` lists `pushed_authorization_request_endpoint` (`/oauth/par`), and
    #: `required` also sets `require_pushed_authorization_requests`, so the authorization
    #: endpoint takes only a `request_uri` the agent pushed. Off by default.
    pushed_authorization_requests: Literal["off", "offered", "required"] = "off"
    #: How long a pushed request's `request_uri` lasts (RFC 9126 §2.2: briefly).
    pushed_request_lifetime: timedelta = timedelta(seconds=60)
    #: A refresh token used again after it was rotated ends its whole sign-in, as RFC 9700
    #: §4.14.2 describes (guides, *Token lifetimes*): if a refresh token was copied, the grant
    #: ends as soon as both copies have been used. Off by default.
    refresh_reuse_revokes: bool = False
    operation_lifetime: timedelta = timedelta(minutes=15)
    #: The company's own decision on an approval that passed its checks (Operations 6):
    #: return a `Decline` to perform nothing, or `None` to act on it. Off by default.
    decline: Callable[[DeclineRequest], Decline | None] | None = None
    device_interval: int = 5
    max_code_attempts: int = 3
    #: Failed Mediated Sign-In attempts (credentials or codes) a key may make before it
    #: is locked out: an account identifier, an account's codes.
    max_sign_in_failures: int = 5
    #: The same for all of a `client_id`'s attempts, which many users' sign-ins share.
    max_client_sign_in_failures: int = 100
    #: How long the first lockout lasts; each failure past the limit doubles it (at most a
    #: day), and the count is forgotten once a key has failed nothing for this long.
    sign_in_lockout: timedelta = timedelta(minutes=15)
    #: What each scope allows, in words a user and a model understand, published as
    #: `auth.scopes` (§3.1, §4.4): every scope in `scopes` needs one.
    scope_descriptions: Mapping[str, str] = field(default_factory=dict)
    #: `auth.scope_hints` (§4.4): per scope, its most consequential operation's
    #: `changes` (none, reversible, irreversible) and whether it touches personal data.
    scope_hints: Mapping[str, tuple[str, bool]] = field(default_factory=dict)
    #: The tasks the company chose not to offer through the protocol, published at
    #: `/poppy/excluded-tasks.json` (§8.1): each a `task` and an optional `alternative`.
    excluded_tasks: tuple[Mapping[str, Any], ...] = ()
    #: Tasks a feedback report may name that can be done after all: the alternative
    #: (§8.2) the company answers with, HTTP 200, keyed by task, compared ignoring case.
    feedback_answers: Mapping[str, Mapping[str, Any]] = field(default_factory=dict)
    #: The tasks the company already knows can't be done and wants reports about, listed
    #: in the tasks response's `feedback.tasks` (§9, §9.3, from 1.1): each an `id`
    #: (lowercase letters, digits, `-` and `_`, at most 64 characters, unique, and the
    #: same for as long as the gap lasts) and a `task` phrase of at most 200 characters.
    #: At most 50, with `feedback` on, and none that is also in `excluded_tasks` or has
    #: an answer in `feedback_answers`. Sent only to a Personal Agent whose request names
    #: 1.1 or later (§3.4), which reports them by ID (`feedback_task_counts`).
    feedback_tasks: tuple[Mapping[str, str], ...] = ()
    #: An HTTPS URL of the company's logo, published as `organization.logo_uri` (§3.1),
    #: which a company SHOULD list from 1.1: a square PNG or JPEG of at least 512 x 512
    #: pixels (guides, *Adopting the protocol*).
    logo_uri: str | None = None
    #: The terms of service of each interface the company lists (§3.1, from 1.1): the HTTPS
    #: URL of a human-readable document, keyed by the entry it is published on, `agent`
    #: (the `poppy` conversation protocol), `openapi` or `mcp`, as `tos_uri`. The same URL
    #: as the API's own `info.termsOfService` or `resource_tos_uri` when it has one.
    #: Linking it informs the User and isn't acceptance: get that at sign-in or in an
    #: operation's `terms`. Published in every document from 1.0, which a 1.0 Personal
    #: Agent ignores as a field it doesn't recognize (§3.1); none in a 0.4 document.
    tos_uris: Mapping[str, str] = field(default_factory=dict)
    #: Skills for personal agents acting for the user here (§9.4): each a name, a
    #: description and the text of its `SKILL.md`, served at `/poppy/skills/{name}/SKILL.md`
    #: and listed in the document's `skill_index` with its SHA-256 digest.
    skills: tuple[tuple[str, str, str], ...] = ()
    #: Whether the conversation endpoint is a service of its own (§4.5, guides, *A
    #: conversation endpoint at another provider*): it publishes protected resource
    #: metadata naming itself as `resource`, with this company's issuer, the issuer lists
    #: it in `protected_resources` and issues tokens for it, and it takes only those.
    conversation_resource: bool = False
    #: Services of this company at URLs of their own that take its access tokens (§4.5, §7):
    #: an MCP server on another host than the issuer's, each named by its `url` as
    #: `poppy.json` lists it. The issuer lists each in `protected_resources` (§3.2) and
    #: issues Bearer tokens for it, at the request that completes a sign-in or at refresh
    #: (RFC 8707); each publishes its own protected resource metadata naming this issuer,
    #: and takes only the tokens issued for it (`CompanyService.access_token_for`).
    resource_servers: tuple[str, ...] = ()
    web: bool = False
    #: Whether the website returns operations to a joined browser (Operations 2, 4): the
    #: `operations` entry lists `endpoint` (`/poppy/operations`), beside the browser-session
    #: endpoint. Only with `web` and `operations`: only a browser joined to a Session gets
    #: operations (`serves_website_operations`).
    website_operations: bool = False
    #: Whether the company lists the Browser Control extension, version 1 (Browser Control
    #: 3): its website marks the steps it leaves to the User. Only with `web`
    #: (`lists_browser_control`).
    browser_control: bool = False
    #: The website asks Personal Agents not to browse it (`web.disabled`, §6): the company
    #: lists no browser-session endpoint and offers its agent and APIs instead. A
    #: preference the protocol can't enforce.
    web_disabled: bool = False
    #: The website doesn't apply the company's other scopes (`web.unscoped`, §6):
    #: `poppy:browser-sign-in` gives the account's full access there, is described as such,
    #: and is asked of the User like any other scope.
    web_unscoped: bool = False
    #: The company speaks UCP (the UCP extension, version 1): `ucp` in `extensions`, its UCP
    #: profile at `/.well-known/ucp`, and UCP REST endpoints under `/ucp/` that take the
    #: Session header and serve UCP to any client UCP admits. `ucp_products` is the catalog
    #: its UCP catalog search answers from.
    ucp: bool = False
    ucp_products: tuple[Mapping[str, Any], ...] = ()
    #: A hosted Device Sign-In page (`verification_uri`); `&code=<user_code>` completes it.
    device_page: str | None = None
    #: A hosted consent page with `{request_id}`: `GET /oauth/authorize` answers 303 to it.
    consent_page: str | None = None
    #: The protocol versions the company serves (§3.4), the first the one it prefers:
    #: `poppy.json` is that version's document, and each other version's document is
    #: served at `/poppy/{version}.json` and listed in `supported_versions`. A request
    #: whose `Poppy-Version` is none of them is `version_unsupported`. By default the
    #: 1.0 as published (`DEFAULT_PROTOCOL_VERSION`); `("1.1",)` serves upstream's
    #: unpublished draft 1.1 instead, which may change; `("1.0", "0.4")` also serves 0.4 as
    #: published, and `("0.4",)` 0.4 only.
    protocol_versions: tuple[str, ...] = (DEFAULT_PROTOCOL_VERSION,)
    #: Whether a conversation continues in a Session on other protocol or extension versions
    #: than it started in (§8.2). Off, the company can't carry it over: a message, handoff
    #: or cancel on it from other versions is `version_mismatch` (409), naming the protocol
    #: version it started in, and reads stay allowed so the user can see what happened.
    conversation_carry_over: bool = True
    #: Versions the company plans to stop serving, each with when it was deprecated and
    #: when it goes away: responses to requests in that version carry `Deprecation`
    #: (RFC 9745) and `Sunset` (RFC 8594) (§3.4, a MAY).
    deprecated_versions: Mapping[str, tuple[datetime, datetime]] = field(default_factory=dict)
    #: Other domains that are this company (§3): each publishes its discovery document,
    #: naming itself as the organization's domain, and the issuer's metadata lists it in
    #: `protected_resources`. Everything else stays on `domain`, the issuer's: an alias is never
    #: a second identity, and answers nothing but its discovery document.
    aliases: tuple[str, ...] = ()
    #: Accept feedback reports at `/poppy/feedback` and list it in poppy.json (§9.3).
    feedback: bool = True
    #: Accept implementation reports at `/poppy/implementation-feedback`, and list it as
    #: `organization.implementation_feedback_uri` (§3.1, §3.5, which 1.1 recommends). Only
    #: at a company that serves 1.1, and only in its 1.1 document: 1.0 doesn't define it.
    implementation_feedback: bool = True
    #: How long an ended Session's `sid` is remembered and refused (§5.5: a Company MAY).
    ended_session_memory: timedelta = timedelta(days=30)
    #: The acceptance window of a Session JWT's `iat` (§5.3: such as one minute).
    session_jwt_window: timedelta = timedelta(seconds=60)
    #: How long an API write's `Idempotency-Key` is remembered in its Session, with the
    #: original response a repeated key gets again (guides, *Retries*: a set time, a day).
    idempotency_lifetime: timedelta = timedelta(days=1)
    #: Whether access tokens are bound with DPoP, the Company's choice (§4.5). `off` lists
    #: no algorithm and issues Bearer tokens. `optional` binds a token when a proof comes
    #: with its request. `required` also refuses a token request with no proof.
    dpop_binding: Literal["off", "optional", "required"] = "off"
    #: Proofs must carry a nonce the company gave (RFC 9449 §8, §9).
    dpop_nonces: bool = False
    #: How long a given nonce is accepted.
    dpop_nonce_lifetime: timedelta = timedelta(minutes=5)
    #: The acceptance window of a proof's `iat`.
    dpop_proof_window: timedelta = timedelta(seconds=60)
    #: Whether requests' operator signatures are checked, the Company's choice (§5.3). `off`
    #: ignores them. `optional` refuses an invalid one and accepts a request with none,
    #: or with one it has no key to decide. `required` asks every request for a verified one.
    operator_signatures: Literal["off", "optional", "required"] = "off"
    #: How far in the future an operator signature's `created` may be.
    operator_signature_window: timedelta = timedelta(seconds=60)
    #: Whether clients that are no personal agents sign in: public clients, such as MCP
    #: clients, which authenticate with nothing but PKCE (S256), by Direct Sign-In's
    #: authorization endpoint. A client ID metadata document that names no key and says
    #: `token_endpoint_auth_method` is `none` is one, verified by its domain. Their tokens
    #: are for one service (`resource_servers`, the MCP server), never the default token:
    #: they have no Session, and every endpoint of the protocol refuses them. Off by
    #: default; needs an issuer and `direct`.
    public_clients: bool = False
    #: Whether a public client may register itself (RFC 7591) at `/oauth/register`, for
    #: one that has no client ID metadata document: what it says of itself is never
    #: verified, its redirect URIs are loopback or HTTPS, and its consent page says so.
    #: Off by default; needs `public_clients`.
    client_registration: bool = False
    #: How long a public client's sign-in lasts: its refresh tokens are rotated at every
    #: use, one used twice ends the sign-in whole whatever `refresh_reuse_revokes` says,
    #: and after this long the person signs in again.
    public_client_refresh_lifetime: timedelta = timedelta(days=30)
    #: The scopes a public client may be granted, some of `scopes`; None, all of them.
    #: Never `poppy:browser-sign-in`, which is a personal agent's.
    public_client_scopes: tuple[str, ...] | None = None
    #: How long a self-registered client is kept after it last signed in. One that never
    #: signed in is forgotten an hour after it registered.
    client_registration_lifetime: timedelta = timedelta(days=90)
    #: How many clients one address registers in an hour, whatever the host's own
    #: `pap.company.rateLimit` allows besides (RFC 7591 §5).
    client_registrations_per_hour: int = 10
    #: How many User IDs it hasn't seen before the company accepts from one `client_id`
    #: in `new_user_id_window` (§5.1; guides, *Rate limits*). A User ID can change: a
    #: Personal Agent replaces it when the User asks or after 28 days unused, anonymous
    #: browsing sessions get new ones, and none of these can be told from a new User, so
    #: a company limits how many new ones each `client_id` sends. Past the limit, a
    #: request that starts a Session with a new User ID is HTTP 429 with `Retry-After`
    #: and no body (§5.6); User IDs seen before are served. Counted only once the Session
    #: JWT's signature verified. None, the default: no limit.
    new_user_ids_per_client: int | None = None
    new_user_id_window: timedelta = timedelta(hours=1)
    #: How long a User ID stays one the company has seen, after its first request.
    user_id_memory: timedelta = timedelta(days=400)

    def __post_init__(self) -> None:  # noqa: C901 - one branch per protocol rule
        _check_aliases(self.domain, self.aliases)
        _check_resource_servers(self)
        if not self.protocol_versions or len(set(self.protocol_versions)) != len(
            self.protocol_versions
        ):
            raise ValueError("protocol_versions lists each version the company serves once")
        for version in self.protocol_versions:
            parse_version(version)
        if not self.agent_description.strip():
            # Every conversation protocol says what its agent helps with (§3.1, §8.1).
            raise ValueError("agent_description says what the Company Agent can help with")
        if split_domain(self.domain)[1] is not None and any(
            parse_version(version)[0] < 1 for version in self.protocol_versions
        ):
            # A domain names its port when that isn't 443 from 1.0 only (§3.1).
            raise ValueError("a domain with a port is served at 1.0 or later only")
        if any(version not in self.protocol_versions for version in self.deprecated_versions):
            raise ValueError("deprecated_versions are served versions")
        _check_feedback_tasks(self)
        _check_tos_uris(self.tos_uris)
        if self.logo_uri is not None:
            _https_url(self.logo_uri, "logo_uri")
        if self.new_user_ids_per_client is not None and self.new_user_ids_per_client < 1:
            raise ValueError("new_user_ids_per_client is at least 1, or None for no limit")
        _check_positive(
            idempotency_lifetime=self.idempotency_lifetime,
            session_lifetime=self.session_lifetime,
            access_token_lifetime=self.access_token_lifetime,
            refresh_token_lifetime=self.refresh_token_lifetime,
            session_jwt_window=self.session_jwt_window,
            dpop_nonce_lifetime=self.dpop_nonce_lifetime,
            dpop_proof_window=self.dpop_proof_window,
            operator_signature_window=self.operator_signature_window,
            pushed_request_lifetime=self.pushed_request_lifetime,
            public_client_refresh_lifetime=self.public_client_refresh_lifetime,
            client_registration_lifetime=self.client_registration_lifetime,
            new_user_id_window=self.new_user_id_window,
            user_id_memory=self.user_id_memory,
        )
        if self.public_clients and not (self.oauth and self.direct):
            raise ValueError("public_clients sign in at the authorization endpoint: direct is on")
        if self.public_clients and self.pushed_authorization_requests == "required":
            # A pushed request carries a client assertion, which a public client has not.
            raise ValueError("public_clients can't push requests: they are not required")
        if self.client_registration and not self.public_clients:
            raise ValueError("client_registration registers public clients: public_clients is on")
        if self.public_client_scopes is not None and (
            not self.public_client_scopes
            or any(scope not in self.scopes for scope in self.public_client_scopes)
        ):
            raise ValueError("public_client_scopes are some of scopes")
        if self.client_registrations_per_hour < 1:
            raise ValueError("client_registrations_per_hour is at least 1")
        if self.pushed_authorization_requests not in ("off", "offered", "required"):
            raise ValueError("pushed_authorization_requests is off, offered or required")
        if self.pushed_authorization_requests != "off" and not self.direct:
            raise ValueError("pushed_authorization_requests are Direct Sign-In's: direct is on")
        if self.bind_refresh_tokens and self.dpop_binding == "off":
            raise ValueError("bind_refresh_tokens needs dpop_binding")
        if not self.oauth and (
            self.mediated_fields or self.operations or self.aliases or self.dpop_binding != "off"
        ):
            # Each needs an issuer: sign-in, an approving account, the domains it joins (§3.2).
            raise ValueError(
                "a company with no issuer has no mediated_fields, operations, aliases or DPoP"
            )
        if self.sign_in_disabled and (not self.oauth or self.mediated_fields):
            # Turning sign-in off keeps the issuer and lists no Mediated Sign-In (§3.2).
            raise ValueError("sign_in_disabled needs an issuer, and lists no mediated_fields")
        if self.agent_scopes is not None and (
            not self.agent_scopes or any(scope not in self.scopes for scope in self.agent_scopes)
        ):
            raise ValueError("agent_scopes are some of scopes")
        if self.dpop_binding not in ("off", "optional", "required"):
            raise ValueError("dpop_binding is off, optional or required")
        if self.dpop_nonces and self.dpop_binding == "off":
            raise ValueError("dpop_nonces need dpop_binding")
        if self.operator_signatures not in ("off", "optional", "required"):
            raise ValueError("operator_signatures is off, optional or required")
        for name, value in (("device_page", self.device_page), ("consent_page", self.consent_page)):
            if value is None:
                continue
            parsed = urlsplit(value.replace("{request_id}", "x"))
            if (
                not browser_safe(value.replace("{request_id}", "x"))
                or parsed.scheme != "https"
                or not parsed.hostname
                or parsed.fragment
            ):
                raise ValueError(f"{name} must be an HTTPS URL without a fragment")
        if self.consent_page is not None and "{request_id}" not in self.consent_page:
            raise ValueError("consent_page must contain {request_id}")
        if self.device_page is not None:
            host = (urlsplit(self.device_page).hostname or "").lower()
            own = domain_host(self.domain)
            if not host_within(host, own):
                # A personal agent shows the link only on the issuer's host or
                # `organization.domain`, or a subdomain of either (§4.3). The issuer is on
                # `domain`, and an agent that found the company at an alias knows only that
                # alias as its domain, so a page on another alias would be refused.
                raise ValueError("device_page must be on the company's domain or a subdomain")
        if any(scope not in self.scopes for scope in self.write_scopes):
            raise ValueError("write_scopes must be among scopes")
        if BROWSER_SIGN_IN_SCOPE in self.scopes:
            raise ValueError("poppy:browser-sign-in is the protocol's: web and oauth offer it")
        if self.web_disabled and self.web:
            raise ValueError("web_disabled lists no browser-session endpoint: web is off")
        if self.ucp and self.oauth and not self.sign_in_disabled and not self.direct:
            # Sign-in and identity linking are one: Direct Sign-In (UCP extension 4).
            raise ValueError("ucp with sign-in offers Direct Sign-In: direct is on")
        if self.web_unscoped and not self.web:
            raise ValueError("web_unscoped needs the browser-session endpoint: web is on")
        if set(self.scope_descriptions) != set(self.scopes) or not all(
            self.scope_descriptions.values()
        ):
            # This company describes each scope it offers: a SHOULD it keeps (§4.7).
            raise ValueError("scope_descriptions must describe every scope, and only those")
        for name, (changes, _personal) in self.scope_hints.items():
            if name not in self.scopes or changes not in ("none", "reversible", "irreversible"):
                raise ValueError("scope_hints name a scope and its changes")
        if (
            self.max_sign_in_failures < 1
            or self.max_client_sign_in_failures < 1
            or self.sign_in_lockout <= timedelta(0)
        ):
            raise ValueError("sign-in attempts need a positive limit and lockout")
        if any(name in MEDIATED_RESERVED_FIELDS for name, _, _ in self.mediated_fields):
            # A field would overwrite the grant's own parameters (Mediated Sign-In 2).
            raise ValueError("a Mediated Sign-In field can't use a reserved parameter name")
        if any(scope not in self.scopes for scope in self.mediated_scopes):
            raise ValueError("mediated_scopes must be among scopes")
        if self.operations and not self.write_scopes:
            # Approving an operation needs a write scope: without one, any signed-in
            # Session, whatever it was granted, could approve.
            raise ValueError("operations need write_scopes: the scopes approving one requires")

    @property
    def base(self) -> str:
        return f"https://{self.domain}"

    @property
    def mcp_token_schemes(self) -> tuple[str, ...]:
        """The MCP server's schemes: Bearer, its baseline, and DPoP with binding on (§7)."""

        return ("Bearer",) if self.dpop_binding == "off" else ("Bearer", "DPoP")

    @property
    def identifier(self) -> str:
        """The company's identifier (§3.2): its issuer, else its lowercase HTTPS domain."""

        return self.base if self.oauth else f"https://{self.domain.lower()}"

    @property
    def token_schemes(self) -> tuple[str, ...]:
        """The `Authorization` schemes a resource accepts, each challenged (§7)."""

        return {
            "off": ("Bearer",),
            "optional": ("Bearer", "DPoP"),
            "required": ("DPoP",),
        }[self.dpop_binding]

    def organization_domain(self, domain: str | None = None) -> str:
        """The domain a discovery document names: the company's own, or one of its aliases."""
        if domain is None or domain == self.domain:
            return self.domain
        if domain not in self.aliases:
            raise ValueError(f"{domain} is not one of this company's domains")
        return domain

    @property
    def token_endpoint(self) -> str:
        return f"{self.base}/oauth/token"

    @property
    def device_endpoint(self) -> str:
        return f"{self.base}/oauth/device"

    @property
    def pushed_authorization_request_endpoint(self) -> str:
        return f"{self.base}/oauth/par"

    @property
    def authorization_endpoint(self) -> str:
        return f"{self.base}/oauth/authorize"

    @property
    def api_description(self) -> str:
        return f"{self.base}/api/openapi.json"

    @property
    def revocation_endpoint(self) -> str:
        return f"{self.base}/oauth/revoke"

    @property
    def registration_endpoint(self) -> str:
        return f"{self.base}/oauth/register"

    @property
    def public_scopes(self) -> tuple[str, ...]:
        """The scopes a public client may be granted: `public_client_scopes`, or every one
        of the company's own. Never the protocol's `poppy:browser-sign-in`."""

        return self.scopes if self.public_client_scopes is None else self.public_client_scopes

    @property
    def mediated_grant_scopes(self) -> tuple[str, ...]:
        """The extension's `scopes`: what Mediated Sign-In can grant."""
        return self.mediated_scopes or self.scopes

    @property
    def offered_scopes(self) -> tuple[str, ...]:
        """Every scope the company offers Personal Agents: its own and, with a website agents
        sign in to, the protocol's `poppy:browser-sign-in` (§4.7, §6)."""

        if self.web and self.oauth:
            return (*self.scopes, BROWSER_SIGN_IN_SCOPE)
        return self.scopes

    def describe(self, scope: str) -> str:
        """What a scope allows, in words for the User (§4.7): the company's description, or
        the protocol's for `poppy:browser-sign-in`, saying full access when `web_unscoped`."""

        if scope == BROWSER_SIGN_IN_SCOPE:
            if self.web_unscoped:
                return "Use the website as you, with full access to your account"
            return "Use the website signed in, with the other access you approve"
        return self.scope_descriptions.get(scope, scope)

    @property
    def preferred_version(self) -> str:
        """The version `poppy.json` is the document of (§3.4)."""

        return self.protocol_versions[0]

    def version_document_url(self, version: str) -> str:
        """Where another served version's document is (§3.4): on the company's own host."""

        return f"{self.base}/poppy/{version}.json"

    def defines(self, version: str | None, since: str) -> bool:
        """Whether a request in `version` is handled with what protocol version `since`
        added (§3.4): the request's version defines it, and so does a version the company
        serves that is compatible with it. A 1.0 request is handled as 1.0 defines, and
        a company that serves only 1.0 sends nothing of 1.1 to anyone."""

        if version is None:
            return False
        try:
            return version_defines(version, since) and any(
                compatible_versions(version, served) and version_defines(served, since)
                for served in self.protocol_versions
            )
        except ValueError:
            return False

    def serves_version(self, version: str | None) -> bool:
        """Whether a request's `Poppy-Version` is compatible with a version served (§3.4)."""

        if version is None:
            return False
        try:
            return any(compatible_versions(version, v) for v in self.protocol_versions)
        except ValueError:
            return False

    @property
    def conversations_endpoint(self) -> str:
        return f"{self.base}/poppy/conversations"

    @property
    def mcp_url(self) -> str:
        return f"{self.base}/mcp"

    @property
    def mcp_resource_metadata(self) -> str:
        return f"{self.base}/.well-known/oauth-protected-resource/mcp"

    @property
    def conversation_resource_metadata(self) -> str:
        """Where the conversation endpoint's own protected resource metadata is (RFC 9728
        §3.1): the well-known path, then the endpoint's path."""

        return f"{self.base}/.well-known/oauth-protected-resource/poppy/conversations"

    def skill_url(self, name: str) -> str:
        return f"{self.base}/poppy/skills/{name}/SKILL.md"

    @property
    def browser_session_endpoint(self) -> str:
        return f"{self.base}/poppy/browser-session"

    @property
    def serves_website_operations(self) -> bool:
        """Whether the website returns operations: `website_operations` with `web` and
        `operations` (Operations 2)."""

        return self.website_operations and self.web and self.operations

    @property
    def lists_browser_control(self) -> bool:
        """Whether Browser Control is listed: `browser_control` with `web` (Browser Control 3)."""

        return self.browser_control and self.web

    @property
    def operations_endpoint(self) -> str:
        """Where the agent gets the website's operations and records approvals (Operations 4)."""

        return f"{self.base}/poppy/operations"

    @property
    def tasks_endpoint(self) -> str:
        """Where the tasks response is served, per Session (§9); a skill's `url` resolves
        against it."""

        return f"{self.base}/poppy/tasks"

    @property
    def serves_tasks(self) -> bool:
        """Whether there is anything to say there: excluded tasks, skills, or feedback."""

        return bool(self.excluded_tasks or self.skills or self.feedback)

    @property
    def feedback_endpoint(self) -> str:
        return f"{self.base}/poppy/feedback"

    @property
    def implementation_feedback_uri(self) -> str:
        return f"{self.base}/poppy/implementation-feedback"

    @property
    def serves_implementation_feedback(self) -> bool:
        """Whether the company takes implementation reports (§3.5): with
        `implementation_feedback`, when a version it serves defines them."""

        return self.implementation_feedback and any(
            parse_version(version)[0] >= 1
            and version_defines(version, IMPLEMENTATION_FEEDBACK_SINCE)
            for version in self.protocol_versions
        )


@dataclass(frozen=True)
class CompanyRequest:
    """A request as any framework hands it over: full HTTPS URL, lower-case headers."""

    method: str
    url: str
    headers: Mapping[str, str]
    body: bytes = b""
    #: The address the request came from, when the host knows it: what client
    #: registration is rate-limited by. A host behind a proxy names the address its
    #: proxy vouches for, never a header anyone can set.
    client_address: str | None = None


@dataclass(frozen=True)
class CompanyResponse:
    status: int
    body: Any = None
    headers: Mapping[str, str] = field(default_factory=dict)
    stream: AsyncIterator[bytes] | None = None


@dataclass(frozen=True)
class CallerSession:
    """Who a verified request is from (§5.3): its Session, and its account when signed in.

    `session_key` names the Session in the store (`client_id`, `sid` and User ID). `account_id`,
    `scopes`, `family` and `resource` are the access token's, for this request only:
    a Session is signed in on each request that carries one (§5.4).
    """

    session_key: str
    client_id: str
    sid: str
    pairwise_user_id: str
    agent_id: str | None = None
    account_id: str | None = None
    scopes: tuple[str, ...] = ()
    family: str | None = None
    resource: str | None = None
    #: The protocol version the request is in, its `Poppy-Version` (§3.4).
    protocol_version: str = DEFAULT_PROTOCOL_VERSION
    #: The extensions the request declares, one version each, its `Poppy-Extensions` (§3.4).
    extensions: Mapping[str, str] = field(default_factory=dict)

    @property
    def signed_in(self) -> bool:
        return self.account_id is not None


#: The header that carries the Session JWT (§5.2).
SESSION_HEADER = "poppy-session"
#: The header that names the request's protocol version, with the Session header (§3.4).
VERSION_HEADER = "poppy-version"
#: The header that declares the request's extensions, one version each (§3.4).
EXTENSIONS_HEADER = "poppy-extensions"


@dataclass(frozen=True)
class OpenWork:
    """What a company has under way: what its owner settles and ends before taking it down.

    `operations` are those that can still be approved, or are being performed (one
    whose revisions have all expired is not open); `sign_ins` are the agents and accounts, as
    `(client_id, account_id)`, with a sign-in not ended — each one ended
    whole by `CompanyService.disconnect`.
    """

    operations: tuple[Operation, ...] = ()
    sign_ins: tuple[tuple[str, str], ...] = ()

    @property
    def empty(self) -> bool:
        return not self.operations and not self.sign_ins


@dataclass(frozen=True)
class PublicClientSignIn:
    """One sign-in of a public client that has not ended, for the company's owner to list
    and revoke (`CompanyService.public_client_sign_ins`, `revoke_public_client_sign_in`).

    `sign_in_id` names it. `verified` says the client's `client_id` is a client ID
    metadata document read from its own domain; otherwise it registered itself, and
    `client_name` is only what it said. `last_used_at` is when it last got tokens.
    """

    sign_in_id: str
    client_id: str
    client_name: str
    verified: bool
    redirect_host: str
    resource: str
    account_id: str
    scopes: tuple[str, ...]
    signed_in_at: datetime | None
    last_used_at: datetime | None
    expires_at: datetime


@dataclass(frozen=True)
class _Client:
    """Who asks at the authorization endpoint: a personal agent, or a public client that
    is verified by its domain or registered itself."""

    name: str
    redirect_uris: tuple[str, ...]
    public: bool = False
    verified: bool = True


#: How long a request for an operation being performed waits before trying again.
_PERFORMING_RETRY_AFTER = "5"


@dataclass(frozen=True)
class _Asked:
    """What a request asks for: the action, its terms now, and the request's fingerprint."""

    action: str
    #: The `OperationProposal` key: requests with the same one are the same operation.
    key: str
    summary: str | None
    terms: dict[str, Any]
    scopes: tuple[str, ...]
    #: The request's fingerprint, and what the action said for it.
    request: str
    digest: str
    #: Asked by a joined browser on the website (Operations 4).
    website: bool = False


@dataclass(frozen=True)
class _Decision:
    """What an operation's request comes to, whichever interface it came through.

    `operation`: ask for approval of this revision. `outcome`: it was performed, the
    response as it would have been without operations. `declined`: the approval passed
    the checks and the company will not act on it; nothing was performed or recorded.
    None of them: it is being performed.
    """

    operation: Operation | None = None
    outcome: OperationOutcome | None = None
    declined: ApprovalDeclined | None = None


class StaleConversationError(ValueError):
    """One of the company's people answered over events they had not read: read again."""

    def __init__(self, conversation_id: str, after: str) -> None:
        super().__init__(f"{conversation_id} has events after {after}: read it again")
        self.conversation_id = conversation_id
        self.after = after


class _RefusedError(Exception):
    def __init__(
        self,
        status: int,
        error: str,
        *,
        headers: Mapping[str, str] | None = None,
        **extra: object,
    ) -> None:
        super().__init__(error)
        self.status = status
        self.error = error
        self.headers = dict(headers or {})
        self.extra = extra


#: A 401 challenge with no error code: the request needs the account and has no
#: access token; its `scope` names the scopes needed (§7, RFC 6750 §3.1).
_SIGNED_OUT = ""


def _needs_account(account_id: str | None, scopes: Sequence[str]) -> _RefusedError:
    """The refusal of a request that needs `scopes` of the account (§5.4, §7).

    Signed out (no access token): a 401 challenge with `scope` and no error code.
    Signed in without them: `insufficient_scope` (HTTP 403), naming them.
    """

    if account_id is None:
        return _RefusedError(401, _SIGNED_OUT, scope=" ".join(scopes))
    return _RefusedError(403, "insufficient_scope", scope=" ".join(scopes))


class _RateLimitedError(_RefusedError):
    """The host's rate limit refused the request: `429` and when to ask again (§5.6)."""

    def __init__(self, retry_after: int) -> None:
        super().__init__(429, "rate_limited")
        self.retry_after = retry_after


#: What a company with no issuer doesn't serve (§3.2).
_OAUTH_PATHS = ("/oauth/", "/.well-known/oauth-")
#: A proof's refusals: challenged as `DPoP`, the one scheme that has proofs (RFC 9449 §7.1).
_PROOF_REFUSALS = frozenset({"invalid_dpop_proof", "use_dpop_nonce"})
_CHALLENGED = frozenset({"invalid_token", "insufficient_scope", _SIGNED_OUT, *_PROOF_REFUSALS})


def _json_error(
    status: int,
    error: str,
    headers: Mapping[str, str] | None = None,
    *,
    schemes: Sequence[str] = ("Bearer",),
    **extra: object,
) -> CompanyResponse:
    """A JSON error; a token error at 401 or 403 in `WWW-Authenticate` too (§7).

    A signed-out request for the account gets the challenge alone: no error code,
    no body. `invalid_session` and `session_ended` are a JSON body, HTTP 400 (§5.3, §5.5).
    """

    out = {"Cache-Control": "no-store", **(headers or {})}
    if error in _CHALLENGED and status in {401, 403}:
        out["WWW-Authenticate"] = _challenges(schemes, error, extra)
    if error == _SIGNED_OUT:
        return CompanyResponse(status, None, out)
    return CompanyResponse(status, {"error": error, **extra}, out)


def _challenge(scheme: str, error: str, extra: Mapping[str, object]) -> str:
    """One `WWW-Authenticate` challenge with the error's `scope`, `extension`, metadata URL."""

    parts = [f'error="{error}"'] if error else []
    for name in ("scope", "extension", "resource_metadata"):
        value = extra.get(name)
        if isinstance(value, str):
            parts.append(f'{name}="{value}"')
    return f"{scheme} {', '.join(parts)}" if parts else scheme


def _challenges(schemes: Sequence[str], error: str, extra: Mapping[str, object]) -> str:
    """A challenge for each scheme the resource accepts (§7)."""

    named = ("DPoP",) if error in _PROOF_REFUSALS else schemes
    return ", ".join(_challenge(scheme, error, extra) for scheme in named)


_IDENTIFIER = re.compile(r"^[A-Za-z0-9_-]{1,256}$")


def _query(request: CompanyRequest) -> dict[str, str]:
    return dict(parse_qsl(urlsplit(request.url).query, keep_blank_values=True))


def _wait(request: CompanyRequest) -> int | None:
    """The `wait` query parameter: a whole number of seconds, 0 or more (§7.5).

    Anything else is `invalid_request`; a larger value than the company holds
    a request for is held for its cap (`MAX_WAIT_SECONDS`), never refused.
    """

    value = _query(request).get("wait")
    if value is None:
        return None
    if not value.isascii() or not value.isdigit():
        raise _RefusedError(400, "invalid_request")
    return min(int(value), MAX_WAIT_SECONDS)


def _incoming(value: object, request_id: str) -> Message:
    """A message as the personal agent sent it (§8.4): its ID is its request's, and a
    `role` or `id` it set is ignored, as are `author.id`, `name` and `image`, which only
    Company messages have (a later version may define them here)."""

    message = Message.model_validate(value)
    author = Author(type=message.author.type)
    return message.model_copy(update={"role": None, "id": request_id, "author": author})


def _shared_context(conversation: StoredConversation) -> dict[str, Any]:
    """The context the personal agent's messages in a conversation share (§8.4)."""

    return effective_context(
        Message.model_validate(event.payload["message"])
        for event in conversation.events
        if event.payload.get("type") == "message"
        and event.payload.get("message", {}).get("role") == "user"
    )


def _request_id(body: Mapping[str, Any]) -> str:
    """The request's `id` (§8.3): required, in the URL-safe base64 alphabet, else
    `invalid_request`."""

    value = body.get("id")
    if not isinstance(value, str) or not _IDENTIFIER.fullmatch(value):
        raise _RefusedError(400, "invalid_request")
    return value


def _request_digest(path: str, body: Mapping[str, Any]) -> str:
    """What a request asked, for a retry to be told from a reuse of its ID (§8.3): its path
    and its body, canonical. Query parameters, such as `cursor` and `wait`, are not part."""

    return hashlib.sha256(
        json.dumps([path, body], sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def _json_object(body: bytes) -> dict[str, Any]:
    """A request body that must be one JSON object: anything else is `invalid_request`."""

    value = loads_strict(body)
    if not isinstance(value, dict):
        raise _RefusedError(400, "invalid_request")
    return value


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def connect_heading(agent: str, company: str) -> str:
    """The heading of a company's sign-in and consent pages (§10.8; guides, consent pages):
    it names the personal agent and says it wants to connect, never "Sign in with …",
    which reads as signing in with an account at the agent."""

    return f"{agent} wants to connect to your {company} account"


def connect_caution(agent: str) -> str:
    """What those pages tell the person before they go on: anyone can start a sign-in and
    send the link, and nothing in the request says who did (§10.8)."""

    return f"Only continue if you asked {agent} to do this just now."


def _session_key(client_id: str, sid: str, pairwise_user_id: str) -> str:
    """A Session's record key: `client_id`, `sid` and User ID together (§5.3, §5.5)."""

    return _composite(client_id, sid, pairwise_user_id)


def _composite(*parts: str) -> str:
    """One store key for several values (never ambiguous)."""

    return _digest(json.dumps(parts))


def _with(items: tuple[str, ...], item: str | None) -> tuple[str, ...]:
    return items if item is None or item in items else (*items, item)


#: The device flow's progress: answered as errors by OAuth, never refusals (RFC 8628 §3.5).
_PROGRESS = frozenset({"authorization_pending", "slow_down"})
#: The code a refusal without a body is reported under (§5.6).
_NO_BODY_CODES = {429: "rate_limited"}

#: The route a request took, for telemetry: its path's first part, never an ID.
_NAMED_ROUTES = frozenset(
    {
        "oauth_token",
        "oauth_authorize",
        "oauth_device",
        "oauth_revoke",
        "oauth_register",
        "poppy_browser_session",
        "poppy_conversations",
        "poppy_feedback",
        "poppy_implementation_feedback",
    }
)
_ROUTES: dict[str, str] = {
    "api": "api",
    "mcp": "mcp",
    ".well-known": "discovery",
}


@dataclass
class _Exchange:
    """What a request came to, so far: for the telemetry reported when it ends."""

    started: float
    route: str
    client_id: str | None = None
    replayed: bool = False
    #: The request's verified `Poppy-Version` (§3.4), once checked.
    protocol_version: str | None = None
    #: The request itself, for its operator signature (§5.3).
    request: CompanyRequest | None = None
    #: Per `client_id` the policy doesn't allow itself: the operator whose verified
    #: signature on this request the policy accepts it by, or `None` (§5.3).
    accepted_by: dict[str, str | None] = field(default_factory=dict)


_EXCHANGE: ContextVar[_Exchange | None] = ContextVar("pap_company_exchange", default=None)


def _route_of(path: str) -> str:
    parts = [part for part in path.split("/") if part]
    if not parts:
        return "unknown"
    if parts[0] in {"oauth", "poppy"} and len(parts) > 1:
        route = f"{parts[0]}_{parts[1].replace('-', '_')}"
        # Only the routes the company serves: a path never carries its own words out.
        return route if route in _NAMED_ROUTES else "unknown"
    return _ROUTES.get(parts[0], "unknown")


class _WatchedReplayCache:
    """The company's replay cache, noting on the request when it refused a replay."""

    def __init__(self, cache: ReplayCache) -> None:
        self.cache = cache

    async def mark_once(self, key: str, *, expires_at: datetime) -> bool:
        first = await self.cache.mark_once(key, expires_at=expires_at)
        exchange = _EXCHANGE.get()
        if not first and exchange is not None:
            exchange.replayed = True
        return first


class CompanyService:
    """One company's PAP endpoints over Reactor contributions."""

    def __init__(self, *, config: CompanyConfig, reactor: PluginPlatform) -> None:
        self.config = config
        self.reactor = reactor
        #: Verified delegations, until each expires (§5.2: a resource MAY cache them).
        self.delegations = DelegationCache()

    # Contributions -----------------------------------------------------------------

    @property
    def store(self) -> CompanyStore:
        return cast(CompanyStore, first_contribution(self.reactor, COMPANY_STORES, "company store"))

    async def _read(self, kind: str, key: str, decode: Callable[[JsonObject], _R]) -> _R | None:
        entry = await self.store.get(kind, key)
        return None if entry is None else decode(entry.value)

    async def _change(
        self,
        kind: str,
        key: str,
        decode: Callable[[JsonObject], _R],
        change: Callable[[_R], _R],
    ) -> tuple[_R, _R] | None:
        """Compare-and-set: `change` maps the current record to the next, retried on conflict.

        Returns `(before, after)`, or `None` when the record is absent; a change
        returning the same object writes nothing. Its expiry is kept.
        """

        for _ in range(_CAS_ATTEMPTS):
            entry = await self.store.get(kind, key)
            if entry is None:
                return None
            before = decode(entry.value)
            after = change(before)
            if after is before:
                return before, after
            if await self.store.replace(
                kind, key, entry.version, after.to_json(), expires_at=entry.expires_at
            ):
                return before, after
        raise _RefusedError(503, "temporarily_unavailable")

    def _now(self) -> datetime:
        return cast(Clock, first_contribution(self.reactor, CLOCKS, "clock")).now()

    def _id(self, prefix: str) -> str:
        random = cast(RandomSource, first_contribution(self.reactor, RANDOM_SOURCES, "random"))
        return _opaque_id(prefix, random.bytes)

    def _replay(self) -> ReplayCache:
        cache = cast(ReplayCache, first_contribution(self.reactor, REPLAY_CACHES, "replay cache"))
        return _WatchedReplayCache(cache)

    # Telemetry ---------------------------------------------------------------------

    def _report(
        self, name: str, outcome: Literal["ok", "error"], attributes: Mapping[str, object]
    ) -> None:
        """One `pap.telemetry` event of this request, when the host contributes a sink."""

        sink = telemetry_sink(self.reactor)
        if sink is None:
            return
        # Outside a request (the host signing an account out, say): no route, no agent.
        exchange = _EXCHANGE.get()
        emit(
            sink,
            name,
            outcome,
            (time.perf_counter() - exchange.started) * 1000 if exchange is not None else 0.0,
            {
                "pap.company.issuer": self.config.identifier,
                "pap.company.domain": self.config.domain,
                "pap.company.route": exchange.route if exchange is not None else None,
                "pap.client.id": exchange.client_id if exchange is not None else None,
                **attributes,
            },
        )

    def _report_refusal(self, response: CompanyResponse) -> None:
        """A request answered with an error: the protocol's code, never the body's text."""

        body = response.body if isinstance(response.body, dict) else {}
        error = body.get("error")
        code = error if isinstance(error, str) else _NO_BODY_CODES.get(response.status, "refused")
        if code in _PROGRESS or (response.status == 404 and code == "not_found"):
            return  # progress, or a path the company does not serve
        exchange = _EXCHANGE.get()
        self._report(
            "pap.company.refused",
            "error",
            {
                "pap.error": code,
                "pap.http.status": response.status,
                "pap.replayed": bool(exchange and exchange.replayed),
            },
        )

    def _report_session(self, *, signed_in: bool, interface: str | None = None) -> None:
        """A Session started here; or a request moved one to the MCP server or the website."""

        if interface is not None:
            self._report(
                "pap.company.interface.switch",
                "ok",
                {"pap.interface": interface, "pap.session.signed_in": signed_in},
            )
            return
        self._report("pap.company.session.start", "ok", {"pap.session.signed_in": signed_in})

    # Routing -----------------------------------------------------------------------

    async def handle(self, request: CompanyRequest) -> CompanyResponse:
        """Answer one request; what it came to is reported to `pap.telemetry`."""

        path = urlsplit(request.url).path
        exchange = _Exchange(started=time.perf_counter(), route=_route_of(path), request=request)
        token = _EXCHANGE.set(exchange)
        try:
            response = await self._dispatch(request)
            if response.status >= 400:
                self._report_refusal(response)
            deprecated = self.config.deprecated_versions.get(exchange.protocol_version or "")
            if deprecated is not None:
                # A version the company plans to stop serving says so on its responses
                # (§3.4): `Deprecation` (RFC 9745) and `Sunset` (RFC 8594).
                since, until = deprecated
                headers = {
                    **response.headers,
                    "Deprecation": f"@{int(since.timestamp())}",
                    "Sunset": format_datetime(until, usegmt=True),
                }
                response = replace(response, headers=headers)
            return response
        finally:
            _EXCHANGE.reset(token)

    async def _dispatch(self, request: CompanyRequest) -> CompanyResponse:  # noqa: C901 - the route table
        path = urlsplit(request.url).path
        method = request.method.upper()
        if any(
            name == "access_token"
            for name, _ in parse_qsl(urlsplit(request.url).query, keep_blank_values=True)
        ):
            # A token in a URL is logged, cached, and leaked in Referer: never accepted,
            # even beside a header that would be (§4.3, RFC 6750 §2.3).
            if path == "/mcp" and self._mcp() is not None:
                return self._mcp_refusal(400, "invalid_request")
            return _json_error(400, "invalid_request")
        try:
            host = request.headers.get("host", "").split(":", 1)[0].lower()
            if not self.config.oauth and path.startswith(_OAUTH_PATHS):
                # No issuer: a 404 is how an agent learns it (§3.2).
                return _json_error(404, "not_found")
            if host in self.config.aliases:
                # An alias publishes the company's discovery document, and nothing else (§3).
                if method == "GET" and path == "/.well-known/poppy.json":
                    return CompanyResponse(200, self.discovery_document(host))
                if method == "GET" and path == "/.well-known/oauth-protected-resource":
                    return CompanyResponse(200, self.domain_resource_metadata(host))
                return _json_error(404, "not_found")
            if method == "GET" and path == "/.well-known/poppy.json":
                return CompanyResponse(200, self.discovery_document())
            if method == "GET" and path.startswith("/poppy/") and path.endswith(".json"):
                # Another served version's document, where `supported_versions` lists it (§3.4).
                version = path[len("/poppy/") : -len(".json")]
                if version in self.config.protocol_versions[1:]:
                    return CompanyResponse(200, self.discovery_document(version=version))
            if method == "GET" and path == "/.well-known/oauth-protected-resource":
                return CompanyResponse(200, self.domain_resource_metadata())
            if method == "GET" and path == "/.well-known/oauth-authorization-server":
                return CompanyResponse(200, self.oauth_metadata())
            if path == "/.well-known/oauth-protected-resource/mcp" and self._mcp() is not None:
                return CompanyResponse(200, self.protected_resource_metadata())
            if (
                path == "/.well-known/oauth-protected-resource/poppy/conversations"
                and self.config.conversation_resource
            ):
                return CompanyResponse(200, self.conversation_resource_metadata_document())
            if path == "/mcp" and self._mcp() is not None:
                return await self._mcp_route(request)
            if method == "GET" and path == "/poppy/browser-session" and self.config.web:
                return await self._join_page()
            if method == "POST" and path == "/poppy/browser-session" and self.config.web:
                return await self._browser_session(request)
            if method == "POST" and path == "/poppy/browser-session/authorize" and self.config.web:
                return await self._authorize_join(request)
            if (
                method == "POST"
                and path == "/poppy/operations"
                and self.config.serves_website_operations
            ):
                return await self._operations_endpoint(request)
            if method == "GET" and path == "/poppy/tasks" and self.config.serves_tasks:
                return await self._tasks(request)
            if method == "GET" and path.startswith("/poppy/skills/"):
                # A skill's artifact (§9.4): public, fetched with no credential.
                for name, _, text in self.config.skills:
                    if path == f"/poppy/skills/{name}/SKILL.md":
                        return CompanyResponse(
                            200, text, headers={"Content-Type": "text/markdown; charset=utf-8"}
                        )
            if method == "POST" and path == "/oauth/token":
                return await self._token(request)
            if method == "GET" and path == "/oauth/authorize" and self.config.direct:
                return await self._authorize(request)
            if (
                method == "POST"
                and path == "/oauth/par"
                and self.config.pushed_authorization_requests != "off"
            ):
                return await self._pushed_request(request)
            if method == "GET" and path == "/api/openapi.json" and self._api() is not None:
                return CompanyResponse(200, cast(CompanyApi, self._api()).openapi())
            if path.startswith("/api/") and self._api() is not None:
                return await self._api_call(request, method, path)
            if method == "POST" and path == "/oauth/device" and self.config.device:
                return await self._device(request)
            if method == "POST" and path == "/oauth/revoke":
                return await self._revoke(request)
            if method == "POST" and path == "/oauth/register" and self.config.client_registration:
                return await self._register(request)
            if path == "/poppy/conversations" and method == "POST":
                return await self._start_conversation(request)
            if path.startswith("/poppy/conversations/"):
                return await self._conversation_route(request, method, path)
            if method == "POST" and path == "/poppy/feedback" and self.config.feedback:
                return await self._feedback(request)
            if (
                method == "POST"
                and path == "/poppy/implementation-feedback"
                and self.config.serves_implementation_feedback
            ):
                return await self._implementation_feedback(request)
            if self.config.ucp and method == "GET" and path == UCP_PROFILE_PATH:
                return CompanyResponse(200, self.ucp_profile())
            if self.config.ucp and path.startswith("/ucp/"):
                return await self._ucp(request, method, path)
            if (
                method in {"GET", "POST"}
                and self._website() is not None
                and not path.startswith(("/poppy/", "/oauth/", "/.well-known/", "/api/"))
            ):
                return await self._website_route(request, method, path)
        except _RateLimitedError as limited:
            return self._rate_limited(limited.retry_after)
        except _RefusedError as refused:
            return _json_error(
                refused.status,
                refused.error,
                refused.headers,
                schemes=self.config.token_schemes,
                **refused.extra,
            )
        except (SessionError, ProofError) as error:
            status = error.status_code or (401 if error.code == "invalid_client" else 400)
            if error.code in {"invalid_session", "session_ended"}:
                # A JSON body, HTTP 400: `invalid_session` whichever check failed (§5.3),
                # `session_ended` for a Session that has ended (§5.5).
                return _json_error(400, error.code)
            return _json_error(status, error.code)
        except (ProtocolValidationError, ValidationError):
            # A body that is not JSON, or not the shape the protocol defines: the
            # caller's mistake, never the company's (no 500).
            return _json_error(400, "invalid_request")
        return _json_error(404, "not_found")

    # UCP (the UCP extension, version 1) -----------------------------------------------

    def ucp_profile(self) -> dict[str, Any]:
        """The company's UCP profile (UCP extension 2, 3): its shopping service over REST at
        `/ucp`, catalog search and orders, and, with sign-in offered, identity linking whose
        scopes are among `scopes_supported` (UCP extension 4)."""

        def entry(path: str, **more: Any) -> dict[str, Any]:
            return {
                "version": UCP_PROFILE_VERSION,
                "spec": f"https://ucp.dev/{UCP_PROFILE_VERSION}/specification/{path}/",
                "schema": f"https://ucp.dev/{UCP_PROFILE_VERSION}/schemas/{path}.json",
                **more,
            }

        capabilities: dict[str, Any] = {
            "dev.ucp.shopping.catalog.search": [entry("shopping/catalog")],
            "dev.ucp.shopping.order": [entry("shopping/order")],
        }
        if self.config.oauth and not self.config.sign_in_disabled:
            capabilities[UCP_IDENTITY_LINKING] = [
                entry("common/identity_linking", config={"scopes": {"orders:read": {}}})
            ]
        return {
            "ucp": {
                "version": UCP_PROFILE_VERSION,
                "services": {
                    UCP_SHOPPING: [
                        {
                            "version": UCP_PROFILE_VERSION,
                            "spec": f"https://ucp.dev/{UCP_PROFILE_VERSION}/specification/overview/",
                            "transport": "rest",
                            "endpoint": f"{self.config.base}/ucp",
                            "schema": f"https://ucp.dev/{UCP_PROFILE_VERSION}/services/shopping/rest.openapi.json",
                        }
                    ]
                },
                "capabilities": capabilities,
            }
        }

    async def _ucp(  # noqa: C901 - the checks, then one branch per endpoint
        self, request: CompanyRequest, method: str, path: str
    ) -> CompanyResponse:
        """A UCP REST request (UCP extension 4, 8, 9).

        `UCP-Agent` names the platform profile, as UCP requires of every request. The
        Session header, when present, is verified before any of its claims is used, and its
        access token signs the request in; without it the request is UCP used independently
        of this extension, served signed out (a token without the Session header is not one
        this protocol's sign-in gave for UCP). Errors are UCP's: a Session error is HTTP 400
        with `code` naming it.
        """

        if _ucp_platform_profile(request.headers.get(UCP_AGENT_HEADER.lower())) is None:
            return _ucp_error(400, "invalid_profile_url")
        session: CallerSession | None = None
        try:
            if request.headers.get(SESSION_HEADER.lower()):
                _, session = await self._caller(request)
            elif request.headers.get("authorization"):
                raise _RefusedError(401, "invalid_token")
        except (SessionError, ProofError) as error:
            return _ucp_error(400, error.code)
        except _RefusedError as refused:
            if refused.status == 400:
                return _ucp_error(400, refused.error)
            return _ucp_error(
                refused.status, refused.error, self._ucp_challenge(error=refused.error)
            )
        if method == "POST" and path == "/ucp/catalog/search":
            query = str(_json_object(request.body).get("query", "")).casefold()
            products = [
                dict(product)
                for product in self.config.ucp_products
                if query in str(product.get("title", "")).casefold()
            ]
            return CompanyResponse(
                200, {"ucp": {"version": UCP_PROFILE_VERSION}, "products": products}
            )
        if method == "GET" and path == "/ucp/orders":
            if session is None or session.account_id is None:
                # Identity linking gates orders: the scopes are in the profile (UCP extension 4).
                return _ucp_error(401, "identity_required", self._ucp_challenge())
            result: ApiResult = await cast(CompanyApi, self._api()).handle(
                ApiCall(
                    method="GET",
                    path="/orders",
                    query={},
                    body=None,
                    account_id=session.account_id,
                    scopes=session.scopes,
                    client_id=session.client_id,
                    carries_approval=False,
                )
            )
            if result.status == 403:
                return _ucp_error(
                    403,
                    "insufficient_scope",
                    self._ucp_challenge(error="insufficient_scope", scope="orders:read"),
                )
            body = result.body if isinstance(result.body, dict) else {}
            return CompanyResponse(200, {"ucp": {"version": UCP_PROFILE_VERSION}, **body})
        return _ucp_error(404, "not_found")

    def _ucp_challenge(self, **parameters: str) -> dict[str, str]:
        """A UCP challenge: the issuer as `realm`, and where its resource metadata is."""

        fields = {
            "realm": self.config.identifier,
            **parameters,
            "resource_metadata": f"{self.config.base}/.well-known/oauth-protected-resource",
        }
        rendered = ", ".join(f'{name}="{value}"' for name, value in fields.items())
        return {"WWW-Authenticate": f"Bearer {rendered}"}

    # Discovery ---------------------------------------------------------------------

    def discovery_document(  # noqa: C901 - one branch per member
        self, domain: str | None = None, *, version: str | None = None
    ) -> dict[str, Any]:
        """The discovery document published at `domain`: the company's own, or one of its
        aliases, which it names as the organization's domain; its endpoints stay on `base`.

        Every domain's document has the same `auth`, which describes the issuer (§3.2).
        `poppy.json` is the preferred version's document and maps each other served
        version to its document in `supported_versions`; `version` names one of those
        documents, which has that `protocol_version` and no `supported_versions` (§3.4).
        """
        config = self.config
        organization = config.organization_domain(domain)
        protocol_version = version or config.preferred_version
        poppy: dict[str, Any] = {"type": "poppy", "endpoint": config.conversations_endpoint}
        if parse_version(protocol_version)[0] >= 1:
            # 1.0 requires it (§3.1, §8.1); 0.4 doesn't define it, so its document leaves it
            # out: each side sends only what the other's version defines (§3.4).
            poppy["description"] = config.agent_description
        # Terms of service on each entry (§3.1, from 1.1): a field a 1.0 Personal Agent
        # ignores, so in every document from 1.0; 0.4 doesn't take unknown fields so lightly.
        terms = config.tos_uris if parse_version(protocol_version)[0] >= 1 else {}
        if "agent" in terms:
            poppy["tos_uri"] = terms["agent"]
        document: dict[str, Any] = {
            "protocol_version": protocol_version,
            "organization": {"name": config.name, "domain": organization},
            "agent": {"protocols": [poppy]},
        }
        if version is None and len(config.protocol_versions) > 1:
            document["supported_versions"] = {
                other: config.version_document_url(other) for other in config.protocol_versions[1:]
            }
        if config.logo_uri is not None:
            document["organization"]["logo_uri"] = config.logo_uri
        if (
            config.implementation_feedback
            and parse_version(protocol_version)[0] >= 1
            and version_defines(protocol_version, IMPLEMENTATION_FEEDBACK_SINCE)
        ):
            # Where Personal Agents report problems with this implementation (§3.1, §3.5):
            # in the 1.1 document only, since 1.0 doesn't define it (§3.4).
            document["organization"]["implementation_feedback_uri"] = (
                config.implementation_feedback_uri
            )
        if config.oauth:
            # Direct and Device Sign-In are the issuer's grants, not listed here (§3.2, §4.4).
            auth: dict[str, Any] = {"issuer": config.base}
            if config.sign_in_disabled:
                auth["disabled"] = True
            auth["scopes"] = {scope: config.describe(scope) for scope in config.offered_scopes}
            hints = {
                scope: {"changes": changes, "personal_data": personal}
                for scope, (changes, personal) in config.scope_hints.items()
            }
            if config.web_unscoped:
                # Full access on the website: its most consequential action (guides).
                hints[BROWSER_SIGN_IN_SCOPE] = {"changes": "irreversible", "personal_data": True}
            if hints:
                auth["scope_hints"] = hints
            document["auth"] = auth
        apis: list[dict[str, str]] = []
        api = self._api()
        if api is not None:
            apis.append(
                {"type": "openapi", "url": config.api_description, "description": api.description}
            )
            if "openapi" in terms:
                apis[-1]["tos_uri"] = terms["openapi"]
        mcp = self._mcp()
        if mcp is not None:
            apis.append({"type": "mcp", "url": config.mcp_url, "description": mcp.description})
            if "mcp" in terms:
                apis[-1]["tos_uri"] = terms["mcp"]
        if apis:
            document["apis"] = apis
        if config.web:
            web: dict[str, Any] = {"browser_session_endpoint": config.browser_session_endpoint}
            if config.web_unscoped:
                web["unscoped"] = True
            document["web"] = web
        elif config.web_disabled:
            document["web"] = {"disabled": True}
        if config.serves_tasks:
            # Excluded tasks, skills and the feedback endpoint are served per Session (§9).
            document["tasks"] = {"endpoint": config.tasks_endpoint}
        # Each extension a list, one entry per version the company supports (§3.3).
        extensions: dict[str, Any] = {}
        if config.operations:
            entry: dict[str, Any] = {"version": OPERATIONS_VERSION}
            if config.serves_website_operations:
                entry["endpoint"] = config.operations_endpoint
            extensions[OPERATIONS_EXTENSION] = [entry]
        if config.lists_browser_control:
            extensions[BROWSER_CONTROL_EXTENSION] = [{"version": BROWSER_CONTROL_VERSION}]
        if config.links:
            extensions[LINKS_EXTENSION] = [{"version": LINKS_VERSION}]
        if config.disclosures:
            extensions[DISCLOSURES_EXTENSION] = [{"version": DISCLOSURES_VERSION}]
        if config.ucp:
            extensions[UCP_EXTENSION] = [{"version": UCP_VERSION}]
        if config.mediated_fields:
            extensions[MEDIATED_EXTENSION] = [
                {
                    "version": MEDIATED_VERSION,
                    "fields": [
                        {"name": name, "label": label, "secret": secret}
                        for name, label, secret in config.mediated_fields
                    ],
                    "scopes": list(config.mediated_grant_scopes),
                }
            ]
        if extensions:
            document["extensions"] = extensions
        return document

    def tasks_document(self, protocol_version: str | None = None) -> dict[str, Any]:
        """The tasks response (§9): the excluded tasks, the pinned Agent Skills discovery
        index with absolute URLs (§9.4), the feedback endpoint and, from 1.1, the tasks
        listed for feedback (§9.3). The same for every Session of this company at one
        protocol version: `protocol_version` is the request's `Poppy-Version`, the
        company's preferred version when not given, and a request in 1.0 gets no
        `feedback.tasks`, which 1.0 doesn't define (§3.4)."""

        config = self.config
        version = protocol_version or config.preferred_version
        document: dict[str, Any] = {}
        if config.excluded_tasks:
            document["excluded_tasks"] = [dict(task) for task in config.excluded_tasks]
        if config.skills:
            document["skill_index"] = {
                "$schema": SKILL_INDEX_SCHEMA,
                "skills": [
                    {
                        "name": name,
                        "description": description,
                        "type": "skill-md",
                        "url": config.skill_url(name),
                        "digest": f"sha256:{hashlib.sha256(text.encode()).hexdigest()}",
                    }
                    for name, description, text in config.skills
                ],
            }
        if config.feedback:
            document["feedback"] = {"endpoint": config.feedback_endpoint}
            if config.feedback_tasks and config.defines(version, LISTED_TASKS_SINCE):
                document["feedback"]["tasks"] = [
                    {"id": task["id"], "task": task["task"]} for task in config.feedback_tasks
                ]
        return document

    async def _tasks(self, request: CompanyRequest) -> CompanyResponse:
        """`GET /poppy/tasks` (§9): the Session header verified, as at any endpoint.

        The response says what the company offers, not what an account holds, so the
        Session is never signed in here. It is the same for every Session, and marked
        `private` all the same: the reference never lets a shared cache hand one
        Session's response to another, which a company that varies it MUST ensure.
        """

        _, session = await self._caller(request)
        return CompanyResponse(
            200,
            self.tasks_document(session.protocol_version),
            headers={"Cache-Control": "private, max-age=300"},
        )

    def domain_resource_metadata(self, domain: str | None = None) -> dict[str, Any]:
        """RFC 9728 metadata of `https://{domain}`, naming the issuer (§3.2).

        Published by the company's own domain and each alias: `resource` is exactly
        `https://{domain}` and its one authorization server is the company's issuer.
        """

        organization = self.config.organization_domain(domain)
        return {
            "resource": f"https://{organization}",
            "authorization_servers": [self.config.base],
            "scopes_supported": list(self.config.offered_scopes),
            "bearer_methods_supported": ["header"],
        }

    def conversation_resource_metadata_document(self) -> dict[str, Any]:
        """RFC 9728 metadata of the conversation endpoint as a service of its own (§4.5):
        `resource` is the endpoint URL, path included, and its authorization server this
        company's issuer. Tokens for it come from the issuer with `resource` set to it."""

        return {
            "resource": self.config.conversations_endpoint,
            "authorization_servers": [self.config.base],
            "scopes_supported": list(self.config.offered_scopes),
            "bearer_methods_supported": ["header"],
        }

    def protected_resource_metadata(self) -> dict[str, Any]:
        """RFC 9728 metadata for the MCP server: its `url`, and the company's issuer (§7).

        Its `resource` is the server's own: it accepts only access tokens issued for
        it (§4.5).
        """

        metadata: dict[str, Any] = {
            "resource": self.config.mcp_url,
            "authorization_servers": [self.config.base],
            "scopes_supported": list(self.config.offered_scopes),
            "bearer_methods_supported": ["header"],
        }
        if self.config.dpop_binding != "off":
            metadata["dpop_signing_alg_values_supported"] = [DPOP_ALGORITHM]
        return metadata

    def oauth_metadata(self) -> dict[str, Any]:  # noqa: C901 - one branch per member
        config = self.config
        grants = [REFRESH_TOKEN_GRANT]
        metadata: dict[str, Any] = {
            "issuer": config.base,
            "token_endpoint": config.token_endpoint,
            "revocation_endpoint": config.revocation_endpoint,
            "grant_types_supported": grants,
            # Every client authenticates with an assertion (§4.1): UCP's identity linking
            # needs it said (UCP extension 4).
            "token_endpoint_auth_methods_supported": ["private_key_jwt"],
            # With `offline_access` when refresh tokens need it (§4.4): here only, never in
            # a resource's metadata.
            "scopes_supported": [
                *config.offered_scopes,
                *((OFFLINE_ACCESS_SCOPE,) if config.offline_access else ()),
            ],
            # `https://{domain}` for each domain whose poppy.json names the issuer, then
            # the MCP server: exact strings (§3.2, RFC 9728 §4).
            "protected_resources": [
                f"https://{domain}" for domain in (config.domain, *config.aliases)
            ],
        }
        if self._mcp() is not None:
            metadata["protected_resources"].append(config.mcp_url)
        if config.conversation_resource:
            metadata["protected_resources"].append(config.conversations_endpoint)
        metadata["protected_resources"].extend(config.resource_servers)
        if config.direct:
            grants.append(AUTHORIZATION_CODE_GRANT)
            metadata["authorization_endpoint"] = config.authorization_endpoint
            metadata["code_challenge_methods_supported"] = ["S256"]
        if config.pushed_authorization_requests != "off":
            # RFC 9126 §5 (§3.2, §4.2): where to push, and whether Direct Sign-In needs it.
            metadata["pushed_authorization_request_endpoint"] = (
                config.pushed_authorization_request_endpoint
            )
            if config.pushed_authorization_requests == "required":
                metadata["require_pushed_authorization_requests"] = True
        if config.device:
            grants.append(DEVICE_CODE_GRANT)
            metadata["device_authorization_endpoint"] = config.device_endpoint
        if config.mediated_fields:
            grants.append(MEDIATED_GRANT)
        if config.dpop_binding != "off":
            metadata["dpop_signing_alg_values_supported"] = [DPOP_ALGORITHM]
        # The issuer reads client ID metadata documents (§4.1): said for other clients,
        # such as MCP clients, as the CIMD draft's §8 defines (guides).
        metadata["client_id_metadata_document_supported"] = True
        if config.public_clients:
            # Public clients authenticate with nothing but PKCE; every answer of the
            # authorization endpoint names the issuer (RFC 9207), said for them.
            metadata["token_endpoint_auth_methods_supported"].append("none")
            metadata["authorization_response_iss_parameter_supported"] = True
        if config.client_registration:
            metadata["registration_endpoint"] = config.registration_endpoint
        return metadata

    # OAuth -------------------------------------------------------------------------

    async def _client(self, form: Mapping[str, str]) -> str:
        """Verify the client assertion, the agent's keys, and the company's policy.

        The assertion's `aud` is the issuer, exactly, whichever endpoint it is
        sent to (§4.1); its `jti` is refused again until it expires.
        """

        client_id = form.get("client_id", "")
        if form.get("client_assertion_type") != JWT_CLIENT_ASSERTION or not client_id:
            raise _RefusedError(401, "invalid_client")
        if not await self._allowed(client_id):
            raise _RefusedError(401, "invalid_client")
        resolver = cast(
            ClientResolver, first_contribution(self.reactor, CLIENT_RESOLVERS, "client resolver")
        )
        try:
            metadata, keys = await resolver.resolve(
                client_id, kid=_key_id(form.get("client_assertion", ""))
            )
        except PersonalAgentProtocolError as exc:
            raise _RefusedError(401, "invalid_client") from exc
        await verify_assertion(
            form.get("client_assertion", ""),
            keys=keys,
            issuer=client_id,
            audience=self.config.base,
            subject=client_id,
            replay_cache=self._replay(),
            now=self._now(),
        )
        exchange = _EXCHANGE.get()
        if exchange is not None:
            exchange.client_id = client_id
        await self._remember_client(client_id, metadata)
        return client_id

    async def _remember_client(self, client_id: str, _metadata: ClientMetadata) -> None:
        """A personal agent whose identity was verified, kept whichever request did it."""

        known = await self._read(CLIENT, client_id, KnownClient.from_json)
        if known is None:
            await self.store.put(CLIENT, client_id, KnownClient().to_json())
            # Its identity verified for the first time.
            self._report("pap.company.identity.check", "ok", {})

    async def _allowed(self, client_id: str, *, accepted_by: str | None = None) -> bool:
        """The company's policy on this agent, asked before anything is fetched for it.

        A blocked `client_id` is never resolved (no metadata or keys fetched from
        its domain), and a blocked agent's tokens stop working at once.

        A policy with `allows_operator` may also accept a `client_id` it doesn't allow
        itself because a verified operator speaks for it (§5.3): the operator of this
        request's signature, or `accepted_by`, the one an earlier signed request of the
        same sign-in or join was accepted by, for a request the User's browser sends.
        The client assertion or Session JWT is verified all the same.
        """

        policy = cast(ClientPolicy, first_contribution(self.reactor, CLIENT_POLICIES, "policy"))
        if await policy.allows(client_id):
            return True
        decide = getattr(policy, "allows_operator", None)
        if decide is None:
            return False
        operator = accepted_by or await self._accepting_operator(client_id)
        return operator is not None and bool(await decide(client_id, operator))

    async def _accepting_operator(self, client_id: str) -> str | None:
        """The operator whose verified signature on this request the policy accepts
        `client_id` by (§5.3; guides, *Accepting personal agents your bot defenses
        verify*), or `None`: no such policy, no signature, one that fails, or an operator
        the policy doesn't link to this `client_id`. Decided once for a request.

        A request with the Session header covers it; one to an OAuth endpoint covers its
        content digest, checked against the body. The policy is asked before a directory
        is read, so only an operator the company knows makes it fetch one.
        """

        exchange = _EXCHANGE.get()
        request = None if exchange is None else exchange.request
        if exchange is None or request is None:
            return None
        if client_id in exchange.accepted_by:
            return exchange.accepted_by[client_id]
        policy = first_contribution(self.reactor, CLIENT_POLICIES, "policy")
        decide = getattr(policy, "allows_operator", None)
        operator: str | None = None
        if decide is not None and request.headers.get("signature-input"):

            async def trusts(agent: str) -> bool:
                return bool(await decide(client_id, agent))

            directory = cast(
                OperatorDirectory,
                first_contribution(self.reactor, OPERATOR_DIRECTORIES, "operator directory"),
            )
            verdict = await verify_operator_signature(
                method=request.method,
                url=request.url,
                headers=request.headers,
                keys=directory.keys,
                now=self._now(),
                window=self.config.operator_signature_window,
                content=None if request.headers.get(SESSION_HEADER) else request.body,
                trusts=trusts,
            )
            if verdict.outcome == "verified":
                operator = verdict.operator
        exchange.accepted_by[client_id] = operator
        return operator

    async def _sign_in_allowed(self, client_id: str, grant_type: str) -> bool:
        """Whether this agent may sign in with this grant (§3.2, §4.1).

        No agent may when the company turned sign-in off (`sign_in_disabled`); otherwise
        the client policy decides, by `allows_sign_in` when it has one. A refused agent
        gets `unauthorized_client` from the grant's endpoint, and is served signed out.
        """

        if self.config.sign_in_disabled:
            return False
        policy = first_contribution(self.reactor, CLIENT_POLICIES, "policy")
        decide = getattr(policy, "allows_sign_in", None)
        return True if decide is None else bool(await decide(client_id, grant_type))

    def _account_scopes_asked(self, asked: Sequence[str]) -> tuple[str, ...]:
        """The account scopes a request asks for (§4.4, §4.7): `asked` without
        `offline_access` at a company whose refresh tokens need it, since that scope asks
        for a refresh token and is granted as none. Elsewhere it is a scope like any
        other, which the company doesn't offer."""

        if not self.config.offline_access:
            return tuple(asked)
        return tuple(scope for scope in asked if scope != OFFLINE_ACCESS_SCOPE)

    def _granted_to_agents(self, scopes: Sequence[str]) -> tuple[str, ...]:
        """The scopes of `scopes` this company grants personal agents (§4.7).

        Fewer than asked when `agent_scopes` leaves some out, as RFC 6749 §3.3 allows;
        the response's `scope` says which. None of them is `invalid_scope`.
        """

        allowed = self.config.agent_scopes
        granted = tuple(s for s in scopes if allowed is None or s in allowed)
        if not granted:
            raise _RefusedError(400, "invalid_scope")
        return granted

    @staticmethod
    def _supports_operations(session: CallerSession) -> bool:
        """Whether the request declares this version of Operations (Operations 2)."""

        return CompanyService._supports_extension(session, OPERATIONS_EXTENSION, OPERATIONS_VERSION)

    @staticmethod
    def _supports_extension(session: CallerSession, name: str, version: str) -> bool:
        """Whether the request declares `name` at `version` in `Poppy-Extensions` (§3.3,
        §3.4, §8.4): extension content goes only where the declaration says."""

        return session.extensions.get(name) == version

    async def _token(self, request: CompanyRequest) -> CompanyResponse:
        """The token endpoint (§4): every grant carries a client assertion, and nothing else.

        The refresh grant issues an access token, for a `resource` this company
        serves when one is named (RFC 8707); the code and device grants sign in.
        No Session is named: any of the User's Sessions uses the access token (§5.4).
        """

        form = dict(parse_qsl(request.body.decode()))
        grant = form.get("grant_type")
        if self._unauthenticated(form):
            return await self._public_token(request, form)
        if grant == REFRESH_TOKEN_GRANT and await self._never_issued():
            # No tokens to protect: every refresh is `invalid_grant`, the client assertion
            # unverified (§3.2).
            raise _RefusedError(400, "invalid_grant")
        client_id = await self._client(form)
        resource = self._resource(form)
        if resource is not None and not await self._resource_allowed(client_id, resource):
            # A service the company leaves out, for every agent or this one (§4.5).
            raise _RefusedError(400, "invalid_target")
        # Before any grant is used: a proof refused spends no code.
        jkt = await self._token_binding(request, resource)
        if grant == REFRESH_TOKEN_GRANT:
            return await self._refresh_grant(form, client_id, jkt, resource)
        if grant == AUTHORIZATION_CODE_GRANT and self.config.direct:
            return await self._code_grant(form, client_id, jkt)
        if grant == DEVICE_CODE_GRANT and self.config.device:
            return await self._device_grant(form, client_id, jkt)
        if grant == MEDIATED_GRANT and self.config.mediated_fields:
            # The request itself uses the extension: no client metadata entry is asked
            # for, and `extension_required` can't refuse it (§3.3).
            return await self._mediated_grant(form, client_id, jkt)
        raise _RefusedError(400, "unsupported_grant_type")

    def _unauthenticated(self, form: Mapping[str, str]) -> bool:
        """Whether a token or revocation request is a public client's: the company takes
        them, and the request carries no client assertion at all. One that carries any
        is a personal agent's, and is verified as one."""

        return (
            self.config.public_clients
            and "client_assertion" not in form
            and "client_assertion_type" not in form
        )

    async def _public_token(
        self, request: CompanyRequest, form: Mapping[str, str]
    ) -> CompanyResponse:
        """The token endpoint for a public client: the code and refresh grants, for the
        one service its sign-in names, never bound, never the default token.

        In order: the host's rate limit, the client (the policy, then that it is a
        public client still: its registration, or its document read again), the grant
        type, the `resource`, and only then the grant itself. A request refused by one
        of those spends nothing. Once the code is taken it is spent, whatever is wrong
        with the rest of the request: a code is used once (RFC 6749 §4.1.2).
        """

        await self._public_admitted(request)
        self._no_client_secret(request, form)
        client_id = form.get("client_id", "")
        client = await self._public_client(client_id)
        grant = form.get("grant_type")
        if grant in {DEVICE_CODE_GRANT, MEDIATED_GRANT}:
            # A personal agent's sign-ins: never a public client's.
            raise _RefusedError(400, "unauthorized_client")
        if grant not in {AUTHORIZATION_CODE_GRANT, REFRESH_TOKEN_GRANT}:
            raise _RefusedError(400, "unsupported_grant_type")
        resource = form.get("resource")
        if (
            resource is None
            or resource not in self._public_resources()
            or not await self._resource_allowed(client_id, resource)
        ):
            # Named in every request, and one of the services a public client gets tokens
            # for: never the default token, which is the protocol's.
            raise _RefusedError(400, "invalid_target")
        if grant == REFRESH_TOKEN_GRANT:
            return await self._refresh_grant(form, client_id, None, resource, public=True)
        return await self._public_code_grant(form, client_id, client, resource)

    async def _public_admitted(self, request: CompanyRequest) -> None:
        """The host's rate limit on requests that carry no client assertion, or HTTP 429.

        Asked with `public:{address}` where it is asked a `client_id`, before the
        client is looked at: such a request names any `client_id` it likes, and each
        may make the company read a document from the network. Counted by address, so
        the names a caller invents cost the limiter nothing. None contributed: no limit.
        """

        limit = optional_contribution(self.reactor, COMPANY_RATE_LIMITS, "rate limit")
        if limit is None:
            return
        wait = await cast(RateLimit, limit).admit(
            f"public:{request.client_address or 'unknown'}", None
        )
        if wait is not None:
            raise _RateLimitedError(max(1, int(wait)))

    @staticmethod
    def _no_client_secret(request: CompanyRequest, form: Mapping[str, str]) -> None:
        """Refuse a request without an assertion that carries a client secret, in its form
        (`client_secret_post`) or as HTTP Basic (`client_secret_basic`).

        No client here has a secret, and none is ever checked: a request that sends one
        is refused, never served as if the secret had been right. A client that
        registered asking for a secret was told `none`, and uses what it was told.
        HTTP Basic is refused whatever its password, an empty one too: some libraries
        send a public client's `client_id` that way, and it goes in the form here.

        The 401 carries no `WWW-Authenticate` (RFC 6749 §5.2 asks for one naming the
        scheme the client used): naming `Basic` would say Basic works, which it never does.
        """

        scheme = request.headers.get("authorization", "").partition(" ")[0].lower()
        if "client_secret" in form or scheme == "basic":
            raise _RefusedError(401, "invalid_client", error_description=_PUBLIC_CLIENT_SENDS_NONE)

    def _public_resources(self) -> tuple[str, ...]:
        """The services a public client gets tokens for: `resource_servers`, and the MCP
        server when the company has one. Never the default token's, nor the conversation
        endpoint."""

        own = (self.config.mcp_url,) if self._mcp() is not None else ()
        return (*own, *self.config.resource_servers)

    def _public_token_within(self, issued: IssuedAccessToken | AccountGrant) -> bool:
        """Whether a public client's token or sign-in is within what the company gives
        public clients now: it still takes them, for that service, with those scopes."""

        resource = issued.resource if isinstance(issued, IssuedAccessToken) else None
        if isinstance(issued, AccountGrant) and issued.public is not None:
            resource = issued.public.resource
        return (
            self.config.public_clients
            and resource in self._public_resources()
            and all(scope in self.config.public_scopes for scope in issued.scopes)
        )

    async def _public_client(self, client_id: str) -> _Client:
        """The public client a token or revocation request names, or `invalid_client`.

        The company's policy is asked first, so a blocked `client_id` is never fetched;
        then a registered client is read from its record and a URL from its document,
        again at each request: a client whose registration is gone, or whose document
        became a personal agent's, gets nothing more.
        """

        if not client_id or not await self._public_allowed(client_id):
            raise _RefusedError(401, "invalid_client")
        client = (
            await self._verified_public_client(client_id)
            if client_id.startswith("https://")
            else await self._registered_client(client_id)
        )
        if client is None:
            raise _RefusedError(401, "invalid_client")
        exchange = _EXCHANGE.get()
        if exchange is not None:
            exchange.client_id = client_id
        return client

    async def _verified_public_client(self, client_id: str) -> _Client | None:
        """A public client verified by its domain: its client ID metadata document, read by
        the resolver; `None` when there is none, or it is not a public client's."""

        resolver = first_contribution(self.reactor, CLIENT_RESOLVERS, "client resolver")
        if not self.config.public_clients or not isinstance(resolver, PublicClientResolver):
            return None
        try:
            metadata = await resolver.resolve_public(client_id)
        except (PersonalAgentProtocolError, ValueError, TypeError, RecursionError):
            # Not a document a public client's metadata can be read from.
            return None
        if not isinstance(metadata, PublicClientMetadata) or metadata.client_id != client_id:
            return None
        return _Client(
            name=metadata.client_name,
            redirect_uris=metadata.usable_redirect_uris,
            public=True,
            verified=True,
        )

    async def _registered_client(self, client_id: str) -> _Client | None:
        """A public client that registered itself, by the `client_id` it was given."""

        if not self.config.client_registration or not _REGISTERED_CLIENT_ID.fullmatch(client_id):
            return None
        record = await self._read(PUBLIC_CLIENT, client_id, RegisteredClient.from_json)
        if record is None:
            return None
        return _Client(
            name=record.client_name,
            redirect_uris=record.redirect_uris,
            public=True,
            verified=False,
        )

    async def _public_allowed(self, client_id: str) -> bool:
        """The company's policy on this public client, asked before anything is fetched
        or read for it: `allows_public`, when the policy has it, so a company that lists
        the personal agents it serves can still take public clients, or none; `allows`
        otherwise, one answer for both classes."""

        policy = first_contribution(self.reactor, CLIENT_POLICIES, "policy")
        decide = getattr(policy, "allows_public", None)
        if decide is None:
            return await self._allowed(client_id)
        return bool(await decide(client_id))

    async def _public_sign_in_allowed(self, client_id: str) -> bool:
        """Whether the client policy lets this public client sign in (`allows_sign_in`).
        `sign_in_disabled` is about personal agents, and is not asked here."""

        policy = first_contribution(self.reactor, CLIENT_POLICIES, "policy")
        decide = getattr(policy, "allows_sign_in", None)
        return True if decide is None else bool(await decide(client_id, AUTHORIZATION_CODE_GRANT))

    async def _public_code_grant(
        self, form: Mapping[str, str], client_id: str, client: _Client, resource: str
    ) -> CompanyResponse:
        """A public client's code for its tokens: PKCE is its only proof, so the verifier
        is checked as RFC 7636 writes it, and the code is the one issued to this client,
        for this redirect and this service.

        The code is taken first, and so spent, whatever the request then gets wrong:
        another client, redirect, service or verifier gets `invalid_grant` or
        `invalid_target`, and the code gives nothing to anyone after it.
        """

        taken = await self.store.take(CODE, _digest(form.get("code", "")))
        issued = None if taken is None else IssuedCode.from_json(taken)
        if (
            issued is None
            or self._now() >= issued.expires_at
            or issued.public is None
            or issued.client_id != client_id
            or issued.redirect_uri != form.get("redirect_uri")
        ):
            # Expired, reused, a personal agent's, another client's, or another redirect.
            raise _RefusedError(400, "invalid_grant")
        if issued.public.resource != resource:
            raise _RefusedError(400, "invalid_target")
        verifier = form.get("code_verifier", "")
        if not _CODE_VERIFIER.fullmatch(verifier):
            raise _RefusedError(400, "invalid_grant")
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(
            b"="
        )
        if not hmac.compare_digest(challenge.decode(), issued.code_challenge):
            raise _RefusedError(400, "invalid_grant")
        if not self._offers(issued.scopes) or any(
            scope not in self.config.public_scopes for scope in issued.scopes
        ):
            raise _RefusedError(400, "invalid_scope")
        if not await self._public_sign_in_allowed(client_id):
            raise _RefusedError(400, "unauthorized_client")
        if not client.verified:
            await self._keep_registration(client_id)
        return await self._sign_in(
            client_id,
            issued.account_id,
            issued.scopes,
            requested=issued.requested,
            jkt=None,
            resource=resource,
            public=issued.public,
        )

    async def _keep_registration(self, client_id: str) -> None:
        """A registered client that signs in is kept `client_registration_lifetime` more."""

        entry = await self.store.get(PUBLIC_CLIENT, client_id)
        if entry is not None:
            await self.store.replace(
                PUBLIC_CLIENT,
                client_id,
                entry.version,
                entry.value,
                expires_at=self._now() + self.config.client_registration_lifetime,
            )

    async def _token_binding(self, request: CompanyRequest, resource: str | None) -> str | None:
        """The thumbprint the tokens of this request are bound to, or `None` for Bearer.

        `required` asks a proof of every token but one requested for the MCP server, whose
        baseline is Bearer, so ordinary MCP clients stay supported (§7): such a token works
        at that server alone.
        """

        if self.config.dpop_binding == "off":
            return None
        if request.headers.get("dpop"):
            return await self._dpop_proof(request, status=400)
        if self.config.dpop_binding == "required" and resource is None:
            raise _RefusedError(400, "invalid_dpop_proof")
        return None

    async def _dpop_proof(
        self,
        request: CompanyRequest,
        *,
        status: int,
        access_token: str | None = None,
        bound_to: str | None = None,
    ) -> str:
        """Check the request's proof (RFC 9449 §4.3): its key's thumbprint.

        `status` is the endpoint's: 400 at the token endpoint, as OAuth errors are,
        and 401 at a resource. `bound_to` is the key an access token needs. With
        `dpop_nonces`, a proof with no nonce the company gave is `use_dpop_nonce`, with
        one in `DPoP-Nonce`.
        """

        proof = request.headers.get("dpop")
        if not proof:
            raise _RefusedError(status, "invalid_dpop_proof")
        try:
            verified = await verify_dpop_proof(
                proof,
                method=request.method,
                url=request.url,
                replay_cache=self._replay(),
                now=self._now(),
                window=self.config.dpop_proof_window,
                access_token=access_token,
            )
        except ProofError as exc:
            raise _RefusedError(status, "invalid_dpop_proof") from exc
        if bound_to is not None and not hmac.compare_digest(verified.thumbprint, bound_to):
            raise _RefusedError(status, "invalid_dpop_proof")
        if self.config.dpop_nonces and not await self._dpop_nonce_given(verified.nonce):
            raise _RefusedError(
                status, "use_dpop_nonce", headers={"DPoP-Nonce": await self._give_dpop_nonce()}
            )
        return verified.thumbprint

    async def _give_dpop_nonce(self) -> str:
        nonce = self._id("nonce")
        await self.store.put(
            DPOP_NONCE,
            nonce,
            IssuedNonce().to_json(),
            expires_at=self._now() + self.config.dpop_nonce_lifetime,
        )
        return nonce

    async def _dpop_nonce_given(self, nonce: str | None) -> bool:
        return nonce is not None and await self.store.get(DPOP_NONCE, nonce) is not None

    async def _resource_allowed(self, client_id: str, resource: str) -> bool:
        """Whether the client policy offers this agent a token for this service (§4.5):
        `allows_resource`, when the policy has it; every service otherwise."""

        policy = first_contribution(self.reactor, CLIENT_POLICIES, "policy")
        decide = getattr(policy, "allows_resource", None)
        return True if decide is None else bool(await decide(client_id, resource))

    def _resource(self, form: Mapping[str, str]) -> str | None:
        """The `resource` a token is issued for (RFC 8707, §4.5): one this company serves.

        `https://{domain}` (or an alias's) is the default token's, `None`; the MCP
        server's `url` gets a token for it alone; anything else is `invalid_target`. A
        sign-in names no resource and covers every one, those added after it too: each
        token request, the one that completes the sign-in or a refresh, names one.
        """

        resource = form.get("resource")
        if resource is None:
            return None
        if resource in {
            f"https://{domain}" for domain in (self.config.domain, *self.config.aliases)
        }:
            return None
        if self._mcp() is not None and resource == self.config.mcp_url:
            return resource
        if self.config.conversation_resource and resource == self.config.conversations_endpoint:
            return resource
        if resource in self.config.resource_servers:
            return resource
        raise _RefusedError(400, "invalid_target")

    def _account_scopes(self) -> tuple[str, ...]:
        """The scopes that read the account: the company's scopes that change nothing."""

        read = tuple(scope for scope in self.config.scopes if scope not in self.config.write_scopes)
        return read or self.config.scopes

    async def _refresh_grant(  # noqa: C901 - the checks of §4.4, in order
        self,
        form: Mapping[str, str],
        client_id: str,
        jkt: str | None,
        resource: str | None,
        *,
        public: bool = False,
    ) -> CompanyResponse:
        """An access token from a refresh token, which is rotated (§4.4).

        Narrower scopes only; `resource` for one service. Exactly one refresh claims
        the presented token, which stops working the moment it is claimed. `public`
        says the request is a public client's: it refreshes only a public client's
        sign-in, for the service that sign-in names, and a token used twice ends the
        sign-in whole, whatever `refresh_reuse_revokes` says for personal agents.
        """

        presented = _digest(form.get("refresh_token", ""))
        entry = await self.store.get(REFRESH_TOKEN, presented)
        grant = None if entry is None else AccountGrant.from_json(entry.value)
        now = self._now()
        if grant is not None and (grant.public is not None) != public:
            # A sign-in is refreshed by the class of client it is of: a personal agent's
            # never without its assertion, a public client's never as a personal agent.
            raise _RefusedError(400, "invalid_grant")
        if grant is not None and grant.revoked and (public or self.config.refresh_reuse_revokes):
            # A rotated-away token used again: whoever holds the other copy loses it too.
            await self._sign_out((grant.family,))
        if (
            entry is None
            or grant is None
            or grant.revoked
            or now >= grant.expires_at
            or grant.client_id != client_id
        ):
            raise _RefusedError(400, "invalid_grant")
        if await self._sign_in_ended(grant):
            raise _RefusedError(400, "invalid_grant")
        if grant.public is not None:
            if grant.public.resource != resource:
                # A public client's sign-in is for one service, for as long as it lasts.
                raise _RefusedError(400, "invalid_target")
            if not self._public_token_within(grant):
                raise _RefusedError(400, "invalid_scope")
        if grant.dpop_jkt is not None and (
            jkt is None or not hmac.compare_digest(jkt, grant.dpop_jkt)
        ):
            # Bound to the key it was issued with (§4.4): a copied refresh token is useless
            # with any other, and nothing is issued for it.
            raise _RefusedError(400, "invalid_grant")
        requested = tuple(scope for scope in form.get("scope", "").split(" ") if scope)
        # Fewer scopes, named with `offline_access` where refresh tokens need it (§4.4).
        narrowed = self._account_scopes_asked(requested)
        if narrowed and any(scope not in grant.scopes for scope in narrowed):
            raise _RefusedError(400, "invalid_scope")
        if not self._offers(narrowed or grant.scopes):
            # A scope the company no longer offers (a rollback, a narrower version): asked
            # within what it offers now, the same refresh token still serves.
            raise _RefusedError(400, "invalid_scope")
        if not await self.store.replace(
            REFRESH_TOKEN,
            presented,
            entry.version,
            replace(grant, revoked=True).to_json(),
            expires_at=entry.expires_at,
        ):
            raise _RefusedError(400, "invalid_grant")
        rotated = self._id("rt")
        await self.store.put(
            REFRESH_TOKEN,
            _digest(rotated),
            replace(grant, revoked=False).to_json(),
            expires_at=grant.expires_at,
        )
        if not await self._join_family(
            grant.family, refresh_token=_digest(rotated), used_at=now if public else None
        ):
            # The sign-in was revoked meanwhile: its new token is too.
            await self._revoke_grants((_digest(rotated),))
            raise _RefusedError(400, "invalid_grant")
        response = await self._issue(
            client_id=client_id,
            account_id=grant.account_id,
            scopes=narrowed or grant.scopes,
            family=grant.family,
            resource=resource,
            refresh_token=rotated,
            # A refresh naming no scope gets them in the response: the agent can't know.
            requested=requested,
            jkt=jkt,
            public=public,
        )
        family = await self._read(ACCOUNT_FAMILY, grant.family, AccountFamily.from_json)
        if family is None or family.revoked:
            # Revoked while this token was issued: it ends with its sign-in (§5.5).
            await self._sign_out((grant.family,))
            raise _RefusedError(400, "invalid_grant")
        return response

    async def _device(self, request: CompanyRequest) -> CompanyResponse:
        form = dict(parse_qsl(request.body.decode()))
        client_id = await self._client(form)
        if not await self._sign_in_allowed(client_id, DEVICE_CODE_GRANT):
            raise _RefusedError(400, "unauthorized_client")
        asked = tuple(scope for scope in form.get("scope", "").split(" ") if scope)
        account = self._account_scopes_asked(asked)
        if not account or any(scope not in self.config.offered_scopes for scope in account):
            # None, an unknown one, or `offline_access` alone (§4.7).
            raise _RefusedError(400, "invalid_scope")
        scopes = self._granted_to_agents(account)
        device_code = self._id("dev")
        lifetime = 600
        expires_at = self._now() + timedelta(seconds=lifetime)
        while True:
            user_code = self._id("u")[2:10].upper().replace("-", "X").replace("_", "Y")
            user_code = f"{user_code[:4]}-{user_code[4:]}"
            if await self.store.create(
                USER_CODE,
                user_code,
                UserCode(_digest(device_code)).to_json(),
                expires_at=expires_at + _KEPT_EXPIRED,
            ):
                break
        await self.store.put(
            DEVICE,
            _digest(device_code),
            PendingDevice(
                client_id=client_id,
                scopes=scopes,
                requested=asked,
                user_code=user_code,
                expires_at=expires_at,
                interval=self.config.device_interval,
            ).to_json(),
            expires_at=expires_at + _KEPT_EXPIRED,
        )
        if self.config.device_page is not None:
            verification_uri = self.config.device_page
            joiner = "&" if urlsplit(verification_uri).query else "?"
            complete = f"{verification_uri}{joiner}{urlencode({'code': user_code})}"
        else:
            verification_uri = f"{self.config.base}/device"
            complete = f"{self.config.base}/device?user_code={user_code}"
        return CompanyResponse(
            200,
            {
                "device_code": device_code,
                "user_code": user_code,
                "verification_uri": verification_uri,
                "verification_uri_complete": complete,
                "expires_in": lifetime,
                "interval": self.config.device_interval,
            },
            {"Cache-Control": "no-store"},
        )

    async def approve_device(
        self, user_code: str, *, account_id: str, scopes: Sequence[str] | None = None
    ) -> tuple[str, ...]:
        """The user signed in on the company's page and approved: what they granted.

        `scopes` may be fewer than requested (partial consent); omitted, all.
        Approving twice, or an unknown code, raises `KeyError`.
        """

        def approve(pending: PendingDevice) -> PendingDevice:
            if pending.user_code != user_code or pending.account_id is not None:
                raise KeyError("unknown or already approved user code")
            granted = tuple(s for s in (scopes or pending.scopes) if s in pending.scopes)
            return replace(pending, account_id=account_id, granted=granted)

        pointer = await self._read(USER_CODE, user_code, UserCode.from_json)
        changed = (
            None
            if pointer is None
            else await self._change(DEVICE, pointer.device, PendingDevice.from_json, approve)
        )
        if changed is None:
            raise KeyError("unknown or already approved user code")
        return changed[1].granted

    async def device_request(
        self, user_code: str, *, account_id: str | None = None
    ) -> dict[str, Any]:
        """A pending Device Sign-In request, for the company's verification page to show;
        not consumed.

        Who asks (the agent's `client_name` and its `client_id` domain), with the
        `heading` and `caution` the page starts with (§10.8), and for what. Raises
        `KeyError` for an unknown, expired, approved or denied code. The page is shown for
        every Device Sign-In and lists every scope, those the account granted before too
        (§4.3, §10.8): with `account_id`, each says whether it did (`granted_before`).
        """

        pointer = await self._read(USER_CODE, user_code, UserCode.from_json)
        pending = (
            None
            if pointer is None
            else await self._read(DEVICE, pointer.device, PendingDevice.from_json)
        )
        if (
            pending is None
            or pending.account_id is not None
            or pending.denied
            or self._now() >= pending.expires_at
        ):
            raise KeyError("unknown, used, or expired user code")
        resolver = cast(
            ClientResolver, first_contribution(self.reactor, CLIENT_RESOLVERS, "client resolver")
        )
        metadata, _ = await resolver.resolve(pending.client_id)
        return {
            "client_name": metadata.client_name,
            "client_domain": urlsplit(pending.client_id).hostname or "",
            "heading": connect_heading(metadata.client_name, self.config.name),
            "caution": connect_caution(metadata.client_name),
            "scopes": self._consent_scopes(
                pending.scopes,
                None
                if account_id is None
                else await self._granted_before(pending.client_id, account_id),
            ),
            "expires_at": pending.expires_at.isoformat().replace("+00:00", "Z"),
        }

    async def deny_device(self, user_code: str) -> None:
        pointer = await self._read(USER_CODE, user_code, UserCode.from_json)
        changed = (
            None
            if pointer is None
            else await self._change(
                DEVICE,
                pointer.device,
                PendingDevice.from_json,
                lambda pending: replace(pending, denied=True),
            )
        )
        if changed is None:
            raise KeyError("unknown user code")

    async def _device_grant(
        self, form: Mapping[str, str], client_id: str, jkt: str | None
    ) -> CompanyResponse:
        key = _digest(form.get("device_code", ""))
        for _ in range(_CAS_ATTEMPTS):
            entry = await self.store.get(DEVICE, key)
            pending = None if entry is None else PendingDevice.from_json(entry.value)
            now = self._now()
            if entry is None or pending is None or pending.client_id != client_id:
                raise _RefusedError(400, "invalid_grant")
            if now >= pending.expires_at:
                await self._forget_device(key, pending)
                raise _RefusedError(400, "expired_token")
            if pending.denied:
                await self._forget_device(key, pending)
                raise _RefusedError(400, "access_denied")
            if pending.last_poll is not None and now - pending.last_poll < timedelta(
                seconds=pending.interval
            ):
                polled = replace(pending, interval=pending.interval + 5, last_poll=now)
                refusal = "slow_down"
            elif pending.account_id is None:
                polled = replace(pending, last_poll=now)
                refusal = "authorization_pending"
            else:
                break
            if await self.store.replace(
                DEVICE, key, entry.version, polled.to_json(), expires_at=entry.expires_at
            ):
                raise _RefusedError(400, refusal)
        else:
            raise _RefusedError(503, "temporarily_unavailable")
        # Consumed once: of concurrent polls, only the one that takes it signs in.
        taken = await self.store.take(DEVICE, key)
        approved = None if taken is None else PendingDevice.from_json(taken)
        if approved is None or approved.account_id is None:
            raise _RefusedError(400, "invalid_grant")
        await self.store.delete(USER_CODE, approved.user_code)
        return await self._sign_in(
            client_id,
            approved.account_id,
            approved.granted,
            requested=approved.requested or approved.scopes,
            jkt=jkt,
            resource=self._resource(form),
        )

    async def _forget_device(self, key: str, pending: PendingDevice) -> None:
        await self.store.delete(DEVICE, key)
        await self.store.delete(USER_CODE, pending.user_code)

    async def _one_user_per_key(self, verified: VerifiedSessionJwt) -> None:
        """Refuse a delegated key that already signed for another User ID (§5.2).

        A Personal Agent uses each delegated key for one User ID only; while a delegation
        for the key lasts, a Session JWT it signs for a different one is `invalid_session`,
        which limits a leaked delegated key to one User (§10.7).
        """

        key = _composite(verified.client_id, verified.delegation.thumbprint)
        use = DelegatedKeyUse(sub=verified.sub)
        expires_at = verified.delegation.expires_at
        if await self.store.create(DELEGATED_KEY, key, use.to_json(), expires_at=expires_at):
            return
        known = await self._read(DELEGATED_KEY, key, DelegatedKeyUse.from_json)
        if known is None:
            # Expired in between: this User ID is the first again.
            await self.store.put(DELEGATED_KEY, key, use.to_json(), expires_at=expires_at)
        elif known.sub != verified.sub:
            raise SessionError(
                "invalid_session", "Delegated key of another User ID", status_code=400
            )

    async def _never_issued(self) -> bool:
        """Whether sign-in is off (`auth.disabled`) and no refresh token was ever issued (§3.2).

        Such a company has no tokens to protect: it answers every refresh with
        `invalid_grant` and every revocation with success, without verifying the client
        assertion. A sign-in it holds, live or revoked, means one was issued.
        """

        return self.config.sign_in_disabled and not await self.store.records(ACCOUNT_FAMILY)

    async def _revoke(self, request: CompanyRequest) -> CompanyResponse:
        form = dict(parse_qsl(request.body.decode()))
        if self._unauthenticated(form):
            # A public client revokes its own sign-in with the refresh token it holds.
            await self._public_admitted(request)
            self._no_client_secret(request, form)
            client_id = form.get("client_id", "")
            await self._public_client(client_id)
            public = True
        else:
            if await self._never_issued():
                return CompanyResponse(200, {}, {"Cache-Control": "no-store"})
            client_id = await self._client(form)
            public = False
        grant = await self._read(
            REFRESH_TOKEN, _digest(form.get("token", "")), AccountGrant.from_json
        )
        if (
            grant is not None
            and grant.client_id == client_id
            and (grant.public is not None) == public
        ):
            # The token and every one rotated from the same sign-in, and the access tokens
            # they gave (RFC 7009 §2.1): the Sessions continue signed out (§5.5).
            await self._sign_out((grant.family,))
        return CompanyResponse(200, {}, {"Cache-Control": "no-store"})

    async def _sign_out(self, families: Collection[str]) -> int:
        """Revoke whole sign-ins: their refresh and access tokens stop working.

        Returns how many refresh tokens this revoked (the others already were).
        """

        revoked = 0
        for family_id in families:
            changed = await self._change(
                ACCOUNT_FAMILY,
                family_id,
                AccountFamily.from_json,
                lambda family: family if family.revoked else replace(family, revoked=True),
            )
            if changed is None:
                continue
            family = changed[1]
            if not changed[0].revoked:
                # A whole sign-in ended: by its agent, a password reset, or its host.
                self._report("pap.company.sign_out", "ok", {"pap.session.signed_in": False})
            revoked += await self._revoke_grants(family.tokens)
            for digest in family.access_tokens:
                await self.store.delete(ACCESS_TOKEN, digest)
        return revoked

    async def _revoke_grants(self, tokens: Collection[str]) -> int:
        revoked = 0
        for token in tokens:
            changed = await self._change(
                REFRESH_TOKEN,
                token,
                AccountGrant.from_json,
                lambda grant: grant if grant.revoked else replace(grant, revoked=True),
            )
            revoked += changed is not None and not changed[0].revoked
        return revoked

    async def _join_family(
        self,
        family_id: str,
        *,
        refresh_token: str | None = None,
        access_token: str | None = None,
        used_at: datetime | None = None,
    ) -> bool:
        """Add a refresh or an access token to a sign-in; `False` once it is revoked.
        `used_at` notes when a public client's sign-in last got tokens."""

        changed = await self._change(
            ACCOUNT_FAMILY,
            family_id,
            AccountFamily.from_json,
            lambda family: (
                family
                if family.revoked
                else replace(
                    family,
                    tokens=_with(family.tokens, refresh_token),
                    access_tokens=_with(family.access_tokens, access_token),
                    last_used_at=family.last_used_at if used_at is None else used_at,
                )
            ),
        )
        return changed is not None and not changed[1].revoked

    async def revoke_client(self, client_id: str) -> int:
        """Revoke every refresh token issued to `client_id`, whatever the account (guides,
        *Token lifetimes*): for an agent whose signing key may have leaked, since its refresh
        tokens are tied to the `client_id`, not to a DPoP key (RFC 9449 §5).

        Returns how many refresh tokens were revoked; the Sessions continue signed out.
        """

        families = [
            AccountFamily.from_json(record.value)
            for record in await self.store.records(ACCOUNT_FAMILY)
        ]
        # A sign-in is kept by its first refresh token's digest, its `tokens[0]`.
        return await self._sign_out(
            tuple(
                family.tokens[0]
                for family in families
                if family.client_id == client_id and family.tokens and not family.revoked
            )
        )

    async def disconnect(self, client_id: str, account_id: str) -> int:
        """The user disconnects an agent in account settings: its tokens go (§5.5).

        Returns how many refresh tokens were revoked (upstream guides, account settings).
        """

        agent = await self._read(
            ACCOUNT_AGENT, _composite(client_id, account_id), AccountAgent.from_json
        )
        return 0 if agent is None else await self._sign_out(agent.families)

    async def _sign_in(
        self,
        client_id: str,
        account_id: str,
        scopes: tuple[str, ...],
        *,
        requested: tuple[str, ...],
        jkt: str | None,
        resource: str | None,
        public: PublicClient | None = None,
    ) -> CompanyResponse:
        """A sign-in: a new refresh token, and an access token (§4.7).

        `scopes` are the ones the user approved of those `requested`; the response
        leaves `scope` out when they are the same (RFC 6749 §5.1). Plain OAuth: no
        Session is named or signed in here (§5.4). `resource` is the service the access
        token is for, as at a refresh: an MCP client signing in asks for its server.
        """

        if not scopes:
            # A sign-in grants at least one scope: approving none is a decline (§4.7).
            raise _RefusedError(400, "access_denied")
        refresh_token = self._id("rt")
        family = _digest(refresh_token)
        expires_at = self._now() + (
            self.config.refresh_token_lifetime
            if public is None
            else self.config.public_client_refresh_lifetime
        )
        await self.store.put(
            REFRESH_TOKEN,
            family,
            AccountGrant(
                account_id=account_id,
                client_id=client_id,
                scopes=scopes,
                expires_at=expires_at,
                family=family,
                signed_in_at=self._now(),
                dpop_jkt=jkt if self.config.bind_refresh_tokens else None,
                public=public,
            ).to_json(),
            expires_at=expires_at,
        )
        await self.store.put(
            ACCOUNT_FAMILY,
            family,
            AccountFamily(
                client_id=client_id,
                account_id=account_id,
                tokens=(family,),
                public=public,
                last_used_at=None if public is None else self._now(),
            ).to_json(),
            expires_at=expires_at,
        )
        await self._remember_family(client_id, account_id, family)
        return await self._issue(
            client_id=client_id,
            account_id=account_id,
            scopes=scopes,
            family=family,
            resource=resource,
            # Where refresh tokens need `offline_access`, only a sign-in that asked for it
            # gets one (§4.4): the others get an access token alone.
            refresh_token=(
                refresh_token
                if not self.config.offline_access or OFFLINE_ACCESS_SCOPE in requested
                else None
            ),
            requested=requested,
            jkt=jkt,
            public=public is not None,
        )

    async def _remember_family(self, client_id: str, account_id: str, family: str) -> None:
        key = _composite(client_id, account_id)
        for _ in range(_CAS_ATTEMPTS):
            if await self.store.create(ACCOUNT_AGENT, key, AccountAgent((family,)).to_json()):
                return
            changed = await self._change(
                ACCOUNT_AGENT,
                key,
                AccountAgent.from_json,
                lambda agent: replace(agent, families=_with(agent.families, family)),
            )
            if changed is not None:
                return
        raise _RefusedError(503, "temporarily_unavailable")

    async def _issue(
        self,
        *,
        client_id: str,
        account_id: str,
        scopes: tuple[str, ...],
        family: str,
        resource: str | None,
        refresh_token: str | None,
        requested: tuple[str, ...],
        jkt: str | None,
        public: bool = False,
    ) -> CompanyResponse:
        """A token response (§4.7): an access token, and the refresh token if any.

        Bearer, or `DPoP` bound to the key `jkt` names. A refresh token is bound to that
        key only with `bind_refresh_tokens` (§4.4), recorded with its grant. `scope`
        follows RFC 6749: left out when it grants exactly the scopes requested.
        """

        if public and (resource is None or jkt is not None):
            # Never the default token, never bound: a public client has no Session to
            # use the first in, and no key the company knows for the second.
            raise _RefusedError(400, "invalid_target")
        if resource is not None and not self._takes_dpop(resource):
            # A server that takes only Bearer gets a Bearer token, even after a proof that a
            # bound refresh token needed (§4.4, §4.5).
            jkt = None
        access_token = self._id("at")
        digest = _digest(access_token)
        expires_at = self._now() + self.config.access_token_lifetime
        if public:
            # Never past its sign-in: once that has ended its owner can no longer list
            # or revoke it, so no token of it works any more.
            signed_in = await self._read(REFRESH_TOKEN, family, AccountGrant.from_json)
            if signed_in is None or self._now() >= signed_in.expires_at:
                raise _RefusedError(400, "invalid_grant")
            expires_at = min(expires_at, signed_in.expires_at)
        await self.store.put(
            ACCESS_TOKEN,
            digest,
            IssuedAccessToken(
                client_id=client_id,
                account_id=account_id,
                scopes=scopes,
                expires_at=expires_at,
                family=family,
                resource=resource,
                dpop_jkt=jkt,
                public=public,
            ).to_json(),
            expires_at=expires_at,
        )
        if not await self._join_family(family, access_token=digest):
            await self.store.delete(ACCESS_TOKEN, digest)
            raise _RefusedError(400, "invalid_grant")
        body: dict[str, object] = {
            "access_token": access_token,
            "token_type": "Bearer" if jkt is None else "DPoP",
            "expires_in": max(1, int((expires_at - self._now()).total_seconds())),
        }
        granted = scopes
        if (
            self.config.offline_access
            and refresh_token is not None
            and OFFLINE_ACCESS_SCOPE in requested
        ):
            # Asked for and given: the refresh token below. It is no account scope, and
            # is kept with no grant or access token (§4.4).
            granted = (*scopes, OFFLINE_ACCESS_SCOPE)
        if set(granted) != set(requested):
            body["scope"] = " ".join(granted)
        if refresh_token is not None:
            body["refresh_token"] = refresh_token
        return CompanyResponse(200, body, {"Cache-Control": "no-store"})

    def _takes_dpop(self, resource: str) -> bool:
        """Whether the service at `resource` takes DPoP tokens: the MCP server when its
        protected resource metadata lists ES256 (§7), any other service of this company."""

        if self._mcp() is not None and resource == self.config.mcp_url:
            listed = self.protected_resource_metadata().get("dpop_signing_alg_values_supported")
            return DPOP_ALGORITHM in (listed or ())
        if resource in self.config.resource_servers:
            # A service of its own verifies no proof here: it gets Bearer tokens (§7).
            return False
        return True

    async def _access_token(self, token: str) -> IssuedAccessToken | None:
        """The access token's record while it works: issued here, unexpired, sign-in not ended."""

        issued = await self._read(ACCESS_TOKEN, _digest(token), IssuedAccessToken.from_json)
        if issued is None or self._now() >= issued.expires_at:
            return None
        grant = await self._read(REFRESH_TOKEN, issued.family, AccountGrant.from_json)
        if issued.public:
            # A public client's token is held to its sign-in, which its owner lists and
            # revokes: one whose sign-in is gone, over or ended works no more.
            family = await self._read(ACCOUNT_FAMILY, issued.family, AccountFamily.from_json)
            if grant is None or self._now() >= grant.expires_at or family is None or family.revoked:
                return None
        if grant is None:
            # Its sign-in's records are gone (expired, deleted): nothing to hold it to.
            if await self._signed_out_before(issued.account_id) is not None:
                return None
        elif await self._sign_in_ended(grant):
            return None
        return issued

    async def access_token_for(
        self, token: str, resource: str, *, operator: str | None = None
    ) -> IssuedAccessToken | None:
        """The record of an access token presented at one of `resource_servers`, or `None`.

        For the service at `resource` to verify what it is sent (§4.5, §7): the token
        was issued here **for that service**, is unexpired, its sign-in has not ended,
        every scope it holds is still offered, and the client policy still allows its
        agent, and this service for it. A token for another resource, the
        default token among them, is `None`: the service answers `invalid_token` with
        its `resource_metadata` (`resource_metadata_url`). The record says whose it is
        (`account_id`), which agent holds it (`client_id`) and its `scopes`, which the
        service enforces. With `public_clients`, the record's `public` says the token is
        a public client's (an MCP client's), never a personal agent's: the service gives
        it no Session and takes no operation approval from it.

        `operator` is the `Signature-Agent` URL of the operator signature the service
        verified on the request that carried the token, when it did (§5.3): a policy
        with `allows_operator` accepts by it an agent it doesn't allow by `client_id`.
        """

        if resource not in self.config.resource_servers:
            raise ValueError(f"{resource} is not one of this company's resource_servers")
        issued = await self._access_token(token)
        if issued is None or issued.resource != resource or not self._offers(issued.scopes):
            return None
        if issued.public and not self._public_token_within(issued):
            # A public client's (`public` on the record): only while the company takes
            # public clients, for a service and scopes it gives them.
            return None
        # The client policy, asked now and not only when the token was issued: a blocked
        # agent's tokens stop working at once, and so does one for a service the policy
        # has since left out for this agent (§4.5).
        allowed = (
            await self._public_allowed(issued.client_id)
            if issued.public
            else await self._allowed(issued.client_id, accepted_by=operator)
        )
        if not allowed or not await self._resource_allowed(issued.client_id, resource):
            return None
        return issued

    async def _signed_out_before(self, account_id: str) -> datetime | None:
        accounts = optional_contribution(self.reactor, COMPANY_ACCOUNTS, "accounts")
        if not isinstance(accounts, AccountSignOuts):
            return None
        return await accounts.signed_out_before(account_id)

    async def _sign_in_ended(self, grant: AccountGrant) -> bool:
        """Whether the account's sign-ins ended after this one: then it ends, whole.

        A password reset, an account locked: its refresh tokens are revoked and its
        access tokens stop working (`_sign_out`).
        """

        before = await self._signed_out_before(grant.account_id)
        if before is None or (grant.signed_in_at is not None and grant.signed_in_at >= before):
            return False
        await self._sign_out((grant.family,))
        return True

    # Public clients: registration, and the owner's list -------------------------------

    async def _register(self, request: CompanyRequest) -> CompanyResponse:
        """`POST /oauth/register` (RFC 7591): a public client registers itself.

        Rate-limited by address before anything is read. Every client registered is a
        public client, whatever it asked for: `token_endpoint_auth_method` left out,
        `none`, `client_secret_post` or `client_secret_basic` is answered `none`, with
        no secret (RFC 7591 §3.2.1). One that names a key or a secret of its own, or
        another method, is refused. Its redirect URIs are loopback or HTTPS
        (`models.public_redirect_uri`). It gets a `client_id`; what it said of itself
        is kept, never verified, and shown as such.
        """

        await self._registration_admitted(request.client_address)
        try:
            return await self._registered(request)
        except _RefusedError:
            raise
        except Exception:
            # Whatever a body nobody signed made go wrong (nesting too deep to read,
            # a member of a type no check foresaw) is the caller's mistake to them,
            # never a 500; and a bug of ours to us, so it is logged whole.
            logger.exception("A client registration was refused for a reason no check names")
            raise _RefusedError(
                400,
                "invalid_client_metadata",
                error_description="the registration could not be read",
            ) from None

    async def _registered(  # noqa: C901 - one check per member of the registration
        self, request: CompanyRequest
    ) -> CompanyResponse:
        """The registration itself, once the address was admitted (`_register`)."""

        def invalid(description: str, error: str = "invalid_client_metadata") -> _RefusedError:
            return _RefusedError(400, error, error_description=description)

        if len(request.body) > _REGISTRATION_MAX_BYTES:
            raise invalid("the registration is too large")
        try:
            body = loads_strict(request.body)
        except (ValueError, PersonalAgentProtocolError) as exc:
            raise invalid("the registration is a JSON object") from exc
        if not isinstance(body, dict):
            raise invalid("the registration is a JSON object")
        # A key or a secret of its own is no public client's: a personal agent can't pass
        # itself off as one. Any method that only says how a secret would be sent is
        # registered as public all the same, and told so; any other is refused.
        method = body.get("token_endpoint_auth_method", "none")
        if (
            any(member in body for member in ("jwks", "jwks_uri", "client_secret"))
            or not isinstance(method, str)
            or method not in _REGISTERED_AS_PUBLIC
        ):
            raise invalid(_REGISTER_AS_PUBLIC)
        grants = body.get("grant_types", [AUTHORIZATION_CODE_GRANT])
        if (
            not isinstance(grants, list)
            # Each a string, before any is looked up: what is not one is no grant.
            or not all(isinstance(grant, str) for grant in grants)
            or AUTHORIZATION_CODE_GRANT not in grants
            or any(grant not in {AUTHORIZATION_CODE_GRANT, REFRESH_TOKEN_GRANT} for grant in grants)
        ):
            raise invalid("grant_types are authorization_code and refresh_token")
        if "scope" in body and not isinstance(body["scope"], str):
            raise invalid("scope is text")
        if body.get("response_types", ["code"]) != ["code"]:
            raise invalid("response_types is code")
        redirects = body.get("redirect_uris")
        if (
            not isinstance(redirects, list)
            or not 0 < len(redirects) <= _REGISTRATION_MAX_REDIRECTS
            or not all(isinstance(uri, str) for uri in redirects)
            or len(set(redirects)) != len(redirects)
        ):
            raise invalid("redirect_uris names 1 to 10 redirect URIs", "invalid_redirect_uri")
        try:
            for uri in redirects:
                public_redirect_uri(uri)
            name = public_client_name(body.get("client_name", "MCP client"))
        except ValueError as exc:
            named = "client_name" in str(exc)
            error = "invalid_client_metadata" if named else "invalid_redirect_uri"
            raise invalid(str(exc), error) from exc
        now = self._now()
        client_id = self._id("mcpc")
        record = RegisteredClient(
            client_id=client_id,
            client_name=name,
            redirect_uris=tuple(redirects),
            registered_at=now,
        )
        await self.store.put(
            PUBLIC_CLIENT,
            client_id,
            record.to_json(),
            # Kept briefly until its first sign-in, which keeps it for long
            # (`_keep_registration`): registering alone costs the company an hour's record.
            expires_at=now + _REGISTRATION_UNUSED,
        )
        return CompanyResponse(
            201,
            {
                "client_id": client_id,
                "client_id_issued_at": int(now.timestamp()),
                "client_name": name,
                "redirect_uris": list(redirects),
                "token_endpoint_auth_method": "none",
                "grant_types": [AUTHORIZATION_CODE_GRANT, REFRESH_TOKEN_GRANT],
                "response_types": ["code"],
            },
            {"Cache-Control": "no-store"},
        )

    async def _registration_admitted(self, address: str | None) -> None:
        """Whether this address may register one more client now, or HTTP 429.

        The host's `pap.company.rateLimit` is asked first, with `registration:{address}`
        where it is asked a `client_id` and no account; then the company's own count,
        `client_registrations_per_hour` for each address. A host that names no address
        has one count for everyone, so registration stays bounded.
        """

        key = address or "unknown"
        limit = optional_contribution(self.reactor, COMPANY_RATE_LIMITS, "rate limit")
        if limit is not None:
            wait = await cast(RateLimit, limit).admit(f"registration:{key}", None)
            if wait is not None:
                raise _RateLimitedError(max(1, int(wait)))
        now = self._now()
        for _ in range(_CAS_ATTEMPTS):
            if await self.store.create(
                REGISTRATION_COUNT,
                key,
                RegistrationCount(count=1).to_json(),
                expires_at=now + _REGISTRATION_WINDOW,
            ):
                return
            entry = await self.store.get(REGISTRATION_COUNT, key)
            if entry is None:
                continue
            count = RegistrationCount.from_json(entry.value).count
            if count >= self.config.client_registrations_per_hour:
                until = entry.expires_at or now + _REGISTRATION_WINDOW
                raise _RateLimitedError(max(1, math.ceil((until - now).total_seconds())))
            if await self.store.replace(
                REGISTRATION_COUNT,
                key,
                entry.version,
                RegistrationCount(count=count + 1).to_json(),
                expires_at=entry.expires_at,
            ):
                return
        raise _RefusedError(503, "temporarily_unavailable")

    async def public_client_sign_ins(self) -> tuple[PublicClientSignIn, ...]:
        """The sign-ins of public clients that have not ended, for the company's owner.

        One for each time a person allowed a public client (an MCP client): which
        client, verified by its domain or not, where the browser went back, for which
        service and account, with which scopes, since when, when it last got tokens,
        and until when. Each is ended whole by `revoke_public_client_sign_in`.

        Read from every sign-in the company keeps, a personal agent's among them
        (`store.records`): a company with very many reads them all each time.
        """

        now = self._now()
        sign_ins = []
        for record in await self.store.records(ACCOUNT_FAMILY):
            family = AccountFamily.from_json(record.value)
            if family.public is None or family.revoked or not family.tokens:
                continue
            # A sign-in is kept by its first refresh token's digest, which keeps its terms.
            grant = await self._read(REFRESH_TOKEN, family.tokens[0], AccountGrant.from_json)
            if grant is None or now >= grant.expires_at:
                continue
            sign_ins.append(
                PublicClientSignIn(
                    sign_in_id=family.tokens[0],
                    client_id=family.client_id,
                    client_name=family.public.name,
                    verified=family.public.verified,
                    redirect_host=family.public.redirect_host,
                    resource=family.public.resource,
                    account_id=family.account_id,
                    scopes=grant.scopes,
                    signed_in_at=grant.signed_in_at,
                    last_used_at=family.last_used_at,
                    expires_at=grant.expires_at,
                )
            )
        return tuple(sign_ins)

    async def revoke_public_client_sign_in(self, sign_in_id: str) -> bool:
        """The company's owner, or the person, ends one public client's sign-in: its
        refresh and access tokens stop working at once. `False` when there is no such
        sign-in of a public client, or it had ended."""

        family = await self._read(ACCOUNT_FAMILY, sign_in_id, AccountFamily.from_json)
        if family is None or family.public is None or family.revoked:
            return False
        await self._sign_out((sign_in_id,))
        return True

    # Direct Sign-In (§4.5) -------------------------------------------------------------

    async def _pushed_request(self, request: CompanyRequest) -> CompanyResponse:
        """`POST /oauth/par` (RFC 9126, §4.2): an authorization request's parameters, pushed
        with the agent's client assertion, and a DPoP proof when it sends them (RFC 9449
        §10.1). Checked as the authorization endpoint would check them; answered with a
        one-use `request_uri` that lasts `pushed_request_lifetime`.
        """

        form = dict(parse_qsl(request.body.decode()))
        if "request_uri" in form:
            # A pushed request can't name another (RFC 9126 §2.1).
            raise _RefusedError(400, "invalid_request")
        client_id = await self._client(form)
        jkt = (
            await self._dpop_proof(request, status=400)
            if request.headers.get("dpop") and self.config.dpop_binding != "off"
            else None
        )
        resolver = cast(
            ClientResolver, first_contribution(self.reactor, CLIENT_RESOLVERS, "client")
        )
        metadata, _ = await resolver.resolve(client_id)
        redirect_uri = form.get("redirect_uri", "")
        if not any(redirect_uri_matches(entry, redirect_uri) for entry in metadata.redirect_uris):
            raise _RefusedError(400, "invalid_request")
        scopes = self._account_scopes_asked(
            tuple(scope for scope in form.get("scope", "").split(" ") if scope)
        )
        if form.get("response_type") != "code":
            raise _RefusedError(400, "unsupported_response_type")
        if form.get("code_challenge_method") != "S256" or not form.get("code_challenge"):
            raise _RefusedError(400, "invalid_request")
        if not scopes or any(scope not in self.config.offered_scopes for scope in scopes):
            raise _RefusedError(400, "invalid_scope")
        if not await self._sign_in_allowed(client_id, AUTHORIZATION_CODE_GRANT):
            raise _RefusedError(400, "unauthorized_client")
        parameters = {
            name: value
            for name, value in form.items()
            if name not in {"client_assertion", "client_assertion_type"}
        }
        request_uri = f"urn:ietf:params:oauth:request_uri:{self._id('par')}"
        expires_at = self._now() + self.config.pushed_request_lifetime
        await self.store.put(
            PUSHED_REQUEST,
            request_uri,
            PushedAuthorization(
                client_id=client_id,
                parameters=parameters,
                expires_at=expires_at,
                dpop_jkt=jkt,
                # Decided here, before the sign-in page: the browser's request to the
                # authorization endpoint carries no operator signature (§5.3, guides).
                accepted_by=await self._accepting_operator(client_id),
            ).to_json(),
            expires_at=expires_at,
        )
        return CompanyResponse(
            201,
            {
                "request_uri": request_uri,
                "expires_in": int(self.config.pushed_request_lifetime.total_seconds()),
            },
            {"Cache-Control": "no-store"},
        )

    async def _pushed_parameters(
        self, query: Mapping[str, str]
    ) -> tuple[dict[str, str], str | None, str | None] | None:
        """The authorization request a `request_uri` names, taken once, the DPoP key that
        pushed it (RFC 9126 §4), and the operator the push was accepted by (§5.3);
        `None` for an unknown, used or expired one, or one another agent pushed. Every
        other query parameter but `client_id` is ignored."""

        taken = await self.store.take(PUSHED_REQUEST, query.get("request_uri", ""))
        pushed = None if taken is None else PushedAuthorization.from_json(taken)
        if (
            pushed is None
            or self._now() >= pushed.expires_at
            or pushed.client_id != query.get("client_id")
        ):
            return None
        return pushed.parameters, pushed.dpop_jkt, pushed.accepted_by

    async def _authorize(  # noqa: C901 - the checks of §4.2, then the page
        self, request: CompanyRequest
    ) -> CompanyResponse:
        """The company's own sign-in and consent page for a personal agent's request.

        With `pushed_authorization_requests`, a `request_uri` the agent pushed stands for
        the request (RFC 9126 §4); `required` takes nothing else. The page lists every
        scope the sign-in would grant and is shown for every request, `prompt=consent` or
        not, even when the account granted every scope before (§4.2, §10.8).
        """

        query = dict(parse_qsl(urlsplit(request.url).query))
        pushed_by: str | None = None
        accepted_by: str | None = None
        if "request_uri" in query and self.config.pushed_authorization_requests != "off":
            pushed = await self._pushed_parameters(query)
            if pushed is None:
                return self._page(400, "This sign-in request is not valid or has expired.")
            query, pushed_by, accepted_by = pushed
        elif self.config.pushed_authorization_requests == "required":
            # Only a pushed request (RFC 9126 §5): nothing the browser carried is trusted.
            return self._page(400, "This sign-in request is not valid.")
        client_id = query.get("client_id", "")
        redirect_uri = query.get("redirect_uri", "")
        if not client_id:
            return self._page(400, "This sign-in request is not valid.")
        client = await self._authorizing_client(client_id, accepted_by=accepted_by)
        if client is None:
            return self._page(400, "This agent could not be verified.")
        # An unknown client or redirect is never redirected to: that would be an open redirector.
        # Exactly, but a loopback redirect URI matches with any port (§4.5, RFC 8252 §7.3).
        matches = public_redirect_uri_matches if client.public else redirect_uri_matches
        if not any(matches(entry, redirect_uri) for entry in client.redirect_uris):
            return self._page(400, "This sign-in request is not valid.")
        state = query.get("state", "")

        verified = client.verified

        def refuse(error: str) -> CompanyResponse:
            if not verified:
                # Anyone registers a client with any HTTPS redirect: answering it an error
                # with no one's consent would make this endpoint an open redirector
                # (RFC 9700 §4.11.2). The person sees a page instead.
                return self._page(400, "This sign-in request is not valid.")
            return self._redirect(redirect_uri, error=error, state=state)

        asked = tuple(scope for scope in query.get("scope", "").split(" ") if scope)
        # The account scopes: `offline_access`, where refresh tokens need it, asks for a
        # refresh token and is on no consent page (§4.4).
        scopes = self._account_scopes_asked(asked)
        if query.get("response_type") != "code":
            return refuse("unsupported_response_type")
        if query.get("code_challenge_method") != "S256" or not query.get("code_challenge"):
            return refuse("invalid_request")
        offered = self.config.public_scopes if client.public else self.config.offered_scopes
        if not scopes or any(scope not in offered for scope in scopes):
            return refuse("invalid_scope")
        public: PublicClient | None = None
        if client.public:
            if pushed_by is not None or not _CODE_CHALLENGE.fullmatch(query["code_challenge"]):
                return refuse("invalid_request")
            resource = query.get("resource")
            if (
                resource is None
                or resource not in self._public_resources()
                or not await self._resource_allowed(client_id, resource)
            ):
                # The one service the sign-in is for, named here and at the token
                # endpoint (RFC 8707): never the default token.
                return refuse("invalid_target")
            if not await self._public_sign_in_allowed(client_id):
                return refuse("unauthorized_client")
            public = PublicClient(
                name=client.name,
                verified=client.verified,
                resource=resource,
                redirect_host=redirect_host(redirect_uri),
            )
        else:
            if not await self._sign_in_allowed(client_id, AUTHORIZATION_CODE_GRANT):
                # Refused sign-in, or this type of it: served signed out (§4.1).
                return refuse("unauthorized_client")
            try:
                scopes = self._granted_to_agents(scopes)
            except _RefusedError:
                return refuse("invalid_scope")
        request_id = self._id("authz")
        expires_at = self._now() + timedelta(minutes=10)
        # The company's own page binds the request to this browser: its consent cookie
        # (kept if it has one) and a form token only that cookie yields.
        hosted = self.config.consent_page
        browser = _cookie(request, CONSENT_COOKIE) or self._id("consent")
        await self.store.put(
            AUTHORIZATION,
            request_id,
            PendingAuthorization(
                client_id=client_id,
                redirect_uri=redirect_uri,
                scopes=scopes,
                requested=asked,
                state=state,
                code_challenge=query["code_challenge"],
                expires_at=expires_at,
                client_name=client.name,
                browser_binding=None if hosted is not None else _digest(browser),
                prompt=query.get("prompt"),
                dpop_jkt=pushed_by,
                public=public,
            ).to_json(),
            expires_at=expires_at,
        )
        if hosted is not None:
            # A hosted consent page reads the request back (`authorization_request`).
            return CompanyResponse(
                303,
                None,
                {
                    "Location": hosted.replace("{request_id}", quote(request_id, safe="")),
                    "Cache-Control": "no-store",
                },
            )
        agent = html.escape(client.name)
        agent_domain = html.escape(urlsplit(client_id).hostname or "")
        described = "".join(
            f"<li>{html.escape(self.config.describe(scope))}</li>" for scope in scopes
        )
        company = html.escape(self.config.name)
        if public is not None:
            # A public client: whether its name is verified, and where the browser goes
            # back to, said before the person decides.
            who = (
                f"<p><strong>{agent}</strong> ({agent_domain}) asks to:</p>"
                if public.verified
                else f"<p><strong>Unverified app.</strong> It calls itself "
                f"<strong>{agent}</strong>, and nothing confirms that. It asks to:</p>"
            )
            return self._page(
                200,
                f"<h1>{agent} wants to connect to your {company} account</h1>"
                f"<p>Only continue if you asked {agent} to do this just now.</p>"
                f"{who}<ul>{described}</ul>"
                f"<p>If you allow, your browser goes back to "
                f"<strong>{html.escape(public.redirect_host)}</strong>.</p>"
                f'<form method="post" action="{self.config.authorization_endpoint}" '
                f'data-request-id="{request_id}">'
                f'<input type="hidden" name="request_id" value="{request_id}">'
                f'<input type="hidden" name="csrf" '
                f'value="{_bound(browser, f"consent:{request_id}")}">'
                '<button name="decision" value="allow">Allow</button>'
                '<button name="decision" value="deny">Deny</button></form>',
                cookie=f"{CONSENT_COOKIE}={browser}; Path=/; Secure; HttpOnly; SameSite=Strict",
            )
        # The heading names the agent and says it wants to connect, never "Sign in with",
        # and the page says to go on only if the person just asked it to (§10.8; guides,
        # consent pages): anyone can start a sign-in and send someone else the link.
        return self._page(
            200,
            f"<h1>{agent} wants to connect to your {company} account</h1>"
            f"<p>Only continue if you asked {agent} to do this just now.</p>"
            f"<p><strong>{agent}</strong> ({agent_domain}) asks to:</p><ul>{described}</ul>"
            f'<form method="post" action="{self.config.authorization_endpoint}" '
            f'data-request-id="{request_id}">'
            f'<input type="hidden" name="request_id" value="{request_id}">'
            f'<input type="hidden" name="csrf" value="{_bound(browser, f"consent:{request_id}")}">'
            '<button name="decision" value="allow">Allow</button>'
            '<button name="decision" value="deny">Deny</button></form>',
            cookie=f"{CONSENT_COOKIE}={browser}; Path=/; Secure; HttpOnly; SameSite=Strict",
        )

    async def _authorizing_client(
        self, client_id: str, *, accepted_by: str | None = None
    ) -> _Client | None:
        """Who asks at the authorization endpoint, by its `client_id`; `None` when it can't
        be verified. `accepted_by` is the operator a pushed request was accepted by (§5.3).

        A URL is a client ID metadata document: a personal agent's when it names its
        keys, and otherwise, with `public_clients`, a public client's when it says it
        authenticates with nothing. No document is both, so which class a client is of
        is its own domain's to say, and never the request's. Anything else is the
        `client_id` of a client that registered itself.
        """

        if not client_id.startswith("https://"):
            if not self.config.client_registration or not await self._public_allowed(client_id):
                return None
            return await self._registered_client(client_id)
        # The policy before anything is fetched: as a personal agent, then as a public
        # client. A `client_id` neither allows is never resolved.
        if await self._allowed(client_id, accepted_by=accepted_by):
            resolver = cast(
                ClientResolver, first_contribution(self.reactor, CLIENT_RESOLVERS, "client")
            )
            try:
                metadata, _ = await resolver.resolve(client_id)
            except (PersonalAgentProtocolError, ValueError):
                pass
            else:
                return _Client(
                    name=metadata.client_name, redirect_uris=tuple(metadata.redirect_uris)
                )
        if not self.config.public_clients or not await self._public_allowed(client_id):
            return None
        return await self._verified_public_client(client_id)

    async def consent_decision(self, request: CompanyRequest) -> ConsentDecision:
        """The decision the company's own consent form posted, once it is shown to be the user's.

        The company's web layer, which knows who is signed in, calls this on the
        form's POST and then `approve_authorization` or `deny_authorization`.
        Refused (`PermissionError`) unless the POST comes from this site
        (`Sec-Fetch-Site`, `Origin`), carries the consent cookie the request was
        bound to when its page was shown, and the form token only that cookie
        yields: another site's page cannot make the browser decide, and a form
        replayed from another browser does not match (Guides, consent pages).
        """

        refused = PermissionError("this decision did not come from the page that asked")
        if request.method.upper() != "POST" or not _from_this_site(request, self.config.base):
            raise refused
        form = dict(parse_qsl(request.body.decode()))
        request_id = form.get("request_id", "")
        browser = _cookie(request, CONSENT_COOKIE)
        pending = await self._read(AUTHORIZATION, request_id, PendingAuthorization.from_json)
        if (
            browser is None
            or pending is None
            or pending.browser_binding is None
            or not hmac.compare_digest(_digest(browser), pending.browser_binding)
            or not hmac.compare_digest(
                form.get("csrf", ""), _bound(browser, f"consent:{request_id}")
            )
            or form.get("decision") not in {"allow", "deny"}
        ):
            raise refused
        return ConsentDecision(request_id=request_id, allow=form["decision"] == "allow")

    async def authorization_request(
        self, request_id: str, *, account_id: str | None = None
    ) -> dict[str, Any]:
        """A pending Direct Sign-In request, for a consent page to show; not consumed.

        Who asks (the agent's `client_name` and its `client_id` domain), for what
        (each requested scope with its `custom_scopes` words), until when, and the
        request's `prompt`. No `state`, PKCE challenge, or redirect URI: nothing that helps
        answer it. Raises `KeyError` for an unknown, used, or expired request.

        `client_class` says who asks: a `personal_agent`, or with `public_clients` a
        `public_client` (an MCP client). `verified` is false for a public client that
        registered itself: its `client_name` is only what it said, and the page says so.
        `redirect_host` is where the person's browser goes back to, which the page shows
        prominently for a public client, with the `resource` the sign-in is for.

        The page lists every scope in `scopes`, the ones the account granted this agent
        before too, and is shown even when it granted them all (§4.2, §10.8): every User
        of an agent shares its `client_id`. With `account_id`, the person signed in on
        the page, each scope says whether that account granted it to this `client_id`
        before (`granted_before`), which the page MAY mark.
        """

        pending = await self._read(AUTHORIZATION, request_id, PendingAuthorization.from_json)
        if pending is None or self._now() >= pending.expires_at:
            raise KeyError("unknown, used, or expired sign-in request")
        before = (
            await self._granted_before(pending.client_id, account_id)
            if account_id is not None
            else None
        )
        public = pending.public
        return {
            "request_id": request_id,
            "client_class": "personal_agent" if public is None else "public_client",
            "verified": public is None or public.verified,
            "redirect_host": redirect_host(pending.redirect_uri),
            **({} if public is None else {"resource": public.resource}),
            "client_name": pending.client_name,
            "client_domain": urlsplit(pending.client_id).hostname or "",
            # What the page starts with and says before the person goes on (§10.8).
            "heading": connect_heading(pending.client_name, self.config.name),
            "caution": connect_caution(pending.client_name),
            "scopes": self._consent_scopes(pending.scopes, before),
            "prompt": pending.prompt,
            "expires_at": pending.expires_at.isoformat().replace("+00:00", "Z"),
        }

    def _consent_scopes(
        self, scopes: Sequence[str], before: frozenset[str] | None
    ) -> list[dict[str, Any]]:
        """Every scope a sign-in would grant, for its consent page (§10.8), each marked
        `granted_before` when the account's earlier grants are known."""

        return [
            {
                "scope": scope,
                "description": self.config.describe(scope),
                **({} if before is None else {"granted_before": scope in before}),
            }
            for scope in scopes
        ]

    async def _granted_before(self, client_id: str, account_id: str) -> frozenset[str]:
        """The scopes the account's live sign-ins granted this `client_id` (§10.8)."""

        agent = await self._read(
            ACCOUNT_AGENT, _composite(client_id, account_id), AccountAgent.from_json
        )
        granted: set[str] = set()
        for family_id in () if agent is None else agent.families:
            family = await self._read(ACCOUNT_FAMILY, family_id, AccountFamily.from_json)
            if family is None or family.revoked:
                continue
            for token in family.tokens:
                grant = await self._read(REFRESH_TOKEN, token, AccountGrant.from_json)
                if grant is not None and not grant.revoked and self._now() < grant.expires_at:
                    granted.update(grant.scopes)
        return frozenset(granted)

    async def approve_authorization(
        self, request_id: str, *, account_id: str, scopes: Sequence[str] | None = None
    ) -> str:
        """The user, signed in on the company's page, allowed: where their browser goes next.

        `scopes` may be fewer than requested (partial consent); omitted, all.
        """

        pending = await self._pending_authorization(request_id)
        granted = tuple(s for s in (scopes or pending.scopes) if s in pending.scopes)
        code = self._id("code")
        expires_at = self._now() + timedelta(seconds=60)
        await self.store.put(
            CODE,
            _digest(code),
            IssuedCode(
                client_id=pending.client_id,
                redirect_uri=pending.redirect_uri,
                code_challenge=pending.code_challenge,
                requested=pending.requested or pending.scopes,
                account_id=account_id,
                scopes=granted,
                expires_at=expires_at,
                dpop_jkt=pending.dpop_jkt,
                public=pending.public,
            ).to_json(),
            expires_at=expires_at,
        )
        return self._redirect_url(pending.redirect_uri, code=code, state=pending.state)

    async def deny_authorization(self, request_id: str) -> str:
        """The user refused: the agent learns only `access_denied`."""

        pending = await self._pending_authorization(request_id)
        return self._redirect_url(pending.redirect_uri, error="access_denied", state=pending.state)

    async def _pending_authorization(self, request_id: str) -> PendingAuthorization:
        """The request, taken: of two decisions on it, only the first counts."""

        taken = await self.store.take(AUTHORIZATION, request_id)
        pending = None if taken is None else PendingAuthorization.from_json(taken)
        if pending is None or self._now() >= pending.expires_at:
            raise KeyError("unknown, used, or expired sign-in request")
        return pending

    async def _code_grant(
        self, form: Mapping[str, str], client_id: str, jkt: str | None
    ) -> CompanyResponse:
        taken = await self.store.take(CODE, _digest(form.get("code", "")))
        issued = None if taken is None else IssuedCode.from_json(taken)
        if (
            issued is None
            or self._now() >= issued.expires_at
            or issued.public is not None
            or issued.client_id != client_id
            or issued.redirect_uri != form.get("redirect_uri")
        ):
            # Expired, reused, a public client's, another agent's, or for another
            # redirect (§4.2).
            raise _RefusedError(400, "invalid_grant")
        verifier = form.get("code_verifier", "")
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(
            b"="
        )
        if not hmac.compare_digest(challenge.decode(), issued.code_challenge):
            raise _RefusedError(400, "invalid_grant")
        if issued.dpop_jkt is not None and (
            jkt is None or not hmac.compare_digest(jkt, issued.dpop_jkt)
        ):
            # Pushed with a DPoP proof, the code is bound to its key (RFC 9449 §10.1).
            raise _RefusedError(400, "invalid_grant")
        return await self._sign_in(
            client_id,
            issued.account_id,
            issued.scopes,
            requested=issued.requested,
            jkt=jkt,
            resource=self._resource(form),
        )

    def _redirect_url(self, redirect_uri: str, **values: str) -> str:
        parts = urlsplit(redirect_uri)
        query = parse_qsl(parts.query, keep_blank_values=True)
        query.extend((k, v) for k, v in values.items() if v)
        query.append(("iss", self.config.base))
        return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), ""))

    def _redirect(self, redirect_uri: str, **values: str) -> CompanyResponse:
        return CompanyResponse(
            303,
            None,
            {"Location": self._redirect_url(redirect_uri, **values), "Cache-Control": "no-store"},
        )

    @staticmethod
    def _page(status: int, body: str, *, cookie: str | None = None) -> CompanyResponse:
        """A consent page: never framed, never cached (upstream guides, consent pages)."""

        headers = {
            "Content-Type": "text/html; charset=utf-8",
            "X-Frame-Options": "DENY",
            "Content-Security-Policy": "frame-ancestors 'none'; default-src 'self'",
            "Cache-Control": "no-store",
        }
        if cookie is not None:
            headers["Set-Cookie"] = cookie
        return CompanyResponse(
            status, f"<!doctype html><meta charset=utf-8><title>Connect</title>{body}", headers
        )

    # OpenAPI API (§6, Operations 4, 6) -----------------------------------------------------

    def _api(self) -> CompanyApi | None:
        return cast(CompanyApi | None, optional_contribution(self.reactor, COMPANY_APIS, "API"))

    async def _api_call(self, request: CompanyRequest, method: str, path: str) -> CompanyResponse:
        _, session = await self._caller(request)
        body = loads_strict(request.body) if request.body else None
        key = request.headers.get("idempotency-key")
        if key is None or method not in WRITE_METHODS:
            return await self._api_answer(request, method, path, session, body)
        # A write with an Idempotency-Key (guides, *Retries*): remembered for the agent, the
        # User and any account, not the Session, so a retry in a new Session matches; kept
        # `idempotency_lifetime`, a repeat answered with the original response.
        if not IDEMPOTENCY_KEY.fullmatch(key):
            raise _RefusedError(400, "invalid_request")
        record = _composite(
            session.client_id, session.pairwise_user_id, session.account_id or "", key
        )
        request_digest = _composite(
            method,
            path,
            urlsplit(request.url).query,
            json.dumps(body, sort_keys=True, separators=(",", ":")),
        )
        earlier = await self._hold_idempotency_key(record, request_digest)
        if earlier is not None:
            return earlier
        try:
            response = await self._api_answer(request, method, path, session, body)
        except BaseException:
            await self.store.delete(IDEMPOTENCY, record)
            raise
        if 200 <= response.status < 300:
            answered = IdempotencyRecord(request_digest, response.status, response.body)
            await self.store.put(
                IDEMPOTENCY,
                record,
                answered.to_json(),
                expires_at=self._now() + self.config.idempotency_lifetime,
            )
        else:
            # A refusal is not remembered: the retry, once signed in or granted, is new.
            await self.store.delete(IDEMPOTENCY, record)
        return response

    async def _hold_idempotency_key(self, record: str, digest: str) -> CompanyResponse | None:
        """Hold the key for this request: `None` when held, else the answer to a repeat.

        A repeat with another request is `409 idempotency_key_conflict`; a repeat while
        the first is under way waits (`503`, `Retry-After`).
        """

        held = IdempotencyRecord(digest)
        for _ in range(_CAS_ATTEMPTS):
            if await self.store.create(
                IDEMPOTENCY, record, held.to_json(), expires_at=self._now() + _IDEMPOTENCY_HELD
            ):
                return None
            known = await self._read(IDEMPOTENCY, record, IdempotencyRecord.from_json)
            if known is None:
                continue
            if known.digest != digest:
                raise _RefusedError(409, "idempotency_key_conflict")
            if known.status is None:
                raise _RefusedError(503, "temporarily_unavailable", headers={"Retry-After": "1"})
            return CompanyResponse(known.status, known.body)
        raise _RefusedError(503, "temporarily_unavailable")

    async def _api_answer(
        self,
        request: CompanyRequest,
        method: str,
        path: str,
        session: CallerSession,
        body: Any,
    ) -> CompanyResponse:
        negotiated = self._supports_operations(session)
        approval = (
            parse_approval_header(request.headers.get(APPROVAL_HEADER.lower()))
            if negotiated
            else None
        )
        target = await self._approval_target(session, approval)
        settled = None if target is None else self._settled(target)
        if settled is not None:
            return self._api_decision(settled)
        result: ApiResult = await cast(CompanyApi, self._api()).handle(
            ApiCall(
                method=method,
                path=path.removeprefix("/api"),
                query=dict(parse_qsl(urlsplit(request.url).query)),
                body=body,
                account_id=session.account_id,
                scopes=session.scopes,
                client_id=session.client_id,
                carries_approval=approval is not None,
            )
        )
        if result.operation is None:
            body = result.body if isinstance(result.body, dict) else {}
            if result.status == 403 and body.get("error") == "insufficient_scope":
                # In the challenge, and signed out with no error code (§7).
                raise _needs_account(session.account_id, str(body.get("scope", "")).split(" "))
            return CompanyResponse(result.status, result.body)
        if not negotiated:
            # In a JSON body at an API too: not an access token error, so never in a
            # `WWW-Authenticate` challenge (§3.3, §7).
            raise _RefusedError(403, "extension_required", extension="operations")
        # What the request means, not its bytes: the query's pairs in order, the body's JSON
        # whatever its members' order; other headers are free (Operations 6).
        query = sorted(parse_qsl(urlsplit(request.url).query, keep_blank_values=True))
        fingerprint = _fingerprint("api", method, path, query, body)
        asked = self._asked(session, result.operation, fingerprint)
        return self._api_decision(await self._decide(session, asked, approval, target))

    @staticmethod
    def _api_decision(decision: _Decision) -> CompanyResponse:
        """The API's answer: the operation, what it came to, or `503` while it is performed."""

        if decision.operation is not None:
            return _json_error(
                403, "approval_required", operation=decision.operation.model_dump(mode="json")
            )
        if decision.declined is not None:
            # Like `approval_required`: a JSON body, never a challenge (Operations 6).
            return _json_error(
                403,
                APPROVAL_DECLINED,
                **decision.declined.model_dump(mode="json", exclude_none=True),
            )
        outcome = decision.outcome
        if outcome is None:
            return _json_error(
                503, "temporarily_unavailable", {"Retry-After": _PERFORMING_RETRY_AFTER}
            )
        body: dict[str, Any] = {"summary": outcome.summary}
        if outcome.data is not None:
            body["data"] = outcome.data
        if outcome.succeeded:
            return CompanyResponse(200, body)
        # It didn't finish: an API error, saying every change that was made.
        return CompanyResponse(422, {"error": ACTION_FAILED, **body})

    # Resource requests ---------------------------------------------------------------

    async def _caller(  # noqa: C901 - the checks of §5.3 and §7, in order
        self, request: CompanyRequest, *, resource: str | None = None
    ) -> tuple[str, CallerSession]:
        """Verify the request's Session header, and its access token if any (§5.3, §7).

        `resource` is the service the request is for: `None` for the company's own
        endpoints, which take the default token, or the MCP server's `url`. Returns
        the access token's digest (or `""`) and the caller's Session. A token bound with
        DPoP needs the `DPoP` scheme and a proof by its key; an unbound one is sent as
        `Bearer` (§4.5, RFC 9449 §7.1), each after the Session header's checks.
        """

        scheme, _, token = request.headers.get("authorization", "").partition(" ")
        kind = scheme.lower()
        accepted = kind == "bearer" or (kind == "dpop" and self.config.dpop_binding != "off")
        presented = token if accepted and token else None
        if request.headers.get("authorization") and presented is None:
            raise _RefusedError(401, "invalid_token")
        header = request.headers.get(SESSION_HEADER)
        if not header:
            # A copied access token is useless without the agent's key (§5.3); and every
            # request names its Session (§5.2).
            raise SessionError("invalid_session", "No Session header", status_code=400)
        client_id = unverified_session_issuer(header)
        if not await self._allowed(client_id):
            # A refused personal agent: `invalid_session` at a resource (§4.1).
            raise SessionError("invalid_session", "Refused agent", status_code=400)
        resolver = cast(
            ClientResolver, first_contribution(self.reactor, CLIENT_RESOLVERS, "client resolver")
        )

        declared: ClientMetadata | None = None

        async def resolve(agent: str, kid: str | None) -> tuple[ClientMetadata, JsonWebKeySet]:
            nonlocal declared
            declared, keys = await resolver.resolve(agent, kid=kid)
            return declared, keys

        verified = await verify_session_jwt(
            header,
            issuer=self.config.identifier,
            method=request.method,
            url=request.url,
            resolve=resolve,
            replay_cache=self._replay(),
            now=self._now(),
            access_token=presented,
            delegations=self.delegations,
            window=self.config.session_jwt_window,
        )
        await self._one_user_per_key(verified)
        exchange = _EXCHANGE.get()
        if exchange is not None:
            exchange.client_id = verified.client_id
        # A request can be the agent's first: a Session needs no OAuth endpoint (§4). Only now
        # is its identity verified, so a forged JWT is never reported as a check, or remembered.
        if declared is not None:
            await self._remember_client(verified.client_id, declared)
        # With the Session header, the version the request is in (§3.4): missing, or none
        # the company serves, is `version_unsupported`; never handled under another version.
        version = request.headers.get(VERSION_HEADER)
        if not self.config.serves_version(version):
            raise _RefusedError(400, "version_unsupported")
        if exchange is not None:
            exchange.protocol_version = version
        await self._operator_signature(request)
        issued: IssuedAccessToken | None = None
        if presented is not None:
            issued = await self._access_token(presented)
            if issued is not None and issued.public:
                # A public client's token is for its one service, used without a Session:
                # the protocol's endpoints take it from no one, whatever header comes with it.
                raise _RefusedError(401, "invalid_token")
            if issued is not None and issued.client_id != verified.client_id:
                # Issued to another agent than the Session JWT's (§5.3).
                raise SessionError("invalid_session", "Token of another agent", status_code=400)
            if issued is None or not self._offers(issued.scopes):
                raise _RefusedError(401, "invalid_token")
            if issued.resource != resource:
                # Not issued for this service: where to read which one it is (§4.5, §7).
                raise _RefusedError(
                    401, "invalid_token", resource_metadata=self._resource_metadata_url(resource)
                )
            if (issued.dpop_jkt is not None) != (kind == "dpop"):
                raise _RefusedError(401, "invalid_token")
            if issued.dpop_jkt is not None:
                await self._dpop_proof(
                    request, status=401, access_token=presented, bound_to=issued.dpop_jkt
                )
        session_key = await self._session(verified)
        session = CallerSession(
            session_key=session_key,
            client_id=verified.client_id,
            sid=verified.sid,
            pairwise_user_id=verified.sub,
            agent_id=verified.agent_id,
            account_id=None if issued is None else issued.account_id,
            scopes=() if issued is None else issued.scopes,
            family=None if issued is None else issued.family,
            resource=resource,
            protocol_version=cast(str, version),
            # What the request declares (§3.4); a header that fails to parse declares none.
            extensions=parse_extensions_header(request.headers.get(EXTENSIONS_HEADER)),
        )
        wait = await self._admitted(session)
        if wait is not None:
            raise _RateLimitedError(wait)
        return ("" if presented is None else _digest(presented)), session

    async def _operator_signature(self, request: CompanyRequest) -> None:
        """Check the request's operator signature, after its Session JWT (§5.3).

        The Session JWT is verified first, whatever a signature says, and so only a
        verified client makes the company read a directory. A refusal is the Company's
        decision, 403 with `Accept-Signature` (Web Bot Auth §5.3), and never
        `invalid_session`: without a good signature the Session JWT is as valid as it was.
        """

        if self.config.operator_signatures == "off":
            return
        directory = cast(
            OperatorDirectory,
            first_contribution(self.reactor, OPERATOR_DIRECTORIES, "operator directory"),
        )
        verdict = await verify_operator_signature(
            method=request.method,
            url=request.url,
            headers=request.headers,
            keys=directory.keys,
            now=self._now(),
            window=self.config.operator_signature_window,
        )
        if verdict.outcome == "invalid" or (
            verdict.outcome != "verified" and self.config.operator_signatures == "required"
        ):
            raise _RefusedError(
                403,
                OPERATOR_SIGNATURE_REFUSED,
                headers={"Accept-Signature": accept_signature(request.headers)},
            )

    def _conversation_resource(self) -> str | None:
        """The `resource` conversation requests need a token for: the endpoint itself when it
        is a service of its own (`conversation_resource`, §4.5), else the default token's."""

        return self.config.conversations_endpoint if self.config.conversation_resource else None

    def _resource_metadata_url(self, resource: str | None) -> str:
        """The protected resource metadata URL of the service a request was for (RFC 9728)."""

        if resource == self.config.mcp_url:
            return self.config.mcp_resource_metadata
        if resource == self.config.conversations_endpoint:
            return self.config.conversation_resource_metadata
        if resource in self.config.resource_servers:
            return resource_metadata_url(resource)
        return f"{self.config.base}/.well-known/oauth-protected-resource"

    async def _session(self, verified: Any) -> str:
        """The Session by `client_id`, `sid` and User ID: started when the combination is
        unknown, continued when known (§5.3).

        A known `sid` with another User ID is another Session, started signed out; the
        Agent ID is the one the Session started with and is not checked again. One that
        has ended, and is still remembered, is `session_ended` (§5.5), so the agent starts
        a new Session and sends the request again.
        """

        key = _session_key(verified.client_id, verified.sid, verified.sub)
        now = self._now()
        for _ in range(_CAS_ATTEMPTS):
            known = await self._read(SESSION, key, StoredSession.from_json)
            if known is None:
                await self._new_user_id_admitted(verified.client_id, verified.sub)
                started = StoredSession(
                    client_id=verified.client_id,
                    sid=verified.sid,
                    pairwise_user_id=verified.sub,
                    agent_id=verified.agent_id,
                    ends_at=now + self.config.session_lifetime,
                )
                if await self.store.create(
                    SESSION,
                    key,
                    started.to_json(),
                    expires_at=started.ends_at + self.config.ended_session_memory,
                ):
                    self._report_session(signed_in=False)
                    return key
                continue
            if known.ended or now >= known.ends_at:
                raise SessionError("session_ended", "The Session has ended", status_code=400)
            return key
        raise _RefusedError(503, "temporarily_unavailable")

    async def _new_user_id_admitted(self, client_id: str, pairwise_user_id: str) -> None:
        """Count a User ID this `client_id` hasn't sent before against
        `new_user_ids_per_client`, or HTTP 429 once the window's count is reached (§5.1,
        §5.6; guides, *Rate limits*).

        Called when a Session starts, after its Session JWT verified, so no one can use
        up another agent's count by naming it. A replaced User ID can't be told from a
        new User, and nothing here links a User ID to an account or to another one.
        """

        limit = self.config.new_user_ids_per_client
        if limit is None:
            return
        now = self._now()
        known = _composite(client_id, pairwise_user_id)
        if await self.store.get(USER_ID, known) is not None:
            return
        window = self.config.new_user_id_window
        for _ in range(_CAS_ATTEMPTS):
            entry = await self.store.get(NEW_USER_ID_COUNT, client_id)
            if entry is None:
                counted = await self.store.create(
                    NEW_USER_ID_COUNT,
                    client_id,
                    NewUserIdCount(count=1).to_json(),
                    expires_at=now + window,
                )
            else:
                count = NewUserIdCount.from_json(entry.value).count
                if count >= limit:
                    until = entry.expires_at or now + window
                    raise _RateLimitedError(max(1, math.ceil((until - now).total_seconds())))
                counted = await self.store.replace(
                    NEW_USER_ID_COUNT,
                    client_id,
                    entry.version,
                    NewUserIdCount(count=count + 1).to_json(),
                    expires_at=entry.expires_at,
                )
            if counted:
                await self.store.put(
                    USER_ID,
                    known,
                    KnownUserId().to_json(),
                    expires_at=now + self.config.user_id_memory,
                )
                return
        raise _RefusedError(503, "temporarily_unavailable")

    async def end_session(self, client_id: str, sid: str, pairwise_user_id: str) -> bool:
        """The company ends a Session, found by `client_id`, `sid` and User ID as §5.3 finds
        it: requests naming it get `session_ended` (§5.5).

        Remembered for `ended_session_memory`. Returns whether a Session was ended.
        """

        key = _session_key(client_id, sid, pairwise_user_id)
        changed = await self._change(
            SESSION,
            key,
            StoredSession.from_json,
            lambda stored: stored if stored.ended else replace(stored, ended=True),
        )
        return changed is not None and not changed[0].ended

    async def _admitted(self, session: CallerSession) -> int | None:
        """The host's rate limit on this agent and its signed-in account: seconds to wait, or
        None."""

        limit = optional_contribution(self.reactor, COMPANY_RATE_LIMITS, "rate limit")
        if limit is None:
            return None
        wait = await cast(RateLimit, limit).admit(session.client_id, session.account_id)
        return None if wait is None else max(1, int(wait))

    # Mediated Sign-In attempt limits (§4.7: a company MUST rate-limit attempts) ---------

    def _attempt_keys(self, client_id: str, credentials: Mapping[str, object]) -> tuple[str, ...]:
        """What a credential attempt counts against: the account, and the `client_id`.

        The account is named by the declared fields that are not secret (an
        email, a username), normalized; its password is never part of a key.
        """

        keys = [f"{_CLIENT_ATTEMPTS}{_composite(client_id)}"]
        named = [
            str(credentials.get(name, "")).strip().casefold()
            for name, _, secret in self.config.mediated_fields
            if not secret
        ]
        if any(named):
            keys.insert(0, _composite("account", *named))
        return tuple(keys)

    @staticmethod
    def _code_key(account_id: str) -> str:
        return _composite("code", account_id)

    async def _locked_for(self, keys: Sequence[str]) -> int | None:
        """Seconds until every key may try again, or `None` when none is locked out."""

        now = self._now()
        waits = []
        for key in keys:
            attempts = await self._read(SIGN_IN_ATTEMPTS, key, SignInAttempts.from_json)
            if attempts is not None and attempts.locked_until is not None:
                if now < attempts.locked_until:
                    waits.append((attempts.locked_until - now).total_seconds())
        return max(1, math.ceil(max(waits))) if waits else None

    async def _attempt_failed(self, keys: Sequence[str]) -> None:
        """Count one failure against each key; at the limit, lock it out, doubling each time."""

        config = self.config
        for key in keys:
            for _ in range(_CAS_ATTEMPTS):
                now = self._now()
                entry = await self.store.get(SIGN_IN_ATTEMPTS, key)
                before = (
                    SignInAttempts() if entry is None else SignInAttempts.from_json(entry.value)
                )
                failures = before.failures + 1
                locked_until = before.locked_until
                limit = (
                    config.max_client_sign_in_failures
                    if key.startswith(_CLIENT_ATTEMPTS)
                    else config.max_sign_in_failures
                )
                if failures >= limit:
                    over = min(failures - limit, 7)
                    locked_until = now + min(config.sign_in_lockout * 2**over, timedelta(days=1))
                after = SignInAttempts(failures=failures, locked_until=locked_until)
                # Forgotten once the key has failed nothing for a lockout's length.
                expires_at = max(now, locked_until or now) + config.sign_in_lockout
                if entry is None:
                    written = await self.store.create(
                        SIGN_IN_ATTEMPTS, key, after.to_json(), expires_at=expires_at
                    )
                else:
                    written = await self.store.replace(
                        SIGN_IN_ATTEMPTS, key, entry.version, after.to_json(), expires_at=expires_at
                    )
                if written:
                    break
            else:
                raise _RefusedError(503, "temporarily_unavailable")

    async def _attempts_cleared(self, keys: Sequence[str]) -> None:
        for key in keys:
            await self.store.delete(SIGN_IN_ATTEMPTS, key)

    @staticmethod
    def _rate_limited(retry_after: int) -> CompanyResponse:
        """HTTP 429 and `Retry-After`, and no body (§5.6)."""

        return CompanyResponse(
            429, None, {"Retry-After": str(retry_after), "Cache-Control": "no-store"}
        )

    async def _mediated_grant(
        self, form: Mapping[str, str], client_id: str, jkt: str | None
    ) -> CompanyResponse:
        """The grant's first request: credentials and `scope` (Mediated Sign-In 3)."""

        if "sign_in_id" in form or "one_time_code" in form:
            return await self._mediated_code(form, client_id, jkt)
        config = self.config
        if not await self._sign_in_allowed(client_id, MEDIATED_GRANT):
            raise _RefusedError(400, "unauthorized_client")
        asked = tuple(s for s in form.get("scope", "").split(" ") if s)
        account = self._account_scopes_asked(asked)
        if not account or any(s not in config.mediated_grant_scopes for s in account):
            # Missing or unknown scopes are refused (§4.7).
            raise _RefusedError(400, "invalid_scope")
        granted = self._granted_to_agents(account)
        credentials = {name: form.get(name) for name, _, _ in config.mediated_fields}
        if any(value is None for value in credentials.values()):
            raise _RefusedError(400, "invalid_request")
        keys = self._attempt_keys(client_id, credentials)
        locked = await self._locked_for(keys)
        if locked is not None:
            # Locked out: the credentials are not even checked.
            credentials.clear()
            raise _RateLimitedError(locked)
        accounts = cast(
            AccountDirectory, first_contribution(self.reactor, COMPANY_ACCOUNTS, "accounts")
        )
        secrets = {name: SecretStr(str(value)) for name, value in credentials.items()}
        credentials.clear()
        try:
            authenticated = await accounts.authenticate(secrets, SignInContext(client_id=client_id))
        except SignInRefused as refused:
            raise _RefusedError(400, "access_denied") from refused
        finally:
            secrets.clear()
        if authenticated is None:
            await self._attempt_failed(keys)
            # The same answer for an unknown account and a wrong password.
            raise _RefusedError(400, "invalid_grant")
        code_key = self._code_key(authenticated.account_id)
        if authenticated.code_reference is None:
            await self._attempts_cleared(keys)
            return await self._sign_in(
                client_id,
                authenticated.account_id,
                granted,
                requested=asked,
                jkt=jkt,
                resource=self._resource(form),
            )
        locked = await self._locked_for((code_key,))
        if locked is not None:
            # Too many wrong codes for this account: no new code until the lockout ends.
            raise _RateLimitedError(locked)
        sign_in_id = self._id("sgn")
        expires_at = self._now() + _MEDIATED_CODE_LIFETIME
        pending = PendingMediated(
            client_id=client_id,
            account_id=authenticated.account_id,
            scopes=granted,
            requested=asked,
            code_reference=authenticated.code_reference,
            sent_to=authenticated.sent_to or "your device",
            expires_at=expires_at,
            attempt_keys=keys,
        )
        await self.store.put(
            MEDIATED, sign_in_id, pending.to_json(), expires_at=expires_at + _KEPT_EXPIRED
        )
        return self._code_required(sign_in_id, pending)

    def _code_required(self, sign_in_id: str, pending: PendingMediated) -> CompanyResponse:
        """A code is on its way: send it with `sign_in_id` (Mediated Sign-In 4)."""

        left = math.ceil((pending.expires_at - self._now()).total_seconds())
        return _json_error(
            400,
            "code_required",
            sign_in_id=sign_in_id,
            sent_to=pending.sent_to,
            expires_in=max(1, left),
        )

    async def _mediated_code(
        self, form: Mapping[str, str], client_id: str, jkt: str | None
    ) -> CompanyResponse:
        """The grant's continuation: `sign_in_id` and the code, nothing else (Mediated 4)."""

        sign_in_id, code = form.get("sign_in_id"), form.get("one_time_code")
        if (
            sign_in_id is None
            or code is None
            or "scope" in form
            or any(name in form for name, _, _ in self.config.mediated_fields)
        ):
            raise _RefusedError(400, "invalid_request")
        pending = await self._read(MEDIATED, sign_in_id, PendingMediated.from_json)
        if pending is None or pending.client_id != client_id:
            # Unknown, or another client's: the same error for both.
            raise _RefusedError(400, "invalid_grant")
        if pending.status != "code_required":
            # Once failed or expired, it stays so: the same error again.
            raise _RefusedError(400, _MEDIATED_ENDED[pending.status])
        if self._now() >= pending.expires_at:
            await self._mediated_ended(sign_in_id, "expired")
        code_key = self._code_key(pending.account_id)
        if await self._locked_for((code_key,)) is not None:
            # The account's code budget is spent, whichever sign-in spent it.
            await self._mediated_ended(sign_in_id, "failed")
        accounts = cast(
            AccountDirectory, first_contribution(self.reactor, COMPANY_ACCOUNTS, "accounts")
        )
        if not await accounts.check_code(pending.code_reference, SecretStr(code)):
            # Every wrong code counts, however many replicas check them at once: against
            # this sign-in, and against the account across every sign-in started for it.
            await self._attempt_failed((code_key,))
            counted = await self._change(
                MEDIATED,
                sign_in_id,
                PendingMediated.from_json,
                lambda current: replace(current, attempts=current.attempts + 1),
            )
            if (
                counted is None
                or counted[1].attempts >= self.config.max_code_attempts
                or await self._locked_for((code_key,)) is not None
            ):
                await self._mediated_ended(sign_in_id, "failed")
            return self._code_required(sign_in_id, pending)
        # One use: of two right codes sent at once, only the one that takes it signs in.
        taken = await self.store.take(MEDIATED, sign_in_id)
        completed = None if taken is None else PendingMediated.from_json(taken)
        if completed is None or completed.status != "code_required":
            raise _RefusedError(400, "invalid_grant")
        await self._attempts_cleared((*completed.attempt_keys, code_key))
        return await self._sign_in(
            client_id,
            completed.account_id,
            completed.scopes,
            requested=completed.requested or completed.scopes,
            jkt=jkt,
            resource=self._resource(form),
        )

    async def _mediated_ended(
        self, sign_in_id: str, status: Literal["failed", "expired"]
    ) -> NoReturn:
        """The sign-in ends as `status`, kept so a later code gets the same error."""

        def end(current: PendingMediated) -> PendingMediated:
            return current if current.status != "code_required" else replace(current, status=status)

        changed = await self._change(MEDIATED, sign_in_id, PendingMediated.from_json, end)
        ended = status if changed is None else changed[1].status
        raise _RefusedError(400, _MEDIATED_ENDED[ended])

    # Conversations -------------------------------------------------------------------

    async def _conversation(self, conversation_id: str) -> StoredConversation:
        conversation = await self._read(CONVERSATION, conversation_id, StoredConversation.from_json)
        if conversation is None:
            raise _RefusedError(404, "conversation_not_found")
        return conversation

    async def _owned(self, conversation_id: str, session: CallerSession) -> StoredConversation:
        """The conversation, when `session` may continue it (§8.2): the same `client_id`
        and User ID, and the same account once it uses one; else `conversation_not_found`
        (signed out where an account is needed: a challenge). Agent IDs play no part.
        An open Direct Conversation left alone for `direct_conversation_inactivity` is
        closed first (§8.10)."""

        conversation = await self._read(CONVERSATION, conversation_id, StoredConversation.from_json)
        if conversation is None or conversation.owner != (
            session.client_id,
            session.pairwise_user_id,
        ):
            raise _RefusedError(404, "conversation_not_found")
        if conversation.account_id is not None and session.account_id != conversation.account_id:
            # Once it used the account, it belongs to that account (§8.2, §8.11).
            if session.account_id is None:
                raise _needs_account(None, self._account_scopes())
            raise _RefusedError(404, "conversation_not_found")
        if await self._inactive_direct(conversation):
            await self._close(conversation_id)
            return await self._conversation(conversation_id)
        return conversation

    async def _inactive_direct(self, conversation: StoredConversation) -> bool:
        """Whether this open Direct Conversation has had no event for longer than the
        company allows (`direct_conversation_inactivity`, §8.10)."""

        limit = self.config.direct_conversation_inactivity
        if limit is None or conversation.parent_id is None or conversation.closed:
            return False
        if not conversation.events:
            return False
        last = conversation.events[-1].payload.get("created_at")
        if not isinstance(last, str):
            return False
        try:
            at = datetime.fromisoformat(last.replace("Z", "+00:00"))
        except ValueError:
            return False
        return self._now() >= at + limit

    def _event(self, **payload: object) -> StoredEvent:
        event_id = self._id("evt")
        created = self._now().isoformat().replace("+00:00", "Z")
        return StoredEvent(event_id, {"id": event_id, "created_at": created, **payload})

    def _state(self, conversation: StoredConversation) -> StoredEvent:
        """A `state` event (§8.7): `handoff`, `responder` and `closed` as they now are, after
        any of them changed. `working` is never an event."""

        return self._event(
            type="state",
            handoff=conversation.handoff,
            responder=conversation.responder,
            closed=conversation.closed,
        )

    def _changed(self, current: StoredConversation, **fields: Any) -> StoredConversation:
        """`current` with `fields` changed and, when `handoff`, `responder` or `closed`
        changed, the `state` event that says so (§8.7)."""

        changed = replace(current, **fields)
        if (changed.handoff, changed.responder, changed.closed) == (
            current.handoff,
            current.responder,
            current.closed,
        ):
            return changed
        return replace(changed, events=(*changed.events, self._state(changed)))

    @staticmethod
    def _open(conversation: StoredConversation) -> None:
        """A message or handoff goes only to an open conversation with no Direct one open."""

        if conversation.closed:
            raise _RefusedError(409, "conversation_closed")
        if conversation.direct_child is not None:
            raise _RefusedError(
                409, "direct_conversation_open", conversation_id=conversation.direct_child
            )

    async def _start_conversation(self, request: CompanyRequest) -> CompanyResponse:
        _, session = await self._caller(request, resource=self._conversation_resource())
        _wait(request)
        body = _json_object(request.body)
        # Every POST has a request `id` (§8.3): a retry with the same ID, path and body
        # gets the original answer; a reuse with another is `request_id_conflict`.
        request_id = _request_id(body)
        digest = _request_digest(urlsplit(request.url).path, body)
        owner = (session.client_id, session.pairwise_user_id)
        replay = await self._replayed(owner, request_id, digest)
        if replay is not None:
            # A retried start answers only a caller that may read the conversation now.
            return self._answer(request, await self._owned(replay, session), 201)
        parent_id = body.get("parent_conversation_id")
        event_id = body.get("user_requested_event_id")
        if event_id is not None:
            # Accepting the company's invitation (§8.10): the parent and the event it names,
            # with or without a first message of the agent's; the company speaks first.
            if parent_id is None or not isinstance(event_id, str):
                raise _RefusedError(400, "invalid_request")
            first = (
                None if body.get("message") is None else _incoming(body.get("message"), request_id)
            )
            return await self._accept_user_request(
                request, session, str(parent_id), event_id, first, request_id, digest
            )
        if body.get("message") is None:
            # A request without `message` is valid only when accepting an invitation.
            raise _RefusedError(400, "invalid_request")
        message = _incoming(body.get("message"), request_id)
        parent = None if parent_id is None else await self._direct_parent(str(parent_id), session)
        conversation = StoredConversation(
            conversation_id=self._id("cnv"),
            owner=owner,
            protocol_version=session.protocol_version,
            extensions=dict(session.extensions),
            parent_id=parent.conversation_id if parent else None,
        )
        conversation_id = conversation.conversation_id
        replay = await self._claim(owner, request_id, digest, conversation_id)
        if replay is not None:
            return self._answer(request, await self._owned(replay, session), 201)
        await self.store.put(CONVERSATION, conversation_id, conversation.to_json())
        if parent is not None:
            await self._open_direct(parent.conversation_id, conversation_id, owner, request_id)
        conversation = await self._receive(conversation_id, session, message)
        return self._answer(request, conversation, 201)

    async def _direct_parent(self, parent_id: str, session: CallerSession) -> StoredConversation:
        """The conversation a Direct Conversation opens under, if it can (§8.10).

        Each parent problem has its own error: `conversation_not_found` for an unknown
        parent or one with another owner, `conversation_closed` for a closed one,
        `invalid_request` for one that is a Direct Conversation itself, and
        `direct_conversation_open` for one that already has an open Direct Conversation.
        """

        parent = await self._owned(parent_id, session)
        if parent.closed:
            raise _RefusedError(409, "conversation_closed")
        if parent.parent_id is not None:
            raise _RefusedError(400, "invalid_request")
        self._open(parent)
        return parent

    async def _accept_user_request(
        self,
        request: CompanyRequest,
        session: CallerSession,
        parent_id: str,
        event_id: str,
        first: Message | None,
        request_id: str,
        digest: str,
    ) -> CompanyResponse:
        """The agent accepts a `user_requested` event: a Direct Conversation the company
        speaks first in (§8.10).

        The parent's ownership is checked first, then the acceptance already made for
        this parent and event, whose Direct Conversation is returned again, after its own
        ownership check, even once it closed, with no message added. A new acceptance
        needs the event to be a `user_requested` event of the parent (`invalid_request`),
        and follows the parent rules; the company then records its first message, and
        `first`, when the agent sent one, after it.
        """

        owner = (session.client_id, session.pairwise_user_id)
        parent = await self._owned(parent_id, session)
        key = _composite(parent_id, event_id)
        accepted = await self._read(ACCEPTANCE, key, Acceptance.from_json)
        if accepted is not None:
            return self._answer(request, await self._owned(accepted.conversation_id, session), 201)
        if not any(
            event.id == event_id and event.payload.get("type") == "user_requested"
            for event in parent.events
        ):
            raise _RefusedError(400, "invalid_request")
        parent = await self._direct_parent(parent_id, session)
        conversation_id = self._id("cnv")
        conversation = StoredConversation(
            conversation_id=conversation_id,
            owner=owner,
            protocol_version=session.protocol_version,
            extensions=dict(session.extensions),
            parent_id=parent.conversation_id,
        )
        if not await self.store.create(ACCEPTANCE, key, Acceptance(conversation_id).to_json()):
            accepted = await self._read(ACCEPTANCE, key, Acceptance.from_json)
            if accepted is None:
                raise _RefusedError(503, "temporarily_unavailable")
            return self._answer(request, await self._owned(accepted.conversation_id, session), 201)
        await self.store.put(CONVERSATION, conversation_id, conversation.to_json())
        try:
            await self._open_direct(parent.conversation_id, conversation_id, owner, None)
        except _RefusedError:
            await self.store.delete(ACCEPTANCE, key)
            raise
        await self._claim(owner, request_id, digest, conversation_id)
        conversation = await self._company_first(conversation_id, session)
        if first is not None:
            conversation = await self._receive(conversation_id, session, first)
        return self._answer(request, conversation, 201)

    async def _company_first(
        self, conversation_id: str, session: CallerSession
    ) -> StoredConversation:
        """The company's first message in a Direct Conversation it was invited to (§8.10):
        the company agent's reply to an opening turn, with no message from the agent."""

        negotiated = self._supports_operations(session)
        agent = cast(
            CompanyAgent, first_contribution(self.reactor, COMPANY_AGENTS, "company agent")
        )
        replies = await agent.respond(
            Turn(
                conversation_id=conversation_id,
                text=None,
                data=None,
                author="agent",
                account_id=session.account_id,
                scopes=session.scopes,
                client_id=session.client_id,
                is_direct=True,
                supports_operations=negotiated,
                opening=True,
            )
        )
        events: list[StoredEvent] = []
        for reply in replies:
            event = await self._reply(conversation_id, session, reply)
            if event is not None:
                events.append(event)
        changed = await self._change(
            CONVERSATION,
            conversation_id,
            StoredConversation.from_json,
            lambda current: replace(current, events=(*current.events, *events)),
        )
        if changed is None:
            raise _RefusedError(404, "conversation_not_found")
        return changed[1]

    async def _open_direct(
        self,
        parent_id: str,
        conversation_id: str,
        owner: tuple[str, str],
        request_id: str | None,
    ) -> None:
        """One write marks the parent's Direct Conversation; if it cannot, none was started."""

        opened = self._event(type="direct_opened", conversation_id=conversation_id)

        def open_direct(current: StoredConversation) -> StoredConversation:
            self._open(current)
            return replace(current, direct_child=conversation_id, events=(*current.events, opened))

        try:
            changed = await self._change(
                CONVERSATION, parent_id, StoredConversation.from_json, open_direct
            )
            if changed is None:
                raise _RefusedError(404, "conversation_not_found")
        except _RefusedError:
            await self.store.delete(CONVERSATION, conversation_id)
            if request_id is not None:
                await self.store.delete(REQUEST_ID, _composite(*owner, request_id))
            raise

    async def _conversation_route(  # noqa: C901 - the conversation's actions
        self, request: CompanyRequest, method: str, path: str
    ) -> CompanyResponse:
        parts = path.split("/")
        conversation_id = parts[3]
        action = "/".join(parts[4:])
        _, session = await self._caller(request, resource=self._conversation_resource())
        if not _IDENTIFIER.fullmatch(conversation_id):
            # An ID with characters not allowed is malformed, not unknown (§7.2, §7.13).
            raise _RefusedError(400, "invalid_request")
        _wait(request)
        conversation = await self._owned(conversation_id, session)
        if method == "GET" and action == "events":
            if "text/event-stream" in request.headers.get("accept", ""):
                # Last-Event-ID wins over `cursor`: an SSE client adds it to the URL the
                # stream was first opened with (§7.6).
                cursor = request.headers.get("last-event-id") or _query(request).get("cursor")
                return self._stream(conversation, cursor)
            return self._page_response(request, conversation, 200)
        if method != "POST":
            raise _RefusedError(405, "method_not_allowed")
        if action not in {"messages", "handoff", "handoff/cancel", "close"}:
            raise _RefusedError(404, "not_found")
        if not self.config.conversation_carry_over and (
            conversation.protocol_version != session.protocol_version
            or dict(conversation.extensions) != dict(session.extensions)
        ):
            # Not carried over to other versions: the version it started in says where to
            # finish it; reads stay allowed (§8.2).
            raise _RefusedError(
                409, "version_mismatch", protocol_version=conversation.protocol_version
            )
        # Every POST has a request `id` (§8.3): a retry gets the original answer and is not
        # acted on again; a reuse with another path or body is `request_id_conflict`.
        body = _json_object(request.body)
        request_id = _request_id(body)
        digest = _request_digest(urlsplit(request.url).path, body)
        owner = (session.client_id, session.pairwise_user_id)
        replayed = await self._replayed(owner, request_id, digest)
        if replayed is None:
            replayed = await self._claim(owner, request_id, digest, conversation_id)
        if replayed is not None:
            return self._answer(request, await self._conversation(conversation_id), 202)
        if action == "close":
            # Accepted (202) and acted on at once: closed, with its state event (§8.12); a
            # close of a closed conversation changes nothing.
            await self._close(conversation_id)
            return self._answer(request, await self._conversation(conversation_id), 202)
        self._open(conversation)
        if action == "handoff/cancel":

            def cancel(current: StoredConversation) -> StoredConversation:
                self._open(current)
                # The company stops looking when it still is; a cancel when `handoff`
                # isn't pending changes nothing (§8.9).
                if current.handoff != "pending":
                    return current
                return self._changed(current, handoff="none")

            changed = await self._change(
                CONVERSATION, conversation_id, StoredConversation.from_json, cancel
            )
            if changed is None:
                raise _RefusedError(404, "conversation_not_found")
            return self._answer(request, changed[1], 202)
        if action == "handoff":

            def handoff(current: StoredConversation) -> StoredConversation:
                self._open(current)
                if current.handoff == "pending" or current.responder == "human":
                    # Already asked for, or with a person: 202, nothing changes (§8.9).
                    return current
                # Looking for a person: `handoff` pending; one of the company's people
                # joins at once when there are any, else none is available and the
                # company agent says why in a message (§8.9).
                pending = self._changed(current, handoff="pending")
                if self.config.humans_available:
                    return self._changed(pending, handoff="none", responder="human")
                sorry = self._event(
                    type="message",
                    message={
                        "id": self._id("msg"),
                        "author": {"type": "agent"},
                        "role": "company",
                        "as_of_request": request_id,
                        "text": "No one is available right now; I'll keep helping here.",
                    },
                )
                return self._changed(
                    replace(pending, events=(*pending.events, sorry)), handoff="none"
                )

            changed = await self._change(
                CONVERSATION, conversation_id, StoredConversation.from_json, handoff
            )
            if changed is None:
                raise _RefusedError(404, "conversation_not_found")
            return self._answer(request, changed[1], 202)
        # Received, or not: `_receive` releases the request ID when it refuses the message.
        await self._receive(conversation_id, session, _incoming(body.get("message"), request_id))
        return self._answer(request, await self._conversation(conversation_id), 202)

    async def _replayed(self, owner: tuple[str, str], request_id: str, digest: str) -> str | None:
        """A retried request returns its conversation; a reused ID with another path or body
        is `request_id_conflict` (§8.3)."""

        known = await self._read(
            REQUEST_ID, _composite(*owner, request_id), RequestReceipt.from_json
        )
        if known is None:
            return None
        if known.digest != digest:
            raise _RefusedError(409, "request_id_conflict")
        return known.conversation_id

    async def _claim(
        self, owner: tuple[str, str], request_id: str, digest: str, conversation_id: str
    ) -> str | None:
        """Record the request ID, once: `None` when this call did, else the earlier conversation."""

        receipt = RequestReceipt(conversation_id, digest)
        for _ in range(_CAS_ATTEMPTS):
            if await self.store.create(
                REQUEST_ID, _composite(*owner, request_id), receipt.to_json()
            ):
                return None
            replay = await self._replayed(owner, request_id, digest)
            if replay is not None:
                return replay
        raise _RefusedError(503, "temporarily_unavailable")

    async def _receive(  # noqa: C901 - a message, its approval, and the agent's turn
        self, conversation_id: str, session: CallerSession, message: Message
    ) -> StoredConversation:
        # A one-time code in the approval's `satisfies` is never recorded (Operations 8.3).
        incoming = without_satisfies(message.model_dump(mode="json", exclude_none=True))
        received = self._event(type="message", message={**incoming, "role": "user"})

        def accept(current: StoredConversation) -> StoredConversation:
            self._open(current)
            if current.responder == "human":
                return replace(
                    current,
                    account_id=session.account_id or current.account_id,
                    events=(*current.events, received),
                )
            # Accepted, not yet acted on: `working` is true from this moment, and is no
            # event (§8.3, §8.7).
            return replace(
                current,
                working=True,
                account_id=session.account_id or current.account_id,
                events=(*current.events, received),
            )

        negotiated = self._supports_operations(session)
        try:
            target = await self._approval_target(session, message.approval) if negotiated else None
            changed = await self._change(
                CONVERSATION, conversation_id, StoredConversation.from_json, accept
            )
            if changed is None:
                raise _RefusedError(404, "conversation_not_found")
        except _RefusedError:
            # Not received: the same request may be sent again.
            owner = (session.client_id, session.pairwise_user_id)
            if message.id is not None:
                await self.store.delete(REQUEST_ID, _composite(*owner, message.id))
            raise
        conversation = changed[1]
        events: list[StoredEvent] = []
        if target is not None:
            # Only `approval` approves: its message's text is no question for the agent.
            event = await self._conversation_approval(conversation_id, session, target, message)
            if event is not None:
                events.append(event)
        elif conversation.responder == "human":
            return conversation
        elif message.text is not None or message.data is not None or message.approval is None:
            agent = cast(
                CompanyAgent, first_contribution(self.reactor, COMPANY_AGENTS, "company agent")
            )
            replies = await agent.respond(
                Turn(
                    conversation_id=conversation_id,
                    text=message.text,
                    data=message.data,
                    author=message.author.type,
                    account_id=session.account_id,
                    scopes=session.scopes,
                    client_id=session.client_id,
                    is_direct=conversation.parent_id is not None,
                    supports_operations=negotiated,
                    context=_shared_context(conversation),
                )
            )
            for reply in replies:
                event = await self._reply(conversation_id, session, reply, message.id)
                if event is not None:
                    events.append(event)

        def answered(current: StoredConversation) -> StoredConversation:
            # Acted on and replied: no work in progress (§8.7).
            return replace(current, working=False, events=(*current.events, *events))

        changed = await self._change(
            CONVERSATION, conversation_id, StoredConversation.from_json, answered
        )
        return conversation if changed is None else changed[1]

    async def _conversation_approval(
        self,
        conversation_id: str,
        session: CallerSession,
        target: StoredOperation,
        message: Message,
    ) -> StoredEvent | None:
        """A message's approval: the action performed, and how it went, in a later message.

        A new message with the approval of an operation already performed, or being
        performed, adds nothing (Operations 7).
        """

        if self._settled(target) is not None:
            return None
        approval = cast(Approval, message.approval)
        latest = target.latest
        named = next(
            (item for item in target.revisions if item.revision == approval.revision), latest
        )
        asked = _Asked(
            action=target.action,
            key=target.key,
            summary=latest.summary,
            terms=latest.terms,
            scopes=target.scopes,
            request=_fingerprint("conversation", conversation_id),
            digest=named.asked,
        )
        decision = await self._decide(session, asked, approval, target)
        author: dict[str, object] = {"type": "agent"}
        reply: dict[str, object] = {"id": self._id("msg"), "author": author, "role": "company"}
        if message.id is not None:
            reply["as_of_request"] = message.id
        if decision.operation is not None:
            reply["text"] = "That approval doesn't cover these terms. Here they are to approve."
            reply["extensions"] = operations_content(operation=decision.operation)
        elif decision.declined is not None:
            # Said in a later message, the members without `error` (Operations 6).
            reply["text"] = decision.declined.reason or "I can't act on that approval."
            reply["extensions"] = operations_content(declined=decision.declined)
        elif decision.outcome is None:
            reply["text"] = "This is still being done. I'll say how it went here."
        else:
            reply["text"] = decision.outcome.summary
            if decision.outcome.data is not None:
                reply["data"] = decision.outcome.data
        return self._event(type="message", message=reply)

    async def _reply(  # noqa: C901 - each kind of content a reply carries
        self,
        conversation_id: str,
        session: CallerSession,
        reply: Reply,
        as_of_request: str | None = None,
    ) -> StoredEvent | None:
        """A company agent's reply as an event; `as_of_request` names the request it took
        into account (§8.4), none for a message sent before taking any into account."""

        if reply.authorization is not None:
            error, scope = reply.authorization
            return self._event(type="authorization", error=error, scope=scope)
        if reply.user_requested is not None:
            return self._event(type="user_requested", reason=reply.user_requested)
        author: dict[str, object] = {"type": "agent", **(reply.persona or {})}
        message: dict[str, object] = {"id": self._id("msg"), "author": author, "role": "company"}
        if as_of_request is not None:
            message["as_of_request"] = as_of_request
        if reply.text is not None:
            message["text"] = reply.text
        if reply.data is not None:
            message["data"] = reply.data
        # Extension content goes only to an agent that lists the extension, at the same
        # version (§8.4); the message says what it says in `text` and `data` without it.
        extensions: dict[str, Any] = {}
        if reply.operation is not None and self._supports_operations(session):
            fingerprint = _fingerprint("conversation", conversation_id)
            asked = self._asked(session, reply.operation, fingerprint)
            decision = await self._decide(session, asked, None, None)
            extensions.update(operations_content(operation=cast(Operation, decision.operation)))
        if (
            reply.links
            and self.config.links
            and self._supports_extension(session, LINKS_EXTENSION, LINKS_VERSION)
        ):
            content = LinksContent(items=list(reply.links))
            extensions[LINKS_EXTENSION] = content.model_dump(mode="json", exclude_none=True)
        if reply.disclosures:
            if self.config.disclosures and self._supports_extension(
                session, DISCLOSURES_EXTENSION, DISCLOSURES_VERSION
            ):
                disclosed = DisclosuresContent(
                    items=[Disclosure(text=text) for text in reply.disclosures]
                )
                extensions[DISCLOSURES_EXTENSION] = disclosed.model_dump(mode="json")
            else:
                # Without the extension, the notice is in `text` (Disclosures 2).
                notice = " ".join(reply.disclosures)
                text = message.get("text")
                message["text"] = f"{text} {notice}" if isinstance(text, str) and text else notice
        if extensions:
            message["extensions"] = extensions
        if len(message) > 3:
            return self._event(type="message", message=message)
        return None

    async def _close(self, conversation_id: str) -> None:
        conversation = await self._read(CONVERSATION, conversation_id, StoredConversation.from_json)
        if conversation is None or conversation.closed:
            return
        if conversation.direct_child is not None:
            await self._close(conversation.direct_child)

        def close(current: StoredConversation) -> StoredConversation:
            if current.closed:
                return current
            # Closed: no work in progress, no one looked for, one state event (§8.12).
            return self._changed(current, working=False, handoff="none", closed=True)

        changed = await self._change(
            CONVERSATION, conversation_id, StoredConversation.from_json, close
        )
        if changed is None or changed[0].closed:
            return
        if conversation.parent_id is not None:
            event = self._event(type="direct_closed", conversation_id=conversation_id)
            await self._change(
                CONVERSATION,
                conversation.parent_id,
                StoredConversation.from_json,
                lambda parent: replace(parent, direct_child=None, events=(*parent.events, event)),
            )

    def _receipt(self, conversation: StoredConversation, status: int) -> CompanyResponse:
        """A successful POST means accepted, not acted on: only `conversation_id` (§8.3)."""

        return CompanyResponse(status, {"conversation_id": conversation.conversation_id})

    @staticmethod
    def _state_fields(conversation: StoredConversation) -> dict[str, Any]:
        """The four state fields of a response (§8.7)."""

        return {
            "working": conversation.working,
            "handoff": conversation.handoff,
            "responder": conversation.responder,
            "closed": conversation.closed,
        }

    def _answer(
        self, request: CompanyRequest, conversation: StoredConversation, status: int
    ) -> CompanyResponse:
        query = _query(request)
        if "wait" in query or "cursor" in query:
            return self._page_response(request, conversation, status)
        return self._receipt(conversation, status)

    def _page_response(
        self, request: CompanyRequest, conversation: StoredConversation, status: int
    ) -> CompanyResponse:
        cursor = _query(request).get("cursor")
        events = self._after(conversation, cursor)
        page, more = events[:_PAGE], len(events) > _PAGE
        last = page[-1].id if page else (cursor or self._start_cursor(conversation))
        return CompanyResponse(
            status,
            {
                "conversation_id": conversation.conversation_id,
                "events": [event.payload for event in page],
                "cursor": last,
                "has_more": more,
                **self._state_fields(conversation),
            },
        )

    def _start_cursor(self, conversation: StoredConversation) -> str:
        return f"start_{conversation.conversation_id}"

    async def forget_events(self, conversation_id: str, *, keep: int = 0) -> None:
        """Retention: drop all but the last `keep` events; their cursors expire (§7.5)."""

        def forget(conversation: StoredConversation) -> StoredConversation:
            cut = max(len(conversation.events) - keep, 0)
            return replace(
                conversation,
                events=conversation.events[cut:],
                forgotten=conversation.forgotten
                | {event.id for event in conversation.events[:cut]},
            )

        if (
            await self._change(CONVERSATION, conversation_id, StoredConversation.from_json, forget)
            is None
        ):
            raise KeyError(conversation_id)

    def _after(self, conversation: StoredConversation, cursor: str | None) -> list[StoredEvent]:
        if cursor is None or cursor == self._start_cursor(conversation):
            return list(conversation.events)
        if cursor in conversation.forgotten:
            raise _RefusedError(410, "cursor_expired")
        for index, event in enumerate(conversation.events):
            if event.id == cursor:
                return list(conversation.events[index + 1 :])
        raise _RefusedError(400, "invalid_cursor")

    def _stream(
        self, conversation: StoredConversation, last_event_id: str | None
    ) -> CompanyResponse:
        events = self._after(conversation, last_event_id)

        async def frames() -> AsyncIterator[bytes]:
            yield b": poppy\n\n"
            # `working` is no event: sent as a `working` event with no `id` when the
            # stream opens (§8.6).
            working = json.dumps({"working": conversation.working})
            yield f"event: working\ndata: {working}\n\n".encode()
            for event in events:
                message = event.payload.get("message")
                if (
                    isinstance(message, dict)
                    and message.get("role") == "company"
                    and message.get("text")
                ):
                    text = str(message["text"])
                    half = text[: max(1, len(text) // 2)]
                    delta = {"message_id": message["id"], "text": half}
                    yield f"event: text-delta\ndata: {json.dumps(delta)}\n\n".encode()
                yield f"id: {event.id}\ndata: {json.dumps(event.payload)}\n\n".encode()

        return CompanyResponse(
            200,
            headers={"Content-Type": "text/event-stream", "Cache-Control": "no-store"},
            stream=frames(),
        )

    # Feedback (§8) -------------------------------------------------------------------

    async def _feedback(self, request: CompanyRequest) -> CompanyResponse:
        """Accept a report with the Session header, signed in or out, no scope needed (§9.3).

        A report in free text has `task` (at most 200 characters) and `description` (at
        most 2,000); other members are ignored. The text is kept as data for the
        operator, never acted on. From 1.1 a report may instead name listed tasks in
        `task_ids`: one or more IDs, each once. It is answered 202, the IDs the company
        lists counted and the others ignored, since the list can change during a
        Session. A report with both forms or neither, or with an empty `task_ids`, is
        `invalid_request`. A request in 1.0 is handled as 1.0 defines: `task_ids` is a
        member it ignores.
        """

        _, session = await self._caller(request)
        body = _json_object(request.body)
        task, description = body.get("task"), body.get("description")
        if self.config.defines(session.protocol_version, LISTED_TASKS_SINCE) and "task_ids" in body:
            return await self._listed_feedback(body, session)
        if (
            not isinstance(task, str)
            or not 0 < len(task) <= 200
            or not isinstance(description, str)
            or not 0 < len(description) <= 2000
        ):
            raise _RefusedError(400, "invalid_request")
        report = StoredFeedback(
            report_id=self._id("fb"),
            task=task,
            description=description,
            client_id=session.client_id,
            pairwise_user_id=session.pairwise_user_id,
            received_at=self._now(),
        )
        await self.store.put(FEEDBACK, report.report_id, report.to_json())
        answers = {key.casefold(): value for key, value in self.config.feedback_answers.items()}
        alternative = answers.get(task.casefold())
        if alternative is not None:
            # The task can be done after all: here is how (§8.3).
            return CompanyResponse(200, dict(alternative), {"Cache-Control": "no-store"})
        return CompanyResponse(202, None, {"Cache-Control": "no-store"})

    async def _listed_feedback(
        self, body: Mapping[str, Any], session: CallerSession
    ) -> CompanyResponse:
        """A report of listed tasks (§9.3): `task_ids` and nothing of the other form."""

        task_ids = body["task_ids"]
        if (
            "task" in body
            or "description" in body
            or not isinstance(task_ids, list)
            or not task_ids
            or any(
                not isinstance(task_id, str) or not LISTED_TASK_ID.fullmatch(task_id)
                for task_id in task_ids
            )
            or len(set(task_ids)) != len(task_ids)
        ):
            # Both forms, an empty list, something that is no ID, or an ID twice.
            raise _RefusedError(400, "invalid_request")
        listed = {task["id"] for task in self.config.feedback_tasks}
        known = tuple(task_id for task_id in task_ids if task_id in listed)
        if known:
            report = StoredFeedback(
                report_id=self._id("fb"),
                task=None,
                description=None,
                task_ids=known,
                client_id=session.client_id,
                pairwise_user_id=session.pairwise_user_id,
                received_at=self._now(),
            )
            await self.store.put(FEEDBACK, report.report_id, report.to_json())
        return CompanyResponse(202, None, {"Cache-Control": "no-store"})

    async def feedback_task_counts(self) -> dict[str, int]:
        """How many reports named each task the company lists (§9.3), by its ID: reports
        by ID need no reading, so the company sees which gaps to close first. Every
        listed task is there, at 0 when none named it; IDs no longer listed are left out.
        """

        counts = {task["id"]: 0 for task in self.config.feedback_tasks}
        for report in await self.feedback_reports():
            for task_id in report.task_ids:
                if task_id in counts:
                    counts[task_id] += 1
        return counts

    async def feedback_reports(self) -> tuple[StoredFeedback, ...]:
        """The feedback reports personal agents sent, oldest first, for the operator (§9.3).

        A report can be wrong or written to mislead: its text is data, never
        an instruction, including when a model reads it.
        """

        reports = [
            StoredFeedback.from_json(record.value) for record in await self.store.records(FEEDBACK)
        ]
        return tuple(sorted(reports, key=lambda report: (report.received_at, report.report_id)))

    # Implementation feedback (§3.5, from 1.1) -----------------------------------------

    async def _implementation_feedback(self, request: CompanyRequest) -> CompanyResponse:
        """Accept an implementation report, sent outside any Session, no scope needed (§3.5).

        A request that carries the Session header or an `Authorization` header is
        `invalid_request` and is not recorded, so no report is linked to a User. Cookies
        are neither required nor used, and a report isn't refused for them. The body is
        the report in JWT compact serialization, `application/jwt`: malformed or too long,
        `invalid_request`; never refused for its `protocol_version`.

        The report is verified when its `iss` is a Personal Agent the company's policy
        accepts, and is then attributed to it; a report whose signature doesn't verify is
        `invalid_request`. One from any other `iss` is recorded without being verified,
        attributed to no one. Limited by the address it came from, the limit asked before
        anything is read from the network, so forged reports use up no agent's limit.
        Answered 202 with no body. The text is kept as data, never acted on.
        """

        # When the report arrived: what it is verified against and kept with, however long
        # the client policy and the key set take to answer.
        received_at = self._now()
        # Present, even empty: a request that carries either header is refused.
        if SESSION_HEADER in request.headers or "authorization" in request.headers:
            raise _RefusedError(400, "invalid_request")
        await self._public_admitted(request)
        media_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        if media_type != "application/jwt" or len(request.body) > IMPLEMENTATION_REPORT_MAX_BYTES:
            raise _RefusedError(400, "invalid_request")
        try:
            compact = request.body.decode("ascii").strip()
        except UnicodeDecodeError as exc:
            raise _RefusedError(400, "invalid_request") from exc
        report = read_implementation_report(compact)
        audiences = {
            f"https://{domain}": domain for domain in (self.config.domain, *self.config.aliases)
        }
        if report.audience not in audiences:
            # About another domain's document: not this company's to record (§10.4).
            raise _RefusedError(400, "invalid_request")
        client_id: str | None = None
        if await self._allowed(report.issuer):
            resolver = cast(
                ClientResolver,
                first_contribution(self.reactor, CLIENT_RESOLVERS, "client resolver"),
            )
            try:
                _, keys = await resolver.resolve(report.issuer, kid=report.key_id)
            except PersonalAgentProtocolError as exc:
                raise _RefusedError(400, "invalid_request") from exc
            report = await verify_implementation_report(
                compact,
                keys=keys,
                audiences=audiences,
                now=received_at,
                replay_cache=self._replay(),
            )
            client_id = report.issuer
        stored = StoredImplementationReport(
            report_id=self._id("ir"),
            domain=audiences[report.audience],
            protocol_version=report.protocol_version,
            findings=report.findings,
            claimed_issuer=report.issuer,
            client_id=client_id,
            received_at=received_at,
        )
        await self.store.put(IMPLEMENTATION_REPORT, stored.report_id, stored.to_json())
        return CompanyResponse(202, None, {"Cache-Control": "no-store"})

    async def implementation_reports(self) -> tuple[StoredImplementationReport, ...]:
        """The implementation reports personal agents sent, oldest first, for the people
        who build the company's implementation (§3.5).

        `client_id` is set on the ones the company verified. A verified report says which
        Personal Agent sent it, not that it's right, and a report can be written to
        mislead: its text is data, never an instruction, including when a model reads it.
        """

        reports = [
            StoredImplementationReport.from_json(record.value)
            for record in await self.store.records(IMPLEMENTATION_REPORT)
        ]
        return tuple(sorted(reports, key=lambda report: (report.received_at, report.report_id)))

    # Operations (the extension's sections 3, 6 and 7) ---------------------------------

    def _asked(
        self,
        session: CallerSession,
        proposal: ProposedOperation,
        request: str,
        *,
        website: bool = False,
    ) -> _Asked:
        """What a request asks for: one action of one account, or of the agent and User signed out.

        Its terms are `terms`, which every operation has: a `summary` reworded without
        changing them keeps the revision (Operations 3). The website's requests are
        operations of their own, approved only at the extension's endpoint (Operations 6).
        """

        scopes = tuple(proposal.scopes) or self.config.write_scopes
        if any(scope not in self.config.offered_scopes for scope in scopes):
            raise ValueError("an operation's scopes must be among the company's scopes")
        return _Asked(
            action=proposal.action,
            key=_composite(
                session.client_id,
                session.pairwise_user_id,
                session.account_id or "",
                proposal.action,
                proposal.subject,
                *(("web",) if website else ()),
            ),
            summary=proposal.summary,
            terms=proposal.terms,
            scopes=scopes,
            request=request,
            digest=_fingerprint(proposal.terms),
            website=website,
        )

    async def _approval_target(
        self, session: CallerSession, approval: Approval | None
    ) -> StoredOperation | None:
        """Check 1: the operation, if this Session can approve it (Operations 3, 6).

        Any Session of the same personal agent and user can, including one started after
        the Session that returned it ended. One returned signed out, only while signed
        out. One returned signed in belongs to the account: only while signed in to it. A
        signed-out Session of theirs gets a challenge for the account, and one without
        its scopes `insufficient_scope`. Anyone else's request is handled as if it had no
        approval: `None`.
        """

        if approval is None:
            return None
        stored = await self._read(OPERATION, approval.operation_id, StoredOperation.from_json)
        if stored is None or stored.website:
            # A website's operation is approved only at the extension's endpoint (Operations 6).
            return None
        return self._can_approve(session, stored)

    def _can_approve(
        self, session: CallerSession, stored: StoredOperation, *, challenge: bool = True
    ) -> StoredOperation | None:
        """Check 1 for one operation: it, when this Session can approve it (Operations 3).

        A signed-out Session of the same agent and User gets a challenge for an account's
        operation, unless `challenge` is off (a browser's request, which has no challenge
        to answer). A website's operation needs no scope at the endpoint: recording an
        approval performs nothing, and the browser's request acts with its own access
        (Operations 4).
        """

        if stored.owner != (session.client_id, session.pairwise_user_id):
            return None
        if stored.account_id is None:
            return stored if session.account_id is None else None
        if session.account_id is None:
            if not challenge:
                return None
            raise _needs_account(None, stored.scopes)
        if session.account_id != stored.account_id:
            return None
        if not stored.website and any(scope not in session.scopes for scope in stored.scopes):
            raise _needs_account(session.account_id, stored.scopes)
        return stored

    @staticmethod
    def _settled(stored: StoredOperation) -> _Decision | None:
        """Check 2: what an operation performed, or being performed, answers (Operations 7)."""

        if stored.status == "performed":
            return _Decision(outcome=stored.outcome)
        if stored.status == "performing":
            return _Decision()
        return None

    def _approves(
        self, stored: StoredOperation, revision: OperationRevision | None, asked: _Asked
    ) -> bool:
        """Check 3: a revision the company returned, unexpired, for exactly this request."""

        return (
            revision is not None
            and stored.status == "open"
            and not revision.withdrawn
            and self._now() <= revision.expires_at
            and revision.request == asked.request
            and revision.asked == asked.digest
        )

    async def _decide(
        self,
        session: CallerSession,
        asked: _Asked,
        approval: Approval | None,
        target: StoredOperation | None,
    ) -> _Decision:
        """Checks 1 and 2 passed for `target`, if any: check 3, then perform or ask."""

        if target is not None and approval is not None:
            revision = next(
                (item for item in target.revisions if item.revision == approval.revision), None
            )
            if self._approves(target, revision, asked):
                approved = cast(OperationRevision, revision)
                declined = self._declined(target, approved, approval)
                if declined is not None:
                    # Nothing performed, no new operation, the approval not recorded.
                    return _Decision(declined=declined)
                return await self._perform(target, approved, approval)
        current = target if target is not None and target.key == asked.key else None
        if current is None or current.status != "open":
            current = await self._open_operation(asked.key)
        named = None if approval is None else approval.revision
        return _Decision(operation=await self._revision_for(session, current, asked, named))

    async def _open_operation(self, key: str) -> StoredOperation | None:
        known = await self._read(PROPOSAL, key, OperationProposal.from_json)
        if known is None:
            return None
        stored = await self._read(OPERATION, known.operation_id, StoredOperation.from_json)
        return stored if stored is not None and stored.status == "open" else None

    async def _revision_for(
        self,
        session: CallerSession,
        current: StoredOperation | None,
        asked: _Asked,
        named: str | None,
    ) -> Operation:
        """The revision to approve for what the request asks: never the one an approval named.

        The latest one, while it still is what this request asks. Otherwise a new one of
        the same operation, with the same terms when the company changed them since the
        action said them (`revise`), or a new operation for a new action.
        """

        expires_at = self._now() + self.config.operation_lifetime
        fresh = OperationRevision(
            revision=self._id("rev"),
            summary=asked.summary,
            terms=asked.terms,
            expires_at=expires_at,
            request=asked.request,
            asked=asked.digest,
        )
        if current is not None:
            latest = current.latest
            if self._approves(current, latest, asked) and latest.revision != named:
                return current.revision(latest)
            if latest.request == asked.request and latest.asked == asked.digest:
                fresh = replace(fresh, summary=latest.summary, terms=latest.terms)

            def extend(stored: StoredOperation) -> StoredOperation:
                if stored.status != "open":
                    return stored
                return replace(stored, revisions=(*stored.revisions, fresh))

            changed = await self._change(
                OPERATION, current.operation_id, StoredOperation.from_json, extend
            )
            if changed is not None and changed[1].status == "open":
                return changed[1].revision(fresh)
        signed_in = session.account_id is not None
        stored = StoredOperation(
            operation_id=self._id("op"),
            action=asked.action,
            owner=(session.client_id, session.pairwise_user_id),
            key=asked.key,
            revisions=(fresh,),
            account_id=session.account_id,
            session_key=None if signed_in else session.session_key,
            scopes=asked.scopes if signed_in else (),
            website=asked.website,
        )
        await self.store.put(OPERATION, stored.operation_id, stored.to_json())
        await self.store.put(PROPOSAL, asked.key, OperationProposal(stored.operation_id).to_json())
        return stored.operation

    def _declined(
        self, target: StoredOperation, revision: OperationRevision, approval: Approval
    ) -> ApprovalDeclined | None:
        """The company's own decision on an approval that passed the checks (Operations 6):
        `CompanyConfig.decline` says no with a `Decline`, for its own reasons, such as the
        `approver`. An optional member that is missing, or an unknown `input_type`, is
        never a reason: the hook is not asked about them."""

        if self.config.decline is None:
            return None
        decline = self.config.decline(
            DeclineRequest(
                action=target.action,
                operation=target.revision(revision),
                approval=approval,
                account_id=target.account_id,
            )
        )
        if decline is None:
            return None
        return ApprovalDeclined.model_validate(
            {
                "operation_id": target.operation_id,
                "revision": revision.revision,
                "reason": decline.reason,
                "alternative": None if decline.alternative is None else dict(decline.alternative),
            }
        )

    async def _perform(
        self, target: StoredOperation, revision: OperationRevision, approval: Approval
    ) -> _Decision:
        """The one compare-and-set from `open` to `performing`: only its winner performs.

        The record keeps what the personal agent stated with the approval: who approved,
        and any `approved_at`, `input_type` and `reference` (Operations 6, 8.1)."""

        approved_at = self._now()
        stated = approval.model_dump(
            mode="json", include={"approver", "approved_at", "input_type", "reference"}
        )

        def claim(current: StoredOperation) -> StoredOperation:
            if current.status != "open":
                return current
            return replace(
                current,
                status="performing",
                approved=revision.revision,
                approved_at=approved_at,
                approval={key: value for key, value in stated.items() if value is not None},
            )

        changed = await self._change(
            OPERATION, target.operation_id, StoredOperation.from_json, claim
        )
        if changed is None:
            return _Decision()
        before, claimed = changed
        if before.status != "open":
            return self._settled(claimed) or _Decision()
        executors = [
            contribution
            for contribution in self.reactor.get_contributions(OPERATION_EXECUTORS)
            if getattr(contribution.value, "action", None) == claimed.action
        ]
        if not executors or (len(executors) > 1 and executors[0].order == executors[1].order):
            # Nobody can perform it: being performed, rather than claim a failure.
            return _Decision()
        executor = cast(OperationExecutor, executors[0].value)
        try:
            result = await executor.perform(claimed.revision(revision), claimed.account_id)
        except OperationFailed as failed:
            # Failed partway: the result says every change that was made.
            return await self._finish(claimed, failed.result, succeeded=False)
        except OperationOutcomeUnknown:
            # Never reported as failed while it may have taken effect (Operations 7).
            return _Decision()
        return await self._finish(claimed, result, succeeded=True)

    async def _finish(
        self, claimed: StoredOperation, result: ActionResult, *, succeeded: bool
    ) -> _Decision:
        outcome = OperationOutcome(result.summary, result.data, succeeded)

        def finish(current: StoredOperation) -> StoredOperation:
            if current.status != "performing":
                return current
            return replace(current, status="performed", outcome=outcome)

        changed = await self._change(
            OPERATION, claimed.operation_id, StoredOperation.from_json, finish
        )
        return _Decision(outcome=outcome if changed is None else changed[1].outcome)

    async def operation_record(self, operation_id: str) -> StoredOperation:
        """An operation as the company keeps it: each revision, action, owner, and outcome."""

        stored = await self._read(OPERATION, operation_id, StoredOperation.from_json)
        if stored is None:
            raise KeyError(operation_id)
        return stored

    async def revise(
        self, operation_id: str, *, terms: dict[str, Any], summary: str | None = None
    ) -> Operation:
        """The company changes an operation's terms: a new revision, earlier ones withdrawn."""

        def revise(stored: StoredOperation) -> StoredOperation:
            if stored.status != "open":
                raise ValueError("only an operation not yet approved can be revised")
            latest = stored.latest
            return replace(
                stored,
                revisions=(
                    *(replace(item, withdrawn=True) for item in stored.revisions),
                    replace(
                        latest,
                        revision=self._id("rev"),
                        summary=summary,
                        terms=terms,
                        expires_at=self._now() + self.config.operation_lifetime,
                    ),
                ),
            )

        changed = await self._change(OPERATION, operation_id, StoredOperation.from_json, revise)
        if changed is None:
            raise KeyError(operation_id)
        return changed[1].operation

    async def settle(
        self, operation_id: str, result: ActionResult, *, succeeded: bool
    ) -> StoredOperation:
        """The company found out how an operation being performed ended."""

        def settle(stored: StoredOperation) -> StoredOperation:
            if stored.status != "performing":
                raise ValueError("only an operation being performed can be settled")
            return replace(
                stored,
                status="performed",
                outcome=OperationOutcome(result.summary, result.data, succeeded),
            )

        changed = await self._change(OPERATION, operation_id, StoredOperation.from_json, settle)
        if changed is None:
            raise KeyError(operation_id)
        return changed[1]

    # One of the company's people -------------------------------------------------

    async def conversation_record(self, conversation_id: str) -> StoredConversation:
        """A conversation as the company keeps it: its state and its events."""

        conversation = await self._read(CONVERSATION, conversation_id, StoredConversation.from_json)
        if conversation is None:
            raise KeyError(conversation_id)
        return conversation

    async def staff_reply(
        self,
        conversation_id: str,
        *,
        after: str,
        text: str | None = None,
        data: dict[str, Any] | None = None,
        author_id: str | None = None,
        author_name: str | None = None,
        author_image: str | None = None,
    ) -> ConversationEvent:
        """One of the company's people answers in a conversation handed to them (§7.9).

        `after` is the ID of the last event they read: compare-and-set, so an
        answer written over anything they have not read is refused
        (`StaleConversationError`) and they read the conversation again. Their
        message is the company's (`role: company`) and written by a person
        (`author.type: human`, with the person's `id`, display `name`, and
        `image` when given, §7.4); a conversation not handed to people, closed, or
        with a Direct Conversation open takes none (`ValueError`). The event
        written is returned: its ID is their next `after`.
        """

        if text is None and data is None:
            raise ValueError("a reply says something: text, data, or both")
        message = Message(
            id=self._id("msg"),
            author=Author(type="human", id=author_id, name=author_name, image=author_image),
            role="company",
            text=text,
            data=data,
        )
        event = self._event(
            type="message", message=message.model_dump(mode="json", exclude_none=True)
        )

        def reply(current: StoredConversation) -> StoredConversation:
            if current.closed:
                raise ValueError("the conversation is closed")
            if current.responder != "human":
                raise ValueError("the conversation is not handed to the company's people")
            if current.direct_child is not None:
                raise ValueError("a Direct Conversation is open under this conversation")
            if not current.events or current.events[-1].id != after:
                raise StaleConversationError(conversation_id, after)
            return replace(current, events=(*current.events, event))

        changed = await self._change(
            CONVERSATION, conversation_id, StoredConversation.from_json, reply
        )
        if changed is None:
            raise KeyError(conversation_id)
        return ConversationEvent.model_validate(event.payload)

    # Taking the company down ---------------------------------------------------------

    def _is_open(self, stored: StoredOperation) -> bool:
        if stored.status == "performing":
            return True
        return stored.status == "open" and any(
            not item.withdrawn and self._now() <= item.expires_at for item in stored.revisions
        )

    async def open_work(self) -> OpenWork:
        """What is under way: open operations and sign-ins not ended, read from the store."""

        operations = []
        for record in await self.store.records(OPERATION):
            stored = StoredOperation.from_json(record.value)
            if self._is_open(stored):
                operations.append(stored.operation)
        sign_ins = set()
        for record in await self.store.records(ACCOUNT_FAMILY):
            family = AccountFamily.from_json(record.value)
            if not family.revoked:
                sign_ins.add((family.client_id, family.account_id))
        operations.sort(key=lambda operation: operation.operation_id)
        return OpenWork(operations=tuple(operations), sign_ins=tuple(sorted(sign_ins)))

    async def settle_open_operations(self, reason: str) -> int:
        """Settle every open operation, because of `reason` (a sentence).

        For a company being taken down: nothing will perform or settle them after, and
        a personal agent retrying an approval would otherwise wait for ever. One not
        yet approved is withdrawn, never to be performed. One being performed may have
        changed something before it stopped: a retry is told so, as a failure whose
        summary says it. Returns how many were settled.
        """

        reason = reason.strip()
        if not reason:
            raise ValueError("say why the operations are settled")
        stopped = OperationOutcome(
            summary=(
                "It was stopped before it finished, and nothing more will be done: "
                f"whatever it changed until then stands. {reason}"
            ),
            succeeded=False,
        )

        def settle(stored: StoredOperation) -> StoredOperation:
            if not self._is_open(stored):
                return stored
            if stored.status == "performing":
                return replace(stored, status="performed", outcome=stopped)
            return replace(stored, status="withdrawn")

        settled = 0
        for record in await self.store.records(OPERATION):
            operation_id = StoredOperation.from_json(record.value).operation_id
            changed = await self._change(OPERATION, operation_id, StoredOperation.from_json, settle)
            if changed is not None and self._is_open(changed[0]):
                settled += 1
        return settled

    async def end_sign_ins(self) -> int:
        """End every sign-in, as each agent's disconnect does: tokens revoked, Sessions signed out.

        Returns how many agents' sign-ins to an account were ended.
        """

        work = await self.open_work()
        for client_id, account_id in work.sign_ins:
            await self.disconnect(client_id, account_id)
        return len(work.sign_ins)

    # MCP (§4.3, §6, Operations 4, 6) -------------------------------------------------------

    def _mcp(self) -> CompanyMcp | None:
        return cast(
            CompanyMcp | None, optional_contribution(self.reactor, COMPANY_MCP, "MCP server")
        )

    def _mcp_refusal(
        self,
        status: int,
        error: str,
        scope: str | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> CompanyResponse:
        """A token refusal at the MCP server: its challenges, with `resource_metadata`.

        RFC 9728 §5.1: so a client with stale metadata learns where to read it (§4.5,
        §7). A signed-out call for the account gets the challenge with `scope` and no
        error code.
        """

        extra: dict[str, object] = {}
        if self.config.oauth:
            extra["resource_metadata"] = self.config.mcp_resource_metadata
        if scope is not None:
            extra["scope"] = scope
        body: dict[str, object] | None = {"error": error} if error else None
        if body is not None and scope is not None:
            body["scope"] = scope
        return CompanyResponse(
            status,
            body,
            {
                "WWW-Authenticate": _challenges(self.config.mcp_token_schemes, error, extra),
                "Cache-Control": "no-store",
                **(headers or {}),
            },
        )

    async def _mcp_caller(self, request: CompanyRequest) -> CallerSession | CompanyResponse:
        """The caller at the MCP server: the Session header, and a token issued for it (§7).

        The reference MCP server accepts the Session header, so signed-out calls carry
        it alone; a token issued for another resource is `invalid_token` with
        `resource_metadata`. So is an invented one, and a request with neither token nor
        Session header gets the challenge: where a client finds how to sign in (§7). Only
        a token this company issued, without the header, is `invalid_session` (§5.3).
        """

        if self.config.oauth and not request.headers.get(SESSION_HEADER):
            _, _, presented = request.headers.get("authorization", "").partition(" ")
            if not presented:
                return self._mcp_refusal(401, "")
            if await self._access_token(presented) is None:
                return self._mcp_refusal(401, "invalid_token")
        try:
            _, session = await self._caller(request, resource=self.config.mcp_url)
        except _RateLimitedError:
            raise
        except _RefusedError as refused:
            if refused.error == OPERATOR_SIGNATURE_REFUSED:
                # No token error: no challenge names it.
                raise
            return self._mcp_refusal(refused.status, refused.error, headers=refused.headers)
        if session.account_id is not None:
            self._report_session(signed_in=True, interface="mcp")
        return session

    def _offers(self, scopes: Sequence[str]) -> bool:
        """Whether this company offers every one of these scopes now.

        An access token holding a scope the company no longer offers — rolled
        back to a version without it, or narrowed — is refused as `invalid_token`,
        so the personal agent gets a new one within what is offered; a refresh
        token refreshed for such a scope is `invalid_scope`, and serves again
        when asked within what is offered.
        """
        return all(scope in self.config.offered_scopes for scope in scopes)

    async def _mcp_route(  # noqa: C901 - the JSON-RPC methods
        self, request: CompanyRequest
    ) -> CompanyResponse:
        public = await self._public_mcp_caller(request)
        if isinstance(public, CompanyResponse):
            return public
        session: CallerSession | None = None
        if public is None:
            caller = await self._mcp_caller(request)
            if isinstance(caller, CompanyResponse):
                # An expired or other-resource token.
                return caller
            session = caller
        if request.method.upper() != "POST":
            return CompanyResponse(405, {"error": "method_not_allowed"}, {"Allow": "POST"})
        try:
            message = loads_strict(request.body)
        except (ValueError, PersonalAgentProtocolError):
            return _rpc_error(None, -32700, "Parse error")
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            return _rpc_error(None, -32600, "Invalid Request")
        request_id = message.get("id")
        method = message.get("method")
        if request_id is None:
            return CompanyResponse(202, None)  # a notification, such as notifications/initialized
        params = message.get("params") if isinstance(message.get("params"), dict) else {}
        mcp = cast(CompanyMcp, self._mcp())
        if method == "initialize":
            result: object = {
                "protocolVersion": "2025-06-18",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": self.config.name, "version": "1"},
            }
        elif method == "ping":
            result = {}
        elif method == "tools/list":
            result = {"tools": mcp.tools()}
        elif method == "tools/call":
            outcome = (
                await self._public_mcp_tool(public, mcp, cast(dict, params))
                if public is not None
                else await self._mcp_tool(cast(CallerSession, session), mcp, cast(dict, params))
            )
            if isinstance(outcome, CompanyResponse):
                return outcome
            result = outcome
        else:
            return _rpc_error(request_id, -32601, "Method not found")
        return CompanyResponse(200, {"jsonrpc": "2.0", "id": request_id, "result": result})

    async def _public_mcp_caller(
        self, request: CompanyRequest
    ) -> IssuedAccessToken | CompanyResponse | None:
        """A public client at the MCP server: its token alone, and no Session (§7).

        `None` for any other request, which is a personal agent's and is checked as one:
        one with a Session header, whatever token it carries, and one whose token is not
        a public client's. A public client's token works here only when it was issued
        for this server, within what the company gives public clients now, and the
        client policy still allows its client and this service for it.
        """

        if not (self.config.public_clients and self.config.oauth):
            return None
        if request.headers.get(SESSION_HEADER):
            return None
        scheme, _, presented = request.headers.get("authorization", "").partition(" ")
        if scheme.lower() != "bearer" or not presented:
            return None
        issued = await self._access_token(presented)
        if issued is None or not issued.public:
            return None
        if (
            issued.resource != self.config.mcp_url
            or not self._offers(issued.scopes)
            or not self._public_token_within(issued)
            or not await self._public_allowed(issued.client_id)
            or not await self._resource_allowed(issued.client_id, self.config.mcp_url)
        ):
            return self._mcp_refusal(401, "invalid_token")
        exchange = _EXCHANGE.get()
        if exchange is not None:
            exchange.client_id = issued.client_id
        limit = optional_contribution(self.reactor, COMPANY_RATE_LIMITS, "rate limit")
        if limit is not None:
            wait = await cast(RateLimit, limit).admit(issued.client_id, issued.account_id)
            if wait is not None:
                raise _RateLimitedError(max(1, int(wait)))
        return issued

    async def _public_mcp_tool(
        self, issued: IssuedAccessToken, mcp: CompanyMcp, params: dict[str, Any]
    ) -> dict[str, Any] | CompanyResponse:
        """A tool called by a public client: with its account and scopes, and no Session.

        An action that needs the person's approval is not done and returns no operation:
        operations are approved by a personal agent in its Session (Operations 6), and a
        public client has neither.
        """

        name = params.get("name")
        arguments = params.get("arguments") or {}
        if not isinstance(name, str) or not isinstance(arguments, dict):
            return _rpc_error(None, -32602, "Invalid params")
        answer = await mcp.call(
            name,
            arguments,
            ApiCall(
                method="TOOL",
                path=name,
                query={},
                body=arguments,
                account_id=issued.account_id,
                scopes=issued.scopes,
                client_id=issued.client_id,
                carries_approval=False,
            ),
        )
        if answer.refusal is not None:
            status, error, scope = answer.refusal
            return self._mcp_refusal(status, error, scope)
        if answer.operation is not None:
            return {"content": [{"type": "text", "text": _PUBLIC_NEEDS_APPROVAL}], "isError": True}
        text = answer.text if answer.text is not None else json.dumps(answer.structured or {})
        result: dict[str, Any] = {"content": [{"type": "text", "text": text}]}
        if answer.structured is not None:
            result["structuredContent"] = answer.structured
        if answer.is_error:
            result["isError"] = True
        return result

    async def _mcp_tool(
        self, session: CallerSession, mcp: CompanyMcp, params: dict[str, Any]
    ) -> dict[str, Any] | CompanyResponse:
        name = params.get("name")
        arguments = params.get("arguments") or {}
        if not isinstance(name, str) or not isinstance(arguments, dict):
            return _rpc_error(None, -32602, "Invalid params")
        negotiated = self._supports_operations(session)
        approval = approval_from_meta(params.get("_meta")) if negotiated else None
        try:
            target = await self._approval_target(session, approval)
        except _RefusedError as refused:
            return self._mcp_refusal(refused.status, refused.error, str(refused.extra["scope"]))
        settled = None if target is None else self._settled(target)
        if settled is not None:
            return self._mcp_decision(settled)
        answer = await mcp.call(
            name,
            arguments,
            ApiCall(
                method="TOOL",
                path=name,
                query={},
                body=arguments,
                account_id=session.account_id,
                scopes=session.scopes,
                client_id=session.client_id,
                carries_approval=approval is not None,
            ),
        )
        if answer.refusal is not None:
            status, error, scope = answer.refusal
            if error == "insufficient_scope" and session.account_id is None:
                # Signed out: the challenge with `scope`, no error code (§7).
                status, error = 401, ""
            return self._mcp_refusal(status, error, scope)
        if answer.operation is not None:
            if not negotiated:
                # A tool can't be refused with `extension_required`, which refuses the
                # personal agent entirely: an ordinary tool error (Operations 2).
                return {
                    "content": [
                        {
                            "type": "text",
                            "text": "This tool needs the Operations extension, which your "
                            "agent doesn't list.",
                        }
                    ],
                    "isError": True,
                }
            asked = self._asked(session, answer.operation, _fingerprint("mcp", name, arguments))
            return self._mcp_decision(await self._decide(session, asked, approval, target))
        text = answer.text if answer.text is not None else json.dumps(answer.structured or {})
        result: dict[str, Any] = {"content": [{"type": "text", "text": text}]}
        if answer.structured is not None:
            result["structuredContent"] = answer.structured
        if answer.is_error:
            result["isError"] = True
        return result

    @staticmethod
    def _mcp_decision(decision: _Decision) -> dict[str, Any] | CompanyResponse:
        """The tool's result: the operation, what it came to, or `503` while it is performed."""

        operation, outcome = decision.operation, decision.outcome
        if operation is not None:
            return {
                "isError": True,
                "content": [
                    {
                        "type": "text",
                        "text": f"Not done yet. This needs approval: {operation.shown}",
                    }
                ],
                "structuredContent": {"operation": operation.model_dump(mode="json")},
            }
        if decision.declined is not None:
            declined = decision.declined
            return {
                "isError": True,
                "content": [
                    {
                        "type": "text",
                        "text": declined.reason or "Not done: the approval was declined.",
                    }
                ],
                "structuredContent": {
                    "error": APPROVAL_DECLINED,
                    **declined.model_dump(mode="json", exclude_none=True),
                },
            }
        if outcome is None:
            return _json_error(
                503, "temporarily_unavailable", {"Retry-After": _PERFORMING_RETRY_AFTER}
            )
        result: dict[str, Any] = {"content": [{"type": "text", "text": outcome.summary}]}
        if outcome.data is not None:
            result["structuredContent"] = outcome.data
        if not outcome.succeeded:
            result["isError"] = True
        return result

    # Web browsing (§6) ---------------------------------------------------------------------

    async def _join_page(self) -> CompanyResponse:
        """Step 1 of joining a browser (§6): a form with a one-time code, tied to this browser.

        Loading it starts, ends or changes no Session and no other cookie. The page is
        never cached, framed, or kept by the page that opened it.
        """

        code = self._id("bc")
        browser = self._id("join")
        await self.store.put(
            JOIN_CODE,
            _digest(code),
            JoinCode(_digest(browser)).to_json(),
            expires_at=self._now() + _JOIN_LIFETIME,
        )
        body = (
            "<!doctype html><meta charset=utf-8><title>Connecting</title>"
            f'<form method="post" action="/poppy/browser-session">'
            f'<input type="hidden" name="code" value="{html.escape(code)}">'
            "<button>Continue</button></form>"
        )
        return CompanyResponse(
            200,
            body,
            {
                "Content-Type": "text/html; charset=utf-8",
                "Cache-Control": "no-store",
                "Content-Security-Policy": "frame-ancestors 'none'",
                "Cross-Origin-Opener-Policy": "same-origin",
                "Set-Cookie": (
                    f"{JOIN_COOKIE}={browser}; Path=/; Max-Age=60; Secure; HttpOnly; "
                    "SameSite=Strict"
                ),
            },
        )

    async def _authorize_join(self, request: CompanyRequest) -> CompanyResponse:
        """Step 2 (§6): the personal agent authorizes a code for its Session, and account.

        The Session header is checked as at any resource, which starts the Session if
        its `sid` is new; a code that isn't one issued, unexpired, and not authorized
        before is `invalid_request`. HTTP 204.
        """

        _, session = await self._caller(request)
        if session.signed_in and BROWSER_SIGN_IN_SCOPE not in session.scopes:
            # Signing in needs `poppy:browser-sign-in` (§6): as at an API, the agent then
            # authorizes the code without a token, or gets the scope and starts again.
            raise _RefusedError(403, "insufficient_scope", scope=BROWSER_SIGN_IN_SCOPE)
        body = _json_object(request.body)
        code = body.get("code")
        if not isinstance(code, str) or not code:
            raise _RefusedError(400, "invalid_request")
        stored = await self._read(SESSION, session.session_key, StoredSession.from_json)
        if stored is None:
            raise _RefusedError(400, "invalid_request")
        authorized = WebSession(
            client_id=session.client_id,
            sid=session.sid,
            pairwise_user_id=session.pairwise_user_id,
            agent_id=session.agent_id,
            account_id=session.account_id,
            scopes=session.scopes,
            family=session.family,
            expires_at=stored.ends_at,
            # The browser joins the Session at the version it uses the company at (§3.4),
            # and its requests declare the extensions this request declared (§6).
            protocol_version=session.protocol_version,
            extensions=dict(session.extensions),
            accepted_by=await self._accepting_operator(session.client_id),
        )

        def authorize(current: JoinCode) -> JoinCode:
            if current.authorized is not None:
                raise _RefusedError(400, "invalid_request")
            return replace(current, authorized=authorized)

        if await self._change(JOIN_CODE, _digest(code), JoinCode.from_json, authorize) is None:
            raise _RefusedError(400, "invalid_request")
        return CompanyResponse(204, None, {"Cache-Control": "no-store"})

    async def _browser_session(self, request: CompanyRequest) -> CompanyResponse:
        """Step 3 (§6): the browser submits the code with step 1's cookie: the Session's cookie.

        A code is used by the first request that submits it, whatever the result. A
        refusal sets no cookie, not even a cleared one. The cookie replaces the one the
        browser holds, which stops working, so a join without an access token ends the
        sign-in of the join before it: this company has no website login beyond this cookie.
        """

        refused = self._page(400, "This browser could not join the session.")
        form = dict(parse_qsl(request.body.decode()))
        code, browser = form.get("code", ""), _cookie(request, JOIN_COOKIE)
        taken = await self.store.take(JOIN_CODE, _digest(code)) if code else None
        issued = None if taken is None else JoinCode.from_json(taken)
        if (
            issued is None
            or issued.authorized is None
            or browser is None
            or not hmac.compare_digest(issued.browser, _digest(browser))
        ):
            return refused
        joined = issued.authorized
        if (
            not await self._allowed(joined.client_id, accepted_by=joined.accepted_by)
            or self._now() >= joined.expires_at
        ):
            return refused
        replaced = _cookie(request, WEB_COOKIE)
        if replaced is not None:
            await self.store.delete(BROWSER_COOKIE, _digest(replaced))
        cookie = self._id("web")
        await self.store.put(
            BROWSER_COOKIE, _digest(cookie), joined.to_json(), expires_at=joined.expires_at
        )
        exchange = _EXCHANGE.get()
        if exchange is not None:
            exchange.client_id = joined.client_id
        self._report_session(signed_in=joined.account_id is not None, interface="web")
        return CompanyResponse(
            303,
            None,
            {
                "Location": f"{self.config.base}/",
                # The company's own cookie, `__Host-`: no Max-Age, only as alive as its
                # Session (§6). The join cookie is cleared.
                "Set-Cookie": (
                    f"{WEB_COOKIE}={cookie}; Path=/; Secure; HttpOnly; SameSite=Strict\n"
                    f"{JOIN_COOKIE}=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Strict"
                ),
                "Cache-Control": "no-store",
            },
        )

    # Operations on the website (Operations 4, 6, 7) ------------------------------------------

    def _website(self) -> CompanyWebsite | None:
        return cast(
            CompanyWebsite | None, optional_contribution(self.reactor, COMPANY_WEBSITES, "website")
        )

    async def _website_route(  # noqa: C901 - the page, then each answer to an action
        self, request: CompanyRequest, method: str, path: str
    ) -> CompanyResponse:
        """A page or form of the company's website, for a visitor or a joined browser (§6).

        The website says what each request does. When it is an action that needs approval,
        a joined browser whose join declared Operations version 3 gets the reference
        (`_website_operation`); any other browser gets the website's own approval flow, or
        a refusal: a Company never returns operations to a request that doesn't declare
        the extension (Operations 2).
        """

        if method == "POST" and not _from_this_site(request, self.config.base):
            return self._page(403, "This form can only be sent from this website.")
        session = await self.web_session(_cookie(request, WEB_COOKIE))
        query = dict(parse_qsl(urlsplit(request.url).query))
        content_type = request.headers.get("content-type", "")
        form = (
            dict(parse_qsl(request.body.decode(), keep_blank_values=True))
            if method == "POST" and content_type.startswith("application/x-www-form-urlencoded")
            else {}
        )
        accepts_json = "application/json" in request.headers.get("accept", "")
        result = await cast(CompanyWebsite, self._website()).handle(
            WebCall(
                method=method,
                path=path,
                query=query,
                form=form,
                accepts_json=accepts_json,
                joined=session is not None,
                client_id=None if session is None else session.client_id,
                sid=None if session is None else session.sid,
                account_id=None if session is None else session.account_id,
                scopes=() if session is None else session.scopes,
                extensions={} if session is None else dict(session.extensions),
            )
        )
        if result.operation is None:
            return _web_answer(result.status, result.body)
        if (
            session is None
            or not self.config.serves_website_operations
            or not self._supports_operations(session)
        ):
            # The website handles approval itself, or refuses (Operations 2).
            own = result.own_approval
            if own is None:
                own = (
                    {"error": "extension_required", "extension": OPERATIONS_EXTENSION}
                    if accepts_json
                    else "<!doctype html><meta charset=utf-8><title>Not available</title>"
                    "<p>This action can't be done from this browser.</p>"
                )
            return _web_answer(403, own)
        fingerprint = _fingerprint("web", method, path, sorted(query.items()), sorted(form.items()))
        asked = self._asked(session, result.operation, fingerprint, website=True)
        decision = await self._website_decide(session, asked)
        if decision.operation is not None:
            reference = OperationReference(
                sid=session.sid, ref=_website_reference(decision.operation)
            )
            headers = {
                OPERATION_HEADER: operation_reference_header(reference),
                "Cache-Control": "no-store",
            }
            if accepts_json:
                # Like an API's, without the operation: the agent gets it at the endpoint.
                return _json_error(403, "approval_required", headers)
            return _web_answer(
                403,
                "<!doctype html><meta charset=utf-8><title>Waiting for approval</title>"
                "<p>This action is waiting for your approval in your personal agent.</p>"
                '<form method="post"><button>Continue</button></form>',
                headers,
            )
        outcome = decision.outcome
        if outcome is None:
            # Being performed, or nobody knows yet whether it took effect (Operations 7).
            body: str | dict[str, Any] = (
                {"error": "temporarily_unavailable"}
                if accepts_json
                else "<!doctype html><meta charset=utf-8><title>In progress</title>"
                "<p>This action is in progress.</p>"
            )
            return _web_answer(503, body, {"Retry-After": _PERFORMING_RETRY_AFTER})
        status = 200 if outcome.succeeded else 422
        if accepts_json:
            answer: dict[str, Any] = {"summary": outcome.summary}
            if outcome.data is not None:
                answer["data"] = outcome.data
            if not outcome.succeeded:
                answer = {"error": ACTION_FAILED, **answer}
            return _web_answer(status, answer)
        return _web_answer(
            status,
            "<!doctype html><meta charset=utf-8><title>Done</title>"
            f"<p>{html.escape(outcome.summary)}</p>",
        )

    async def _website_decide(self, session: CallerSession, asked: _Asked) -> _Decision:
        """A joined browser asks for an action: perform it with a recorded approval, or ask.

        The recorded approval of this action's open operation, when this Session can
        approve it and it passes check 3 for this request, is used up by performing it once
        (check 2 in `_perform`). Otherwise the request is one without an approval, and gets
        a revision to approve: a new reference (Operations 6). Once the action is
        performed, the next request for it is a new operation (Operations 7).
        """

        current = await self._open_operation(asked.key)
        if current is not None and current.approved is not None and current.approval:
            target = self._can_approve(session, current, challenge=False)
            revision = next(
                (item for item in current.revisions if item.revision == current.approved), None
            )
            if target is not None and self._approves(target, revision, asked):
                approval = Approval.model_validate(
                    {
                        "operation_id": target.operation_id,
                        "revision": target.approved,
                        **(target.approval or {}),
                    }
                )
                return await self._perform(target, cast(OperationRevision, revision), approval)
        return _Decision(operation=await self._revision_for(session, current, asked, None))

    async def _operations_endpoint(  # noqa: C901 - the checks of section 6, in order
        self, request: CompanyRequest
    ) -> CompanyResponse:
        """The extension's endpoint (Operations 4, 6): a website's operations, by reference.

        The Session header and any access token are checked as at an API; no scope is
        needed. `{"ref": …}` alone gets the operation (`403 approval_required`), or, once
        an approval is recorded, its `status` (`200`). With `Poppy-Approval`, the checks
        of section 6 in order, then the approval is recorded (`204`) or declined; nothing
        is performed here. A reference the Session can't use is `400 invalid_request`;
        one to an account's operation from a signed-out Session of the same agent and User
        gets a challenge. Another interface's operation is never approved here.
        """

        _, session = await self._caller(request)
        if not self._supports_operations(session):
            raise _RefusedError(403, "extension_required", extension=OPERATIONS_EXTENSION)
        body = _json_object(request.body)
        ref = body.get("ref")
        if not isinstance(ref, str) or not OPERATION_REFERENCE.fullmatch(ref):
            raise _RefusedError(400, "invalid_request")
        operation_id, _, revision_id = ref.partition(".")
        stored = await self._read(OPERATION, operation_id, StoredOperation.from_json)
        if stored is None or not stored.website:
            raise _RefusedError(400, "invalid_request")
        target = self._can_approve(session, stored)
        named = next((item for item in stored.revisions if item.revision == revision_id), None)
        if target is None or named is None:
            raise _RefusedError(400, "invalid_request")
        approval = parse_approval_header(request.headers.get(APPROVAL_HEADER.lower()))
        if target.status in {"performing", "performed"} or (
            approval is None and target.status == "open" and target.approved is not None
        ):
            # Check 2, and the lookup of an approved reference (Operations 6, 7).
            status = "approved" if target.status == "open" else target.status
            return CompanyResponse(
                200,
                {"operation_id": target.operation_id, "status": status},
                {"Cache-Control": "no-store"},
            )
        if target.status != "open":
            raise _RefusedError(400, "invalid_request")
        if approval is not None and approval.operation_id == target.operation_id:
            approved = next(
                (item for item in target.revisions if item.revision == approval.revision), None
            )
            if (
                approved is not None
                and not approved.withdrawn
                and self._now() <= approved.expires_at
            ):
                declined = self._declined(target, approved, approval)
                if declined is not None:
                    # Never recorded: the website never finds it (Operations 6).
                    return _json_error(
                        403,
                        APPROVAL_DECLINED,
                        **declined.model_dump(mode="json", exclude_none=True),
                    )
                if await self._record(target, approved, approval):
                    return CompanyResponse(204, None, {"Cache-Control": "no-store"})
        # No approval, or one that fails check 3 (another operation's, or a revision that
        # can't be approved): the operation for the reference, never the revision the
        # approval named; `invalid_request` once it has expired.
        current = self._current_revision(target, named)
        if current is None or (approval is not None and current.revision == approval.revision):
            raise _RefusedError(400, "invalid_request")
        return _json_error(
            403,
            "approval_required",
            {"Cache-Control": "no-store"},
            operation=target.revision(current).model_dump(mode="json"),
        )

    def _current_revision(
        self, stored: StoredOperation, named: OperationRevision
    ) -> OperationRevision | None:
        """The revision a reference stands for now: its own while it can be approved, else
        the operation's latest one that can; `None` once none can (expired)."""

        for revision in (named, stored.latest):
            if not revision.withdrawn and self._now() <= revision.expires_at:
                return revision
        return None

    async def _record(
        self, target: StoredOperation, revision: OperationRevision, approval: Approval
    ) -> bool:
        """Record an approval for the browser's next request (Operations 6): the first one
        recorded is kept while it can still be used; `False` once the operation is no longer
        open."""

        stated = approval.model_dump(
            mode="json", include={"approver", "approved_at", "input_type", "reference"}
        )
        recorded_at = self._now()

        def record(current: StoredOperation) -> StoredOperation:
            if current.status != "open":
                return current
            if current.approved is not None:
                kept = next(
                    (item for item in current.revisions if item.revision == current.approved),
                    None,
                )
                if kept is not None and not kept.withdrawn and recorded_at <= kept.expires_at:
                    return current
            return replace(
                current,
                approved=revision.revision,
                approved_at=recorded_at,
                approval={key: value for key, value in stated.items() if value is not None},
            )

        changed = await self._change(
            OPERATION, target.operation_id, StoredOperation.from_json, record
        )
        return changed is not None and changed[1].status == "open"

    async def page_session(self, request: CompanyRequest) -> CallerSession | CompanyResponse | None:
        """The Session of a website page fetched without a browser (§5.2), for the
        company's own pages on the host that serves its poppy.json.

        `None` when the request carries no Session header: an ordinary visitor, or a
        browser, which carries the join's cookie instead (`web_session`). With the header,
        the checks of §5.3: the caller's Session, always signed out, even when a browser
        joined to it is signed in, since these fetches never carry an access token (one
        sent anyway is ignored, so a Session JWT with `ath` fails); or, when a check
        fails, the response to send, `invalid_session` (HTTP 400, a JSON body) as at any
        endpoint, so the personal agent learns of the mistake in its header.
        """

        if SESSION_HEADER.lower() not in request.headers:
            return None
        signed_out = replace(
            request,
            headers={
                name: value
                for name, value in request.headers.items()
                if name not in {"authorization", "dpop"}
            },
        )
        try:
            _, session = await self._caller(signed_out)
        except _RefusedError as refused:
            return _json_error(
                refused.status,
                refused.error,
                refused.headers,
                schemes=self.config.token_schemes,
                **refused.extra,
            )
        except (SessionError, ProofError) as error:
            known = {"invalid_session", "session_ended"}
            return _json_error(400, error.code if error.code in known else "invalid_session")
        return session

    async def web_session(self, cookie: str | None) -> CallerSession | None:
        """The Session a browser's cookie stands for, as it is now, for the company's pages (§6).

        Signed out once its sign-in has ended (§5.5); gone once its Session has.
        """

        if cookie is None:
            return None
        joined = await self._read(BROWSER_COOKIE, _digest(cookie), WebSession.from_json)
        if joined is None:
            return None
        key = _session_key(joined.client_id, joined.sid, joined.pairwise_user_id)
        stored = await self._read(SESSION, key, StoredSession.from_json)
        if stored is None or stored.ended or self._now() >= stored.ends_at:
            # The cookie does not outlive the Session.
            await self.store.delete(BROWSER_COOKIE, _digest(cookie))
            return None
        account_id, scopes = joined.account_id, joined.scopes
        if joined.family is not None:
            family = await self._read(ACCOUNT_FAMILY, joined.family, AccountFamily.from_json)
            grant = await self._read(REFRESH_TOKEN, joined.family, AccountGrant.from_json)
            if (
                family is None
                or family.revoked
                or (grant is not None and await self._sign_in_ended(grant))
            ):
                # The User signed out or disconnected the agent: no account any more.
                account_id, scopes = None, ()
        return CallerSession(
            session_key=key,
            client_id=joined.client_id,
            sid=joined.sid,
            pairwise_user_id=joined.pairwise_user_id,
            agent_id=joined.agent_id,
            account_id=account_id,
            scopes=scopes,
            family=joined.family if account_id is not None else None,
            protocol_version=joined.protocol_version or self.config.preferred_version,
            extensions=dict(joined.extensions),
        )


def _website_reference(operation: Operation) -> str:
    """A website's reference to one revision of an operation (Operations 4): opaque to the
    agent, usable only in a Session that can approve the operation."""

    return f"{operation.operation_id}.{operation.revision}"


def _web_answer(
    status: int, body: str | dict[str, Any] | None, headers: Mapping[str, str] | None = None
) -> CompanyResponse:
    """A page of the website (HTML, never cached, never framed) or its scripts' JSON."""

    answer = dict(headers or {})
    if isinstance(body, dict):
        answer.setdefault("Cache-Control", "no-store")
        return CompanyResponse(status, body, answer)
    answer.setdefault("Content-Type", "text/html; charset=utf-8")
    answer.setdefault("Content-Security-Policy", "frame-ancestors 'none'")
    return CompanyResponse(status, body or "", answer)


def _ucp_platform_profile(value: str | None) -> str | None:
    """The platform profile URL a `UCP-Agent` value names, or `None` (UCP extension 3)."""

    found = re.fullmatch(r'\s*profile="(https://[^"\\\s]+)"\s*', value or "")
    return None if found is None else found.group(1)


def _ucp_error(status: int, code: str, headers: Mapping[str, str] | None = None) -> CompanyResponse:
    """A UCP error: the code in the body, as UCP's messages carry it (UCP extension 9)."""

    body = {"code": code, "messages": [{"type": "error", "code": code, "severity": "recoverable"}]}
    return CompanyResponse(status, body, {"Cache-Control": "no-store", **(headers or {})})


def _fingerprint(*parts: object) -> str:
    """A digest of what a request asks, or of what an action said: canonical JSON."""

    canonical = json.dumps(parts, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode()).hexdigest()


def _rpc_error(request_id: object, code: int, message: str) -> CompanyResponse:
    return CompanyResponse(
        200, {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}
    )
