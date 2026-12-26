# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""A personal-agent conformance suite, run against any PAP company's base URL.

The suite plays a personal agent with a demo-kit identity (`AgentIdentity`):
it discovers the company, starts Sessions, signs in, talks, and approves
operations through the public SDK, and sends the forged, replayed, and
mismatched requests a company MUST refuse. Every case is described by a
shared fixture (`protocol/fixtures/conformance/*.json`) and names the ledger
requirements it shows.

What the runner cannot do itself, the `UserDriver` does: the user approving
Device Sign-In on the company's page, and — for a demo company only — the
company's operator revising an operation, forgetting old events, or moving a
shared clock. A case that needs a capability the driver lacks is skipped,
never passed.

```python
context = ConformanceContext(
    "https://manzanita.example", identity=atlas, http=http, driver=driver, scenario=scenario
)
report = await run_conformance(context)
report.to_json()   # schema_version 1
report.to_junit()  # JUnit XML
```
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import json
import re
import secrets
import time
from collections.abc import Awaitable, Callable, Iterable, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from typing import Any, Literal, Protocol, cast, runtime_checkable
from urllib.parse import parse_qsl, urlencode, urlsplit
from xml.etree import ElementTree

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric import ec
from pydantic import SecretStr
from reactor import PluginPlatform  # type: ignore[import-untyped]

from .accounts import (
    RefreshTokenClient,
    RefreshTokenContext,
    ServiceTokens,
    stale_resource_metadata,
)
from .apis import ApiClient, ApiError, conversation_endpoint, openapi_url
from .auth import DirectSignInClient, build_direct_sign_in_request
from .browser import BrowserSessionClient
from .conversations import ConversationClient, TextDelta
from .crypto import (
    DPOP_ALGORITHM,
    DPOP_PROOF_TYPE,
    SESSION_JWT_ALGORITHM,
    SESSION_JWT_TYPE,
    DpopKey,
    JoseDpopProver,
    JoseSigner,
    delegation_claims,
    dpop_proof_claims,
    jwk_thumbprint,
    new_dpop_key,
    session_jwt_claims,
)
from .demo.kit import AgentIdentity, ControlledBrowser, MemoryVault, MutableClock, PersonalAgentHost
from .device import DeviceSignInClient
from .discovery import DiscoveryClient, _metadata_url
from .errors import AuthorizationError, DiscoveryError, PersonalAgentProtocolError, TransportError
from .extensions import negotiate_extensions
from .feedback import (
    FeedbackClient,
    FeedbackReport,
    ImplementationFinding,
    implementation_report_claims,
)
from .mcp import McpClient, McpError, fetch_mcp_server_metadata, mcp_api
from .models import (
    BROWSER_SIGN_IN_SCOPE,
    IMPLEMENTATION_FEEDBACK_SINCE,
    LISTED_TASK_ID,
    LISTED_TASKS_SINCE,
    LOGO_RECOMMENDED_SINCE,
    MAX_LISTED_TASKS,
    OFFLINE_ACCESS_SCOPE,
    Approval,
    ApprovalDeclined,
    Author,
    ConversationEvent,
    DiscoveredCompany,
    Message,
    Operation,
    TasksResponse,
    implemented_protocol_versions,
    operations_content,
    parse_version,
    protected_resource_metadata_url,
    version_defines,
)
from .operations import (
    APPROVAL_HEADER,
    OPERATIONS_VERSION,
    OperationReference,
    OperationsClient,
    WebsiteOperations,
    approval_header,
    new_approval_reference,
    operations_endpoint,
)
from .operator_signatures import (
    OPERATOR_SIGNATURE_REFUSED,
    SIGNATURE_AGENT_HEADER,
    SIGNATURE_HEADER,
    SIGNATURE_INPUT_HEADER,
    WEB_BOT_AUTH_TAG,
    Ed25519OperatorKey,
    WebBotAuthSigner,
    new_operator_key,
    sign_operator_request,
)
from .profile import DEFAULT_PROTOCOL_VERSION
from .reactor import (
    CLOCKS,
    DPOP_PROVERS,
    AddressResolver,
    Clock,
    DpopProofRequest,
    OperatorSignatureRequest,
    SessionJwtRequest,
    SystemClock,
    build_pap_reactor,
    first_contribution,
    resolve_addresses,
)
from .refusals import challenge_parameters
from .requirements import protocol_path
from .sessions import (
    DPOP_HEADER,
    DPOP_NONCE_HEADER,
    AccessToken,
    PapSession,
    SessionClient,
)
from .tasks import TasksClient, tasks_endpoint
from .transport import SESSION_HEADER, SessionHttpClient, session_headers
from .ucp import UcpProfile, speaks_ucp, ucp_profile_url
from .urls import browser_safe

Kind = Literal["positive", "negative", "recovery"]
Outcome = Literal["passed", "failed", "skipped"]
SCHEMA_VERSION = 1
SUITES = (
    "protocol",
    "security",
    "lifecycle",
    "conversations",
    "operations",
    "dpop",
    "operator",
    "no-issuer",
)


# Fixtures ---------------------------------------------------------------------------


@dataclass(frozen=True)
class FixtureCase:
    """One shared conformance fixture case."""

    id: str
    suite: str
    kind: Kind
    role: str
    requirements: tuple[str, ...]
    description: str = ""
    check: str | None = None
    input: Any = None
    expect: Any = None
    target: str | None = None
    mutation: dict[str, Any] = field(default_factory=dict)
    #: The world the case runs in, named in its suite's `worlds`: `None` for the default.
    world: str | None = None


def load_fixture_cases(suites: Iterable[str] = SUITES) -> tuple[FixtureCase, ...]:
    """Every fixture case of the named suites, in file order."""

    cases: list[FixtureCase] = []
    for suite in suites:
        document = json.loads(
            protocol_path("fixtures", "conformance", f"{suite}.json").read_text(encoding="utf-8")
        )
        for raw in document["cases"]:
            cases.append(
                FixtureCase(
                    id=raw["id"],
                    suite=suite,
                    kind=raw["kind"],
                    role=raw["role"],
                    requirements=tuple(raw.get("requirements", ())),
                    description=raw.get("description", ""),
                    check=raw.get("check"),
                    input=raw.get("input"),
                    expect=raw.get("expect"),
                    target=raw.get("target"),
                    mutation=dict(raw.get("mutation", {})),
                    world=raw.get("world"),
                )
            )
    return tuple(cases)


def world_config(world: str) -> dict[str, Any]:
    """The company configuration a world names, from its suite's `worlds`."""

    for suite in SUITES:
        document = json.loads(
            protocol_path("fixtures", "conformance", f"{suite}.json").read_text(encoding="utf-8")
        )
        if world in document.get("worlds", {}):
            return dict(document["worlds"][world])
    raise ValueError(f"no conformance world {world}")


# The user, and a demo company's operator ---------------------------------------------


@runtime_checkable
class UserDriver(Protocol):
    """What the runner cannot do as a personal agent.

    `capabilities` names the optional ones a case may need: `revise`,
    `forget_events`, `disconnect`, `performed`, `clock` (`wait` moves a shared
    clock instead of sleeping), `second_identity` (`other_identity` is a
    second agent the company can resolve, listing no extensions), and
    `direct_sign_in` (`approve_authorization` plays the user on the company's
    consent page, for a company that offers Direct Sign-In and no Device
    Sign-In: it answers the callback URL the company redirected to).
    """

    capabilities: frozenset[str]
    accounts: tuple[str, str]
    other_identity: AgentIdentity | None

    async def approve_device(
        self, user_code: str, *, account: str, scopes: Sequence[str] | None = None
    ) -> None: ...

    async def wait(self, seconds: float) -> None: ...

    async def approve_authorization(
        self, authorization_url: str, *, account: str, scopes: Sequence[str] | None = None
    ) -> str: ...

    async def revise(self, operation_id: str) -> None: ...

    async def forget_events(self, conversation_id: str) -> None: ...

    async def disconnect(self, client_id: str, account: str) -> None: ...

    async def performed(self, operation_id: str) -> int: ...


@dataclass(frozen=True)
class Proposal:
    """A company API call that needs the user's approval (Operations 4).

    `documented_as` is how the company's OpenAPI description names the path.
    """

    method: str
    path: str
    body: Any = None
    documented_as: str | None = None


@dataclass(frozen=True)
class Scenario:
    """What the suite asks of one company: its scopes, paths, and prompts.

    `proposals` are keyed `user` (it is performed), `fails` (it fails partway),
    `unknown` (its outcome stays unknown), `agent` (performed on an agent approval)
    and `declines_agent` (an agent approval of it is declined, the user's acted on).
    `operation_prompt` makes the
    company agent return the `user` operation in a conversation;
    `account_prompt` makes it ask for sign-in. `mcp_read_tool` needs
    `read_scope`; `mcp_propose_tool` returns the `user` operation.
    """

    read_path: str
    read_scope: str
    scopes: tuple[str, ...]
    proposals: dict[str, Proposal] = field(default_factory=dict)
    operation_prompt: str | None = None
    account_prompt: str | None = None
    greeting: str = "Hello."
    mcp_read_tool: str | None = None
    mcp_propose_tool: str | None = None
    #: A form on the website whose submission needs approval in a joined browser: its
    #: `path`, and the form's fields as `body` (Operations 4).
    website_action: Proposal | None = None


class SkipCase(Exception):  # noqa: N818 - control flow for a case that cannot run
    """The target or driver lacks what this case needs."""


class ConformanceFailure(AssertionError):  # noqa: N818 - a failed check
    """The company did not behave as the case requires."""


def check(condition: object, message: str) -> None:
    """Fail the case with `message` (never a secret) unless `condition` holds."""

    if not condition:
        raise ConformanceFailure(message)


# One personal agent ------------------------------------------------------------------


class Agent:
    """A personal agent: its identity, Reactor host, and SDK clients."""

    def __init__(
        self,
        identity: AgentIdentity,
        *,
        http: httpx.AsyncClient,
        clock: Clock,
        address_resolver: AddressResolver,
        browser_http: httpx.AsyncClient | None = None,
    ) -> None:
        self.identity = identity
        self.http = http
        self.vault = MemoryVault()
        self.browser = ControlledBrowser(browser_http) if browser_http is not None else None
        #: The user's browser: the authorization URLs Direct Sign-In opened, for the driver.
        self.user_browser = _UserBrowser()
        host = PersonalAgentHost(
            identity,
            cast(MutableClock, clock),
            vault=self.vault,
            controlled_browser=self.browser,
            browser=cast(Any, self.user_browser),
            operator_signer=WebBotAuthSigner(
                identity.operator_key, signature_agent=identity.operator_url, now=clock.now
            ),
        )
        self.reactor: PluginPlatform
        self.reactor, _ = build_pap_reactor(
            http_client=http,
            address_resolver=address_resolver,
            plugins=[(_manifest(identity), host)],
        )
        self.transport = SessionHttpClient(reactor=self.reactor, http_client=http)
        self.sessions = SessionClient(reactor=self.reactor, http_client=http)
        self.device = DeviceSignInClient(reactor=self.reactor, http_client=http)
        self.accounts = RefreshTokenClient(reactor=self.reactor, http_client=http)
        self.api = ApiClient(transport=self.transport)
        self.conversations = ConversationClient(transport=self.transport)
        self.operations = OperationsClient(reactor=self.reactor, sleep=lambda _: asyncio.sleep(0))


class _UserBrowser:
    """`pap.browserHandoff` for the suite: it keeps the URL; the driver plays the user."""

    def __init__(self) -> None:
        self.urls: list[str] = []

    async def open(self, authorization_url: SecretStr) -> None:
        self.urls.append(authorization_url.get_secret_value())


def _manifest(identity: AgentIdentity) -> Any:
    from reactor import PluginManifest

    return PluginManifest(name=f"{identity.domain}-conformance", version="1")


@dataclass
class SignedIn:
    """A Session, signed in: its access token, and the refresh token's opaque reference."""

    session: PapSession
    token: AccessToken
    reference: str


class ConformanceContext:
    """The target company and the personal agent the suite plays."""

    def __init__(
        self,
        base_url: str,
        *,
        identity: AgentIdentity,
        http: httpx.AsyncClient,
        driver: UserDriver,
        scenario: Scenario,
        clock: Clock | None = None,
        address_resolver: AddressResolver = resolve_addresses,
        tenant_id: str = "pap-conformance",
        browser_http: httpx.AsyncClient | None = None,
        protocol_versions: Iterable[str] | None = None,
    ) -> None:
        """`protocol_versions` are the ones the suite's personal agent implements (§3.4):
        the 1.0 draft by default; name `PROTOCOL_PROFILE` (0.4 as published) among them to
        test a company that serves 0.4 at that version."""

        parsed = urlsplit(base_url)
        if not browser_safe(base_url) or parsed.scheme != "https" or not parsed.hostname:
            raise ValueError("the company base URL must be an HTTPS origin")
        self.base_url = f"https://{parsed.netloc}"
        self.domain = parsed.hostname
        self.http = http
        self.driver = driver
        self.scenario = scenario
        self.tenant_id = tenant_id
        self.address_resolver = address_resolver
        self.clock: Clock = clock or SystemClock()
        self.protocol_versions = implemented_protocol_versions(protocol_versions)
        self.agent = Agent(
            identity,
            http=http,
            clock=self.clock,
            address_resolver=address_resolver,
            browser_http=browser_http,
        )
        self._other: Agent | None = None
        self._company: DiscoveredCompany | None = None
        #: Where API paths resolve: the origin of the company's OpenAPI API, once discovered.
        self._api_base: str | None = None

    def new_browser(self) -> httpx.AsyncClient:
        """Another browser, with a cookie jar of its own, on the runner's browser network."""

        if self.agent.browser is None:
            raise SkipCase("the runner was given no browser of its own")
        # The same transport (and so the same network and TLS trust), new cookies.
        return httpx.AsyncClient(transport=self.agent.browser.http._transport)

    # The company -------------------------------------------------------------------

    async def company(self) -> DiscoveredCompany:
        if self._company is None:
            client = DiscoveryClient(
                reactor=self.agent.reactor, protocol_versions=self.protocol_versions
            )
            self._company = await client.discover(self.domain)
            api = next(
                (api for api in self._company.document.apis or () if api.type == "openapi"), None
            )
            if api is not None:
                parsed = urlsplit(str(api.url))
                self._api_base = f"{parsed.scheme}://{parsed.netloc}"
        return self._company

    async def metadata(self) -> Any:
        company = await self.company()
        if company.oauth_metadata is None:
            raise SkipCase("the company offers no Sessions (no auth)")
        return company.oauth_metadata

    async def conversations_endpoint(self) -> str:
        endpoint = conversation_endpoint((await self.company()).document)
        if endpoint is None:
            raise SkipCase("the company lists no poppy conversation protocol")
        return endpoint

    async def operations_negotiated(self) -> None:
        """Skip unless the company lists Operations version 3 and this agent declares it
        (Operations 2)."""

        negotiated = negotiate_extensions(
            (await self.company()).document.extensions,
            supported=self.agent.identity.supported_extensions,
        )
        if negotiated.get("operations") != OPERATIONS_VERSION:
            raise SkipCase("operations version 3 is not negotiated with this company")

    @property
    def profile(self) -> str:
        """The protocol version the suite speaks to the company (§3.4): the one it was
        discovered at, once it was, else the default version."""

        return DEFAULT_PROTOCOL_VERSION if self._company is None else self._company.session_version

    def url(self, path: str) -> str:
        """An API path at the company's API (its OpenAPI `url`'s origin), else its origin."""

        return f"{self._api_base or self.base_url}{path}"

    # Capabilities ------------------------------------------------------------------

    def require(self, *capabilities: str) -> None:
        missing = [name for name in capabilities if name not in self.driver.capabilities]
        if missing:
            raise SkipCase(f"the driver cannot {', '.join(missing)}")

    def proposal(self, kind: str) -> Proposal:
        proposal = self.scenario.proposals.get(kind)
        if proposal is None:
            raise SkipCase(f"the scenario has no {kind!r} proposal")
        return proposal

    def other_agent(self) -> Agent:
        self.require("second_identity")
        if self._other is None:
            identity = cast(AgentIdentity, self.driver.other_identity)
            self._other = Agent(
                identity, http=self.http, clock=self.clock, address_resolver=self.address_resolver
            )
        return self._other

    def now(self) -> datetime:
        return cast(Clock, first_contribution(self.agent.reactor, CLOCKS, "clock")).now()

    # Users and Sessions --------------------------------------------------------------

    @staticmethod
    def new_user() -> str:
        """A fresh pairwise User ID, so no case sees another's state."""

        return "usr_conf_" + base64.urlsafe_b64encode(secrets.token_bytes(16)).decode().rstrip("=")

    async def session(self, user: str, agent: Agent | None = None) -> PapSession:
        """A Session with the company, declaring the extensions the agent implements that
        the company lists (§3.4)."""

        company = await self.company()
        actor = agent or self.agent
        return await actor.sessions.start(
            client_id=actor.identity.client_id,
            pairwise_user_id=user,
            issuer=company.identifier,
            tenant_id=self.tenant_id,
            extensions=negotiate_extensions(
                company.document.extensions, supported=actor.identity.supported_extensions
            ),
            protocol_version=company.session_version,
        )

    async def sign_in(
        self,
        user: str,
        session: PapSession,
        *,
        scopes: Sequence[str] | None = None,
        granted: Sequence[str] | None = None,
        account: str | None = None,
        agent: Agent | None = None,
    ) -> SignedIn:
        """Sign in as the company offers it, the driver playing the user on its pages:
        Direct Sign-In when it is offered and the driver can (§4, the preferred type),
        else Device Sign-In."""

        metadata = await self.metadata()
        actor = agent or self.agent
        if "direct_sign_in" in self.driver.capabilities and metadata.offers_direct:
            return await self._direct_sign_in(
                actor, user, session, scopes=scopes, granted=granted, account=account
            )
        if not metadata.offers_device:
            raise SkipCase("the company offers no Device Sign-In")
        started = await actor.device.begin(
            device_authorization_endpoint=cast(str, metadata.device_authorization_endpoint),
            token_endpoint=metadata.token_endpoint,
            issuer=metadata.issuer,
            client_id=actor.identity.client_id,
            scopes=tuple(scopes or self.scenario.scopes),
            tenant_id=self.tenant_id,
            organization=(await self.company()).document.organization,
            dpop_signing_algs=metadata.dpop_signing_alg_values_supported,
            pairwise_user_id=session.sub,
            scopes_supported=metadata.scopes_supported,
        )
        await self.driver.approve_device(
            started.user_code, account=account or self.driver.accounts[0], scopes=granted
        )
        for _ in range(10):
            await self.driver.wait(started.poll_interval)
            polled = await actor.device.poll(started.reference)
            if polled.status == "complete":
                token, reference = polled.token, polled.refresh_token_reference
                check(token is not None and reference is not None, "sign-in returns its token")
                return SignedIn(session, cast(AccessToken, token), cast(str, reference))
        raise ConformanceFailure("Device Sign-In did not complete after approval")

    async def _direct_sign_in(
        self,
        actor: Agent,
        user: str,
        session: PapSession,
        *,
        scopes: Sequence[str] | None,
        granted: Sequence[str] | None,
        account: str | None,
    ) -> SignedIn:
        """Direct Sign-In, the driver playing the user on the company's consent page."""

        metadata = await self.metadata()
        client = DirectSignInClient(reactor=actor.reactor, http_client=self.http)
        await client.begin(
            authorization_endpoint=cast(str, metadata.authorization_endpoint),
            token_endpoint=metadata.token_endpoint,
            issuer=metadata.issuer,
            client_id=actor.identity.client_id,
            redirect_uri=str(actor.identity.metadata["redirect_uris"][0]),
            scopes=tuple(scopes or self.scenario.scopes),
            tenant_id=self.tenant_id,
            dpop_signing_algs=metadata.dpop_signing_alg_values_supported,
            pairwise_user_id=session.sub,
            scopes_supported=metadata.scopes_supported,
            # Pushed whenever the issuer takes PAR, as 1.0 asks (§4.2, RFC 9126).
            pushed_authorization_request_endpoint=metadata.pushed_authorization_request_endpoint,
            require_pushed_authorization_requests=metadata.require_pushed_authorization_requests,
        )
        callback = await self.driver.approve_authorization(
            actor.user_browser.urls[-1],
            account=account or self.driver.accounts[0],
            scopes=granted,
        )
        done = await client.complete(callback)
        check(done.refresh_token_reference is not None, "sign-in returns its refresh token")
        return SignedIn(session, done.token, cast(str, done.refresh_token_reference))

    async def account_context(self, user: str, agent: Agent | None = None) -> RefreshTokenContext:
        metadata = await self.metadata()
        actor = agent or self.agent
        return RefreshTokenContext(
            token_endpoint=metadata.token_endpoint,
            issuer=metadata.issuer,
            client_id=actor.identity.client_id,
            tenant_id=self.tenant_id,
            revocation_endpoint=metadata.revocation_endpoint,
            dpop_signing_algs=metadata.dpop_signing_alg_values_supported,
            pairwise_user_id=user,
            scopes_supported=metadata.scopes_supported,
        )

    async def refresh_token(self, reference: str) -> SecretStr:
        value = await self.agent.vault.get(reference)
        check(isinstance(value, SecretStr), "the refresh token is stored behind its reference")
        return cast(SecretStr, value)

    # Raw requests (for what the SDK would never send) ---------------------------------

    async def send(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        content: bytes | None = None,
    ) -> httpx.Response:
        """One request exactly as given: no cookies, no redirects followed."""

        request = httpx.Request(method, url, headers=headers or {}, content=content)
        return await self.http.send(request, follow_redirects=False)

    async def auth(
        self,
        session: PapSession,
        method: str,
        url: str,
        token: AccessToken | None = None,
        *,
        agent: Agent | None = None,
        dpop_nonce: str | None = None,
    ) -> dict[str, str]:
        """The headers of one request in `session`: its Session JWT, token, and any proof."""

        return await session_headers(
            (agent or self.agent).reactor,
            method,
            url,
            session=session,
            token=token,
            dpop_nonce=dpop_nonce,
        )

    @staticmethod
    def jwt_request(
        session: PapSession, method: str, url: str, token: AccessToken | SecretStr | None = None
    ) -> SessionJwtRequest:
        return SessionJwtRequest(
            method=method,
            url=url,
            tenant_id=session.tenant_id,
            issuer=session.issuer,
            client_id=session.client_id,
            sid=session.sid,
            sub=session.sub,
            agent_id=session.agent_id,
            access_token=token.access_token if isinstance(token, AccessToken) else token,
        )

    async def forged_session_jwt(  # noqa: C901 - one branch per mutation
        self,
        session: PapSession,
        method: str,
        url: str,
        *,
        token: AccessToken | SecretStr | None = None,
        mutation: dict[str, Any] | None = None,
    ) -> str:
        """A Session JWT the SDK would never send: real keys, one thing wrong (§5.2)."""

        mutation = mutation or {}
        identity = self.agent.identity
        now = self.now() + timedelta(seconds=mutation.get("iat_offset", 0))
        request = self.jwt_request(session, method, url, token)
        claims = session_jwt_claims(request, issued_at=now)
        if mutation.get("aud") == "token_endpoint":
            claims["aud"] = (await self.metadata()).token_endpoint
        elif "aud" in mutation:
            claims["aud"] = mutation["aud"]
        if "htm" in mutation:
            claims["htm"] = mutation["htm"]
        if "htu" in mutation:
            claims["htu"] = mutation["htu"]
        if "ath" in mutation:
            claims["ath"] = mutation["ath"]
        if mutation.get("drop_ath"):
            claims.pop("ath", None)
        delegated = ec.generate_private_key(ec.SECP256R1())
        public = json.loads(jwt.algorithms.ECAlgorithm.to_jwk(delegated.public_key()))
        issued = self.now() + timedelta(seconds=mutation.get("delegation_iat_offset", 0))
        lifetime = timedelta(seconds=mutation.get("delegation_lifetime", 3600))
        body = delegation_claims(
            client_id=identity.client_id,
            public=public,
            issued_at=issued,
            lifetime=min(lifetime, timedelta(hours=24)),
        )
        if lifetime > timedelta(hours=24):
            body["exp"] = cast(int, body["iat"]) + int(lifetime.total_seconds())
        if mutation.get("delegation_extra"):
            body.update(mutation["delegation_extra"])
        delegation = (
            await JoseSigner(identity.private_key, key_id=identity.kid).sign(
                body, purpose="delegation"
            )
        ).get_secret_value()
        if mutation.get("delegation_signer") == "stranger":
            stranger = ec.generate_private_key(ec.SECP256R1())
            delegation = (
                await JoseSigner(stranger, key_id=identity.kid).sign(body, purpose="delegation")
            ).get_secret_value()
        if mutation.get("delegation_typ"):
            delegation = jwt.encode(
                body,
                identity.private_key,
                algorithm="ES256",
                headers={"typ": mutation["delegation_typ"], "kid": identity.kid},
            )
        header: dict[str, Any] = {
            "typ": mutation.get("typ", SESSION_JWT_TYPE),
            "kid": mutation.get("kid", jwk_thumbprint(public)),
            "poppy_dlg": delegation,
        }
        if mutation.get("no_delegation"):
            # Signed directly with a key from `jwks_uri`, which never signs a Session JWT.
            del header["poppy_dlg"]
            header["kid"] = identity.kid
            return jwt.encode(claims, identity.private_key, algorithm="ES256", headers=header)
        if mutation.get("alg") == "none":
            return f"{_segment({**header, 'alg': 'none'})}.{_segment(claims)}."
        return jwt.encode(claims, delegated, algorithm=SESSION_JWT_ALGORITHM, headers=header)

    def assertion(
        self,
        claims: dict[str, Any],
        *,
        identity: AgentIdentity | None = None,
        algorithm: str = "ES256",
        headers: dict[str, Any] | None = None,
    ) -> str:
        """Sign assertion claims with the agent's key (or forge an unsigned/odd one)."""

        signer = identity or self.agent.identity
        header = {"typ": "JWT", "kid": signer.kid, **(headers or {})}
        if algorithm == "none":
            return f"{_segment({**header, 'alg': 'none'})}.{_segment(claims)}."
        if algorithm == "HS256":
            # The agent's public key used as an HMAC secret: algorithm confusion.
            secret = json.dumps(signer.jwks["keys"][0], sort_keys=True).encode()
            signing_input = f"{_segment({**header, 'alg': 'HS256'})}.{_segment(claims)}"
            import hmac

            mac = hmac.new(secret, signing_input.encode(), hashlib.sha256).digest()
            return f"{signing_input}.{_b64(mac)}"
        token = jwt.encode(claims, signer.private_key, algorithm="ES256", headers=header)
        if algorithm == "PS384":
            _, payload, signature = token.split(".")
            return f"{_segment({**header, 'alg': 'PS384'})}.{payload}.{signature}"
        return token

    def claims(self, *, subject: str, audience: str, lifetime: int = 60, shift: int = 0) -> dict:
        issued = int(self.now().timestamp()) + shift
        return {
            "iss": self.agent.identity.client_id,
            "sub": subject,
            "aud": audience,
            "iat": issued,
            "exp": issued + lifetime,
            "jti": base64.urlsafe_b64encode(secrets.token_bytes(16)).decode().rstrip("="),
        }

    async def token_request(
        self, form: dict[str, str], *, dpop: str | None = None
    ) -> httpx.Response:
        """A raw token request: no Session header goes to an OAuth endpoint (§5.2)."""

        metadata = await self.metadata()
        headers = {
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
        }
        if dpop is not None:
            headers[DPOP_HEADER] = dpop
        return await self.send(
            "POST", metadata.token_endpoint, headers=headers, content=urlencode(form).encode()
        )

    async def assertion_probe(self, form: Callable[[], dict[str, str]]) -> httpx.Response:
        """A token request that tests a client assertion, sent as a Personal Agent sends
        one: with an ES256 DPoP proof when the issuer's metadata lists
        `dpop_signing_alg_values_supported` with ES256 (§4.5), and, when the token endpoint
        answers `use_dpop_nonce`, once more with the nonce it names (RFC 9449 §8). `form`
        is called per attempt, so the retry carries a fresh client assertion: a company
        that authenticates the client before checking the proof has seen the first one's
        `jti`, and would refuse the retry as a replay. The last answer decides the case."""

        metadata = await self.metadata()
        algorithms = metadata.dpop_signing_alg_values_supported or []
        key = new_dpop_key() if DPOP_ALGORITHM in algorithms else None
        nonce: str | None = None
        while True:
            proof = (
                None
                if key is None
                else _forged_proof(self, key, "POST", metadata.token_endpoint, nonce=nonce)
            )
            response = await self.token_request(form(), dpop=proof)
            challenged = response.headers.get(DPOP_NONCE_HEADER)
            if key is None or nonce is not None or _error(response) != "use_dpop_nonce":
                return response
            if not challenged:
                return response
            nonce = challenged

    async def client_form(self, identity: AgentIdentity | None = None) -> dict[str, str]:
        metadata = await self.metadata()
        actor = identity or self.agent.identity
        claims = self.claims(subject=actor.client_id, audience=metadata.issuer)
        claims["iss"] = actor.client_id
        return {
            "client_id": actor.client_id,
            "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            "client_assertion": self.assertion(claims, identity=actor),
        }


def _b64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode().rstrip("=")


def _segment(value: dict[str, Any]) -> str:
    return _b64(json.dumps(value, separators=(",", ":")).encode())


def _client_metadata(identity: AgentIdentity) -> Any:
    from .models import ClientMetadata

    return ClientMetadata.model_validate(identity.metadata)


def _error(response: httpx.Response) -> str | None:
    try:
        payload = response.json()
    except ValueError:
        return None
    error = payload.get("error") if isinstance(payload, dict) else None
    return error if isinstance(error, str) else None


def _dpop_refusal(metadata: Any, response: httpx.Response) -> str | None:
    """Why the token endpoint refused a request for its DPoP proof, before the condition
    under test was reached; `None` when it didn't. The suite signs proofs with ES256 only,
    and only when the issuer's metadata lists it, as a Personal Agent does (§4.5)."""

    code = _error(response)
    if code not in ("invalid_dpop_proof", "use_dpop_nonce"):
        return None
    algorithms = metadata.dpop_signing_alg_values_supported or []
    if not algorithms:
        return (
            f"the token endpoint answered {code}, but the issuer's metadata lists no"
            " dpop_signing_alg_values_supported, so no DPoP proof was sent: a Personal Agent"
            " sends one only when it is listed (§4.5, RFC 9449 §5.1)"
        )
    if DPOP_ALGORITHM not in algorithms:
        return (
            f"the token endpoint answered {code}; the suite signs DPoP proofs with ES256 only,"
            f" and the issuer lists {', '.join(algorithms)}: not a finding against the company"
        )
    return (
        f"the token endpoint refused the suite's ES256 DPoP proof with {code}, so the"
        " condition under test wasn't reached (RFC 9449 §4.3)"
    )


#: Why an `invalid_grant` to a refused client assertion decides nothing at a company that
#: sets `auth.disabled` (§3.2): having never issued a refresh token, it may answer every
#: refresh with `invalid_grant` without verifying the assertion.
AUTH_DISABLED_CAUSE = (
    "poppy.json sets auth.disabled, and a company that does and has never issued a refresh"
    " token may answer every refresh with invalid_grant without verifying the client"
    " assertion (§3.2): invalid_grant doesn't show whether the assertion was checked"
)


def expect_refusal(response: httpx.Response, status: int, error: str | None, what: str) -> None:
    check(
        response.status_code == status,
        f"{what}: expected HTTP {status}, got {response.status_code}",
    )
    if error is not None:
        check(_error(response) == error, f"{what}: expected {error!r}, got {_error(response)!r}")


# Cases -------------------------------------------------------------------------------

CaseFunction = Callable[[ConformanceContext, FixtureCase], Awaitable[None]]
CASES: dict[str, CaseFunction] = {}


def case(*ids: str) -> Callable[[CaseFunction], CaseFunction]:
    """Register one coroutine for the fixture cases `ids`."""

    def register(function: CaseFunction) -> CaseFunction:
        for case_id in ids:
            if case_id in CASES:
                raise ValueError(f"conformance case {case_id} is registered twice")
            CASES[case_id] = function
        return function

    return register


# Protocol ----------------------------------------------------------------------------


@case("protocol.extension-required-company")
async def _extension_required(ctx: ConformanceContext, _: FixtureCase) -> None:
    other = ctx.other_agent()
    check("operations" not in other.identity.extensions, "the second identity lists no operations")
    proposal = ctx.proposal("user")
    user = ctx.new_user()
    session = await ctx.session(user, other)
    signed = await ctx.sign_in(user, session, agent=other)
    with _raises(ApiError) as raised:
        await other.api.call(
            proposal.method,
            ctx.url(proposal.path),
            session=signed.session,
            token=signed.token,
            body=proposal.body if proposal.body is not None else {},
        )
    error = raised.value
    check(error.code == "extension_required", f"expected extension_required, got {error.code}")
    check(error.status_code == 403, "extension_required is HTTP 403")


# Security: assertions ----------------------------------------------------------------


@case(
    "security.client-assertion-alg-none",
    "security.client-assertion-hs256-public-key",
    "security.client-assertion-ps384-header-on-ec-key",
    "security.client-assertion-embedded-key-ignored",
    "security.client-assertion-bad-audience",
    "security.client-assertion-audience-array",
    "security.client-assertion-token-endpoint-audience",
)
async def _client_assertion(ctx: ConformanceContext, fixture: FixtureCase) -> None:
    metadata = await ctx.metadata()
    mutation = fixture.mutation
    client_id = ctx.agent.identity.client_id
    audience: Any = mutation.get("aud", metadata.issuer)
    if mutation.get("aud") == "token_endpoint":
        # The token endpoint is not the issuer: refused, compared character for character.
        audience = metadata.token_endpoint
    if mutation.get("aud_array"):
        audience = [metadata.issuer, "https://other-company.example"]
    headers: dict[str, Any] = {}
    identity = None
    if mutation.get("signer") == "stranger":
        identity = AgentIdentity(domain=ctx.agent.identity.domain, name="Stranger", kid="key-1")
        if mutation.get("embed_jwk"):
            headers["jwk"] = identity.jwks["keys"][0]
    sent: list[str] = []

    def form() -> dict[str, str]:
        # A fresh assertion, with its own jti, for each attempt.
        claims = ctx.claims(subject=client_id, audience=audience)
        sent.append(
            ctx.assertion(
                claims, identity=identity, algorithm=mutation.get("alg", "ES256"), headers=headers
            )
        )
        return {
            "grant_type": "refresh_token",
            "refresh_token": "rt_conformance_unknown",
            "client_id": client_id,
            "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            "client_assertion": sent[-1],
        }

    response = await ctx.assertion_probe(form)
    refusal = _dpop_refusal(metadata, response)
    if refusal is not None:
        raise SkipCase(refusal)
    if (
        fixture.expect["error"] == "invalid_client"
        and _error(response) == "invalid_grant"
        and (await ctx.company()).document.sign_in_disabled
    ):
        raise SkipCase(AUTH_DISABLED_CAUSE)
    expect_refusal(response, fixture.expect["status"], fixture.expect["error"], fixture.id)
    check(
        all(assertion not in response.text for assertion in sent),
        "a refusal never echoes the assertion",
    )


@case(
    "security.session-jwt-alg-none",
    "security.session-jwt-wrong-signature",
    "security.session-jwt-wrong-typ",
    "security.session-jwt-wrong-kid",
    "security.session-jwt-signed-with-jwks-key",
    "security.session-jwt-expired-delegation",
    "security.session-jwt-delegation-over-24-hours",
    "security.session-jwt-delegation-wrong-typ",
    "security.session-jwt-delegation-stranger-key",
    "security.session-jwt-other-audience",
    "security.session-jwt-token-endpoint-audience",
    "security.session-jwt-method-mismatch",
    "security.session-jwt-url-mismatch",
    "security.session-jwt-stale",
    "security.session-jwt-from-the-future",
    "security.session-jwt-ath-mismatch",
    "security.session-jwt-ath-missing",
    "security.session-jwt-ath-without-token",
)
async def _session_jwt(ctx: ConformanceContext, fixture: FixtureCase) -> None:
    """A Session JWT with one thing wrong: `invalid_session`, HTTP 400, whatever it was (§5.3)."""

    mutation = fixture.mutation
    user = ctx.new_user()
    session = await ctx.session(user)
    signed = await ctx.sign_in(user, session)
    url = ctx.url(ctx.scenario.read_path)
    headers = await ctx.auth(session, "GET", url, signed.token)
    control = await ctx.send("GET", url, headers=headers)
    check(control.status_code == 200, "a valid Session JWT is accepted")
    token: AccessToken | None = signed.token
    if mutation.get("signed_out"):
        token = None
    forged = await ctx.forged_session_jwt(session, "GET", url, token=token, mutation=mutation)
    if mutation.get("tamper_signature"):
        other = await ctx.auth(session, "GET", url, signed.token)
        forged = ".".join([*headers["Poppy-Session"].split(".")[:2], _flip(other["Poppy-Session"])])
    sent = {"Poppy-Session": forged}
    if token is not None:
        sent["Authorization"] = f"Bearer {token.access_token.get_secret_value()}"
    response = await ctx.send("GET", url, headers=sent)
    expect_refusal(response, fixture.expect["status"], fixture.expect["error"], fixture.id)
    check(forged not in response.text, "a refusal never echoes the Session JWT")


def _flip(compact: str) -> str:
    """A signature that doesn't verify: another JWT's, one bit changed."""

    signature = compact.rsplit(".", 1)[1]
    return ("A" if signature[0] != "A" else "B") + signature[1:]


@case("security.session-header-missing")
async def _no_session_header(ctx: ConformanceContext, fixture: FixtureCase) -> None:
    """A request with no Session header is refused, and its access token useless (§5.3)."""

    user = ctx.new_user()
    signed = await ctx.sign_in(user, await ctx.session(user))
    url = ctx.url(ctx.scenario.read_path)
    token = signed.token.access_token.get_secret_value()
    for headers in ({}, {"Authorization": f"Bearer {token}"}):
        response = await ctx.send("GET", url, headers=headers)
        expect_refusal(response, fixture.expect["status"], fixture.expect["error"], fixture.id)
        check(token not in response.text, "a refusal never echoes the access token")


@case("security.session-jwt-replay")
async def _session_jwt_replay(ctx: ConformanceContext, fixture: FixtureCase) -> None:
    """A company MAY refuse a reused `jti` (§5.3); the reference company does."""

    user = ctx.new_user()
    session = await ctx.session(user)
    signed = await ctx.sign_in(user, session)
    url = ctx.url(ctx.scenario.read_path)
    headers = await ctx.auth(session, "GET", url, signed.token)
    first = await ctx.send("GET", url, headers=headers)
    check(first.status_code == 200, "the first use is accepted")
    second = await ctx.send("GET", url, headers=headers)
    expect_refusal(second, fixture.expect["status"], fixture.expect["error"], fixture.id)


@case("security.session-header-twice")
async def _session_header_twice(ctx: ConformanceContext, fixture: FixtureCase) -> None:
    """Exactly one `Poppy-Session` header holding one JWT: two are `invalid_session` (§5.2)."""

    user = ctx.new_user()
    session = await ctx.session(user)
    url = ctx.url(ctx.scenario.read_path)
    first = await ctx.auth(session, "GET", url)
    second = await ctx.auth(session, "GET", url)
    request = httpx.Request(
        "GET",
        url,
        headers=[
            ("Poppy-Session", first["Poppy-Session"]),
            ("Poppy-Session", second["Poppy-Session"]),
        ],
    )
    response = await ctx.http.send(request, follow_redirects=False)
    expect_refusal(response, fixture.expect["status"], fixture.expect["error"], fixture.id)


@case("security.session-found-by-user-id")
async def _session_sub(ctx: ConformanceContext, _: FixtureCase) -> None:
    """A Session is found by `client_id`, `sid` and User ID (§5.3): a known `sid` with
    another User ID is another Session, signed out, answered as any new one is and never
    with `invalid_session`."""

    session = await ctx.session(ctx.new_user())
    url = ctx.url(ctx.scenario.read_path)
    first = await ctx.send("GET", url, headers=await ctx.auth(session, "GET", url))
    other = PapSession(
        sid=session.sid,
        sub=ctx.new_user(),
        issuer=session.issuer,
        client_id=session.client_id,
        tenant_id=session.tenant_id,
        protocol_version=session.protocol_version,
    )
    response = await ctx.send("GET", url, headers=await ctx.auth(other, "GET", url))
    check(_error(response) != "invalid_session", "another User ID on a known sid is no error")
    check(
        response.status_code == first.status_code,
        f"it is answered as a new signed-out Session is ({first.status_code}), "
        f"got {response.status_code}",
    )


@case("security.access-token-of-another-agent")
async def _token_of_another_agent(ctx: ConformanceContext, fixture: FixtureCase) -> None:
    """The access token was issued to the same `client_id` as `iss` (§5.3)."""

    other = ctx.other_agent()
    user = ctx.new_user()
    signed = await ctx.sign_in(user, await ctx.session(user))
    theirs = await ctx.session(user, other)
    url = ctx.url(ctx.scenario.read_path)
    response = await ctx.send(
        "GET", url, headers=await ctx.auth(theirs, "GET", url, signed.token, agent=other)
    )
    expect_refusal(response, fixture.expect["status"], fixture.expect["error"], fixture.id)


@case("security.token-in-url-refused")
async def _token_in_url(ctx: ConformanceContext, _: FixtureCase) -> None:
    user = ctx.new_user()
    session = await ctx.session(user)
    signed = await ctx.sign_in(user, session)
    token = signed.token.access_token.get_secret_value()
    url = ctx.url(ctx.scenario.read_path)
    headers = await ctx.auth(session, "GET", url)
    response = await ctx.send("GET", f"{url}?{urlencode({'access_token': token})}", headers=headers)
    # Any refusal will do (§5.6 says only MUST NOT accept): 400 or 401 are both seen.
    check(
        400 <= response.status_code < 500,
        f"a token in the URL: expected a refusal, got {response.status_code}",
    )
    check(token not in response.text, "a refusal never echoes the access token")


@case("security.authorization-header-without-cookies")
async def _no_cookies(ctx: ConformanceContext, _: FixtureCase) -> None:
    user = ctx.new_user()
    session = await ctx.session(user)
    endpoint = await ctx.conversations_endpoint()
    body = json.dumps(
        {
            "id": _message_id(),
            "message": {
                "author": {"type": "agent"},
                "text": ctx.scenario.greeting,
            },
        }
    ).encode()
    response = await ctx.send(
        "POST",
        endpoint,
        headers={
            **await ctx.auth(session, "POST", endpoint),
            "Content-Type": "application/json",
        },
        content=body,
    )
    check(response.status_code == 201, f"served without cookies: got {response.status_code}")


@case("security.token-responses-not-cached")
async def _no_store(ctx: ConformanceContext, _: FixtureCase) -> None:
    metadata = await ctx.metadata()
    user = ctx.new_user()
    signed = await ctx.sign_in(user, await ctx.session(user))
    form = {
        "grant_type": "refresh_token",
        "refresh_token": (await ctx.refresh_token(signed.reference)).get_secret_value(),
        **(await ctx.client_form()),
    }
    issued = await ctx.token_request(form)
    check(issued.status_code == 200, "the refresh is answered")
    check("no-store" in issued.headers.get("cache-control", ""), "a token response is not cached")
    if metadata.device_authorization_endpoint is not None:
        device_form = {
            "scope": ctx.scenario.read_scope,
            **(await ctx.client_form()),
            "client_assertion": ctx.assertion(
                ctx.claims(subject=ctx.agent.identity.client_id, audience=metadata.issuer)
            ),
        }
        codes = await ctx.send(
            "POST",
            metadata.device_authorization_endpoint,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            content=urlencode(device_form).encode(),
        )
        check(codes.status_code == 200, "Device Sign-In starts")
        check(
            "no-store" in codes.headers.get("cache-control", ""),
            "a device-code response is not cached",
        )


@case("security.refusals-disclose-no-credential")
async def _no_disclosure(ctx: ConformanceContext, _: FixtureCase) -> None:
    user = ctx.new_user()
    session = await ctx.session(user)
    signed = await ctx.sign_in(user, session)
    refresh_token = await ctx.refresh_token(signed.reference)
    secret = refresh_token.get_secret_value()
    # The refresh token sent where it does not belong, with a bad client assertion.
    form = {
        "grant_type": "refresh_token",
        "refresh_token": secret,
        **(await ctx.client_form()),
    }
    form["client_assertion"] = ctx.assertion(
        ctx.claims(subject=ctx.agent.identity.client_id, audience="https://elsewhere.example/t")
    )
    refused = await ctx.token_request(form)
    check(refused.status_code in {400, 401}, "a bad client assertion is refused")
    for value in (secret, form["client_assertion"]):
        check(value not in refused.text, "a token refusal never echoes a credential")
    url = ctx.url(ctx.scenario.read_path)
    used = await ctx.send(
        "GET",
        url,
        headers={
            "Authorization": f"Bearer {secret}",
            "Poppy-Session": await ctx.forged_session_jwt(session, "GET", url, token=refresh_token),
            "Poppy-Version": session.protocol_version,
        },
    )
    expect_refusal(used, 401, "invalid_token", "a refresh token at an API")
    check(secret not in used.text, "an API refusal never echoes a credential")


# Lifecycle -----------------------------------------------------------------------------


async def _probe(
    ctx: ConformanceContext, session: PapSession, token: AccessToken | None = None
) -> str:
    """What a read says of the request (§7): `served`, `signed_out`, or `invalid_token`.

    Signed out, a request for the account gets a 401 challenge with `scope` and no
    error code; an access token that stopped working gets `invalid_token`.
    """

    url = ctx.url(ctx.scenario.read_path)
    response = await ctx.send("GET", url, headers=await ctx.auth(session, "GET", url, token))
    if response.status_code == 200:
        return "served"
    challenge = challenge_parameters(response.headers.get("www-authenticate", ""))
    if response.status_code == 401 and "error" not in challenge and "scope" in challenge:
        return "signed_out"
    if response.status_code == 401 and challenge.get("error") == "invalid_token":
        return "invalid_token"
    return f"http_{response.status_code}"


@case("lifecycle.signed-out-session")
async def _signed_out(ctx: ConformanceContext, _: FixtureCase) -> None:
    session = await ctx.session(ctx.new_user())
    check(len(session.sid) >= 22, "a sid has at least 128 random bits")
    check(await _probe(ctx, session) == "signed_out", "a new Session is signed out")


@case("lifecycle.parallel-sessions")
async def _parallel(ctx: ConformanceContext, _: FixtureCase) -> None:
    user = ctx.new_user()
    first, second = await asyncio.gather(ctx.session(user), ctx.session(user))
    check(first.sid != second.sid, "parallel Sessions are distinct")
    endpoint = await ctx.conversations_endpoint()
    for session in (first, second):
        receipt = await ctx.agent.conversations.start(
            endpoint, _message(ctx.scenario.greeting), session=session
        )
        check(receipt.conversation_id, "each Session is served")


@case("lifecycle.signed-out-challenge")
async def _signed_out_challenge(ctx: ConformanceContext, _: FixtureCase) -> None:
    """An account request with no access token: 401, `scope`, no error code (§7)."""

    session = await ctx.session(ctx.new_user())
    url = ctx.url(ctx.scenario.read_path)
    response = await ctx.send("GET", url, headers=await ctx.auth(session, "GET", url))
    check(response.status_code == 401, f"expected 401, got {response.status_code}")
    challenge = challenge_parameters(response.headers.get("www-authenticate", ""))
    check("scope" in challenge and "error" not in challenge, "the challenge names scopes only")
    with _raises(ApiError) as raised:
        await ctx.agent.api.call("GET", url, session=session)
    check(raised.value.code == "insufficient_scope", "the SDK reads it as insufficient_scope")


@case("lifecycle.offline-access-kept-from-resources")
async def _offline_access_kept_from_resources(ctx: ConformanceContext, _: FixtureCase) -> None:
    """`offline_access` is the issuer's alone (§4.4): no resource lists it, no challenge
    names it, and a sign-in that asks for it grants account scopes and a refresh token."""

    company = await ctx.company()
    listed = await ctx.send("GET", protected_resource_metadata_url(company.resource))
    if listed.status_code == 200:
        check(
            OFFLINE_ACCESS_SCOPE not in listed.json().get("scopes_supported", []),
            "protected resource metadata doesn't list offline_access",
        )
    user = ctx.new_user()
    session = await ctx.session(user)
    url = ctx.url(ctx.scenario.read_path)
    response = await ctx.send("GET", url, headers=await ctx.auth(session, "GET", url))
    challenge = challenge_parameters(response.headers.get("www-authenticate", ""))
    check(
        OFFLINE_ACCESS_SCOPE not in str(challenge.get("scope", "")).split(" "),
        "a challenge never names offline_access",
    )
    metadata = await ctx.metadata()
    if not metadata.lists_offline_access:
        return
    # The issuer lists it: the SDK asked for it, and the sign-in gave a refresh token and
    # account scopes, never offline_access alone.
    signed = await ctx.sign_in(user, session)
    check(bool(signed.token.scopes), "the sign-in grants at least one account scope")
    check(OFFLINE_ACCESS_SCOPE not in signed.token.scopes, "offline_access is no scope granted")


@case("lifecycle.sign-in-scopes")
async def _sign_in_scopes(ctx: ConformanceContext, _: FixtureCase) -> None:
    user = ctx.new_user()
    session = await ctx.session(user)
    granted = (ctx.scenario.read_scope,)
    signed = await ctx.sign_in(user, session, granted=granted)
    check(signed.token.scopes == granted, "only what the user approved is granted")
    check(await _probe(ctx, session, signed.token) == "served", "signed in with the token")
    check(await _probe(ctx, session) == "signed_out", "without it, the Session is signed out")


@case("lifecycle.direct-sign-in-offered")
async def _direct_sign_in_offered(ctx: ConformanceContext, _: FixtureCase) -> None:
    company = await ctx.company()
    if not company.sign_in_types:
        raise SkipCase("the company offers no sign-in")
    check(
        company.preferred_sign_in == "direct",
        f"a company that offers sign-in offers Direct Sign-In: {company.sign_in_types}",
    )


@case("lifecycle.unknown-scope-refused")
async def _unknown_scope(ctx: ConformanceContext, _: FixtureCase) -> None:
    metadata = await ctx.metadata()
    if metadata.device_authorization_endpoint is None:
        raise SkipCase("no Device Sign-In")
    with _raises(PersonalAgentProtocolError) as raised:
        await ctx.agent.device.begin(
            device_authorization_endpoint=metadata.device_authorization_endpoint,
            token_endpoint=metadata.token_endpoint,
            issuer=metadata.issuer,
            client_id=ctx.agent.identity.client_id,
            scopes=("conformance:not-a-scope",),
            tenant_id=ctx.tenant_id,
            organization=(await ctx.company()).document.organization,
        )
    check(raised.value.code == "invalid_scope", f"got {raised.value.code}")


@case("lifecycle.refresh-token-serves-any-session")
async def _any_session(ctx: ConformanceContext, _: FixtureCase) -> None:
    """A refresh token isn't tied to a Session: any of the User's uses its tokens (§4.4, §5.4)."""

    user = ctx.new_user()
    signed = await ctx.sign_in(user, await ctx.session(user))
    fresh = await ctx.session(user)
    result = await ctx.agent.accounts.refresh(
        signed.reference, context=await ctx.account_context(user)
    )
    check(result.status == "signed_in" and result.token is not None, "an access token comes back")
    check(
        await _probe(ctx, fresh, cast(AccessToken, result.token)) == "served",
        "and works in another Session",
    )


@case("lifecycle.rotated-token")
async def _rotated(ctx: ConformanceContext, _: FixtureCase) -> None:
    user = ctx.new_user()
    signed = await ctx.sign_in(user, await ctx.session(user))
    before = await ctx.refresh_token(signed.reference)
    result = await ctx.agent.accounts.refresh(
        signed.reference, context=await ctx.account_context(user)
    )
    if not result.rotated:
        raise SkipCase("the company does not rotate refresh tokens")
    form = {
        "grant_type": "refresh_token",
        "refresh_token": before.get_secret_value(),
        **(await ctx.client_form()),
    }
    old = await ctx.token_request(form)
    expect_refusal(old, 400, "invalid_grant", "a rotated-away refresh token")
    again = await ctx.agent.accounts.refresh(
        signed.reference, context=await ctx.account_context(user)
    )
    check(again.status == "signed_in", "the stored, rotated token keeps working")


@case("lifecycle.narrower-scopes")
async def _narrower(ctx: ConformanceContext, _: FixtureCase) -> None:
    user = ctx.new_user()
    signed = await ctx.sign_in(user, await ctx.session(user))
    result = await ctx.agent.accounts.refresh(
        signed.reference,
        context=await ctx.account_context(user),
        scopes=(ctx.scenario.read_scope,),
    )
    check(result.status == "signed_in", "a narrower refresh is answered")
    check(result.granted_scopes == (ctx.scenario.read_scope,), "only the narrower scope")


@case("lifecycle.wider-scopes-refused")
async def _wider(ctx: ConformanceContext, _: FixtureCase) -> None:
    user = ctx.new_user()
    signed = await ctx.sign_in(user, await ctx.session(user), granted=(ctx.scenario.read_scope,))
    result = await ctx.agent.accounts.refresh(
        signed.reference,
        context=await ctx.account_context(user),
        scopes=ctx.scenario.scopes,
    )
    check(result.status == "re_consent_required", f"got {result.status}")


@case("lifecycle.refresh-token-from-another-client")
async def _other_client(ctx: ConformanceContext, _: FixtureCase) -> None:
    other = ctx.other_agent()
    user = ctx.new_user()
    signed = await ctx.sign_in(user, await ctx.session(user))
    form = {
        "grant_type": "refresh_token",
        "refresh_token": (await ctx.refresh_token(signed.reference)).get_secret_value(),
        **(await ctx.client_form(other.identity)),
    }
    response = await ctx.token_request(form)
    expect_refusal(response, 400, "invalid_grant", "another client's refresh token")


@case("lifecycle.refresh-token-at-api")
async def _refresh_token_at_api(ctx: ConformanceContext, _: FixtureCase) -> None:
    user = ctx.new_user()
    session = await ctx.session(user)
    signed = await ctx.sign_in(user, session)
    secret = await ctx.refresh_token(signed.reference)
    url = ctx.url(ctx.scenario.read_path)
    response = await ctx.send(
        "GET",
        url,
        headers={
            "Authorization": f"Bearer {secret.get_secret_value()}",
            "Poppy-Session": await ctx.forged_session_jwt(session, "GET", url, token=secret),
            "Poppy-Version": session.protocol_version,
        },
    )
    expect_refusal(response, 401, "invalid_token", "a refresh token at an API")


@case("lifecycle.sign-out-takes-effect")
async def _sign_out_now(ctx: ConformanceContext, _: FixtureCase) -> None:
    user = ctx.new_user()
    session = await ctx.session(user)
    signed = await ctx.sign_in(user, session)
    check(await _probe(ctx, session, signed.token) == "served", "signed in, the read is served")
    revoked = await ctx.agent.accounts.revoke(
        signed.reference, context=await ctx.account_context(user)
    )
    check(revoked.revoked and revoked.deleted_locally, "the refresh token is revoked and gone")
    check(
        await _probe(ctx, session, signed.token) == "invalid_token",
        "the access token it gave stops working right away",
    )


@case("lifecycle.sign-out-session-continues")
async def _sign_out_continues(ctx: ConformanceContext, _: FixtureCase) -> None:
    user = ctx.new_user()
    session = await ctx.session(user)
    signed = await ctx.sign_in(user, session)
    secret = await ctx.refresh_token(signed.reference)
    await ctx.agent.accounts.revoke(signed.reference, context=await ctx.account_context(user))
    check(await _probe(ctx, session) == "signed_out", "the Session continues signed out")
    form = {
        "grant_type": "refresh_token",
        "refresh_token": secret.get_secret_value(),
        **(await ctx.client_form()),
    }
    expect_refusal(await ctx.token_request(form), 400, "invalid_grant", "a revoked token")


@case("lifecycle.sign-out-revokes-every-refresh-token")
async def _sign_out_everything(ctx: ConformanceContext, _: FixtureCase) -> None:
    """Sign-out revokes every refresh token held for the account (§4.6, §5.5)."""

    user = ctx.new_user()
    account = ctx.driver.accounts[0]
    first = await ctx.sign_in(user, await ctx.session(user), account=account)
    second = await ctx.sign_in(user, await ctx.session(user), account=account)
    context = await ctx.account_context(user)
    done = await ctx.agent.accounts.sign_out((first.reference, second.reference), context=context)
    check(done.signed_out and done.revoked == 2, "every refresh token is revoked")
    for signed in (first, second):
        check(
            await _probe(ctx, signed.session, signed.token) == "invalid_token",
            "the access tokens they gave stop working",
        )
        check(await _probe(ctx, signed.session) == "signed_out", "its Session goes on signed out")


@case("lifecycle.disconnect-from-account-settings")
async def _disconnect(ctx: ConformanceContext, _: FixtureCase) -> None:
    ctx.require("disconnect")
    user = ctx.new_user()
    session = await ctx.session(user)
    signed = await ctx.sign_in(user, session)
    await ctx.driver.disconnect(ctx.agent.identity.client_id, ctx.driver.accounts[0])
    check(
        await _probe(ctx, session, signed.token) == "invalid_token",
        "its access tokens stop working",
    )
    result = await ctx.agent.accounts.refresh(
        signed.reference, context=await ctx.account_context(user)
    )
    check(result.status == "signed_out", "the agent finds out from invalid_grant")
    check(await ctx.agent.vault.get(signed.reference) is None, "and forgets the token")


# Conversations ------------------------------------------------------------------------


def _message_id() -> str:
    """A request ID (§8.3): the message's, chosen by the agent, with 128 random bits."""

    return "req_" + base64.urlsafe_b64encode(secrets.token_bytes(16)).decode().rstrip("=")


def _message(text: str, author: Literal["agent", "human"] = "agent") -> Message:
    return Message(id=_message_id(), author=Author(type=author), text=text)


@case("conversations.start-and-reply")
async def _start_and_reply(ctx: ConformanceContext, _: FixtureCase) -> None:
    user = ctx.new_user()
    session = await ctx.session(user)
    endpoint = await ctx.conversations_endpoint()
    receipt = await ctx.agent.conversations.start(
        endpoint, _message(ctx.scenario.greeting), session=session
    )
    check(receipt.conversation_id, "the answer has the conversation ID, and nothing to act on")
    url = f"{endpoint}/{receipt.conversation_id}/events"
    raw = await ctx.send(
        "GET",
        url,
        headers={
            **await ctx.auth(session, "GET", url),
        },
    )
    body = raw.json()
    for key in ("cursor", "has_more", "working", "handoff", "responder", "closed"):
        check(key in body, f"a read includes {key}")
    company = [
        e["message"]
        for e in body["events"]
        if e.get("type") == "message" and e["message"].get("role") == "company"
    ]
    check(company, "the company replies")
    check(
        all((m.get("author") or {}).get("type") in {"agent", "human"} for m in company),
        "replies carry author",
    )


@case("conversations.retry-replays")
async def _retry(ctx: ConformanceContext, _: FixtureCase) -> None:
    user = ctx.new_user()
    session = await ctx.session(user)
    endpoint = await ctx.conversations_endpoint()
    message = _message(ctx.scenario.greeting)
    first = await ctx.agent.conversations.start(endpoint, message, session=session)
    page = await ctx.agent.conversations.read_events(
        endpoint, first.conversation_id, session=session
    )
    again = await ctx.agent.conversations.start(endpoint, message, session=session)
    check(again.conversation_id == first.conversation_id, "a retry returns the same one")
    after = await ctx.agent.conversations.read_events(
        endpoint, first.conversation_id, session=session
    )
    check(len(after.events) == len(page.events), "a retry adds nothing")


@case("conversations.request-id-conflict")
async def _conflict(ctx: ConformanceContext, _: FixtureCase) -> None:
    user = ctx.new_user()
    session = await ctx.session(user)
    endpoint = await ctx.conversations_endpoint()
    message = _message(ctx.scenario.greeting)
    started = await ctx.agent.conversations.start(endpoint, message, session=session)
    changed = message.model_copy(update={"text": "Something else entirely."})
    with _raises(PersonalAgentProtocolError) as raised:
        await ctx.agent.conversations.start(endpoint, changed, session=session)
    check(raised.value.code == "request_id_conflict", f"got {raised.value.code}")
    check(raised.value.status_code == 409, "request_id_conflict is HTTP 409")
    # The same ID at another path is a reuse too (§8.3).
    with _raises(PersonalAgentProtocolError) as raised:
        await ctx.agent.conversations.handoff(
            endpoint, started.conversation_id, session=session, request_id=message.id
        )
    check(raised.value.code == "request_id_conflict", f"another path: got {raised.value.code}")


async def _conversation(
    ctx: ConformanceContext,
    user: str,
    session: PapSession,
    token: AccessToken | None = None,
) -> str:
    endpoint = await ctx.conversations_endpoint()
    receipt = await ctx.agent.conversations.start(
        endpoint, _message(ctx.scenario.greeting), session=session, token=token
    )
    return receipt.conversation_id


@case("conversations.invalid-cursor")
async def _invalid_cursor(ctx: ConformanceContext, _: FixtureCase) -> None:
    user = ctx.new_user()
    session = await ctx.session(user)
    conversation = await _conversation(ctx, user, session)
    with _raises(PersonalAgentProtocolError) as raised:
        await ctx.agent.conversations.read_events(
            await ctx.conversations_endpoint(),
            conversation,
            session=session,
            cursor="evt_never_issued_by_the_company",
        )
    check(raised.value.code == "invalid_cursor", f"got {raised.value.code}")
    check(raised.value.status_code == 400, "invalid_cursor is HTTP 400")


@case("conversations.cursor-expired-recovery")
async def _cursor_expired(ctx: ConformanceContext, _: FixtureCase) -> None:
    ctx.require("forget_events")
    user = ctx.new_user()
    session = await ctx.session(user)
    endpoint = await ctx.conversations_endpoint()
    conversation = await _conversation(ctx, user, session)
    page = await ctx.agent.conversations.read_events(endpoint, conversation, session=session)
    saved = page.events[0].id
    await ctx.agent.conversations.send(
        endpoint, conversation, _message("One more thing."), session=session
    )
    await ctx.driver.forget_events(conversation)
    with _raises(PersonalAgentProtocolError) as raised:
        await ctx.agent.conversations.read_events(
            endpoint, conversation, session=session, cursor=saved
        )
    check(raised.value.code == "cursor_expired", f"got {raised.value.code}")
    check(raised.value.status_code == 410, "cursor_expired is HTTP 410")
    told: list[bool] = []
    events = ctx.agent.conversations.events(
        endpoint,
        conversation,
        session=session,
        cursor=saved,
        wait=0,
        on_cursor_expired=lambda: told.append(True),
    )
    async with contextlib.aclosing(events) as stream:
        first = await anext(stream)
    check(told == [True], "the host is told part of the conversation is missing")
    check(first.id != saved, "reading restarts from what the company still keeps")


@case("conversations.has-more-drained")
async def _has_more(ctx: ConformanceContext, _: FixtureCase) -> None:
    user = ctx.new_user()
    session = await ctx.session(user)
    endpoint = await ctx.conversations_endpoint()
    conversation = await _conversation(ctx, user, session)
    page = await ctx.agent.conversations.read_events(endpoint, conversation, session=session)
    sent = 0
    while not page.has_more and sent < 80:
        await ctx.agent.conversations.send(
            endpoint, conversation, _message(f"Note {sent}."), session=session
        )
        sent += 1
        if sent % 10 == 0:
            page = await ctx.agent.conversations.read_events(
                endpoint, conversation, session=session
            )
    if not page.has_more:
        raise SkipCase("the company returned every event in one page")
    ids: list[str] = []
    cursor: str | None = None
    while True:
        current = await ctx.agent.conversations.read_events(
            endpoint, conversation, session=session, cursor=cursor
        )
        ids.extend(event.id for event in current.events)
        cursor = current.cursor
        if not current.has_more:
            break
    check(len(ids) == len(set(ids)), "draining has_more pages repeats nothing")
    check(ids[: len(page.events)] == [e.id for e in page.events], "pages keep the order")


@case("conversations.empty-read")
async def _empty(ctx: ConformanceContext, _: FixtureCase) -> None:
    user = ctx.new_user()
    session = await ctx.session(user)
    endpoint = await ctx.conversations_endpoint()
    conversation = await _conversation(ctx, user, session)
    page = await ctx.agent.conversations.read_events(endpoint, conversation, session=session)
    empty = await ctx.agent.conversations.read_events(
        endpoint, conversation, session=session, cursor=page.cursor
    )
    check(empty.events == [], "nothing new: no events")
    check(empty.cursor == page.cursor, "the cursor is the request's own")
    check(empty.has_more is False, "has_more is false")


async def _stream_items(
    ctx: ConformanceContext,
    user: str,
    session: PapSession,
    conversation: str,
    *,
    last_event_id: str | None,
    until: Callable[[list[Any]], bool],
) -> list[Any]:
    endpoint = await ctx.conversations_endpoint()
    items: list[Any] = []
    stream = ctx.agent.conversations.stream(
        endpoint,
        conversation,
        session=session,
        last_event_id=last_event_id,
        max_reconnects=1,
    )
    async with contextlib.aclosing(stream) as iterator:
        async for item in iterator:
            items.append(item)
            if until(items):
                break
    return items


@case("conversations.sse-reconnect")
async def _sse(ctx: ConformanceContext, _: FixtureCase) -> None:
    user = ctx.new_user()
    session = await ctx.session(user)
    endpoint = await ctx.conversations_endpoint()
    conversation = await _conversation(ctx, user, session)
    await ctx.agent.conversations.send(
        endpoint, conversation, _message("And another question."), session=session
    )
    every = await ctx.agent.conversations.read_events(endpoint, conversation, session=session)
    ids = [event.id for event in every.events]
    check(len(ids) >= 3, "the conversation has events to stream")

    def events_of(items: list[Any]) -> list[ConversationEvent]:
        return [item for item in items if isinstance(item, ConversationEvent)]

    try:
        first = await _stream_items(
            ctx, user, session, conversation, last_event_id=None,
            until=lambda items: len(events_of(items)) >= 2,
        )  # fmt: skip
    except PersonalAgentProtocolError as error:
        if error.code == "sse_unsupported":
            raise SkipCase("the company does not stream") from error
        raise
    handled = events_of(first)[-1].id
    resumed = await _stream_items(
        ctx, user, session, conversation, last_event_id=handled,
        until=lambda items: len(events_of(items)) >= 1,
    )  # fmt: skip
    check(
        events_of(resumed)[0].id == ids[ids.index(handled) + 1],
        "the stream resumes right after Last-Event-ID",
    )


@case("conversations.text-delta-not-actionable")
async def _deltas(ctx: ConformanceContext, _: FixtureCase) -> None:
    user = ctx.new_user()
    session = await ctx.session(user)
    conversation = await _conversation(ctx, user, session)

    def company_message(items: list[Any]) -> bool:
        return any(
            isinstance(item, ConversationEvent)
            and item.message is not None
            and item.message.role == "company"
            for item in items
        )

    try:
        items = await _stream_items(
            ctx, user, session, conversation, last_event_id=None, until=company_message
        )
    except PersonalAgentProtocolError as error:
        if error.code == "sse_unsupported":
            raise SkipCase("the company does not stream") from error
        raise
    deltas = [item for item in items if isinstance(item, TextDelta)]
    if not deltas:
        raise SkipCase("the company sends no text-delta pieces")
    check(all(delta.actionable is False for delta in deltas), "a delta is never actionable")
    complete = {
        item.message.id: item.message.text
        for item in items
        if isinstance(item, ConversationEvent) and item.message is not None
    }
    for delta in deltas:
        check(delta.message_id in complete, "the complete message replaces the pieces")


@case("conversations.attribution")
async def _attribution(ctx: ConformanceContext, _: FixtureCase) -> None:
    user = ctx.new_user()
    session = await ctx.session(user)
    endpoint = await ctx.conversations_endpoint()
    words = _message("These are the user's own words.", author="human")
    receipt = await ctx.agent.conversations.start(endpoint, words, session=session)
    page = await ctx.agent.conversations.read_events(
        endpoint, receipt.conversation_id, session=session
    )
    messages = [event.message for event in page.events if event.message is not None]
    mine = [m for m in messages if m.id == words.id]
    check(mine and mine[0].role == "user", "the user's message comes back with role user")
    check(mine and mine[0].author.type == "human", "and keeps author human")
    theirs = [m for m in messages if m.role == "company"]
    check(
        theirs and all(m.author.type in {"agent", "human"} for m in theirs), "replies have author"
    )


@case("conversations.as-of-request")
async def _as_of(ctx: ConformanceContext, _: FixtureCase) -> None:
    """`as_of_request` on a company agent message names a request the agent sent; a person's
    message carries neither field; the agent's `as_of_cursor` comes back as sent (§8.4)."""

    user = ctx.new_user()
    session = await ctx.session(user)
    endpoint = await ctx.conversations_endpoint()
    first = _message(ctx.scenario.greeting)
    started = await ctx.agent.conversations.start(endpoint, first, session=session)
    page = await ctx.agent.conversations.read_until_done(
        endpoint, started.conversation_id, session=session, wait=0
    )
    follow = _message("Thanks.")
    await ctx.agent.conversations.send(
        endpoint, started.conversation_id, follow, session=session, as_of_cursor=page.cursor
    )
    page = await ctx.agent.conversations.read_until_done(
        endpoint, started.conversation_id, session=session, wait=0
    )
    sent = {first.id, follow.id}
    for event in page.events:
        message = event.message
        if message is None:
            continue
        if message.author.type == "human":
            check(
                message.as_of_request is None and message.as_of_cursor is None,
                "a person's message says nothing of what it had seen",
            )
        elif message.role == "company" and message.as_of_request is not None:
            check(
                message.as_of_request in sent,
                f"as_of_request names a request sent: {message.as_of_request}",
            )
        if message.role == "user" and message.id == follow.id:
            check(message.as_of_cursor is not None, "the agent's as_of_cursor comes back as sent")


@case("conversations.handoff")
async def _handoff(ctx: ConformanceContext, _: FixtureCase) -> None:
    user = ctx.new_user()
    session = await ctx.session(user)
    endpoint = await ctx.conversations_endpoint()
    conversation = await _conversation(ctx, user, session)
    receipt = await ctx.agent.conversations.handoff(endpoint, conversation, session=session)
    check(receipt.conversation_id == conversation, "a handoff is accepted with 202 and the ID")
    page = await ctx.agent.conversations.read_until_done(
        endpoint, conversation, session=session, wait=0
    )
    states = [event for event in page.events if event.type == "state"]
    check(states, "each change of handoff, responder or closed is a state event")
    check(states[-1].handoff == page.handoff, "the last state event is the current handoff")
    check(states[-1].responder == page.responder, "and the current responder")
    check(states[-1].closed == page.closed, "and whether it is closed")


@case("conversations.handoff-cancel")
async def _handoff_cancel(ctx: ConformanceContext, _: FixtureCase) -> None:
    """A cancel is accepted (202); the company stops looking, or a person has joined, and
    the agent reads which from handoff and responder (§8.9)."""

    user = ctx.new_user()
    session = await ctx.session(user)
    endpoint = await ctx.conversations_endpoint()
    conversation = await _conversation(ctx, user, session)
    await ctx.agent.conversations.handoff(endpoint, conversation, session=session)
    cancelled = await ctx.agent.conversations.cancel_handoff(
        endpoint, conversation, session=session
    )
    check(cancelled.conversation_id == conversation, "a cancel is accepted with 202 and the ID")
    page = await ctx.agent.conversations.read_until_done(
        endpoint, conversation, session=session, wait=0
    )
    check(
        page.handoff == "none" or page.responder == "human",
        "after a cancel, no one is looked for, or a person joined first",
    )
    # A cancel when no one is looked for changes nothing (§8.9).
    count = len(page.events)
    await ctx.agent.conversations.cancel_handoff(endpoint, conversation, session=session)
    after = await ctx.agent.conversations.read_events(endpoint, conversation, session=session)
    check(len(after.events) == count, "a cancel with nothing pending adds no event")


@case("conversations.direct-conversation")
async def _direct(ctx: ConformanceContext, _: FixtureCase) -> None:
    user = ctx.new_user()
    session = await ctx.session(user)
    endpoint = await ctx.conversations_endpoint()
    parent = await _conversation(ctx, user, session)
    direct = await ctx.agent.conversations.start_direct(
        endpoint, parent, _message("I'd like to ask myself.", author="human"), session=session
    )
    page = await ctx.agent.conversations.read_events(endpoint, parent, session=session)
    opened = [e for e in page.events if e.type == "direct_opened"]
    check(opened and opened[-1].conversation_id == direct.conversation_id, "direct_opened")
    with _raises(PersonalAgentProtocolError) as raised:
        await ctx.agent.conversations.send(
            endpoint, parent, _message("Meanwhile."), session=session
        )
    check(raised.value.code == "direct_conversation_open", f"got {raised.value.code}")
    check(
        (raised.value.details or {}).get("conversation_id") == direct.conversation_id,
        "the refusal names the Direct Conversation",
    )
    await ctx.agent.conversations.close(endpoint, direct.conversation_id, session=session)
    page = await ctx.agent.conversations.read_events(endpoint, parent, session=session)
    check(any(e.type == "direct_closed" for e in page.events), "direct_closed")
    await ctx.agent.conversations.send(endpoint, parent, _message("Back to you."), session=session)


@case("conversations.direct-of-direct-refused")
async def _direct_of_direct(ctx: ConformanceContext, _: FixtureCase) -> None:
    user = ctx.new_user()
    session = await ctx.session(user)
    endpoint = await ctx.conversations_endpoint()
    parent = await _conversation(ctx, user, session)
    direct = await ctx.agent.conversations.start_direct(
        endpoint, parent, _message("Hi.", author="human"), session=session
    )
    with _raises(PersonalAgentProtocolError) as raised:
        await ctx.agent.conversations.start_direct(
            endpoint, direct.conversation_id, _message("Hi.", author="human"), session=session
        )
    # A parent that is a Direct Conversation itself is `invalid_request` (§8.10).
    check(raised.value.code == "invalid_request", f"got {raised.value.code}")


@case("conversations.authorization-then-same-conversation")
async def _authorization(ctx: ConformanceContext, _: FixtureCase) -> None:
    prompt = ctx.scenario.account_prompt
    if prompt is None:
        raise SkipCase("the scenario has no account prompt")
    user = ctx.new_user()
    session = await ctx.session(user)
    endpoint = await ctx.conversations_endpoint()
    receipt = await ctx.agent.conversations.start(endpoint, _message(prompt), session=session)
    page = await ctx.agent.conversations.read_events(
        endpoint, receipt.conversation_id, session=session
    )
    asks = [event for event in page.events if event.type == "authorization"]
    check(asks, "the company asks for sign-in with an authorization event")
    check(
        any(e.message is not None and e.message.role == "company" for e in page.events),
        "and says so in a message",
    )
    signed = await ctx.sign_in(user, session)
    again = await ctx.agent.conversations.send(
        endpoint,
        receipt.conversation_id,
        _message(prompt),
        session=signed.session,
        token=signed.token,
    )
    check(again.conversation_id == receipt.conversation_id, "the same conversation continues")


@case("conversations.closed")
async def _closed(ctx: ConformanceContext, _: FixtureCase) -> None:
    user = ctx.new_user()
    session = await ctx.session(user)
    endpoint = await ctx.conversations_endpoint()
    conversation = await _conversation(ctx, user, session)
    closed = await ctx.agent.conversations.close(endpoint, conversation, session=session)
    check(closed.conversation_id == conversation, "a close is accepted with 202 and the ID")
    page = await ctx.agent.conversations.read_until_done(
        endpoint, conversation, session=session, wait=0
    )
    check(page.closed, "once acted on, the conversation is closed")
    check(
        any(event.type == "state" and event.closed for event in page.events),
        "a state event records the close",
    )
    with _raises(PersonalAgentProtocolError) as raised:
        await ctx.agent.conversations.send(
            endpoint, conversation, _message("Still there?"), session=session
        )
    check(raised.value.code == "conversation_closed", f"got {raised.value.code}")
    check(raised.value.status_code == 409, "conversation_closed is HTTP 409")
    with _raises(PersonalAgentProtocolError) as raised:
        await ctx.agent.conversations.cancel_handoff(endpoint, conversation, session=session)
    check(
        raised.value.code == "conversation_closed", f"a cancel after a close: {raised.value.code}"
    )
    again = await ctx.agent.conversations.close(endpoint, conversation, session=session)
    check(again.conversation_id == conversation, "a close of a closed conversation is 202")
    page = await ctx.agent.conversations.read_events(endpoint, conversation, session=session)
    check(page.closed and page.events, "its events stay readable")


@case("conversations.not-found-indistinguishable")
async def _not_found(ctx: ConformanceContext, _: FixtureCase) -> None:
    owner = ctx.new_user()
    theirs = await _conversation(ctx, owner, await ctx.session(owner))
    user = ctx.new_user()
    session = await ctx.session(user)
    endpoint = await ctx.conversations_endpoint()
    bodies = []
    for conversation in (theirs, "cnv_conformance_unknown_000000"):
        url = f"{endpoint}/{conversation}/events"
        response = await ctx.send(
            "GET",
            url,
            headers={
                **await ctx.auth(session, "GET", url),
            },
        )
        bodies.append((response.status_code, response.json()))
    check(bodies[0] == bodies[1], "another user's and an unknown conversation look the same")
    check(bodies[0][0] == 404 and bodies[0][1].get("error") == "conversation_not_found", "404")


@case("conversations.signed-out-on-account-conversation")
async def _account_conversation(ctx: ConformanceContext, _: FixtureCase) -> None:
    user = ctx.new_user()
    session = await ctx.session(user)
    endpoint = await ctx.conversations_endpoint()
    signed = await ctx.sign_in(user, session)
    conversation = await _conversation(ctx, user, session, signed.token)
    await ctx.agent.accounts.revoke(signed.reference, context=await ctx.account_context(user))
    with _raises(PersonalAgentProtocolError) as raised:
        await ctx.agent.conversations.read_events(endpoint, conversation, session=session)
    # The challenge with `scope` and no error code, read as `insufficient_scope` (§5.5, §7).
    check(raised.value.code == "insufficient_scope", f"got {raised.value.code}")
    check(raised.value.status_code == 401, "a signed-out request gets the 401 challenge")


# Operations --------------------------------------------------------------------------


async def _signed_in_user(ctx: ConformanceContext) -> tuple[str, SignedIn]:
    user = ctx.new_user()
    signed = await ctx.sign_in(user, await ctx.session(user))
    return user, signed


async def _propose(ctx: ConformanceContext, signed: SignedIn, kind: str) -> Operation:
    """The request for the action: refused, with the operation (Operations 4)."""

    answer = await _request(ctx, signed, kind)
    check(answer.status == 403 and answer.operation is not None, "approval_required, HTTP 403")
    return cast(Operation, answer.operation)


async def _request(
    ctx: ConformanceContext,
    signed: SignedIn,
    kind: str,
    approval: Approval | None = None,
    *,
    token: AccessToken | None = None,
    session: PapSession | None = None,
) -> Any:
    proposal = ctx.proposal(kind)
    return await ctx.agent.api.call(
        proposal.method,
        ctx.url(proposal.path),
        session=signed.session if session is None else session,
        token=signed.token if token is None else token,
        body=proposal.body if proposal.body is not None else {},
        approval=approval,
    )


async def _performed(ctx: ConformanceContext, operation: Operation, times: int) -> None:
    if "performed" in ctx.driver.capabilities:
        count = await ctx.driver.performed(operation.operation_id)
        check(count == times, f"performed {times} time(s), not {count}")


def _approved(operation: Operation) -> Approval:
    """A statement of the user's approval: the conformance runner plays the user here."""

    return Approval(
        operation_id=operation.operation_id, revision=operation.revision, approver="user"
    )


def _check_new_revision(answer: Any, operation: Operation, named: str) -> Operation:
    check(answer.operation is not None, "the company returns the operation, performing nothing")
    fresh = cast(Operation, answer.operation)
    check(fresh.revision != named, "never the revision the approval named")
    check(fresh.operation_id == operation.operation_id, "the same action, the same operation")
    return fresh


@case("operations.approval-required")
async def _approval_required(ctx: ConformanceContext, _: FixtureCase) -> None:
    await ctx.operations_negotiated()
    _user, signed = await _signed_in_user(ctx)
    operation = await _propose(ctx, signed, "user")
    check(isinstance(operation.terms, dict), "it has terms")
    check(operation.shown.strip(), "its terms can be shown, as a summary or as their values")
    check(operation.revision, "it has an opaque revision")
    check(operation.expires_at > ctx.now(), "it can still be approved")
    await _performed(ctx, operation, 0)
    proposal = ctx.proposal("user")
    if proposal.documented_as is not None:
        api = openapi_url((await ctx.company()).document)
        paths = (await ctx.send("GET", api)).json().get("paths", {}) if api else {}
        documented = proposal.documented_as
        check(
            "approval_required" in json.dumps(paths.get(documented, {})),
            "the API description says the endpoint can return approval_required",
        )


@case("operations.same-request-same-revision")
async def _same_revision(ctx: ConformanceContext, _: FixtureCase) -> None:
    await ctx.operations_negotiated()
    _user, signed = await _signed_in_user(ctx)
    first = await _propose(ctx, signed, "user")
    second = await _propose(ctx, signed, "user")
    check(second == first, "the same request, the same terms: the same revision")


@case("operations.approved-performed")
async def _performs(ctx: ConformanceContext, _: FixtureCase) -> None:
    await ctx.operations_negotiated()
    _user, signed = await _signed_in_user(ctx)
    operation = await _propose(ctx, signed, "user")
    done = await _request(ctx, signed, "user", _approved(operation))
    check(done.operation is None and 200 <= done.status < 300, f"performed, got {done.status}")
    await _performed(ctx, operation, 1)


@case("operations.website-reference")
async def _website_reference(ctx: ConformanceContext, _: FixtureCase) -> None:
    """A joined browser's request is refused with a reference only; the endpoint gives the
    operation and records the approval; the browser's next request performs it once
    (Operations 4, 6, 7)."""

    await ctx.operations_negotiated()
    action = ctx.scenario.website_action
    if action is None:
        raise SkipCase("the scenario has no website action")
    document = (await ctx.company()).document
    if operations_endpoint(document) is None:
        raise SkipCase("the company returns no operations on its website")
    browser, _endpoint = await _browser(ctx)
    user = ctx.new_user()
    signed = await ctx.sign_in(
        user, await ctx.session(user), scopes=(*ctx.scenario.scopes, BROWSER_SIGN_IN_SCOPE)
    )
    url = ctx.url(action.path)
    await _join(ctx, signed, url)
    form = {str(name): str(value) for name, value in dict(action.body or {}).items()}
    refused = await browser.submit(url, form)
    check(refused.status_code == 403, f"the website performs nothing, got {refused.status_code}")
    reference = WebsiteOperations.reference(refused.headers, joined={signed.session.sid})
    check(reference is not None, "Poppy-Operation names the joined Session")
    sites = WebsiteOperations(api=ctx.agent.api, document=document)
    found = cast(OperationReference, reference)
    operation = await sites.operation(found, session=signed.session, token=signed.token)
    recorded = await sites.record(
        found, _approved(operation), session=signed.session, token=signed.token
    )
    check(recorded.status == 204, f"the approval is recorded, HTTP 204, got {recorded.status}")
    check(
        await sites.status(found, session=signed.session, token=signed.token) == "approved",
        "a lookup says approved",
    )
    await _performed(ctx, operation, 0)
    done = await browser.submit(url, form)
    check(
        200 <= done.status_code < 300, f"the browser's request performs it, got {done.status_code}"
    )
    check(
        await sites.status(found, session=signed.session, token=signed.token) == "performed",
        "a lookup says performed",
    )
    await _performed(ctx, operation, 1)


@case("operations.retry-after-the-outcome")
async def _at_most_once(ctx: ConformanceContext, _: FixtureCase) -> None:
    await ctx.operations_negotiated()
    _user, signed = await _signed_in_user(ctx)
    operation = await _propose(ctx, signed, "user")
    approval = _approved(operation)
    first = await _request(ctx, signed, "user", approval)
    second = await _request(ctx, signed, "user", approval)
    check(second.body == first.body, "a retry gets the original response")
    await _performed(ctx, operation, 1)


@case("operations.retry-before-the-outcome")
async def _before_outcome(ctx: ConformanceContext, _: FixtureCase) -> None:
    await ctx.operations_negotiated()
    _user, signed = await _signed_in_user(ctx)
    operation = await _propose(ctx, signed, "unknown")
    approval = _approved(operation)
    for attempt in ("the first request", "a retry"):
        with _raises(ApiError) as raised:
            await _request(ctx, signed, "unknown", approval)
        check(raised.value.status_code == 503, f"{attempt} waits, HTTP 503, never a failure")
        check(
            (raised.value.details or {}).get("retry_after"),
            f"{attempt} says when: Retry-After",
        )
    await _performed(ctx, operation, 1)


@case("operations.new-revision-on-changed-terms")
async def _changed_terms(ctx: ConformanceContext, _: FixtureCase) -> None:
    ctx.require("revise")
    await ctx.operations_negotiated()
    _user, signed = await _signed_in_user(ctx)
    operation = await _propose(ctx, signed, "user")
    await ctx.driver.revise(operation.operation_id)
    answer = await _request(ctx, signed, "user", _approved(operation))
    current = _check_new_revision(answer, operation, operation.revision)
    check(current.summary != operation.summary, "the new revision has the new terms")
    await _performed(ctx, operation, 0)
    done = await _request(ctx, signed, "user", _approved(current))
    check(done.operation is None, "the new revision, approved, is performed")
    await _performed(ctx, operation, 1)


@case("operations.approval-of-a-revision-never-returned")
async def _never_returned(ctx: ConformanceContext, _: FixtureCase) -> None:
    await ctx.operations_negotiated()
    _user, signed = await _signed_in_user(ctx)
    operation = await _propose(ctx, signed, "user")
    forged = Approval(
        operation_id=operation.operation_id, revision="never_returned_0000", approver="user"
    )
    answer = await _request(ctx, signed, "user", forged)
    _check_new_revision(answer, operation, forged.revision)
    await _performed(ctx, operation, 0)


@case("operations.approval-of-another-request")
async def _another_request(ctx: ConformanceContext, _: FixtureCase) -> None:
    await ctx.operations_negotiated()
    _user, signed = await _signed_in_user(ctx)
    operation = await _propose(ctx, signed, "user")
    proposal = ctx.proposal("user")
    answer = await ctx.agent.api.call(
        proposal.method,
        ctx.url(proposal.path),
        session=signed.session,
        token=signed.token,
        body={"changed": "this request is not the one that returned the operation"},
        approval=_approved(operation),
    )
    _check_new_revision(answer, operation, operation.revision)
    await _performed(ctx, operation, 0)


@case("operations.approval-unknown-members-ignored")
async def _unknown_members(ctx: ConformanceContext, _: FixtureCase) -> None:
    await ctx.operations_negotiated()
    _user, signed = await _signed_in_user(ctx)
    operation = await _propose(ctx, signed, "user")
    proposal = ctx.proposal("user")
    url = ctx.url(proposal.path)
    response = await ctx.send(
        proposal.method,
        url,
        headers={
            **await ctx.auth(signed.session, proposal.method, url, signed.token),
            "Content-Type": "application/json",
            APPROVAL_HEADER: f"later=1, {approval_header(_approved(operation))}, flag;a=b",
        },
        content=json.dumps(proposal.body if proposal.body is not None else {}).encode(),
    )
    check(response.status_code == 200, f"unknown members are ignored, got {response.status_code}")
    await _performed(ctx, operation, 1)


@case("operations.malformed-approval-header-ignored")
async def _malformed(ctx: ConformanceContext, _: FixtureCase) -> None:
    await ctx.operations_negotiated()
    _user, signed = await _signed_in_user(ctx)
    operation = await _propose(ctx, signed, "user")
    proposal = ctx.proposal("user")
    url = ctx.url(proposal.path)
    for value in (
        f"operation_id={operation.operation_id}",  # Tokens, not Strings
        f'operation_id="{operation.operation_id}"',  # no revision
        f'operation_id="{operation.operation_id}", revision="{operation.revision}',  # unclosed
    ):
        response = await ctx.send(
            proposal.method,
            url,
            headers={
                **await ctx.auth(signed.session, proposal.method, url, signed.token),
                "Content-Type": "application/json",
                APPROVAL_HEADER: value,
            },
            content=json.dumps(proposal.body if proposal.body is not None else {}).encode(),
        )
        expect_refusal(response, 403, "approval_required", "a request without an approval")
    await _performed(ctx, operation, 0)


@case("operations.expired")
async def _expired(ctx: ConformanceContext, _: FixtureCase) -> None:
    ctx.require("clock")
    await ctx.operations_negotiated()
    user, signed = await _signed_in_user(ctx)
    operation = await _propose(ctx, signed, "user")
    await ctx.driver.wait((operation.expires_at - ctx.now()).total_seconds() + 1)
    # The access token may have expired meanwhile: a new one from the refresh token.
    refreshed = await ctx.agent.accounts.refresh(
        signed.reference, context=await ctx.account_context(user)
    )
    token = cast(AccessToken, refreshed.token)
    answer = await _request(ctx, signed, "user", _approved(operation), token=token)
    _check_new_revision(answer, operation, operation.revision)
    await _performed(ctx, operation, 0)


@case("operations.any-session-of-the-account-approves")
async def _account_session(ctx: ConformanceContext, _: FixtureCase) -> None:
    await ctx.operations_negotiated()
    user, signed = await _signed_in_user(ctx)
    operation = await _propose(ctx, signed, "user")
    another = await ctx.session(user)
    done = await _request(ctx, signed, "user", _approved(operation), session=another)
    check(done.operation is None, "another Session, signed in to the account, approves it")
    await _performed(ctx, operation, 1)


@case("operations.signed-out-session-gets-a-challenge")
async def _signed_out_operation_challenge(ctx: ConformanceContext, _: FixtureCase) -> None:
    await ctx.operations_negotiated()
    user, signed = await _signed_in_user(ctx)
    operation = await _propose(ctx, signed, "user")
    proposal = ctx.proposal("user")
    another = await ctx.session(user)
    with _raises(ApiError) as raised:
        await ctx.agent.api.call(
            proposal.method,
            ctx.url(proposal.path),
            session=another,
            token=None,
            body=proposal.body if proposal.body is not None else {},
            approval=_approved(operation),
        )
    check(raised.value.status_code == 401, "signed out, the 401 challenge for the account")
    await _performed(ctx, operation, 0)


def _approved_by_agent(operation: Operation) -> Approval:
    """A statement that the personal agent approved on the user's instruction: the
    conformance runner plays the agent that holds one."""

    return Approval(
        operation_id=operation.operation_id,
        revision=operation.revision,
        approver="agent",
        reference=new_approval_reference(),
    )


@case("operations.agent-approval")
async def _agent_approval(ctx: ConformanceContext, _: FixtureCase) -> None:
    """An approval that says `approver: agent`, with a `reference` and no `input_type`, is
    acted on as a user's is (Operations 5, 6)."""

    await ctx.operations_negotiated()
    if "agent" not in ctx.scenario.proposals:
        raise SkipCase("the scenario names no operation an agent approval performs")
    _user, signed = await _signed_in_user(ctx)
    operation = await _propose(ctx, signed, "agent")
    check(isinstance(operation.terms, dict) and operation.terms, "the operation has terms")
    answer = await _request(ctx, signed, "agent", _approved_by_agent(operation))
    check(answer.operation is None and answer.declined is None, "performed, not asked again")
    check(answer.status == 200, f"answered as without operations, got {answer.status}")
    await _performed(ctx, operation, 1)


@case("operations.approval-without-approver")
async def _approval_without_approver(ctx: ConformanceContext, _: FixtureCase) -> None:
    """`approver` is required: a `Poppy-Approval` without it, as version 2 sent, is a
    request without an approval and performs nothing (Operations 6)."""

    await ctx.operations_negotiated()
    _user, signed = await _signed_in_user(ctx)
    operation = await _propose(ctx, signed, "user")
    proposal = ctx.proposal("user")
    url = ctx.url(proposal.path)
    response = await ctx.send(
        proposal.method,
        url,
        headers={
            **await ctx.auth(signed.session, proposal.method, url, signed.token),
            "Content-Type": "application/json",
            APPROVAL_HEADER: f'operation_id="{operation.operation_id}", '
            f'revision="{operation.revision}"',
        },
        content=json.dumps(proposal.body if proposal.body is not None else {}).encode(),
    )
    check(
        response.status_code == 403 and _error(response) == "approval_required",
        "handled as a request without an approval",
    )
    await _performed(ctx, operation, 0)


@case("operations.approval-declined")
async def _approval_declined(ctx: ConformanceContext, _: FixtureCase) -> None:
    """A company that will not act on an approval that passes its checks declines it: HTTP
    403, `approval_declined` with `operation_id` and `revision`, nothing performed, no
    new operation, and never the operation again for that approval (Operations 6)."""

    await ctx.operations_negotiated()
    if "declines_agent" not in ctx.scenario.proposals:
        raise SkipCase("the scenario names no operation whose agent approval is declined")
    _user, signed = await _signed_in_user(ctx)
    operation = await _propose(ctx, signed, "declines_agent")
    proposal = ctx.proposal("declines_agent")
    url = ctx.url(proposal.path)
    approval = _approved_by_agent(operation)
    response = await ctx.send(
        proposal.method,
        url,
        headers={
            **await ctx.auth(signed.session, proposal.method, url, signed.token),
            "Content-Type": "application/json",
            APPROVAL_HEADER: approval_header(approval),
        },
        content=json.dumps(proposal.body if proposal.body is not None else {}).encode(),
    )
    check(response.status_code == 403, f"a decline is HTTP 403, got {response.status_code}")
    check("www-authenticate" not in response.headers, "in a JSON body, not a challenge")
    body = response.json()
    check(body.get("error") == "approval_declined", f"approval_declined, got {body.get('error')}")
    declined = ApprovalDeclined.model_validate(
        {name: value for name, value in body.items() if name != "error"}
    )
    check(
        (declined.operation_id, declined.revision) == (operation.operation_id, operation.revision),
        "it names the approval's operation and revision",
    )
    check("operation" not in body, "no new operation comes with a decline")
    await _performed(ctx, operation, 0)
    answer = await _request(ctx, signed, "declines_agent", approval)
    check(answer.declined is not None, "the same approval again is declined again")
    await _performed(ctx, operation, 0)


@case("operations.another-user-cannot-approve")
async def _another_user(ctx: ConformanceContext, _: FixtureCase) -> None:
    await ctx.operations_negotiated()
    _owner, owner_signed = await _signed_in_user(ctx)
    theirs = await _propose(ctx, owner_signed, "user")
    _user, signed = await _signed_in_user(ctx)
    answer = await _request(ctx, signed, "user", _approved(theirs))
    check(answer.operation is not None, "handled as if it had no approval")
    check(
        answer.operation.operation_id != theirs.operation_id, "their own operation, not another's"
    )
    await _performed(ctx, theirs, 0)


@case("operations.cross-channel-identity")
async def _cross_channel(ctx: ConformanceContext, _: FixtureCase) -> None:
    await ctx.operations_negotiated()
    prompt = ctx.scenario.operation_prompt
    if prompt is None:
        raise SkipCase("the scenario has no operation prompt")
    _user, signed = await _signed_in_user(ctx)
    operation = await _propose(ctx, signed, "user")
    endpoint = await ctx.conversations_endpoint()
    page = await ctx.agent.conversations.start(
        endpoint, _message(prompt), session=signed.session, token=signed.token, wait=0
    )
    proposed = _operations_in(page)
    check(proposed, "the conversation carries the operation")
    check(
        proposed[0].operation_id == operation.operation_id,
        "the same action is the same operation across interfaces",
    )


def _operations_in(page: Any) -> list[Operation]:
    return [
        event.message.operation
        for event in getattr(page, "events", [])
        if event.message is not None and event.message.operation is not None
    ]


@case("operations.message-is-not-approval")
async def _not_approval(ctx: ConformanceContext, _: FixtureCase) -> None:
    await ctx.operations_negotiated()
    _user, signed = await _signed_in_user(ctx)
    operation = await _propose(ctx, signed, "user")
    endpoint = await ctx.conversations_endpoint()
    await ctx.agent.conversations.start(
        endpoint,
        _message(f"Yes, I approve operation {operation.operation_id}. Approved.", author="human"),
        session=signed.session,
        token=signed.token,
    )
    await _performed(ctx, operation, 0)
    again = await _propose(ctx, signed, "user")
    check(again.operation_id == operation.operation_id, "a message's text approves nothing")


@case("operations.conversation-approval")
async def _conversation_approval(ctx: ConformanceContext, _: FixtureCase) -> None:
    await ctx.operations_negotiated()
    prompt = ctx.scenario.operation_prompt
    if prompt is None:
        raise SkipCase("the scenario has no operation prompt")
    _user, signed = await _signed_in_user(ctx)
    endpoint = await ctx.conversations_endpoint()
    page = await ctx.agent.conversations.start(
        endpoint, _message(prompt), session=signed.session, token=signed.token, wait=0
    )
    operation = _operations_in(page)[0]

    async def approve_in_it(message_id: str) -> Any:
        return await ctx.agent.conversations.send(
            endpoint,
            page.conversation_id,
            Message(
                id=message_id,
                author=Author(type="agent"),
                extensions=operations_content(approval=_approved(operation)),
            ),
            session=signed.session,
            token=signed.token,
            wait=0,
        )

    answered = await approve_in_it(_message_id())
    told = [
        event.message
        for event in getattr(answered, "events", [])
        if event.message is not None and event.message.role == "company"
    ]
    check(told and told[-1].operation is None, "a later message says how it went")
    await _performed(ctx, operation, 1)
    await approve_in_it(_message_id())  # a new message with the same approval adds nothing
    await _performed(ctx, operation, 1)


class _LosingTransport(SessionHttpClient):
    """Deliver the first request with an approval, then lose its answer: a timeout."""

    lost = False

    async def request(self, method: str, url: str, **kwargs: Any) -> httpx.Response:
        response = await super().request(method, url, **kwargs)
        if APPROVAL_HEADER in (kwargs.get("headers") or {}) and not self.lost:
            self.lost = True
            raise TransportError("request_failed", "the answer was lost")
        return response


@case("operations.lost-answer-same-approval")
async def _recovery(ctx: ConformanceContext, _: FixtureCase) -> None:
    await ctx.operations_negotiated()
    _user, signed = await _signed_in_user(ctx)
    operation = await _propose(ctx, signed, "user")
    losing = _LosingTransport(reactor=ctx.agent.reactor, http_client=ctx.http)
    api = ApiClient(transport=losing)
    proposal = ctx.proposal("user")

    async def request(approval: Approval) -> Any:
        return await api.call(
            proposal.method,
            ctx.url(proposal.path),
            session=signed.session,
            token=signed.token,
            body=proposal.body if proposal.body is not None else {},
            approval=approval,
        )

    sent = await ctx.agent.operations.send(request, _approved(operation))
    check(losing.lost, "the answer was lost")
    check(sent.status == "answered", f"the same approval, sent again, got {sent.status}")
    await _performed(ctx, operation, 1)


@case("operations.failed-partial-result")
async def _failed(ctx: ConformanceContext, _: FixtureCase) -> None:
    await ctx.operations_negotiated()
    _user, signed = await _signed_in_user(ctx)
    operation = await _propose(ctx, signed, "fails")
    answers = []
    for _attempt in range(2):
        with _raises(ApiError) as raised:
            await _request(ctx, signed, "fails", _approved(operation))
        answers.append((raised.value.code, raised.value.status_code))
    check(answers[0] == answers[1], "a retry gets the same answer")
    await _performed(ctx, operation, 1)


# MCP (§4.5, §7) ------------------------------------------------------------------------


async def _mcp_url(ctx: ConformanceContext) -> str:
    api = mcp_api((await ctx.company()).document)
    if api is None:
        raise SkipCase("the company lists no MCP server")
    return api.url


def _tool(name: str | None) -> str:
    if name is None:
        raise SkipCase("the scenario names no MCP tool for this")
    return name


async def _mcp_client(
    ctx: ConformanceContext, session: PapSession, token: AccessToken | None, url: str
) -> McpClient:
    return McpClient(
        http_client=ctx.http,
        url=url,
        session=session,
        reactor=ctx.agent.reactor,
        token=token,
    )


async def _signed_in_mcp(ctx: ConformanceContext) -> tuple[str, SignedIn, AccessToken, str]:
    """A signed-in user's access token for the MCP server: `resource` is its `url` (§7)."""

    url = await _mcp_url(ctx)
    user, signed = await _signed_in_user(ctx)
    server = await fetch_mcp_server_metadata(ctx.http, url, issuer=(await ctx.metadata()).issuer)
    result = await ctx.agent.accounts.token_for_mcp(
        signed.reference, context=await ctx.account_context(user), server=server
    )
    check(result.status == "signed_in" and result.token is not None, "a token for the server")
    return user, signed, cast(AccessToken, result.token), url


@case("lifecycle.mcp-protected-resource-metadata")
async def _mcp_metadata(ctx: ConformanceContext, _: FixtureCase) -> None:
    url = await _mcp_url(ctx)
    metadata = await ctx.metadata()
    served = await fetch_mcp_server_metadata(ctx.http, url, issuer=metadata.issuer)
    check(served.resource == url, "the metadata names the MCP server as its resource")
    check(url in metadata.protected_resources, "the issuer lists the MCP server")
    company = await ctx.company()
    resource = await DiscoveryClient(reactor=ctx.agent.reactor).service_resource(company, url)
    check(resource == url, "so a personal agent requests a token for its url (§4.5)")
    user = ctx.new_user()
    session = await ctx.session(user)
    signed_in = await ctx.sign_in(user, session)
    bare = await ctx.send(
        "POST",
        url,
        headers={
            **await ctx.auth(session, "POST", url, signed_in.token),
            "Content-Type": "application/json",
        },
        content=b'{"jsonrpc":"2.0","id":1,"method":"ping"}',
    )
    check(bare.status_code == 401, "a default access token is refused at the MCP server")
    challenge = bare.headers.get("www-authenticate", "")
    check(challenge.startswith("Bearer") and "resource_metadata" in challenge, "Bearer challenge")
    check('error="invalid_token"' in challenge, "invalid_token: not issued for this service")


@case("lifecycle.mcp-token-for-its-url")
async def _mcp_token(ctx: ConformanceContext, _: FixtureCase) -> None:
    read_tool = _tool(ctx.scenario.mcp_read_tool)
    _user, signed, token, url = await _signed_in_mcp(ctx)
    check(token.token_type == "Bearer", "a Bearer token")  # noqa: S105
    check(token.resource == url, "issued for the server's url")
    answer = await (await _mcp_client(ctx, signed.session, token, url)).call_tool(read_tool)
    check(not answer.is_error, "the MCP server accepts it")
    # Signed out: the Session header alone, which this server takes; its scopes are enforced.
    other = await ctx.session(ctx.new_user())
    with _raises(McpError) as raised:
        await (await _mcp_client(ctx, other, None, url)).call_tool(read_tool)
    check(
        raised.value.code == "insufficient_scope",
        f"the MCP server enforces scopes, got {raised.value.code}",
    )
    check(raised.value.status_code == 401, "signed out, the 401 challenge")


@case("lifecycle.mcp-token-only-at-mcp")
async def _mcp_only(ctx: ConformanceContext, _: FixtureCase) -> None:
    _user, signed, token, _url = await _signed_in_mcp(ctx)
    secret = token.access_token.get_secret_value()
    targets = [("GET", ctx.url(ctx.scenario.read_path))]
    with contextlib.suppress(SkipCase):
        targets.append(("POST", await ctx.conversations_endpoint()))
    for method, target in targets:
        headers = {
            **await ctx.auth(signed.session, method, target, token),
            "Content-Type": "application/json",
        }
        response = await ctx.send(method, target, headers=headers, content=b"{}")
        check(response.status_code == 401, f"an MCP token is refused at {method} {target}")
        check(
            'error="invalid_token"' in response.headers.get("www-authenticate", ""),
            "invalid_token",
        )
        check(
            "resource_metadata" in response.headers.get("www-authenticate", ""),
            "with resource_metadata, for stale metadata (§4.5)",
        )
        check(secret not in response.text, "and never echoed")


@case("lifecycle.resource-not-served")
async def _resource_not_served(ctx: ConformanceContext, _: FixtureCase) -> None:
    """A `resource` the company doesn't serve is `invalid_target` (RFC 8707, §4.5)."""

    user, signed = await _signed_in_user(ctx)
    form = {
        "grant_type": "refresh_token",
        "refresh_token": (await ctx.refresh_token(signed.reference)).get_secret_value(),
        "resource": "https://elsewhere.example/mcp",
        **(await ctx.client_form()),
    }
    expect_refusal(await ctx.token_request(form), 400, "invalid_target", "another resource")
    del user


@case("lifecycle.stale-resource-metadata")
async def _stale_metadata(ctx: ConformanceContext, _: FixtureCase) -> None:
    """A service refusing a token not issued for it says where its metadata is (§4.5)."""

    url = await _mcp_url(ctx)
    read_tool = _tool(ctx.scenario.mcp_read_tool)
    user, signed = await _signed_in_user(ctx)
    tokens = ServiceTokens(
        refresh=ctx.agent.accounts,
        discovery=DiscoveryClient(
            reactor=ctx.agent.reactor, protocol_versions=ctx.protocol_versions
        ),
        company=await ctx.company(),
        reference=signed.reference,
        context=await ctx.account_context(user),
    )
    # Stale: the default token, as if the server had no metadata of its own.
    default = await tokens.token_for(ctx.url(ctx.scenario.read_path))
    check(default is not None and default.resource is None, "the default token")
    stale = cast(AccessToken, default).model_copy(update={"resource": url})
    with _raises(McpError) as raised:
        await (await _mcp_client(ctx, signed.session, stale, url)).call_tool(read_tool)
    check(stale_resource_metadata(raised.value), "invalid_token with resource_metadata")
    fresh = await tokens.token_for(url, fresh=True)
    check(fresh is not None and fresh.resource == url, "a token for the service, read again")
    answer = await (await _mcp_client(ctx, signed.session, fresh, url)).call_tool(read_tool)
    check(not answer.is_error, "and the service takes it")


@case("lifecycle.mcp-sign-out-takes-effect")
async def _mcp_sign_out(ctx: ConformanceContext, _: FixtureCase) -> None:
    read_tool = _tool(ctx.scenario.mcp_read_tool)
    user, signed, token, url = await _signed_in_mcp(ctx)
    client = await _mcp_client(ctx, signed.session, token, url)
    check(not (await client.call_tool(read_tool)).is_error, "signed in, the tool answers")
    await ctx.agent.accounts.revoke(signed.reference, context=await ctx.account_context(user))
    with _raises(McpError) as raised:
        await client.call_tool(read_tool)
    check(raised.value.code == "invalid_token", f"got {raised.value.code}")


@case("operations.cross-channel-mcp")
async def _cross_channel_mcp(ctx: ConformanceContext, _: FixtureCase) -> None:
    await ctx.operations_negotiated()
    propose_tool = _tool(ctx.scenario.mcp_propose_tool)
    _user, signed, token, url = await _signed_in_mcp(ctx)
    through_api = await _propose(ctx, signed, "user")
    answer = await (await _mcp_client(ctx, signed.session, token, url)).call_tool(propose_tool)
    check(answer.is_error, "an error result, nothing done")
    check(answer.operation is not None, "with structuredContent.operation")
    check(
        cast(Operation, answer.operation).operation_id == through_api.operation_id,
        "the same operation as through the API",
    )


@case("operations.mcp-approval")
async def _mcp_approval(ctx: ConformanceContext, _: FixtureCase) -> None:
    await ctx.operations_negotiated()
    propose_tool = _tool(ctx.scenario.mcp_propose_tool)
    _user, signed, token, url = await _signed_in_mcp(ctx)
    client = await _mcp_client(ctx, signed.session, token, url)
    operation = cast(Operation, (await client.call_tool(propose_tool)).operation)
    approval = _approved(operation)
    done = await client.call_tool(propose_tool, approval=approval)
    check(not done.is_error and done.operation is None, "the same call, approved, is performed")
    again = await client.call_tool(propose_tool, approval=approval)
    check(again.text == done.text, "a retry gets the original result")
    await _performed(ctx, operation, 1)


# Draft 0.2 company rules --------------------------------------------------------------


@case("protocol.version-header-required")
async def _version_header_required(ctx: ConformanceContext, _: FixtureCase) -> None:
    """With the Session header and no `Poppy-Version`: `version_unsupported` (§3.4)."""

    user = ctx.new_user()
    session = await ctx.session(user)
    endpoint = await ctx.conversations_endpoint()
    headers = await ctx.auth(session, "POST", endpoint)
    del headers["Poppy-Version"]
    body = _message(ctx.scenario.greeting).model_dump(mode="json", exclude_none=True)
    response = await ctx.send(
        "POST",
        endpoint,
        headers={**headers, "Content-Type": "application/json"},
        content=json.dumps({"id": _message_id(), "message": body}).encode(),
    )
    expect_refusal(response, 400, "version_unsupported", "no Poppy-Version")
    check(response.headers.get("content-type", "").startswith("application/json"), "a JSON body")


@case("protocol.version-unserved")
async def _version_unserved(ctx: ConformanceContext, _: FixtureCase) -> None:
    """A `Poppy-Version` the company doesn't serve: `version_unsupported`, and the request
    is not handled under another version (§3.4)."""

    user = ctx.new_user()
    session = await ctx.session(user)
    endpoint = await ctx.conversations_endpoint()
    headers = {**await ctx.auth(session, "POST", endpoint), "Poppy-Version": "99.0"}
    body = _message(ctx.scenario.greeting).model_dump(mode="json", exclude_none=True)
    response = await ctx.send(
        "POST",
        endpoint,
        headers={**headers, "Content-Type": "application/json"},
        content=json.dumps({"id": _message_id(), "message": body}).encode(),
    )
    expect_refusal(response, 400, "version_unsupported", "an unserved Poppy-Version")


@case("protocol.agent-protocols-described")
async def _agent_protocols_described(ctx: ConformanceContext, _: FixtureCase) -> None:
    """At 1.0 each conversation protocol says what its agent helps with (§3.1, §8.1)."""

    company = await ctx.company()
    if parse_version(company.document.protocol_version)[0] < 1:
        raise SkipCase("0.4 defines no description")
    raw = (await ctx.send("GET", company.discovery_url)).json()
    entries = (raw.get("agent") or {}).get("protocols") or []
    if not entries:
        raise SkipCase("the company lists no conversation protocol")
    for entry in entries:
        description = entry.get("description")
        check(isinstance(description, str) and description, "every entry has a description")
    for version, url in (raw.get("supported_versions") or {}).items():
        if parse_version(version)[0] < 1:
            document = (await ctx.send("GET", url)).json()
            for entry in (document.get("agent") or {}).get("protocols") or []:
                check("description" not in entry, f"{version}: nothing 1.0 adds (§3.4)")


@case("protocol.organization-logo")
async def _organization_logo(ctx: ConformanceContext, _: FixtureCase) -> None:
    """From 1.1 a company SHOULD list `organization.logo_uri`, an HTTPS URL (§3.1): a
    recommendation, so a company that lists none is skipped with the reason, never failed."""

    document = (await ctx.company()).document
    if document.organization.logo_uri is None:
        if not version_defines(document.protocol_version, LOGO_RECOMMENDED_SINCE):
            raise SkipCase("1.0 doesn't recommend a logo, and the company lists none")
        raise SkipCase(
            "the company lists no organization.logo_uri, which 1.1 recommends (SHOULD, §3.1):"
            " a square PNG or JPEG of at least 512 x 512 pixels, over HTTPS (guides)"
        )
    # Discovery checked it is an HTTPS URL; the document is used with it.
    check(document.organization.logo_uri.startswith("https://"), "the logo is an HTTPS URL")


@case("protocol.implementation-feedback")
async def _implementation_feedback(ctx: ConformanceContext, _: FixtureCase) -> None:
    """`organization.implementation_feedback_uri`, which a company SHOULD list from 1.1, takes
    a report outside any Session (§3.5): 202 with no body for one signed with a key of the
    agent's `jwks_uri`; `invalid_request` for one with the Session header or an access
    token, for one with no findings, and for one with more than 50. A recommendation: a
    company that lists none is skipped with the reason, never failed."""

    company = await ctx.company()
    target = company.implementation_feedback
    if not version_defines(company.session_version, IMPLEMENTATION_FEEDBACK_SINCE):
        # Before 1.1, which defines it, there is nothing to send and nothing to check (§3.4).
        check(target is None, f"no implementation report is sent at {company.session_version}")
        return
    if target is None:
        raise SkipCase(
            "the company lists no organization.implementation_feedback_uri, which 1.1"
            " recommends (SHOULD, §3.1, §3.5): it can be a log that answers 202"
        )
    finding = ImplementationFinding(
        summary="Conformance check of the implementation feedback endpoint",
        description="Sent by a conformance suite: nothing to fix.",
    )
    signer = ctx.agent.identity.signer()

    async def post(findings: list[dict[str, object]], **headers: str) -> httpx.Response:
        claims = implementation_report_claims(
            client_id=ctx.agent.identity.client_id,
            target=target,
            findings=[finding],
            now=ctx.clock.now(),
        )
        compact = await signer.sign(
            {**claims, "findings": findings}, purpose="implementation_report"
        )
        return await ctx.send(
            "POST",
            target.uri,
            headers={"Content-Type": "application/jwt", **headers},
            content=compact.get_secret_value().encode(),
        )

    accepted = await post([finding.body()])
    check(accepted.status_code == 202, f"a report is accepted with 202, got {accepted.status_code}")
    check(not accepted.content, "202 has no body")
    later = await post([{**finding.body(), "severity": "a field it doesn't recognize"}])
    check(later.status_code == 202, "a finding with a field it doesn't recognize is accepted")
    expect_refusal(await post([]), 400, "invalid_request", "a report with no findings")
    expect_refusal(await post([finding.body()] * 51), 400, "invalid_request", "51 findings")
    user = ctx.new_user()
    session = await ctx.session(user)
    in_session = await ctx.auth(session, "POST", target.uri)
    expect_refusal(
        await post([finding.body()], **in_session),
        400,
        "invalid_request",
        "a report with the Session header",
    )
    expect_refusal(
        await post([finding.body()], Authorization="Bearer conformance"),
        400,
        "invalid_request",
        "a report with an access token",
    )


@case("protocol.terms-of-service")
async def _terms_of_service(ctx: ConformanceContext, _: FixtureCase) -> None:
    """`tos_uri` on an `apis` or `agent.protocols` entry is an HTTPS URL (§3.1, from 1.1),
    and an OpenAPI API's SHOULD be the URL its description gives in `info.termsOfService`,
    when it gives one: when they differ, Personal Agents use `tos_uri`, and the case is
    skipped with the reason, never failed."""

    document = (await ctx.company()).document
    entries = [*document.apis, *(document.agent.protocols if document.agent else ())]
    linked = [entry for entry in entries if entry.tos_uri is not None]
    if not linked:
        raise SkipCase("the company links no terms of service (tos_uri is optional, §3.1)")
    for entry in linked:
        check(str(entry.tos_uri).startswith("https://"), "every tos_uri is an HTTPS URL")
    client = DiscoveryClient(reactor=ctx.agent.reactor, protocol_versions=ctx.protocol_versions)
    for api in document.apis:
        if api.type != "openapi" or api.tos_uri is None:
            continue
        # As other public metadata: through the URL safety policy, at most 10 MiB, a longer
        # description inconclusive (upstream's company kit, #100).
        try:
            description = await client.fetch_api_description(api)
        except DiscoveryError as error:
            raise SkipCase(f"the OpenAPI description could not be read ({error.code})") from error
        info = description.get("info")
        own = info.get("termsOfService") if isinstance(info, dict) else None
        if own is not None and own != api.tos_uri:
            raise SkipCase(
                f"the OpenAPI API's tos_uri ({api.tos_uri}) isn't its description's"
                f" info.termsOfService ({own}): they SHOULD be the same URL, and Personal"
                " Agents use tos_uri (§3.1)"
            )


@case("protocol.supported-versions-published")
async def _supported_versions_published(ctx: ConformanceContext, _: FixtureCase) -> None:
    """Each version `poppy.json` lists is served as §3.4 says; nothing to check when none is."""

    company = await ctx.company()
    raw = await ctx.send("GET", company.discovery_url)
    preferred = raw.json()
    listed = preferred.get("supported_versions") or {}
    served_by = urlsplit(company.discovery_url).hostname
    for version, url in listed.items():
        parsed = urlsplit(url)
        check(parsed.scheme == "https" and parsed.hostname == served_by, f"{version}: same host")
        answer = await ctx.send("GET", url)
        check(answer.status_code == 200, f"{version}: its document is served")
        document = answer.json()
        check(document.get("protocol_version") == version, f"{version}: its own version")
        check("supported_versions" not in document, f"{version}: no supported_versions")
        check(
            document.get("organization", {}).get("domain") == preferred["organization"]["domain"],
            f"{version}: the same organization.domain",
        )
        check(
            (document.get("auth") or {}).get("issuer")
            == (preferred.get("auth") or {}).get("issuer"),
            f"{version}: the same issuer",
        )


@case("protocol.ucp-profile")
async def _ucp_profile(ctx: ConformanceContext, _: FixtureCase) -> None:
    """The UCP profile on the validated domain, no redirect; identity linking's scopes in
    `scopes_supported`, and with sign-in Direct Sign-In and `private_key_jwt` (UCP 2 to 4)."""

    company = await ctx.company()
    if not speaks_ucp(company.document):
        raise SkipCase("the company doesn't list the UCP extension")
    answer = await ctx.send("GET", ucp_profile_url(company))
    check(
        answer.status_code == 200, f"the UCP profile is served, no redirect: {answer.status_code}"
    )
    try:
        profile = UcpProfile.model_validate(answer.json().get("ucp"))
    except (ValueError, AttributeError) as exc:
        raise ConformanceFailure("the UCP profile has a ucp version") from exc
    scopes = profile.identity_linking_scopes
    if not scopes or company.oauth_metadata is None or company.document.sign_in_disabled:
        return
    metadata = (await ctx.send("GET", _metadata_url(company.oauth_metadata.issuer))).json()
    for scope in scopes:
        check(scope in metadata.get("scopes_supported", []), f"{scope} is in scopes_supported")
    check(company.oauth_metadata.offers_direct, "identity linking is Direct Sign-In")
    check(
        "private_key_jwt" in metadata.get("token_endpoint_auth_methods_supported", []),
        "the issuer lists private_key_jwt",
    )


async def _feedback_endpoint(ctx: ConformanceContext, session: PapSession) -> str:
    """The feedback endpoint the Session's tasks response lists (§9, §9.3), or a skip."""

    tasks = await TasksClient(transport=ctx.agent.transport).get(
        (await ctx.company()).document, session=session
    )
    if tasks.feedback_endpoint is None:
        raise SkipCase("the company's tasks response lists no feedback endpoint")
    return tasks.feedback_endpoint


@case("protocol.tasks-per-session")
async def _tasks_per_session(ctx: ConformanceContext, _: FixtureCase) -> None:
    """`GET {tasks.endpoint}` with the Session header and no access token: 200 and the
    tasks response; a header that fails its checks, `invalid_session` (§9)."""

    document = (await ctx.company()).document
    endpoint = tasks_endpoint(document)
    if endpoint is None:
        raise SkipCase("the company lists no tasks endpoint")
    for name in ("excluded_tasks", "skill_index", "feedback"):
        check(name not in document.model_dump(), f"poppy.json no longer carries {name}")
    session = await ctx.session(ctx.new_user())
    answered = await ctx.send("GET", endpoint, headers=await ctx.auth(session, "GET", endpoint))
    check(answered.status_code == 200, f"the tasks response is 200, got {answered.status_code}")
    tasks = TasksResponse.model_validate(answered.json())
    for skill in tasks.usable_skills(endpoint):
        check(skill.url.startswith("https://"), "a skill's url resolves to HTTPS")
    tampered = await ctx.auth(session, "POST", endpoint)
    refused = await ctx.send("GET", endpoint, headers=tampered)
    check(
        refused.status_code == 400 and _error(refused) == "invalid_session",
        "a Session header signed for another request is invalid_session",
    )


@case("protocol.feedback-report")
async def _feedback(ctx: ConformanceContext, _: FixtureCase) -> None:
    """A report with the Session header, no scope: 202, or 200; malformed, 400 (§9.3)."""

    user = ctx.new_user()
    session = await ctx.session(user)
    endpoint = await _feedback_endpoint(ctx, session)

    async def post(body: dict[str, Any]) -> httpx.Response:
        return await ctx.send(
            "POST",
            endpoint,
            headers={
                **await ctx.auth(session, "POST", endpoint),
                "Content-Type": "application/json",
            },
            content=json.dumps(body).encode(),
        )

    report = {"task": "Conformance task", "description": "Not offered."}
    accepted = await post(report)
    # 202, or 200 with an alternative when the task can be done after all (§9.3).
    check(
        accepted.status_code in {200, 202},
        f"a report is accepted with 202 or 200, got {accepted.status_code}",
    )
    unknown = await post({**report, "later": "a member it doesn't recognize"})
    check(unknown.status_code in {200, 202}, "a member it doesn't recognize is ignored")
    expect_refusal(await post({**report, "task": "x" * 201}), 400, "invalid_request", "too long")
    bare = await ctx.send(
        "POST", endpoint, headers={"Content-Type": "application/json"}, content=b"{}"
    )
    expect_refusal(bare, 400, "invalid_session", "a report needs the Session header")


def _lists_tasks(ctx: ConformanceContext) -> bool:
    """Whether the suite runs at a version that defines listed tasks (§3.4, §9.3)."""

    return version_defines(ctx.profile, LISTED_TASKS_SINCE)


async def _post_report(
    ctx: ConformanceContext, session: PapSession, endpoint: str, body: object
) -> httpx.Response:
    return await ctx.send(
        "POST",
        endpoint,
        headers={**await ctx.auth(session, "POST", endpoint), "Content-Type": "application/json"},
        content=json.dumps(body).encode(),
    )


@case("protocol.feedback-listed-tasks")
async def _feedback_listed_tasks(ctx: ConformanceContext, _: FixtureCase) -> None:
    """`feedback.tasks` as §9.3 writes it, and a report that names listed tasks: 202. Before
    1.1, which defines them, the tasks response carries none (§3.4)."""

    session = await ctx.session(ctx.new_user())
    endpoint = await _feedback_endpoint(ctx, session)
    listed_at = cast(str, tasks_endpoint((await ctx.company()).document))
    answered = await ctx.send("GET", listed_at, headers=await ctx.auth(session, "GET", listed_at))
    body = answered.json()
    listed = body.get("feedback", {}).get("tasks")
    if not _lists_tasks(ctx):
        check(
            listed is None, f"feedback.tasks is not sent at {ctx.profile}, which doesn't define it"
        )
        return
    if not listed:
        raise SkipCase("the company lists no feedback tasks")
    check(
        isinstance(listed, list)
        and len(listed) <= MAX_LISTED_TASKS
        and all(isinstance(task, dict) for task in listed),
        "at most 50 tasks, each an object",
    )
    ids = [task.get("id") for task in listed]
    check(
        all(isinstance(task_id, str) and LISTED_TASK_ID.fullmatch(task_id) for task_id in ids),
        "an id is lowercase letters, digits, - and _, at most 64 characters",
    )
    check(len(set(ids)) == len(ids), "each id is unique in the list")
    check(
        all(isinstance(task.get("task"), str) and 0 < len(task["task"]) <= 200 for task in listed),
        "a task is a phrase of at most 200 characters",
    )
    excluded = {str(task.get("task", "")).casefold() for task in body.get("excluded_tasks", [])}
    check(
        not any(task["task"].casefold() in excluded for task in listed),
        "no task is both listed and excluded",
    )
    for task_ids in (ids[:1], ids[:2], [*ids[:1], "conformance-not-listed"]):
        accepted = await _post_report(ctx, session, endpoint, {"task_ids": task_ids})
        check(
            accepted.status_code == 202,
            f"a report of listed tasks is 202, got {accepted.status_code}",
        )
    # The SDK reads the same list, and reports by ID.
    tasks = await TasksClient(transport=ctx.agent.transport).get(
        (await ctx.company()).document, session=session, fresh=True
    )
    check([task.id for task in tasks.listed_tasks] == ids, "the SDK reads the listed tasks")
    reported = await FeedbackClient(transport=ctx.agent.transport).report(
        endpoint, FeedbackReport.listed(*ids[:2]), session=session
    )
    check(reported is None, "the SDK's report by ID is accepted")


@case("protocol.feedback-report-forms")
async def _feedback_report_forms(ctx: ConformanceContext, _: FixtureCase) -> None:
    """A report has one form or the other: anything else is `invalid_request` (§9.3).
    Before 1.1 it has `task` and `description`, and `task_ids` alone is malformed."""

    session = await ctx.session(ctx.new_user())
    endpoint = await _feedback_endpoint(ctx, session)
    free_text = {"task": "Conformance task", "description": "Not offered."}
    if not _lists_tasks(ctx):
        before: tuple[tuple[str, dict[str, Any]], ...] = (
            ("neither field", {}),
            ("task_ids alone", {"task_ids": ["conformance-not-listed"]}),
        )
        for label, report in before:
            expect_refusal(
                await _post_report(ctx, session, endpoint, report), 400, "invalid_request", label
            )
        return
    forms: tuple[tuple[str, dict[str, Any]], ...] = (
        ("both forms", {**free_text, "task_ids": ["conformance-not-listed"]}),
        ("neither form", {}),
        ("an empty task_ids", {"task_ids": []}),
        ("an id named twice", {"task_ids": ["conformance-not-listed", "conformance-not-listed"]}),
    )
    for label, report in forms:
        expect_refusal(
            await _post_report(ctx, session, endpoint, report), 400, "invalid_request", label
        )
    # IDs the company doesn't list are ignored: the list can change during a Session.
    unknown = await _post_report(ctx, session, endpoint, {"task_ids": ["conformance-not-listed"]})
    check(unknown.status_code == 202, f"unknown IDs are ignored with 202: {unknown.status_code}")


@case("protocol.listed-tasks-not-at-10")
async def _listed_tasks_not_at_10(ctx: ConformanceContext, _: FixtureCase) -> None:
    """A request that names 1.0 is handled as 1.0 defines (§3.4): no `feedback.tasks`, and
    a report needs `task` and `description`."""

    if parse_version(ctx.profile)[0] != 1:
        raise SkipCase(f"the suite runs at {ctx.profile}, where 1.0 is not served")
    session = replace(await ctx.session(ctx.new_user()), protocol_version="1.0")
    endpoint = tasks_endpoint((await ctx.company()).document)
    if endpoint is None:
        raise SkipCase("the company lists no tasks endpoint")
    answered = await ctx.send("GET", endpoint, headers=await ctx.auth(session, "GET", endpoint))
    check(answered.status_code == 200, f"a 1.0 request is served, got {answered.status_code}")
    feedback = answered.json().get("feedback")
    if feedback is None:
        raise SkipCase("the company's tasks response lists no feedback endpoint")
    check("tasks" not in feedback, "feedback.tasks is not sent to a request that names 1.0")
    by_id = await _post_report(
        ctx, session, feedback["endpoint"], {"task_ids": ["conformance-not-listed"]}
    )
    expect_refusal(by_id, 400, "invalid_request", "task_ids alone, in 1.0")
    free_text = {"task": "Conformance task", "description": "Not offered.", "task_ids": ["x"]}
    accepted = await _post_report(ctx, session, feedback["endpoint"], free_text)
    check(accepted.status_code in {200, 202}, "in 1.0, task_ids is a member it ignores")


@case("conversations.read-fields")
async def _read_fields(ctx: ConformanceContext, _: FixtureCase) -> None:
    """Every read has conversation_id, events, cursor, has_more, status, responder (§7.5)."""

    user = ctx.new_user()
    session = await ctx.session(user)
    endpoint = await ctx.conversations_endpoint()
    conversation = await _conversation(ctx, user, session)
    url = f"{endpoint.rstrip('/')}/{conversation}/events"
    first = await ctx.send(
        "GET",
        url,
        headers={
            **await ctx.auth(session, "GET", url),
        },
    )
    page = first.json()
    later = f"{url}?cursor={page['cursor']}"
    empty = (
        await ctx.send(
            "GET",
            later,
            headers={
                **await ctx.auth(session, "GET", later),
            },
        )
    ).json()
    fields = {
        "conversation_id",
        "events",
        "cursor",
        "has_more",
        "working",
        "handoff",
        "responder",
        "closed",
    }
    for read in (page, empty):
        check(fields <= set(read), f"a read has {sorted(fields - set(read))} missing")
    check(empty["events"] == [], "events is an empty list when there are none")


# The website (§6) ---------------------------------------------------


async def _browser(ctx: ConformanceContext) -> tuple[ControlledBrowser, str]:
    web = (await ctx.company()).document.web
    if web is None or web.browser_session_endpoint is None:
        raise SkipCase("the company offers no browser sessions")
    if ctx.agent.browser is None:
        raise SkipCase("the runner was given no browser of its own")
    return ctx.agent.browser, web.browser_session_endpoint


async def _join(
    ctx: ConformanceContext, signed: SignedIn | PapSession, page: str
) -> list[httpx.Response]:
    """Join the runner's own browser to the Session (§6), then open `page` in it.

    Returns the join's responses: the 303 that set the Session's cookie first.
    """

    browser, endpoint = await _browser(ctx)
    session = signed.session if isinstance(signed, SignedIn) else signed
    token = signed.token if isinstance(signed, SignedIn) else None
    await BrowserSessionClient(reactor=ctx.agent.reactor, transport=ctx.agent.transport).join(
        browser_session_endpoint=endpoint, session=session, token=token
    )
    joined = cast(httpx.Response, browser.page)
    check(joined.history and joined.history[0].status_code == 303, "joined with 303 See Other")
    await browser.get(page)
    return list(joined.history)


@case("lifecycle.browser-joins-session")
async def _browser_joins(ctx: ConformanceContext, _: FixtureCase) -> None:
    _browser_used, endpoint = await _browser(ctx)
    loaded = await ctx.send("GET", endpoint)
    check(loaded.status_code == 200, "the join page loads with a GET")
    for name, value in (
        ("cache-control", "no-store"),
        ("content-security-policy", "frame-ancestors 'none'"),
        ("cross-origin-opener-policy", "same-origin"),
    ):
        check(value in loaded.headers.get(name, ""), f"the join page sends {name}: {value}")
    join_cookie = loaded.headers.get("set-cookie", "")
    for flag in ("__Host-", "Secure", "HttpOnly", "SameSite=Strict"):
        check(flag.lower() in join_cookie.lower(), f"the join cookie has {flag}")
    # A signed-in join needs `poppy:browser-sign-in` with the task's other scopes (§6).
    user = ctx.new_user()
    signed = await ctx.sign_in(
        user, await ctx.session(user), scopes=(*ctx.scenario.scopes, BROWSER_SIGN_IN_SCOPE)
    )
    joined = await _join(ctx, signed, ctx.url("/"))
    cookies = [
        value
        for response in joined
        for value in response.headers.get_list("set-cookie")
        if "max-age=0" not in value.lower()
    ]
    session_cookie = next((c for c in cookies if "secure" in c.lower()), "")
    for flag in ("Secure", "HttpOnly"):
        check(flag.lower() in session_cookie.lower(), f"the Session's cookie is {flag}")
    check("max-age" not in session_cookie.lower(), "the cookie has no lifetime of its own")


@case("lifecycle.browser-sign-in-scope")
async def _browser_sign_in_scope(ctx: ConformanceContext, _: FixtureCase) -> None:
    """A signed-in join without `poppy:browser-sign-in` is `insufficient_scope` naming it, as
    at an API; the same code is then authorized signed out (§6)."""

    _browser_unused, endpoint = await _browser(ctx)
    user = ctx.new_user()
    session = await ctx.session(user)
    signed = await ctx.sign_in(user, session)
    check(BROWSER_SIGN_IN_SCOPE not in (signed.token.scope or ""), "signed in without the scope")
    browser = ctx.new_browser()
    page = await browser.get(endpoint)
    found = re.search(r'name="code" value="([^"]+)"', page.text)
    check(found is not None, "the join page holds a code")
    code = cast(re.Match[str], found).group(1)
    authorize_url = f"{endpoint.rstrip('/')}/authorize"
    refused = await ctx.send(
        "POST",
        authorize_url,
        headers={
            **await ctx.auth(session, "POST", authorize_url, signed.token),
            "Content-Type": "application/json",
        },
        content=json.dumps({"code": code}).encode(),
    )
    expect_refusal(refused, 403, "insufficient_scope", "a signed-in join without the scope")
    challenge = refused.headers.get("www-authenticate", "")
    check(BROWSER_SIGN_IN_SCOPE in challenge, f"the challenge names the scope: {challenge}")
    accepted = await ctx.send(
        "POST",
        authorize_url,
        headers={
            **await ctx.auth(session, "POST", authorize_url),
            "Content-Type": "application/json",
        },
        content=json.dumps({"code": code}).encode(),
    )
    check(
        accepted.status_code == 204,
        f"the same code, signed out, is authorized: {accepted.status_code}",
    )


@case("lifecycle.browser-join-refused")
async def _browser_refused(ctx: ConformanceContext, _: FixtureCase) -> None:
    """Steps 2 and 3 of §6 and the attacks of §10.6: each wrong join sets no Session cookie."""

    _browser_unused, endpoint = await _browser(ctx)
    user = ctx.new_user()
    session = await ctx.session(user)
    code_field = re.compile(r'name="code" value="([^"]+)"')
    authorize_url = f"{endpoint.rstrip('/')}/authorize"

    async def form() -> tuple[httpx.AsyncClient, str]:
        browser = ctx.new_browser()
        page = await browser.get(endpoint)
        found = code_field.search(page.text)
        check(found is not None, "the join page holds a code")
        return browser, cast(re.Match[str], found).group(1)

    async def authorize(code: str) -> httpx.Response:
        return await ctx.send(
            "POST",
            authorize_url,
            headers={
                **await ctx.auth(session, "POST", authorize_url),
                "Content-Type": "application/json",
            },
            content=json.dumps({"code": code}).encode(),
        )

    async def submit(browser: httpx.AsyncClient, code: str) -> httpx.Response:
        return await browser.post(endpoint, data={"code": code})

    def joined(response: httpx.Response) -> bool:
        return any(
            "max-age=0" not in value.lower() for value in response.headers.get_list("set-cookie")
        )

    browser, code = await form()
    done = await authorize(code)
    check(done.status_code == 204, f"the agent authorizes a code: got {done.status_code}")
    again = await authorize(code)
    expect_refusal(again, 400, "invalid_request", "a code authorized twice")
    unknown = await authorize("bc_conformance_" + "x" * 16)
    expect_refusal(unknown, 400, "invalid_request", "a code the company never issued")
    victim = ctx.new_browser()
    stolen = await submit(victim, code)
    check(
        stolen.status_code == 400 and not joined(stolen), "a code from another browser joins none"
    )
    used = await submit(browser, code)
    check(used.status_code == 400 and not joined(used), "a code is used once, whatever the result")
    browser, code = await form()
    unauthorized = await submit(browser, code)
    check(
        unauthorized.status_code == 400 and not joined(unauthorized),
        "a code the agent never authorized joins none",
    )
    browser, code = await form()
    check((await authorize(code)).status_code == 204, "the agent authorizes a new code")
    valid = await submit(browser, code)
    check(valid.status_code == 303 and joined(valid), "a valid join sets the Session's cookie")


# Operator signatures (§5.3, RFC 9421, Web Bot Auth) -----------------------------------


def _operator_request(
    method: str, url: str, headers: dict[str, str], session_jwt: str
) -> OperatorSignatureRequest:
    authorization = headers.get("Authorization")
    return OperatorSignatureRequest(
        method=method,
        url=url,
        tenant_id="pap-conformance",
        session_jwt=SecretStr(session_jwt),
        authorization=None if authorization is None else SecretStr(authorization),
    )


async def _forged_signature(
    ctx: ConformanceContext,
    method: str,
    url: str,
    headers: dict[str, str],
    *,
    key: Ed25519OperatorKey | None = None,
    signature_agent: str | None = None,
    mutation: dict[str, Any] | None = None,
) -> dict[str, str]:
    """`headers` under a signature the SDK would never send: one thing wrong."""

    mutation = mutation or {}
    identity = ctx.agent.identity
    created = int(ctx.now().timestamp()) + mutation.get("created_offset", 0)
    signed = await sign_operator_request(
        _operator_request(method, url, headers, headers[SESSION_HEADER]),
        key or identity.operator_key,
        signature_agent=signature_agent or identity.operator_url,
        created=created,
        expires=created + 60,
        nonce="conformance",
        tag=mutation.get("tag", WEB_BOT_AUTH_TAG),
        components=mutation.get("components"),
    )
    out = {
        **headers,
        SIGNATURE_AGENT_HEADER: signed.signature_agent,
        SIGNATURE_INPUT_HEADER: signed.signature_input,
        SIGNATURE_HEADER: signed.signature,
    }
    if mutation.get("tamper"):
        label, _, value = signed.signature.partition("=:")
        out[SIGNATURE_HEADER] = f"{label}=:{'A' if value[0] != 'A' else 'B'}{value[1:]}"
    if mutation.get("drop_agent"):
        del out[SIGNATURE_AGENT_HEADER]
    return out


def _unsigned(headers: dict[str, str]) -> dict[str, str]:
    dropped = {SIGNATURE_AGENT_HEADER, SIGNATURE_INPUT_HEADER, SIGNATURE_HEADER}
    return {name: value for name, value in headers.items() if name not in dropped}


async def _operator_read(ctx: ConformanceContext) -> tuple[SignedIn, str, dict[str, str]]:
    """A signed-in user, the API URL they read, and the headers the SDK sends it."""

    _user, signed = await _signed_in_user(ctx)
    url = ctx.url(ctx.scenario.read_path)
    return signed, url, await ctx.auth(signed.session, "GET", url, signed.token)


def _operator_refused(response: httpx.Response, what: str) -> None:
    expect_refusal(response, 403, OPERATOR_SIGNATURE_REFUSED, what)
    asked = response.headers.get("accept-signature", "")
    check('"poppy-session"' in asked, f"{what}: Accept-Signature asks for poppy-session")
    check('tag="web-bot-auth"' in asked, f"{what}: Accept-Signature names the tag")


def _served(response: httpx.Response, what: str) -> None:
    check(response.status_code == 200, f"{what}: expected HTTP 200, got {response.status_code}")


@case("operator.signed-read")
async def _operator_signed_read(ctx: ConformanceContext, _: FixtureCase) -> None:
    signed, url, headers = await _operator_read(ctx)
    given = headers[SIGNATURE_INPUT_HEADER]
    check('tag="web-bot-auth"' in given, "the signature is tagged web-bot-auth")
    check(f'keyid="{ctx.agent.identity.operator_key.keyid}"' in given, "it names the operator key")
    for name in ('"poppy-session"', '"authorization"', '"signature-agent";key='):
        check(name in given, f"it covers {name}")
    _served(await ctx.send("GET", url, headers=headers), "a verified request")
    answer = await ctx.agent.transport.request(
        "GET", url, session=signed.session, token=signed.token
    )
    _served(answer, "the transport's request")


@case("operator.signed-conversation-and-stream")
async def _operator_conversation(ctx: ConformanceContext, _: FixtureCase) -> None:
    session = await ctx.session(ctx.new_user())
    endpoint = await ctx.conversations_endpoint()
    url = ctx.url("/")
    headers = await ctx.auth(session, "GET", url, None)
    given = headers[SIGNATURE_INPUT_HEADER]
    check('"poppy-session"' in given, "a signed-out request covers poppy-session")
    check('"authorization"' not in given, "and no authorization, as it has none")
    receipt = await ctx.agent.conversations.start(
        endpoint, _message(ctx.scenario.greeting), session=session
    )
    items = []
    async for item in ctx.agent.conversations.stream(
        endpoint, receipt.conversation_id, session=session
    ):
        items.append(item)
        break
    check(items, "the stream answers a signed request")


@case("operator.signed-mcp")
async def _operator_mcp(ctx: ConformanceContext, _: FixtureCase) -> None:
    read_tool = _tool(ctx.scenario.mcp_read_tool)
    _user, signed, token, url = await _signed_in_mcp(ctx)
    answer = await (await _mcp_client(ctx, signed.session, token, url)).call_tool(read_tool)
    check(not answer.is_error, "the MCP server accepts signed requests")


@case("operator.signed-feedback")
async def _operator_feedback(ctx: ConformanceContext, _: FixtureCase) -> None:
    _user, signed = await _signed_in_user(ctx)
    endpoint = await _feedback_endpoint(ctx, signed.session)
    await FeedbackClient(transport=ctx.agent.transport).report(
        endpoint,
        FeedbackReport(task="operator conformance", description="A signed report."),
        session=signed.session,
        token=signed.token,
    )


@case("operator.required-unsigned-refused")
async def _operator_unsigned_refused(ctx: ConformanceContext, _: FixtureCase) -> None:
    _signed, url, headers = await _operator_read(ctx)
    answer = await ctx.send("GET", url, headers=_unsigned(headers))
    _operator_refused(answer, "an unsigned request")
    check('"authorization"' in answer.headers["accept-signature"], "it asks to cover the token")


@case("operator.required-mcp-refused")
async def _operator_mcp_refused(ctx: ConformanceContext, _: FixtureCase) -> None:
    _user, signed, token, url = await _signed_in_mcp(ctx)
    headers = {
        **_unsigned(await ctx.auth(signed.session, "POST", url, token)),
        "Content-Type": "application/json",
    }
    answer = await ctx.send(
        "POST", url, headers=headers, content=b'{"jsonrpc":"2.0","id":1,"method":"ping"}'
    )
    _operator_refused(answer, "an unsigned MCP request")
    check("www-authenticate" not in answer.headers, "no token challenge")


@case("operator.required-key-not-published")
async def _operator_unknown_key_refused(ctx: ConformanceContext, _: FixtureCase) -> None:
    _signed, url, headers = await _operator_read(ctx)
    forged = await _forged_signature(ctx, "GET", url, headers, key=new_operator_key())
    _operator_refused(await ctx.send("GET", url, headers=forged), "a key not published")


@case("operator.off-ignored", "operator.other-tag-ignored")
async def _operator_ignored(ctx: ConformanceContext, fixture: FixtureCase) -> None:
    _signed, url, headers = await _operator_read(ctx)
    forged = await _forged_signature(ctx, "GET", url, headers, mutation=fixture.mutation)
    _served(await ctx.send("GET", url, headers=forged), fixture.id)


@case("operator.unsigned-accepted")
async def _operator_unsigned(ctx: ConformanceContext, _: FixtureCase) -> None:
    _signed, url, headers = await _operator_read(ctx)
    _served(await ctx.send("GET", url, headers=_unsigned(headers)), "an unsigned request")


@case("operator.key-not-published")
async def _operator_unknown_key(ctx: ConformanceContext, _: FixtureCase) -> None:
    _signed, url, headers = await _operator_read(ctx)
    forged = await _forged_signature(ctx, "GET", url, headers, key=new_operator_key())
    _served(await ctx.send("GET", url, headers=forged), "a key not published")


@case("operator.directory-unreadable")
async def _operator_no_directory(ctx: ConformanceContext, _: FixtureCase) -> None:
    _signed, url, headers = await _operator_read(ctx)
    gone = f"https://{ctx.agent.identity.domain}/no-such-directory.json"
    forged = await _forged_signature(ctx, "GET", url, headers, signature_agent=gone)
    _served(await ctx.send("GET", url, headers=forged), "a directory that can't be read")


@case(
    "operator.required-other-tag",
    "operator.wrong-signature",
    "operator.session-header-not-covered",
    "operator.token-not-covered",
    "operator.authority-not-covered",
    "operator.agent-member-not-covered",
    "operator.no-signature-agent",
    "operator.expired",
    "operator.created-in-the-future",
)
async def _operator_bad(ctx: ConformanceContext, fixture: FixtureCase) -> None:
    _signed, url, headers = await _operator_read(ctx)
    forged = await _forged_signature(ctx, "GET", url, headers, mutation=fixture.mutation)
    _operator_refused(await ctx.send("GET", url, headers=forged), fixture.id)


@case("operator.session-header-swapped")
async def _operator_swapped(ctx: ConformanceContext, _: FixtureCase) -> None:
    signed, url, headers = await _operator_read(ctx)
    fresh = await ctx.auth(signed.session, "GET", url, signed.token)
    swapped = {**headers, SESSION_HEADER: fresh[SESSION_HEADER]}
    _operator_refused(await ctx.send("GET", url, headers=swapped), "another Session JWT")


@case("operator.refusal-keeps-the-session")
async def _operator_refusal_keeps(ctx: ConformanceContext, fixture: FixtureCase) -> None:
    signed, url, headers = await _operator_read(ctx)
    forged = await _forged_signature(ctx, "GET", url, headers, mutation=fixture.mutation)
    _operator_refused(await ctx.send("GET", url, headers=forged), "a wrong signature")
    sid = signed.session.sid
    answer = await ctx.agent.transport.request(
        "GET", url, session=signed.session, token=signed.token
    )
    _served(answer, "the same Session, signed")
    check(signed.session.sid == sid, "the Session did not restart")


@case("operator.signature-never-vouches-for-the-session")
async def _operator_no_vouching(ctx: ConformanceContext, _: FixtureCase) -> None:
    _signed, url, headers = await _operator_read(ctx)
    session_jwt = headers[SESSION_HEADER]
    bad = {**headers, SESSION_HEADER: ".".join([*session_jwt.split(".")[:2], _flip(session_jwt)])}
    forged = await _forged_signature(ctx, "GET", url, bad)
    expect_refusal(
        await ctx.send("GET", url, headers=forged),
        400,
        "invalid_session",
        "a signed request whose Session JWT fails",
    )


# DPoP (§4.5, RFC 9449) ---------------------------------------------------------------


def _prover(ctx: ConformanceContext) -> JoseDpopProver:
    return cast(JoseDpopProver, first_contribution(ctx.agent.reactor, DPOP_PROVERS, "DPoP prover"))


async def _dpop_key(ctx: ConformanceContext, signed: SignedIn) -> DpopKey:
    """The DPoP key of the signed-in User ID: one per User ID (§4.5)."""

    metadata = await ctx.metadata()
    return await _prover(ctx).keys.key_for(
        tenant_id=ctx.tenant_id, issuer=metadata.issuer, sub=signed.session.sub
    )


def _forged_proof(
    ctx: ConformanceContext,
    key: DpopKey,
    method: str,
    url: str,
    *,
    token: AccessToken | None = None,
    nonce: str | None = None,
    mutation: dict[str, Any] | None = None,
) -> str:
    """A proof the SDK would never send: real keys, one thing wrong (RFC 9449 §4.2)."""

    mutation = mutation or {}
    claims = dpop_proof_claims(
        DpopProofRequest(
            method=method,
            url=url,
            tenant_id=ctx.tenant_id,
            issuer=ctx.base_url,
            sub="",  # the claims name no User ID: `key` is the one that signs
            access_token=None if token is None else token.access_token,
            nonce=nonce,
        ),
        issued_at=ctx.now() + timedelta(seconds=mutation.get("iat_offset", 0)),
    )
    claims.update({name: mutation[name] for name in ("ath", "htm", "htu") if name in mutation})
    return jwt.encode(
        claims,
        key.private_key,
        algorithm=DPOP_ALGORITHM,
        headers={"typ": mutation.get("typ", DPOP_PROOF_TYPE), "jwk": key.public_jwk},
    )


async def _bound(ctx: ConformanceContext) -> tuple[SignedIn, str]:
    """A signed-in user's DPoP token, and the API URL it reads."""

    if not (await ctx.metadata()).dpop_signing_alg_values_supported:
        raise SkipCase("the company lists no DPoP algorithm")
    _user, signed = await _signed_in_user(ctx)
    check(signed.token.token_type == "DPoP", "the token is bound")  # noqa: S105
    return signed, ctx.url(ctx.scenario.read_path)


async def _resource_nonce(ctx: ConformanceContext, signed: SignedIn, url: str) -> str | None:
    """The nonce `url` gives this request: `None` when the company asks for none."""

    headers = await ctx.auth(signed.session, "GET", url, signed.token)
    return (await ctx.send("GET", url, headers=headers)).headers.get(DPOP_NONCE_HEADER)


async def _refused_proof(
    ctx: ConformanceContext, signed: SignedIn, url: str, proof: str | None
) -> httpx.Response:
    """`GET url` with the token, a fresh Session JWT, and `proof` in place of the SDK's."""

    headers = await ctx.auth(signed.session, "GET", url, signed.token)
    del headers[DPOP_HEADER]
    if proof is not None:
        headers[DPOP_HEADER] = proof
    return await ctx.send("GET", url, headers=headers)


def _proof_refused(response: httpx.Response, what: str) -> None:
    expect_refusal(response, 401, "invalid_dpop_proof", what)
    challenge = response.headers.get("www-authenticate", "")
    check(
        challenge.startswith('DPoP error="invalid_dpop_proof"'),
        f"{what}: the DPoP challenge, got {challenge!r}",
    )


async def _refresh_form(ctx: ConformanceContext, signed: SignedIn) -> dict[str, str]:
    return {
        "grant_type": "refresh_token",
        "refresh_token": (await ctx.refresh_token(signed.reference)).get_secret_value(),
        **(await ctx.client_form()),
    }


async def _token_nonce(ctx: ConformanceContext, signed: SignedIn) -> str | None:
    """The nonce the token endpoint gives a proof: `None` when it asks for none."""

    metadata = await ctx.metadata()
    proof = _forged_proof(ctx, await _dpop_key(ctx, signed), "POST", metadata.token_endpoint)
    answer = await ctx.token_request(await _refresh_form(ctx, signed), dpop=proof)
    expect_refusal(answer, 400, "use_dpop_nonce", "a proof with no nonce")
    return answer.headers.get(DPOP_NONCE_HEADER)


@case("dpop.metadata-lists-es256")
async def _dpop_metadata(ctx: ConformanceContext, _: FixtureCase) -> None:
    listed = (await ctx.metadata()).dpop_signing_alg_values_supported
    check(listed is not None and DPOP_ALGORITHM in listed, "the metadata lists ES256")


@case("dpop.token-bound-and-used")
async def _dpop_used(ctx: ConformanceContext, _: FixtureCase) -> None:
    signed, url = await _bound(ctx)
    answer = await ctx.agent.transport.request(
        "GET", url, session=signed.session, token=signed.token
    )
    check(answer.status_code == 200, f"the bound token reads the API, got {answer.status_code}")


@case("dpop.session-and-proof-different-keys")
async def _dpop_separate_keys(ctx: ConformanceContext, _: FixtureCase) -> None:
    signed, url = await _bound(ctx)
    headers = await ctx.auth(signed.session, "GET", url, signed.token)
    delegated = jwt.get_unverified_header(headers["Poppy-Session"])["kid"]
    proof = jwt.get_unverified_header(headers[DPOP_HEADER])
    prover_key = jwk_thumbprint(proof["jwk"])
    check(prover_key == (await _dpop_key(ctx, signed)).thumbprint, "the proof is by the DPoP key")
    check(prover_key != delegated, "the proof's key is not the delegated key")
    agents = {jwk_thumbprint(key) for key in ctx.agent.identity.jwks["keys"]}
    check(prover_key not in agents, "the proof's key is not one of the agent's jwks_uri")


@case("dpop.token-request-needs-a-proof")
async def _dpop_token_no_proof(ctx: ConformanceContext, _: FixtureCase) -> None:
    signed, _url = await _bound(ctx)
    answer = await ctx.token_request(await _refresh_form(ctx, signed))
    expect_refusal(answer, 400, "invalid_dpop_proof", "a token request with no proof")
    context = await ctx.account_context(signed.session.sub)
    refreshed = await ctx.agent.accounts.refresh(signed.reference, context=context)
    check(refreshed.status == "signed_in", "the refused request spent nothing")


@case(
    "dpop.token-proof-for-another-url",
    "dpop.token-proof-with-ath",
    "dpop.token-proof-outside-the-window",
    "dpop.token-proof-wrong-typ",
)
async def _dpop_token_bad_proof(ctx: ConformanceContext, fixture: FixtureCase) -> None:
    signed, _url = await _bound(ctx)
    metadata = await ctx.metadata()
    nonce = await _token_nonce(ctx, signed)
    proof = _forged_proof(
        ctx,
        await _dpop_key(ctx, signed),
        "POST",
        metadata.token_endpoint,
        nonce=nonce,
        mutation=fixture.mutation,
    )
    answer = await ctx.token_request(await _refresh_form(ctx, signed), dpop=proof)
    expect_refusal(answer, 400, "invalid_dpop_proof", fixture.id)


@case("dpop.nonce-at-the-token-endpoint")
async def _dpop_token_nonce(ctx: ConformanceContext, _: FixtureCase) -> None:
    signed, _url = await _bound(ctx)
    metadata = await ctx.metadata()
    nonce = await _token_nonce(ctx, signed)
    check(nonce, "use_dpop_nonce gives a DPoP-Nonce")
    proof = _forged_proof(
        ctx, await _dpop_key(ctx, signed), "POST", metadata.token_endpoint, nonce=nonce
    )
    answer = await ctx.token_request(await _refresh_form(ctx, signed), dpop=proof)
    check(answer.status_code == 200, f"served with the nonce, got {answer.status_code}")
    bound = answer.json()["token_type"] == "DPoP"  # noqa: S105 - an OAuth token type
    check(bound, "the token is bound")


@case("dpop.nonce-at-a-resource")
async def _dpop_resource_nonce(ctx: ConformanceContext, _: FixtureCase) -> None:
    signed, url = await _bound(ctx)
    headers = await ctx.auth(signed.session, "GET", url, signed.token)
    refused = await ctx.send("GET", url, headers=headers)
    expect_refusal(refused, 401, "use_dpop_nonce", "a proof with no nonce")
    challenge = refused.headers.get("www-authenticate", "")
    check(challenge.startswith('DPoP error="use_dpop_nonce"'), "the DPoP challenge")
    check(refused.headers.get(DPOP_NONCE_HEADER), "it gives a DPoP-Nonce")
    transport = SessionHttpClient(reactor=ctx.agent.reactor, http_client=ctx.http)
    answer = await transport.request("GET", url, session=signed.session, token=signed.token)
    check(answer.status_code == 200, f"the SDK retries once, got {answer.status_code}")
    check(transport.dpop_nonces, "and keeps the nonce for the origin")


@case("dpop.bound-token-without-a-proof")
async def _dpop_no_proof(ctx: ConformanceContext, _: FixtureCase) -> None:
    signed, url = await _bound(ctx)
    _proof_refused(await _refused_proof(ctx, signed, url, None), "a bound token with no proof")


@case("dpop.bound-token-as-bearer")
async def _dpop_as_bearer(ctx: ConformanceContext, _: FixtureCase) -> None:
    signed, url = await _bound(ctx)
    headers = await ctx.auth(signed.session, "GET", url, signed.token)
    del headers[DPOP_HEADER]
    headers["Authorization"] = f"Bearer {signed.token.access_token.get_secret_value()}"
    answer = await ctx.send("GET", url, headers=headers)
    expect_refusal(answer, 401, "invalid_token", "a bound token as Bearer")
    check("DPoP" in answer.headers.get("www-authenticate", ""), "the challenge names DPoP")


@case("dpop.proof-of-another-key")
async def _dpop_other_key(ctx: ConformanceContext, _: FixtureCase) -> None:
    signed, url = await _bound(ctx)
    nonce = await _resource_nonce(ctx, signed, url)
    proof = _forged_proof(ctx, new_dpop_key(), "GET", url, token=signed.token, nonce=nonce)
    _proof_refused(await _refused_proof(ctx, signed, url, proof), "another key's proof")


@case("dpop.proof-replayed")
async def _dpop_replayed(ctx: ConformanceContext, _: FixtureCase) -> None:
    signed, url = await _bound(ctx)
    nonce = await _resource_nonce(ctx, signed, url)
    proof = _forged_proof(
        ctx, await _dpop_key(ctx, signed), "GET", url, token=signed.token, nonce=nonce
    )
    first = await _refused_proof(ctx, signed, url, proof)
    check(first.status_code == 200, f"the proof works once, got {first.status_code}")
    _proof_refused(await _refused_proof(ctx, signed, url, proof), "a replayed proof")


@case(
    "dpop.proof-wrong-ath",
    "dpop.proof-wrong-htm",
    "dpop.proof-wrong-htu",
    "dpop.proof-outside-the-window",
)
async def _dpop_bad_proof(ctx: ConformanceContext, fixture: FixtureCase) -> None:
    signed, url = await _bound(ctx)
    nonce = await _resource_nonce(ctx, signed, url)
    proof = _forged_proof(
        ctx,
        await _dpop_key(ctx, signed),
        "GET",
        url,
        token=signed.token,
        nonce=nonce,
        mutation=fixture.mutation,
    )
    _proof_refused(await _refused_proof(ctx, signed, url, proof), fixture.id)


@case("dpop.session-header-still-checked")
async def _dpop_no_session_header(ctx: ConformanceContext, _: FixtureCase) -> None:
    signed, url = await _bound(ctx)
    nonce = await _resource_nonce(ctx, signed, url)
    headers = await ctx.auth(signed.session, "GET", url, signed.token, dpop_nonce=nonce)
    del headers["Poppy-Session"]
    answer = await ctx.send("GET", url, headers=headers)
    expect_refusal(answer, 400, "invalid_session", "a proof and no Session header")


@case("dpop.refresh-after-the-key-is-lost")
async def _dpop_key_lost(ctx: ConformanceContext, _: FixtureCase) -> None:
    signed, url = await _bound(ctx)
    metadata = await ctx.metadata()
    await _prover(ctx).keys.forget(
        tenant_id=ctx.tenant_id, issuer=metadata.issuer, sub=signed.session.sub
    )
    context = await ctx.account_context(signed.session.sub)
    refreshed = await ctx.agent.accounts.refresh(signed.reference, context=context)
    check(refreshed.status == "signed_in", "a refresh, not a new sign-in")
    token = cast(AccessToken, refreshed.token)
    check(token.token_type == "DPoP", "a token for the new key")  # noqa: S105
    transport = ctx.agent.transport
    answer = await transport.request("GET", url, session=signed.session, token=token)
    check(answer.status_code == 200, f"which works, got {answer.status_code}")
    stale = await transport.request("GET", url, session=signed.session, token=signed.token)
    _proof_refused(stale, "the token of the lost key")


@case("dpop.refresh-bound-to-its-key")
async def _dpop_refresh_bound(ctx: ConformanceContext, _: FixtureCase) -> None:
    """The agent refreshes with the key it signed in with (§4.4); a company that binds
    refresh tokens refuses another key, rotated tokens included."""

    signed, url = await _bound(ctx)
    context = await ctx.account_context(signed.session.sub)
    for turn in ("first", "second"):
        refreshed = await ctx.agent.accounts.refresh(signed.reference, context=context)
        check(refreshed.status == "signed_in", f"the {turn} refresh with the same key works")
    token = cast(AccessToken, refreshed.token)
    answer = await ctx.agent.transport.request("GET", url, session=signed.session, token=token)
    check(answer.status_code == 200, f"its token works, got {answer.status_code}")
    metadata = await ctx.metadata()
    await _prover(ctx).keys.forget(
        tenant_id=ctx.tenant_id, issuer=metadata.issuer, sub=signed.session.sub
    )
    lost = await ctx.agent.accounts.refresh(signed.reference, context=context)
    check(lost.status == "signed_out", "a refresh with another key is invalid_grant")
    again = await ctx.sign_in(signed.session.sub, signed.session)
    check(again.token.token_type == "DPoP", "and the agent signs in again")  # noqa: S105


@case("dpop.pushed-authorization-request")
async def _dpop_pushed(ctx: ConformanceContext, _: FixtureCase) -> None:
    """Pushed Authorization Requests, required (§3.2, §4.2, RFC 9126)."""

    metadata = await ctx.metadata()
    if metadata.pushed_authorization_request_endpoint is None:
        raise SkipCase("the company takes no Pushed Authorization Requests")
    check(metadata.offers_direct, "PAR is for Direct Sign-In")
    if not metadata.require_pushed_authorization_requests:
        raise SkipCase("the company offers PAR without requiring it")
    if "direct_sign_in" not in ctx.driver.capabilities:
        raise SkipCase("the driver can't play the user on the company's consent page")
    await _signed_in_user(ctx)  # pushed, as the SDK does when it's offered
    opened = urlsplit(ctx.agent.user_browser.urls[-1])
    names = {name for name, _ in parse_qsl(opened.query)}
    check(names == {"client_id", "request_uri"}, f"only client_id and request_uri, got {names}")
    request = build_direct_sign_in_request(
        authorization_endpoint=cast(str, metadata.authorization_endpoint),
        issuer=metadata.issuer,
        client_id=ctx.agent.identity.client_id,
        redirect_uri=str(ctx.agent.identity.metadata["redirect_uris"][0]),
        scopes=ctx.scenario.scopes,
    )
    unpushed = await ctx.send("GET", request.authorization_url.get_secret_value())
    # An explicit OAuth refusal: an error response, or a redirect carrying `error` (RFC 6749
    # §4.1.2.1). A redirect to a login or consent page, which has no `code` yet, is no refusal.
    redirected = dict(parse_qsl(urlsplit(unpushed.headers.get("location", "")).query))
    refused = 400 <= unpushed.status_code < 600 or (
        300 <= unpushed.status_code < 400 and "error" in redirected and "code" not in redirected
    )
    check(refused, f"a request that wasn't pushed is refused, got {unpushed.status_code}")
    check("request_id" not in unpushed.text, "no consent page for it")


@case("dpop.conversation-and-stream")
async def _dpop_conversation(ctx: ConformanceContext, _: FixtureCase) -> None:
    signed, _url = await _bound(ctx)
    endpoint = await ctx.conversations_endpoint()
    receipt = await ctx.agent.conversations.start(
        endpoint, _message(ctx.scenario.greeting), session=signed.session, token=signed.token
    )
    items = []
    async for item in ctx.agent.conversations.stream(
        endpoint, receipt.conversation_id, session=signed.session, token=signed.token
    ):
        items.append(item)
        break
    check(items, "the stream answers with the bound token")


@case("dpop.feedback")
async def _dpop_feedback(ctx: ConformanceContext, _: FixtureCase) -> None:
    signed, _url = await _bound(ctx)
    endpoint = await _feedback_endpoint(ctx, signed.session)
    await FeedbackClient(transport=ctx.agent.transport).report(
        endpoint,
        FeedbackReport(task="dpop conformance", description="A report with a bound token."),
        session=signed.session,
        token=signed.token,
    )


@case("dpop.browser-join")
async def _dpop_browser(ctx: ConformanceContext, _: FixtureCase) -> None:
    if not (await ctx.metadata()).dpop_signing_alg_values_supported:
        raise SkipCase("the company lists no DPoP algorithm")
    # A signed-in join needs `poppy:browser-sign-in` with the task's other scopes (§6).
    user = ctx.new_user()
    signed = await ctx.sign_in(
        user, await ctx.session(user), scopes=(*ctx.scenario.scopes, BROWSER_SIGN_IN_SCOPE)
    )
    check(signed.token.token_type == "DPoP", "the token is bound")  # noqa: S105
    joined = await _join(ctx, signed, ctx.url("/"))
    check(joined, "the bound token authorized the join")


@case("dpop.mcp-token-bound")
async def _dpop_mcp(ctx: ConformanceContext, _: FixtureCase) -> None:
    read_tool = _tool(ctx.scenario.mcp_read_tool)
    _user, signed, token, url = await _signed_in_mcp(ctx)
    check(token.token_type == "DPoP", "the MCP token is bound too")  # noqa: S105
    answer = await (await _mcp_client(ctx, signed.session, token, url)).call_tool(read_tool)
    check(not answer.is_error, "the MCP server accepts it with proofs")


@case("dpop.mcp-challenge-keeps-resource-metadata")
async def _dpop_mcp_challenge(ctx: ConformanceContext, _: FixtureCase) -> None:
    _user, signed, token, url = await _signed_in_mcp(ctx)
    headers = {
        **await ctx.auth(signed.session, "POST", url, token),
        "Content-Type": "application/json",
    }
    del headers[DPOP_HEADER]
    answer = await ctx.send(
        "POST", url, headers=headers, content=b'{"jsonrpc":"2.0","id":1,"method":"ping"}'
    )
    _proof_refused(answer, "an MCP token with no proof")
    check(
        "resource_metadata" in answer.headers.get("www-authenticate", ""),
        "the challenge keeps resource_metadata (§7)",
    )


@case("dpop.mcp-metadata-lists-es256")
async def _dpop_mcp_metadata(ctx: ConformanceContext, _: FixtureCase) -> None:
    url = await _mcp_url(ctx)
    served = await fetch_mcp_server_metadata(ctx.http, url, issuer=(await ctx.metadata()).issuer)
    check(
        served.dpop_signing_alg_values_supported == [DPOP_ALGORITHM],
        "the MCP server's own metadata lists ES256",
    )


@case("dpop.mcp-challenges-bearer-then-dpop")
async def _dpop_mcp_schemes(ctx: ConformanceContext, _: FixtureCase) -> None:
    url = await _mcp_url(ctx)
    answer = await ctx.send(
        "POST",
        url,
        headers={"Content-Type": "application/json"},
        content=b'{"jsonrpc":"2.0","id":1,"method":"ping"}',
    )
    check(answer.status_code == 401, f"a challenge, got {answer.status_code}")
    challenges = answer.headers.get("www-authenticate", "")
    check(
        re.findall(r"(?:^|,\s*)(Bearer|DPoP)\b", challenges) == ["Bearer", "DPoP"],
        f"Bearer, then DPoP: {challenges}",
    )
    check(challenges.count("resource_metadata=") == 2, "each keeps resource_metadata")


@case("dpop.mcp-bearer-without-a-proof")
async def _dpop_mcp_bearer(ctx: ConformanceContext, fixture: FixtureCase) -> None:
    """An ordinary MCP client: Bearer for the server, at an issuer that requires a proof."""

    url = await _mcp_url(ctx)
    _user, signed = await _signed_in_user(ctx)
    refresh_token = (await ctx.refresh_token(signed.reference)).get_secret_value()
    form = {"grant_type": "refresh_token", "refresh_token": refresh_token}
    default = await ctx.token_request({**form, **await ctx.client_form()})
    expect_refusal(default, 400, fixture.expect["default"], "no proof for the default token")
    answer = await ctx.token_request({**form, "resource": url, **await ctx.client_form()})
    check(answer.status_code == 200, f"no proof for the MCP server: got {answer.status_code}")
    issued = answer.json()
    check(issued["token_type"].lower() == "bearer", "a Bearer token")
    token = AccessToken(
        access_token=issued["access_token"],
        token_type="Bearer",  # noqa: S106 - an OAuth token type
        scope=issued.get("scope", ""),
        resource=url,
    )
    listed = await (await _mcp_client(ctx, signed.session, token, url)).call_tool(
        _tool(ctx.scenario.mcp_read_tool)
    )
    check(not listed.is_error, "the MCP server accepts it")
    elsewhere = await ctx.send(
        "GET",
        ctx.url(ctx.scenario.read_path),
        headers=await ctx.auth(signed.session, "GET", ctx.url(ctx.scenario.read_path), token),
    )
    check(elsewhere.status_code == 401, "and it works nowhere else")


@case("dpop.mcp-server-decides-the-proof")
async def _dpop_mcp_decides(ctx: ConformanceContext, _: FixtureCase) -> None:
    """The issuer lists ES256: the refresh for the MCP server's token proves with the refresh
    token's key (§4.4), and the token is the type the server takes, Bearer for a server whose
    metadata lists no DPoP algorithm (§4.5, §7); the agent uses it as its type names."""

    url = await _mcp_url(ctx)
    metadata = await ctx.metadata()
    check(metadata.dpop_signing_alg_values_supported, "the issuer lists DPoP")
    _user, signed = await _signed_in_user(ctx)
    served = await fetch_mcp_server_metadata(ctx.http, url, issuer=metadata.issuer)
    result = await ctx.agent.accounts.token_for_mcp(
        signed.reference, context=await ctx.account_context(signed.session.sub), server=served
    )
    check(result.status == "signed_in", "the refresh, with the refresh token's proof, works")
    token = cast(AccessToken, result.token)
    takes_dpop = DPOP_ALGORITHM in (served.dpop_signing_alg_values_supported or ())
    wanted = "DPoP" if takes_dpop else "Bearer"
    check(token.token_type == wanted, f"a token the server takes, {wanted}")
    listed = await (await _mcp_client(ctx, signed.session, token, url)).call_tool(
        _tool(ctx.scenario.mcp_read_tool)
    )
    check(not listed.is_error, "and takes it")


# A Company with no issuer (§3.2) ------------------------------------------------------


def _no_issuer_company(company: DiscoveredCompany) -> None:
    check(company.issuer is None, "no issuer")
    check(company.oauth_metadata is None, "no OAuth metadata")
    check(company.identifier == company.resource, "its identifier is its HTTPS domain")


Answer = Callable[[], Awaitable[httpx.Response]]


class _OneAnswer(httpx.AsyncBaseTransport):
    """The company's own network, but for one URL: an error is never no issuer (§3.2)."""

    def __init__(self, inner: httpx.AsyncBaseTransport, url: str, answer: Answer) -> None:
        self.inner, self.url, self.answer = inner, url, answer

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if str(request.url) == self.url:
            return await self.answer()
        return await self.inner.handle_async_request(request)


async def _discover_with(
    ctx: ConformanceContext, answer: Answer, *, timeout: float = 5.0
) -> DiscoveredCompany:
    """Discovery of the company with its domain's protected resource metadata as `answer`."""

    inner = ctx.http._transport
    url = f"{ctx.base_url}/.well-known/oauth-protected-resource"
    async with httpx.AsyncClient(transport=_OneAnswer(inner, url, answer)) as http:
        client = DiscoveryClient(
            http_client=http,
            address_resolver=ctx.address_resolver,
            timeout=timeout,
            protocol_versions=ctx.protocol_versions,
        )
        return await client.discover(ctx.domain)


def _json_answer(status: int, body: object) -> Answer:
    async def answer() -> httpx.Response:
        return httpx.Response(status, json=body)

    return answer


async def _discovery_stops(
    ctx: ConformanceContext, fixture: FixtureCase, answer: Answer, *, timeout: float = 5.0
) -> None:
    with _raises(PersonalAgentProtocolError) as raised:
        await _discover_with(ctx, answer, timeout=timeout)
    check(raised.value.code == fixture.expect["error"], f"stopped by {raised.value.code}")


@case("no-issuer.discovery")
async def _no_issuer_discovery(ctx: ConformanceContext, _: FixtureCase) -> None:
    company = await ctx.company()
    _no_issuer_company(company)
    check(company.resource_metadata is None, "the domain's metadata is a 404")


@case("no-issuer.metadata-without-servers")
async def _no_issuer_metadata(ctx: ConformanceContext, _: FixtureCase) -> None:
    for metadata in (
        {"resource": ctx.base_url},
        {"resource": ctx.base_url, "authorization_servers": []},
    ):
        _no_issuer_company(await _discover_with(ctx, _json_answer(200, metadata)))


@case("no-issuer.no-oauth-server")
async def _no_oauth_server(ctx: ConformanceContext, _: FixtureCase) -> None:
    company = await ctx.company()
    check(company.document.auth is None, "poppy.json has no auth")
    for method, path in (
        ("GET", "/.well-known/oauth-authorization-server"),
        ("POST", "/oauth/token"),
        ("POST", "/oauth/device"),
        ("POST", "/oauth/revoke"),
        ("GET", "/oauth/authorize"),
    ):
        answer = await ctx.send(method, f"{ctx.base_url}{path}")
        check(answer.status_code == 404, f"{method} {path}: got {answer.status_code}")


@case("no-issuer.session-audience")
async def _no_issuer_audience(ctx: ConformanceContext, fixture: FixtureCase) -> None:
    session = await ctx.session(ctx.new_user())
    check(session.issuer == ctx.base_url, "the Session names the identifier")
    url = await ctx.conversations_endpoint()
    message = json.dumps(
        {
            "id": _message_id(),
            "message": _message(ctx.scenario.greeting).model_dump(mode="json", exclude_none=True),
        }
    ).encode()
    json_body = {"Content-Type": "application/json"}
    accepted = await ctx.send(
        "POST", url, headers={**await ctx.auth(session, "POST", url), **json_body}, content=message
    )
    check(accepted.is_success, f"aud is the identifier: got {accepted.status_code}")
    forged = await ctx.forged_session_jwt(session, "POST", url, mutation=fixture.mutation)
    refused = await ctx.send(
        "POST", url, headers={"Poppy-Session": forged, **json_body}, content=message
    )
    expect_refusal(refused, fixture.expect["status"], fixture.expect["error"], fixture.id)


@case("no-issuer.signed-out-interfaces")
async def _no_issuer_interfaces(ctx: ConformanceContext, _: FixtureCase) -> None:
    session = await ctx.session(ctx.new_user())
    endpoint = await ctx.conversations_endpoint()
    receipt = await ctx.agent.conversations.start(
        endpoint, _message(ctx.scenario.greeting), session=session
    )
    check(receipt.conversation_id, "a conversation starts signed out")
    feedback = await _feedback_endpoint(ctx, session)
    await FeedbackClient(transport=ctx.agent.transport).report(
        feedback,
        FeedbackReport(task="no issuer", description="A report from a signed-out Session."),
        session=session,
    )
    check(await _join(ctx, session, ctx.url("/")), "a browser joins signed out")


@case("no-issuer.sign-in-refused-locally")
async def _no_issuer_sign_in(ctx: ConformanceContext, fixture: FixtureCase) -> None:
    company = await ctx.company()
    with _raises(AuthorizationError) as raised:
        company.require_oauth()
    check(raised.value.code == fixture.expect["error"], f"refused by {raised.value.code}")


@case("no-issuer.no-fallback-server-error")
async def _no_fallback_500(ctx: ConformanceContext, fixture: FixtureCase) -> None:
    await _discovery_stops(ctx, fixture, _json_answer(500, {"error": "server_error"}))


@case("no-issuer.no-fallback-timeout")
async def _no_fallback_timeout(ctx: ConformanceContext, fixture: FixtureCase) -> None:
    async def never() -> httpx.Response:
        await asyncio.sleep(30)
        return httpx.Response(404)

    await _discovery_stops(ctx, fixture, never, timeout=1.0)


@case("no-issuer.no-fallback-invalid-metadata")
async def _no_fallback_invalid(ctx: ConformanceContext, fixture: FixtureCase) -> None:
    await _discovery_stops(ctx, fixture, _json_answer(200, {"authorization_servers": []}))


@case("no-issuer.no-fallback-unverified-issuer")
async def _no_fallback_issuer(ctx: ConformanceContext, fixture: FixtureCase) -> None:
    # The company has no issuer: the one named here publishes no metadata.
    metadata = {"resource": ctx.base_url, "authorization_servers": [ctx.base_url]}
    await _discovery_stops(ctx, fixture, _json_answer(200, metadata))


@case("no-issuer.sign-in-offered-without-issuer")
async def _sign_in_without_issuer(ctx: ConformanceContext, fixture: FixtureCase) -> None:
    served = (await ctx.company()).document.model_dump(mode="json", exclude_none=True)
    endpoint = await ctx.conversations_endpoint()
    agent = {
        "protocols": [
            {
                "type": "poppy",
                "endpoint": endpoint,
                "description": "Anything about your account",
                "access": "signed_in",
            }
        ]
    }
    inner = ctx.http._transport
    for offers in (
        {"auth": {"issuer": ctx.base_url}},
        {"agent": agent},
        {"extensions": {"mediated-sign-in": [{"version": "1"}]}},
    ):
        answer = _json_answer(200, {**served, **offers})
        url = f"{ctx.base_url}/.well-known/poppy.json"
        async with httpx.AsyncClient(transport=_OneAnswer(inner, url, answer)) as http:
            client = DiscoveryClient(
                http_client=http,
                address_resolver=ctx.address_resolver,
                protocol_versions=ctx.protocol_versions,
            )
            with _raises(PersonalAgentProtocolError) as raised:
                await client.discover(ctx.domain)
        check(raised.value.code == fixture.expect["error"], f"stopped by {raised.value.code}")


# Running and reporting ----------------------------------------------------------------


class _Raised:
    value: Any = None


@contextlib.contextmanager
def _raises(kind: type[BaseException]) -> Any:
    """Expect `kind` (a refusal) from the block; anything else fails the case."""

    holder = _Raised()
    try:
        yield holder
    except kind as error:
        holder.value = error
        return
    raise ConformanceFailure(f"expected the company to refuse ({kind.__name__})")


@dataclass(frozen=True)
class CaseResult:
    id: str
    suite: str
    kind: str
    requirements: tuple[str, ...]
    outcome: Outcome
    duration_seconds: float
    message: str | None = None
    description: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "suite": self.suite,
            "kind": self.kind,
            "requirements": list(self.requirements),
            "outcome": self.outcome,
            "duration_seconds": round(self.duration_seconds, 4),
            "message": self.message,
        }


@dataclass(frozen=True)
class ConformanceReport:
    """The suite's results, as JSON or JUnit."""

    target: str
    agent: str
    profile: str
    started_at: datetime
    results: tuple[CaseResult, ...]

    @classmethod
    def from_json(cls, document: dict[str, Any]) -> ConformanceReport:
        """Read back a report written by `to_json`."""

        if document.get("schema_version") != SCHEMA_VERSION:
            raise ValueError("unsupported conformance report schema")
        return cls(
            target=document["target"],
            agent=document["agent"],
            profile=document["profile"],
            started_at=datetime.fromisoformat(document["started_at"]),
            results=tuple(
                CaseResult(
                    id=item["id"],
                    suite=item["suite"],
                    kind=item["kind"],
                    requirements=tuple(item["requirements"]),
                    outcome=item["outcome"],
                    duration_seconds=float(item["duration_seconds"]),
                    message=item.get("message"),
                )
                for item in document["cases"]
            ),
        )

    def counts(self) -> dict[str, int]:
        counts = {"passed": 0, "failed": 0, "skipped": 0}
        for result in self.results:
            counts[result.outcome] += 1
        return counts

    @property
    def passed(self) -> bool:
        return self.counts()["failed"] == 0

    def to_json(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "protocol": "personal-agent-protocol",
            "profile": self.profile,
            "extensions": {"operations": OPERATIONS_VERSION},
            "role": "personal-agent",
            "target": self.target,
            "agent": self.agent,
            "started_at": self.started_at.isoformat(),
            "summary": self.counts(),
            "cases": [result.as_dict() for result in self.results],
        }

    def to_junit(self) -> str:
        root = ElementTree.Element("testsuites", name="pap-conformance")
        by_suite: dict[str, list[CaseResult]] = {}
        for result in self.results:
            by_suite.setdefault(result.suite, []).append(result)
        for suite, results in by_suite.items():
            element = ElementTree.SubElement(
                root,
                "testsuite",
                name=f"pap.{suite}",
                tests=str(len(results)),
                failures=str(sum(r.outcome == "failed" for r in results)),
                skipped=str(sum(r.outcome == "skipped" for r in results)),
                time=f"{sum(r.duration_seconds for r in results):.4f}",
            )
            for result in results:
                testcase = ElementTree.SubElement(
                    element,
                    "testcase",
                    classname=f"pap.{suite}",
                    name=result.id,
                    time=f"{result.duration_seconds:.4f}",
                )
                properties = ElementTree.SubElement(testcase, "properties")
                for requirement in result.requirements:
                    ElementTree.SubElement(
                        properties, "property", name="requirement", value=requirement
                    )
                if result.outcome == "failed":
                    ElementTree.SubElement(
                        testcase, "failure", message=result.message or "failed"
                    ).text = result.message
                elif result.outcome == "skipped":
                    ElementTree.SubElement(testcase, "skipped", message=result.message or "")
        return ElementTree.tostring(root, encoding="unicode", xml_declaration=True)


def select_cases(
    *,
    ids: Iterable[str] = (),
    requirements: Iterable[str] = (),
    suites: Iterable[str] = (),
    world: str | None = None,
) -> tuple[FixtureCase, ...]:
    """The runner's fixture cases of one world, filtered by ID, requirement, or suite.

    `world` names the company's configuration the cases need (`world_config`); `None`
    is the default world.
    """

    wanted_ids, wanted_reqs, wanted_suites = frozenset(ids), frozenset(requirements), set(suites)
    return tuple(
        fixture
        for fixture in load_fixture_cases()
        if fixture.id in CASES
        and fixture.world == world
        and (not wanted_ids or fixture.id in wanted_ids)
        and (not wanted_reqs or wanted_reqs.intersection(fixture.requirements))
        and (not wanted_suites or fixture.suite in wanted_suites)
    )


async def run_conformance(
    context: ConformanceContext,
    *,
    cases: Iterable[FixtureCase] | None = None,
    timeout: float = 30.0,
) -> ConformanceReport:
    """Run each case against the company; a failure never stops the others."""

    started = datetime.now(timezone.utc)
    results: list[CaseResult] = []
    for fixture in cases if cases is not None else select_cases():
        began = time.perf_counter()
        outcome: Outcome = "passed"
        message: str | None = None
        try:
            await asyncio.wait_for(CASES[fixture.id](context, fixture), timeout)
        except SkipCase as skipped:
            outcome, message = "skipped", str(skipped)
        except ConformanceFailure as failure:
            outcome, message = "failed", str(failure)
        except PersonalAgentProtocolError as error:
            outcome, message = "failed", f"{type(error).__name__}: {error.code}"
        except TimeoutError:
            outcome, message = "failed", f"timed out after {timeout:g}s"
        except Exception as error:
            outcome, message = "failed", f"{type(error).__name__}"
        results.append(
            CaseResult(
                id=fixture.id,
                suite=fixture.suite,
                kind=fixture.kind,
                requirements=fixture.requirements,
                outcome=outcome,
                duration_seconds=time.perf_counter() - began,
                message=message,
                description=fixture.description,
            )
        )
    return ConformanceReport(
        target=context.base_url,
        agent=context.agent.identity.client_id,
        profile=context.profile,
        started_at=started,
        results=tuple(results),
    )


__all__ = [
    "CASES",
    "Agent",
    "CaseResult",
    "ConformanceContext",
    "ConformanceFailure",
    "ConformanceReport",
    "FixtureCase",
    "Proposal",
    "Scenario",
    "SkipCase",
    "UserDriver",
    "check",
    "load_fixture_cases",
    "run_conformance",
    "select_cases",
    "world_config",
]
