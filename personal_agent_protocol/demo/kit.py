# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""A self-contained PAP world for examples and tests: no network, no model, real crypto.

- `AgentIdentity` is a personal agent's real ES256 key, its client metadata
  and JWKS, served at its own HTTPS origin (`AgentIdentity.website`).
- `InProcessNetwork` routes each domain to an ASGI application through
  `httpx`, and answers DNS for those domains with a public address so PAP's
  SSRF policy applies unchanged. Requests are real HTTP over ASGI in one
  process; nothing leaves it.
- `personal_agent_reactor` assembles the personal agent's Reactor host: its
  signer, delegated keys (its Session signer), clock, token and state stores, protected input, and
  approval surface, each a contribution.
"""

from __future__ import annotations

import json
import re
from collections.abc import Awaitable, Callable, Iterable, MutableMapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric import ec
from pydantic import SecretStr
from reactor import PluginManifest, PluginPlatform  # type: ignore[import-untyped]

from ..company.points import COMPANY_STORES, CompanyStore
from ..crypto import (
    DelegatedSessionSigner,
    InMemoryDelegatedKeys,
    InMemoryDpopKeys,
    JoseDpopProver,
    JoseSigner,
)
from ..errors import BrowserSessionError, DiscoveryError
from ..extensions import SUPPORTED_EXTENSIONS
from ..models import client_versions
from ..operator_signatures import Ed25519OperatorKey, new_operator_key, operator_directory
from ..reactor import (
    APPROVAL_SURFACES,
    AUTHORIZATION_STATE_STORES,
    BROWSER_HANDOFFS,
    BROWSER_JOINS,
    CLOCKS,
    DPOP_PROVERS,
    OPERATOR_SIGNERS,
    PROTECTED_INPUTS,
    SESSION_SIGNERS,
    SIGNERS,
    TOKEN_STORES,
    ApprovalRequest,
    OperatorSigner,
    ProtectedInputRequest,
    build_pap_reactor,
)

#: A page's hidden form fields, as a browser submits them.
_HIDDEN = re.compile(r'<input type="hidden" name="([^"]+)" value="([^"]*)">')

#: A public address the SSRF policy accepts; nothing is ever sent to it.
PUBLIC_ADDRESS = "93.184.216.34"

Asgi = Callable[[MutableMapping[str, Any], Any, Any], Awaitable[None]]


class MutableClock:
    """One clock for every party, so a demo can skip a polling interval."""

    def __init__(self, start: datetime | None = None) -> None:
        self.value = start or datetime(2026, 10, 11, 9, tzinfo=timezone.utc)

    def now(self) -> datetime:
        return self.value

    def advance(self, seconds: float) -> None:
        self.value += timedelta(seconds=seconds)


def json_site(documents: dict[str, Any]) -> Asgi:
    """An ASGI site serving fixed JSON documents by path."""

    async def app(scope: MutableMapping[str, Any], receive: Any, send: Any) -> None:
        document = documents.get(scope["path"])
        status = 200 if document is not None else 404
        body = json.dumps(document if document is not None else {"error": "not_found"}).encode()
        await send(
            {
                "type": "http.response.start",
                "status": status,
                "headers": [(b"content-type", b"application/json")],
            }
        )
        await send({"type": "http.response.body", "body": body})

    return app


@dataclass(eq=False)
class AgentIdentity:
    """A personal agent's identity: its `client_id`, keys, and published metadata."""

    domain: str
    name: str
    path: str = "/agent.json"
    #: The extensions the agent implements and declares, per Session, with a company that
    #: lists them (§3.4); in its client metadata only with `listed_versions`.
    extensions: tuple[str, ...] = ("operations",)
    #: The protocol versions every install of the agent implements, listed with its
    #: extensions in `poppy` in its client metadata (§4.1, from 1.1, `client_versions`):
    #: none by default, and a Company then learns them from its requests' headers only.
    listed_versions: tuple[str, ...] = ()
    private_key: ec.EllipticCurvePrivateKey = field(
        default_factory=lambda: ec.generate_private_key(ec.SECP256R1())
    )
    kid: str = "key-1"
    #: The operator's key, published at `operator_url`: no key of `jwks_uri` (§5.3).
    operator_key: Ed25519OperatorKey = field(default_factory=new_operator_key)

    @property
    def client_id(self) -> str:
        return f"https://{self.domain}{self.path}"

    @property
    def jwks(self) -> dict[str, Any]:
        public = json.loads(jwt.algorithms.ECAlgorithm.to_jwk(self.private_key.public_key()))
        return {"keys": [{**public, "kid": self.kid, "use": "sig", "alg": "ES256"}]}

    @property
    def metadata(self) -> dict[str, Any]:
        metadata: dict[str, Any] = {
            "client_id": self.client_id,
            "client_name": self.name,
            "jwks_uri": f"https://{self.domain}/jwks.json",
            "redirect_uris": [f"https://{self.domain}/oauth/callback"],
            "token_endpoint_auth_method": "private_key_jwt",
        }
        if self.listed_versions:
            metadata["poppy"] = client_versions(self.listed_versions, self.supported_extensions)
        return metadata

    @property
    def supported_extensions(self) -> dict[str, str]:
        """The extensions this agent implements, by name and version (§3.4): what it may
        declare with a Company that lists them (`negotiate_extensions`)."""

        return {name: SUPPORTED_EXTENSIONS.get(name, "1") for name in self.extensions}

    @property
    def operator_url(self) -> str:
        """Its `Signature-Agent`: a JWK Set any HTTPS URL can serve (Web Bot Auth §5.5)."""

        return f"https://{self.domain}/operator-keys.json"

    @property
    def documents(self) -> dict[str, Any]:
        """What its website serves, by path."""

        return {
            self.path: self.metadata,
            "/jwks.json": self.jwks,
            "/operator-keys.json": operator_directory([self.operator_key]),
        }

    def website(self) -> Asgi:
        return json_site(self.documents)

    def signer(self) -> JoseSigner:
        return JoseSigner(self.private_key, algorithm="ES256", key_id=self.kid)


class InProcessNetwork:
    """Domains served by ASGI applications, reachable over HTTPS through `httpx`."""

    def __init__(self) -> None:
        self.apps: dict[str, Asgi] = {}
        #: Set while the network is served over sockets (`sockets.served_over_tls`):
        #: every client of the network, old or new, then dials it over TCP and TLS.
        self.socket_transport: httpx.AsyncBaseTransport | None = None

    def add(self, domain: str, app: Asgi) -> None:
        self.apps[domain] = app

    def client(self) -> httpx.AsyncClient:
        """A client that reaches every domain on the network, including ones added later."""

        return httpx.AsyncClient(transport=_Routing(self), timeout=10.0)

    async def resolve(self, host: str) -> list[str]:
        if host not in self.apps:
            raise DiscoveryError("dns_failed", "Could not resolve discovery host")
        return [PUBLIC_ADDRESS]


class _Routing(httpx.AsyncBaseTransport):
    def __init__(self, network: InProcessNetwork) -> None:
        self.network = network

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if self.network.socket_transport is not None:
            return await self.network.socket_transport.handle_async_request(request)
        app = self.network.apps.get(request.url.host)
        if request.url.scheme != "https" or app is None:
            raise httpx.ConnectError(f"{request.url.host} is not on the network", request=request)
        return await httpx.ASGITransport(app=app).handle_async_request(request)


class MemoryVault:
    """A token store and a one-use state store in one place (never shown to a model)."""

    def __init__(self) -> None:
        self.values: dict[str, Any] = {}

    async def put(self, reference: str, value: Any, **_: object) -> None:
        self.values[reference] = value

    async def get(self, reference: str) -> Any:
        return self.values.get(reference)

    async def take(self, reference: str) -> Any:
        return self.values.pop(reference, None)

    async def delete(self, reference: str) -> None:
        self.values.pop(reference, None)


class ScriptedInput:
    """The host's trusted input surface, answered from a script in a demo."""

    def __init__(self, *answers: dict[str, str]) -> None:
        self.answers = list(answers)
        self.asked: list[ProtectedInputRequest] = []

    async def collect(self, request: ProtectedInputRequest) -> dict[str, SecretStr]:
        self.asked.append(request)
        return {name: SecretStr(value) for name, value in self.answers.pop(0).items()}


class ScriptedApprovals:
    """The host's own approval surface, answered from a script: the user's answers in order.

    `always` is a user who says yes to every question; they are still asked each time.
    """

    def __init__(self, *answers: bool, always: bool = False) -> None:
        self.answers = list(answers)
        self.always = always
        self.asked: list[ApprovalRequest] = []

    async def approve(self, request: ApprovalRequest) -> bool:
        self.asked.append(request)
        return self.always or (bool(self.answers) and self.answers.pop(0))


class ScriptedBrowser:
    """The user's browser in a demo: opens the company's sign-in page and remembers it.

    `request_id` is what the page shows the user (its form); the demo then
    plays the user's decision on the company (`approve_authorization`) and
    hands the redirect it answers back to the agent as the callback.
    """

    def __init__(self, http: httpx.AsyncClient) -> None:
        self.http = http
        self.pages: list[str] = []
        self.request_id: str | None = None

    async def open(self, authorization_url: SecretStr) -> None:
        response = await self.http.get(authorization_url.get_secret_value())
        self.pages.append(response.text)
        marker = 'name="request_id" value="'
        if marker in response.text:
            self.request_id = response.text.split(marker, 1)[1].split('"', 1)[0]


class ControlledBrowser:
    """The personal agent's own browser (`pap.browserJoin`), never the user's (§6).

    It has its own cookie jar: it loads the join form, reads the one-time code from
    that page alone, submits the form (the code alone) once the agent authorized it,
    follows the company's redirect, and remembers the page it landed on.
    """

    def __init__(self, http: httpx.AsyncClient) -> None:
        self.http = http  # its own client: its own cookie jar
        self.page: httpx.Response | None = None
        self._join: tuple[str, str] | None = None

    async def load_join_form(self, endpoint: str) -> SecretStr:
        self.page = await self.http.get(endpoint, follow_redirects=False)
        fields = dict(_HIDDEN.findall(self.page.text))
        code = fields.get("code")
        if self.page.status_code != 200 or not code:
            raise BrowserSessionError("invalid_join_form", "The join page holds no code")
        self._join = (endpoint, code)
        return SecretStr(code)

    async def submit_join_form(self) -> None:
        if self._join is None:
            raise BrowserSessionError("invalid_join_form", "No join form was loaded")
        endpoint, code = self._join
        self._join = None
        self.page = await self.http.post(endpoint, data={"code": code}, follow_redirects=True)

    async def get(self, url: str) -> httpx.Response:
        self.page = await self.http.get(url, follow_redirects=True)
        return self.page

    async def submit(self, url: str, form: dict[str, str]) -> httpx.Response:
        """Press a button on the company's page: a same-origin form POST.

        As a browser does, it sends the page's hidden fields (its CSRF token
        among them) with the button's.
        """

        origin = f"https://{httpx.URL(url).host}"
        hidden = dict(_HIDDEN.findall(self.page.text)) if self.page is not None else {}
        self.page = await self.http.post(
            url,
            data={**hidden, **form},
            headers={"Origin": origin, "Sec-Fetch-Site": "same-origin"},
            follow_redirects=True,
        )
        return self.page


@dataclass(eq=False)
class PersonalAgentHost:
    """The contributions a personal agent's host makes, for its Reactor."""

    identity: AgentIdentity
    clock: MutableClock
    vault: MemoryVault = field(default_factory=MemoryVault)
    protected_input: ScriptedInput = field(default_factory=ScriptedInput)
    approvals: ScriptedApprovals | None = None
    browser: ScriptedBrowser | None = None
    controlled_browser: ControlledBrowser | None = None
    #: The delegated keys, one per User ID: the host's, so a Reactor built again keeps them.
    delegated_keys: InMemoryDelegatedKeys = field(default_factory=InMemoryDelegatedKeys)
    #: The DPoP keys, one per Company: the host's too.
    dpop_keys: InMemoryDpopKeys = field(default_factory=InMemoryDpopKeys)
    #: Signs as the operator, when given; a host signs nothing otherwise (§5.3).
    operator_signer: OperatorSigner | None = None

    def provide_contributions(self, contributions: object) -> None:
        contribute = contributions.contribute  # type: ignore[attr-defined]
        contribute(CLOCKS, self.clock, contribution_id="demo-clock")
        signer = self.identity.signer()
        contribute(SIGNERS, signer, contribution_id="agent-key")
        if self.operator_signer is not None:
            contribute(OPERATOR_SIGNERS, self.operator_signer, contribution_id="operator-key")
        contribute(
            SESSION_SIGNERS,
            DelegatedSessionSigner(self.delegated_keys, signer=signer, now=self.clock.now),
            contribution_id="delegated-keys",
        )
        contribute(
            DPOP_PROVERS,
            JoseDpopProver(self.dpop_keys, now=self.clock.now),
            contribution_id="dpop-keys",
        )
        contribute(TOKEN_STORES, self.vault, contribution_id="vault")
        contribute(AUTHORIZATION_STATE_STORES, self.vault, contribution_id="vault")
        contribute(PROTECTED_INPUTS, self.protected_input, contribution_id="trusted-input")
        if self.approvals is not None:
            contribute(APPROVAL_SURFACES, self.approvals, contribution_id="the-user")
        if self.browser is not None:
            contribute(BROWSER_HANDOFFS, self.browser, contribution_id="browser")
        if self.controlled_browser is not None:
            contribute(BROWSER_JOINS, self.controlled_browser, contribution_id="own-browser")


def personal_agent_reactor(
    host: PersonalAgentHost,
    *,
    network: InProcessNetwork,
    http_client: httpx.AsyncClient,
    plugins: Iterable[tuple[PluginManifest, object]] = (),
) -> PluginPlatform:
    """The personal agent's Reactor host: PAP core, then the host's contributions."""

    reactor, _ = build_pap_reactor(
        http_client=http_client,
        address_resolver=network.resolve,
        plugins=[
            (PluginManifest(name=f"{host.identity.domain}-host", version="1"), host),
            *plugins,
        ],
    )
    return reactor


class ClockPlugin:
    """Give a company the demo's shared clock."""

    def __init__(self, clock: MutableClock) -> None:
        self.clock = clock

    def provide_contributions(self, contributions: object) -> None:
        contributions.contribute(CLOCKS, self.clock, contribution_id="demo-clock")  # type: ignore[attr-defined]


class StorePlugin:
    """Give a company a store that outlives it: a restarted company reads the same one."""

    def __init__(self, store: CompanyStore) -> None:
        self.store = store

    def provide_contributions(self, contributions: object) -> None:
        contributions.contribute(  # type: ignore[attr-defined]
            COMPANY_STORES, self.store, contribution_id="given-store", order=0
        )


def one_origin(site: Asgi, app: Asgi, site_paths: Iterable[str]) -> Asgi:
    """One domain serving both an agent's identity documents and a company's endpoints."""

    paths = frozenset(site_paths)

    async def combined(scope: MutableMapping[str, Any], receive: Any, send: Any) -> None:
        target = site if scope.get("path") in paths else app
        await target(scope, receive, send)

    return combined
