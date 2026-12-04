# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""What upstream's draft 1.1 added from 589743a to d607f4e (2 to 4 December 2026), both
sides; `src/__tests__/draft-11-versions-and-terms.test.mjs` ports it.

The versions every install of a Personal Agent implements, listed in its client metadata
(§4.1, `poppy`), and a Company reading them before it retires a version; terms of service
on `apis` and `agent.protocols` entries (§3.1, `tos_uri`); a Company's logo, which 1.1
recommends (§3.1), and the placeholder a Personal Agent draws without one; the guides'
404 where a Company publishes no protected resource metadata; and the four conformance
fixes upstream made to its company kit's validator, as they apply to this suite (a
refused client assertion at a Company that sets `auth.disabled`, and DPoP proofs on the
token requests that test client assertions). Each is off until a caller turns it on.
"""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timezone
from types import SimpleNamespace
from typing import Any
from urllib.parse import parse_qs

import httpx
import jwt
import pytest

from personal_agent_protocol import (
    CLIENT_VERSIONS_SINCE,
    LOGO_RECOMMENDED_SINCE,
    TOS_URI_SINCE,
    AgentIdentityClient,
    ClientMetadata,
    ClientVersions,
    DiscoveryClient,
    DiscoveryError,
    client_versions,
)
from personal_agent_protocol.company import CompanyConfig
from personal_agent_protocol.conformance import (
    AUTH_DISABLED_CAUSE,
    CASES,
    ConformanceContext,
    ConformanceFailure,
    SkipCase,
    load_fixture_cases,
)
from personal_agent_protocol.demo.kit import AgentIdentity
from personal_agent_protocol.demo.manzanita import AGENT_TERMS, API_TERMS, CONFIG, LOGO_URI
from personal_agent_protocol.models import ApiDescriptor, DiscoveryDocument, Organization

from .test_company_end_to_end import World
from .test_draft_11 import _serving

SHOP = "https://manzanita.example"


async def _public(_: str) -> list[str]:
    return ["93.184.216.34"]


# Versions in the client metadata document (§4.1) ------------------------------------------


def test_all_three_are_draft_11() -> None:
    assert CLIENT_VERSIONS_SINCE == TOS_URI_SINCE == LOGO_RECOMMENDED_SINCE == "1.1"


def test_an_agent_lists_the_versions_every_install_implements() -> None:
    # One protocol entry per major version, its newest minor; extensions as Strings.
    assert client_versions(["1.0", "1.1"], {"operations": "3", "links": ["1"]}) == {
        "protocol_versions": ["1.1"],
        "extensions": {"links": ["1"], "operations": ["3"]},
    }
    # Normalized: an empty extensions map when none is given, as in TypeScript.
    assert client_versions(["1.0", "0.4"]) == {
        "protocol_versions": ["0.4", "1.0"],
        "extensions": {},
    }
    bare = ClientVersions.model_validate(client_versions(["1.0"]))
    assert not bare.implements_extension("operations", "3")
    with pytest.raises(ValueError, match="doesn't implement"):
        client_versions(["1.2"])

    # None by default: a Company then learns them from the requests' headers alone.
    assert "poppy" not in AgentIdentity(domain="atlas.example", name="Atlas").metadata
    atlas = AgentIdentity(domain="atlas.example", name="Atlas", listed_versions=("1.0", "1.1"))
    assert atlas.metadata["poppy"] == {
        "protocol_versions": ["1.1"],
        "extensions": {"operations": ["3"]},
    }
    metadata = ClientMetadata.model_validate(atlas.metadata)
    assert metadata.poppy is not None
    # 1.1 covers 1.0; it says nothing of 1.2 or of another major version.
    assert metadata.poppy.implements("1.0") and metadata.poppy.implements("1.1")
    assert not metadata.poppy.implements("1.2") and not metadata.poppy.implements("2.0")
    assert metadata.poppy.implements_extension("operations", "3")
    assert not metadata.poppy.implements_extension("operations", "2")
    # Retiring 1.0 while serving 1.1 doesn't break it; serving only 2.0 would.
    assert metadata.poppy.keeps_any(["1.1"]) and not metadata.poppy.keeps_any(["2.0"])
    # Before 1.0 minors are incompatible (§3.4): 0.4 says nothing of 0.3.
    old = ClientVersions(protocol_versions=["0.4"])
    assert old.implements("0.4") and not old.implements("0.3") and not old.implements("0.5")
    assert not old.keeps_any(["0.3"])


@pytest.mark.parametrize(
    "poppy",
    [
        {"protocol_versions": ["1.0", "1.1"]},  # one entry per major version
        {"protocol_versions": ["1"]},
        {"protocol_versions": ["1.1"], "extensions": {"operations": [3]}},
        {"protocol_versions": ["1.1"], "extensions": {"operations": ["v3"]}},
        {"protocol_versions": "1.1"},
    ],
)
def test_a_versions_list_that_says_something_else_is_refused(poppy: dict[str, Any]) -> None:
    atlas = AgentIdentity(domain="atlas.example", name="Atlas")
    with pytest.raises(ValueError):
        ClientMetadata.model_validate({**atlas.metadata, "poppy": poppy})
    assert ClientVersions.model_validate({}).protocol_versions == []


@pytest.mark.asyncio
async def test_a_company_reads_the_versions_from_a_fresh_copy() -> None:
    """Before it retires a version, a company reads each agent's list without a cached
    copy (guides, *Serving several versions*): `fetch_metadata(..., fresh=True)`."""

    served = {"listed": ("1.0",)}
    fetched: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        fetched.append(request.url.path)
        atlas = AgentIdentity(
            domain="agent.example", name="Atlas", listed_versions=served["listed"]
        )
        headers = {"Cache-Control": "max-age=3600"}
        return httpx.Response(200, json=atlas.metadata, headers=headers, request=request)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        client = AgentIdentityClient(http_client=http, address_resolver=_public)
        client_id = "https://agent.example/agent.json"
        first = await client.fetch_metadata(client_id)
        served["listed"] = ("1.1",)
        cached = await client.fetch_metadata(client_id)
        fresh = await client.fetch_metadata(client_id, fresh=True)
        again = await client.fetch_metadata(client_id)

    assert first.poppy is not None and cached.poppy is not None and fresh.poppy is not None
    assert first.poppy.protocol_versions == cached.poppy.protocol_versions == ["1.0"]
    assert fresh.poppy.protocol_versions == ["1.1"] and fresh.poppy.keeps_any(["1.1"])
    # What the fresh fetch got is what is cached from then on.
    assert again.poppy is not None and again.poppy.protocol_versions == ["1.1"]
    assert fetched == ["/agent.json", "/agent.json"]


# Terms of service (§3.1) --------------------------------------------------------------------


@pytest.mark.asyncio
async def test_a_company_links_the_terms_of_its_agent_and_its_api() -> None:
    world = World()
    company = await DiscoveryClient(reactor=world.reactor, http_client=world.http).discover(
        "manzanita.example", fresh=True
    )
    document = company.document
    assert document.protocol_version == "1.0"
    # Published from 1.0 when the company sets them: a 1.0 agent ignores the field.
    assert document.agent is not None and document.agent.protocols[0].tos_uri == AGENT_TERMS
    by_type = {api.type: api for api in document.apis}
    assert by_type["openapi"].tos_uri == API_TERMS
    # The API's description gives the same URL (§3.1, SHOULD).
    description = (await world.http.get(f"{SHOP}/api/openapi.json")).json()
    assert description["info"]["termsOfService"] == API_TERMS
    assert by_type["openapi"].terms_of_service(description) == API_TERMS

    # None in a 0.4 document, and none set, none published.
    _serving(world, replace(CONFIG, protocol_versions=("1.0", "0.4")))
    older = (await world.http.get(f"{SHOP}/poppy/0.4.json")).json()
    assert "tos_uri" not in older["agent"]["protocols"][0]
    assert all("tos_uri" not in api for api in older["apis"])
    _serving(world, replace(CONFIG, tos_uris={}))
    plain = (await world.http.get(f"{SHOP}/.well-known/poppy.json")).json()
    assert "tos_uri" not in plain["agent"]["protocols"][0]
    assert all("tos_uri" not in api for api in plain.get("apis", []))


def test_the_terms_a_company_may_link() -> None:
    with pytest.raises(ValueError, match="keyed by"):
        replace(CONFIG, tos_uris={"website": "https://manzanita.example/terms"})
    with pytest.raises(ValueError, match="HTTPS"):
        replace(CONFIG, tos_uris={"agent": "http://manzanita.example/terms"})
    with pytest.raises(ValueError, match="HTTPS"):
        replace(CONFIG, logo_uri="http://manzanita.example/logo.png")
    assert isinstance(replace(CONFIG, tos_uris={"mcp": "https://m.example/t"}), CompanyConfig)


def test_an_agent_uses_tos_uri_over_the_apis_own_terms() -> None:
    linked = ApiDescriptor(
        type="openapi",
        url="https://api.example/openapi.json",
        description="Orders",
        tos_uri="https://example.com/legal/api",
    )
    own = {"info": {"termsOfService": "https://example.com/legal/other"}}
    # When they differ, tos_uri (§3.1).
    assert linked.terms_of_service(own) == "https://example.com/legal/api"
    bare = ApiDescriptor(type="openapi", url="https://api.example/openapi.json", description="O")
    assert bare.terms_of_service(own) == "https://example.com/legal/other"
    resource = {"resource_tos_uri": "https://example.com/legal/resource"}
    assert bare.terms_of_service(None, resource) == "https://example.com/legal/resource"
    assert bare.terms_of_service({"info": {"termsOfService": "http://x.example/t"}}) is None
    assert bare.terms_of_service() is None
    with pytest.raises(ValueError):
        ApiDescriptor(type="mcp", url="https://mcp.example/mcp", description="M", tos_uri="/terms")


# A Company's logo (§3.1) and the placeholder without one (guides) -----------------------


def test_a_placeholder_drawn_from_the_name() -> None:
    def named(name: str) -> Organization:
        return Organization(name=name, domain="shop.example")

    assert named("Manzanita Outfitters").monogram == "MO"
    assert named("kettle & leaf").monogram == "KL"
    assert named("Northwind").monogram == "N"
    assert named("Équipe du Nord sud").monogram == "ÉD"
    assert named("!!!").monogram == "S"
    document = DiscoveryDocument.model_validate(CONFIG_DOCUMENT)
    assert document.organization.logo_uri == LOGO_URI


CONFIG_DOCUMENT = {
    "protocol_version": "1.1",
    "organization": {"name": "Manzanita", "domain": "manzanita.example", "logo_uri": LOGO_URI},
    "web": {},
}


# Protected resource metadata where none is published (guides) ----------------------------


@pytest.mark.asyncio
async def test_no_resource_metadata_is_a_404_with_no_session_check() -> None:
    world = World()
    for path in ("/api/orders", "/v1/orders", "/poppy/feedback"):
        answer = await world.http.get(f"{SHOP}/.well-known/oauth-protected-resource{path}")
        assert answer.status_code == 404, path
        assert "invalid_session" not in answer.text


# The company kit's validator fixes (d607f4e), as this suite applies them -----------------


def _fixture(case_id: str) -> Any:
    return next(case for case in load_fixture_cases() if case.id == case_id)


def _context(
    handler: Any, *, disabled: bool = False, dpop: list[str] | None = None
) -> ConformanceContext:
    """A suite context whose company is the token endpoint `handler` answers for."""

    ctx = ConformanceContext.__new__(ConformanceContext)
    ctx.http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    ctx.base_url = SHOP
    ctx.tenant_id = "pap-conformance"
    ctx.agent = SimpleNamespace(  # type: ignore[assignment]
        identity=AgentIdentity(domain="atlas.example", name="Atlas")
    )
    metadata = SimpleNamespace(
        issuer=SHOP,
        token_endpoint=f"{SHOP}/oauth/token",
        dpop_signing_alg_values_supported=dpop,
    )
    company = SimpleNamespace(document=SimpleNamespace(sign_in_disabled=disabled))

    async def _metadata() -> Any:
        return metadata

    async def _company() -> Any:
        return company

    ctx.metadata = _metadata  # type: ignore[method-assign]
    ctx.company = _company  # type: ignore[method-assign]
    ctx.now = lambda: datetime.now(timezone.utc)  # type: ignore[method-assign]
    return ctx


def _answer(request: httpx.Request, status: int, error: str, **headers: str) -> httpx.Response:
    return httpx.Response(status, json={"error": error}, headers=headers, request=request)


@pytest.mark.asyncio
async def test_invalid_grant_at_a_company_with_sign_in_off_decides_nothing() -> None:
    """A company that sets `auth.disabled` may answer every refresh with `invalid_grant`
    without verifying the assertion (§3.2): skipped with the reason, not failed (kit #118)."""

    fixture = _fixture("security.client-assertion-bad-audience")
    case = CASES[fixture.id]

    def handler(request: httpx.Request) -> httpx.Response:
        return _answer(request, 400, "invalid_grant")

    with pytest.raises(SkipCase, match=r"auth\.disabled"):
        await case(_context(handler, disabled=True), fixture)
    assert "never issued a refresh token" in AUTH_DISABLED_CAUSE
    # Where sign-in is on, the same answer is a finding.
    with pytest.raises(ConformanceFailure):
        await case(_context(handler), fixture)


@pytest.mark.asyncio
async def test_assertion_probes_carry_a_dpop_proof_and_follow_a_nonce() -> None:
    """When the issuer lists ES256 for DPoP, the probe carries a proof, and after
    `use_dpop_nonce` it is sent once more with the nonce and a fresh assertion (kit #86)."""

    fixture = _fixture("security.client-assertion-bad-audience")
    case = CASES[fixture.id]
    seen: list[tuple[str | None, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        proof = request.headers.get("DPoP")
        assertion = parse_qs(request.content.decode())["client_assertion"][0]
        nonce = (
            None
            if proof is None
            else jwt.decode(proof, options={"verify_signature": False}).get("nonce")
        )
        seen.append((nonce, assertion))
        if proof is None:
            return _answer(request, 400, "invalid_dpop_proof")
        if nonce != "n-1":
            return _answer(request, 400, "use_dpop_nonce", **{"DPoP-Nonce": "n-1"})
        return _answer(request, 401, "invalid_client")

    await case(_context(handler, dpop=["ES256"]), fixture)
    assert [nonce for nonce, _ in seen] == [None, "n-1"]
    assert seen[0][1] != seen[1][1]  # a fresh assertion, with its own jti

    # No proof unless the metadata lists ES256, as a Personal Agent sends none.
    seen.clear()
    with pytest.raises(SkipCase, match="lists no dpop_signing_alg_values_supported"):
        await case(_context(handler, dpop=None), fixture)
    with pytest.raises(SkipCase, match="ES256 only"):
        await case(_context(handler, dpop=["RS256"]), fixture)

    # A proof refused before the condition under test: skipped with the reason.
    def refusing(request: httpx.Request) -> httpx.Response:
        return _answer(request, 400, "invalid_dpop_proof")

    with pytest.raises(SkipCase, match="refused the suite's ES256 DPoP proof"):
        await case(_context(refusing, dpop=["ES256"]), fixture)


# Members sent as null, and the description read through the URL safety policy --------------


def test_null_optional_members_are_absent() -> None:
    document = DiscoveryDocument.model_validate(
        {
            "protocol_version": "1.1",
            "organization": {"name": "E", "domain": "example.com"},
            "agent": {
                "protocols": [
                    {
                        "type": "poppy",
                        "endpoint": "https://e.example/c",
                        "description": "D",
                        "tos_uri": None,
                    }
                ]
            },
            "apis": [
                {
                    "type": "openapi",
                    "url": "https://e.example/o.json",
                    "description": "O",
                    "tos_uri": None,
                }
            ],
        }
    )
    assert document.agent is not None and document.agent.protocols[0].tos_uri is None
    own = {"info": {"termsOfService": "https://e.example/terms"}}
    # A null tos_uri is no tos_uri: the API's own terms are used.
    assert document.apis[0].terms_of_service(own) == "https://e.example/terms"
    atlas = AgentIdentity(domain="atlas.example", name="Atlas")
    assert ClientMetadata.model_validate({**atlas.metadata, "poppy": None}).poppy is None


@pytest.mark.asyncio
async def test_an_api_description_is_read_as_metadata_is_bounded_and_policy_checked() -> None:
    from personal_agent_protocol.errors import PersonalAgentProtocolError

    body = b'{"openapi": "3.1.0", "info": {"title": "O", "termsOfService": "https://e.example/t"}}'

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200, content=body, headers={"content-type": "application/json"}, request=request
        )

    api = ApiDescriptor(type="openapi", url="https://e.example/openapi.json", description="O")
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        read = await DiscoveryClient(
            http_client=http, address_resolver=_public
        ).fetch_api_description(api)
        assert read["info"]["termsOfService"] == "https://e.example/t"
        small = DiscoveryClient(
            http_client=http, address_resolver=_public, max_api_description_bytes=len(body) - 1
        )
        with pytest.raises(DiscoveryError, match="size limit"):
            await small.fetch_api_description(api)

        async def private(_: str) -> list[str]:
            return ["10.0.0.7"]

        # A description at a private address is never fetched.
        with pytest.raises(PersonalAgentProtocolError):
            await DiscoveryClient(http_client=http, address_resolver=private).fetch_api_description(
                api
            )
        with pytest.raises(DiscoveryError, match="openapi"):
            await DiscoveryClient(http_client=http, address_resolver=_public).fetch_api_description(
                ApiDescriptor(type="mcp", url="https://e.example/mcp", description="M")
            )
