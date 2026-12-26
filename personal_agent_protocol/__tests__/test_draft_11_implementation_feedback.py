# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""Implementation feedback, which upstream's draft 1.1 added in 1dccb1c (23 December 2026),
both sides; `src/__tests__/draft-11-implementation-feedback.test.mjs` ports it.

A Company lists `organization.implementation_feedback_uri` (§3.1); a Personal Agent sends
implementation reports there, outside any Session, with no User data, signed with a key
from its `jwks_uri` (§3.5, §4.1, §5.2, §10.4, §10.7). Off until a caller names 1.1, and 1.0
is unchanged.
"""

from __future__ import annotations

import asyncio
import json
from dataclasses import replace
from datetime import timedelta
from typing import Any

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from pydantic import ValidationError
from reactor import PluginManifest  # type: ignore[import-untyped]

from personal_agent_protocol import (
    IMPLEMENTATION_FEEDBACK_SINCE,
    IMPLEMENTATION_REPORT_FINDINGS_MAX_BYTES,
    SIGNERS,
    DiscoveryClient,
    DiscoveryError,
    FeedbackError,
    ImplementationFeedbackClient,
    ImplementationFeedbackTarget,
    ImplementationFinding,
    ImplementationReference,
    ImplementationReports,
    ProofError,
    SessionClient,
    SessionError,
    check_implementation_findings,
    implementation_findings_bytes,
    implementation_report_claims,
    implementation_report_target,
)
from personal_agent_protocol.blind import BlindJoseSigner, RsaBlindSigningKey
from personal_agent_protocol.company import (
    COMPANY_RATE_LIMITS,
    CompanyConfig,
    CompanyRequest,
    read_implementation_report,
    verify_assertion,
    verify_implementation_report,
)
from personal_agent_protocol.company.points import CLIENT_POLICIES, MemoryReplayCache
from personal_agent_protocol.company.verify import IMPLEMENTATION_REPORT_MAX_BYTES
from personal_agent_protocol.crypto import IMPLEMENTATION_REPORT_TYPE, JoseSigner
from personal_agent_protocol.demo.kit import personal_agent_reactor
from personal_agent_protocol.demo.manzanita import CONFIG, manzanita
from personal_agent_protocol.models import JsonWebKeySet, Organization
from personal_agent_protocol.transport import session_headers

from .test_company_end_to_end import PAIRWISE, TENANT, World

URI = "https://manzanita.example/poppy/implementation-feedback"
POPPY = "https://manzanita.example/.well-known/poppy.json"
SCOPE = ImplementationFinding(
    summary="orders:write doesn't mention cancellations",
    description=(
        "cancelOrder needs orders:write, whose description names exchanges and returns but "
        "not cancellations, so a User approving it can't tell what it allows."
    ),
    references=(ImplementationReference.poppy(POPPY, "/auth/scopes/orders:write"),),
)
PROMPT = ImplementationFinding(summary="cancelOrder doesn't say what it cancels")


def _serving(world: World, config: CompanyConfig) -> None:
    world.shop, world.plugin = manzanita(world.network, world.clock, config=config)


def _at_11(world: World) -> None:
    _serving(world, replace(CONFIG, protocol_versions=("1.1",)))


async def _target(world: World, *versions: str) -> ImplementationFeedbackTarget | None:
    company = await DiscoveryClient(
        reactor=world.reactor, http_client=world.http, protocol_versions=versions or None
    ).discover("manzanita.example", fresh=True)
    world.company = company
    return company.implementation_feedback


def _client(world: World, **more: Any) -> ImplementationFeedbackClient:
    return ImplementationFeedbackClient(
        reactor=world.reactor, http_client=world.http, client_id=world.atlas.client_id, **more
    )


def _spy(world: World) -> list[httpx.Request]:
    captured: list[httpx.Request] = []
    original = world.http._transport.handle_async_request  # type: ignore[attr-defined]

    async def spy(request: httpx.Request) -> httpx.Response:
        captured.append(request)
        return await original(request)

    world.http._transport.handle_async_request = spy  # type: ignore[attr-defined,method-assign]
    return captured


async def _signed(world: World, claims: dict[str, object], **header: str) -> str:
    """A report signed with the agent's `jwks_uri` key, its claims and header as given."""

    headers = {"typ": IMPLEMENTATION_REPORT_TYPE, "kid": world.atlas.kid, **header}
    return jwt.encode(claims, world.atlas.private_key, algorithm="ES256", headers=headers)


def _claims(world: World, target: ImplementationFeedbackTarget, **changes: Any) -> dict[str, Any]:
    claims = implementation_report_claims(
        client_id=world.atlas.client_id, target=target, findings=[SCOPE], now=world.clock.now()
    )
    return {**claims, **changes}


async def _post(world: World, body: str, **headers: str) -> httpx.Response:
    return await world.http.post(
        URI, content=body.encode(), headers={"Content-Type": "application/jwt", **headers}
    )


# What a Company lists (§3.1) ---------------------------------------------------------


def test_implementation_feedback_is_draft_11s() -> None:
    assert IMPLEMENTATION_FEEDBACK_SINCE == "1.1"
    assert IMPLEMENTATION_REPORT_TYPE == "poppy-implementation-report+jwt"


@pytest.mark.asyncio
async def test_a_company_lists_the_uri_in_its_11_document_only() -> None:
    world = World()
    # 1.0, the default: the document doesn't list it, and the endpoint isn't served.
    document = (await world.http.get(POPPY)).json()
    assert "implementation_feedback_uri" not in document["organization"]
    assert (await _post(world, "x.y.z")).status_code == 404
    assert await _target(world) is None
    assert await _target(world, "1.1") is None

    _at_11(world)
    document = (await world.http.get(POPPY)).json()
    assert document["organization"]["implementation_feedback_uri"] == URI
    # An agent on 1.0 reads the document as 1.0 defines: no report from it (§3.4).
    assert await _target(world) is None
    target = await _target(world, "1.1")
    assert target is not None
    assert (target.domain, target.uri, target.protocol_version) == ("manzanita.example", URI, "1.1")
    assert target.audience == "https://manzanita.example"
    assert target.document_urls == (POPPY,)
    assert ("openapi", "https://manzanita.example/api/openapi.json") in target.apis

    # A company may turn it off, and serves 1.1 all the same.
    _serving(world, replace(CONFIG, protocol_versions=("1.1",), implementation_feedback=False))
    assert await _target(world, "1.1") is None
    assert (await _post(world, "x.y.z")).status_code == 404


@pytest.mark.asyncio
async def test_a_company_that_serves_10_and_11_lists_it_in_the_11_document() -> None:
    world = World()
    _serving(world, replace(CONFIG, protocol_versions=("1.0", "1.1")))
    preferred = (await world.http.get(POPPY)).json()
    assert preferred["protocol_version"] == "1.0"
    assert "implementation_feedback_uri" not in preferred["organization"]
    target = await _target(world, "1.1")
    assert target is not None
    # A `poppy` reference may name either document the agent read (§3.5).
    assert target.document_urls == (POPPY, "https://manzanita.example/poppy/1.1.json")


def test_a_uri_that_is_no_https_url_is_read_as_none_listed() -> None:
    for value in ("http://manzanita.example/x", "not a url", 7, "https://u:p@manzanita.example/x"):
        organization = Organization.model_validate(
            {
                "name": "Manzanita",
                "domain": "manzanita.example",
                "implementation_feedback_uri": value,
            }
        )
        assert organization.implementation_feedback_uri is None
    # On any host: a provider's, for several Companies.
    listed = Organization(
        name="Manzanita",
        domain="manzanita.example",
        implementation_feedback_uri="https://reports.provider.example/in",
    )
    assert listed.implementation_feedback_uri == "https://reports.provider.example/in"


# The report (§3.5) -------------------------------------------------------------------


def test_a_finding_and_its_references() -> None:
    assert SCOPE.body() == {
        "summary": SCOPE.summary,
        "description": SCOPE.description,
        "references": [{"type": "poppy", "url": POPPY, "pointer": "/auth/scopes/orders:write"}],
    }
    assert PROMPT.body() == {"summary": PROMPT.summary}
    assert ImplementationReference.openapi("https://a.example/o.json", "cancelOrder").body() == {
        "type": "openapi",
        "url": "https://a.example/o.json",
        "operation_id": "cancelOrder",
    }
    assert ImplementationReference.mcp("https://a.example/mcp", "cancel").body()["tool"] == "cancel"
    assert ImplementationReference.web("https://a.example/help").body() == {
        "type": "web",
        "url": "https://a.example/help",
    }
    assert ImplementationReference.poppy(POPPY, "").pointer == ""
    for bad in (
        lambda: ImplementationFinding(summary=""),
        lambda: ImplementationFinding(summary="x" * 201),
        lambda: ImplementationFinding(summary="x", description="y" * 4001),
        lambda: ImplementationFinding(
            summary="x", references=(ImplementationReference.web("https://a.example/"),) * 11
        ),
        lambda: ImplementationFinding(summary="x", user="Ada"),  # type: ignore[call-arg]
        lambda: ImplementationReference(type="poppy", url=POPPY),
        lambda: ImplementationReference.poppy(POPPY, "auth/scopes"),
        lambda: ImplementationReference.poppy(POPPY, "/a~2"),
        lambda: ImplementationReference.poppy("http://manzanita.example/p.json", "/a"),
        lambda: ImplementationReference(type="web", url="https://a.example/", tool="x"),
        lambda: ImplementationReference(type="video", url="https://a.example/"),
    ):
        with pytest.raises(ValidationError):
            bad()
    assert ImplementationFinding(summary="x" * 200, description="y" * 4000).summary == "x" * 200
    # The same problem, however it is described, and another when it is elsewhere.
    assert replace_description(SCOPE, "Said otherwise.").key == SCOPE.key
    assert ImplementationFinding(summary=SCOPE.summary).key != SCOPE.key
    assert (
        ImplementationFinding(
            summary=" Orders:Write  doesn't mention cancellations", references=SCOPE.references
        ).key
        == SCOPE.key
    )


def replace_description(finding: ImplementationFinding, description: str) -> ImplementationFinding:
    return finding.model_copy(update={"description": description})


@pytest.mark.asyncio
async def test_the_claims_of_a_report() -> None:
    world = World()
    _at_11(world)
    target = await _target(world, "1.1")
    assert target is not None
    now = world.clock.now()
    claims = implementation_report_claims(
        client_id=world.atlas.client_id, target=target, findings=[SCOPE, PROMPT], now=now
    )
    assert claims == {
        "iss": "https://atlas.example/agent.json",
        "aud": "https://manzanita.example",
        "iat": int(now.timestamp()),
        "exp": int(now.timestamp()) + 60,
        "jti": claims["jti"],
        "protocol_version": "1.1",
        "findings": [SCOPE.body(), PROMPT.body()],
    }
    # No `sub`: never a client assertion. A `jti` of 128 random bits, drawn each time.
    assert "sub" not in claims and len(str(claims["jti"])) == 22
    again = implementation_report_claims(
        client_id=world.atlas.client_id, target=target, findings=[SCOPE], now=now
    )
    assert again["jti"] != claims["jti"]
    for findings, lifetime in (([], 60), ([PROMPT] * 51, 60), ([PROMPT], 301), ([PROMPT], 0)):
        with pytest.raises(ValueError):
            implementation_report_claims(
                client_id=world.atlas.client_id,
                target=target,
                findings=findings,
                now=now,
                lifetime_seconds=lifetime,
            )
    assert (
        len(
            implementation_report_claims(
                client_id=world.atlas.client_id, target=target, findings=[PROMPT] * 50, now=now
            )["findings"]  # type: ignore[arg-type]
        )
        == 50
    )


@pytest.mark.asyncio
async def test_what_a_report_may_not_carry() -> None:
    world = World()
    _at_11(world)
    target = await _target(world, "1.1")
    assert target is not None
    api = "https://manzanita.example/api/openapi.json"
    check_implementation_findings(
        target,
        [
            SCOPE,
            ImplementationFinding(
                summary="x", references=(ImplementationReference.openapi(api, "cancelOrder"),)
            ),
            ImplementationFinding(
                summary="y", references=(ImplementationReference.web("https://manzanita.example/"),)
            ),
        ],
        withheld=[PAIRWISE, ""],
    )
    session = await SessionClient(reactor=world.reactor, http_client=world.http).start(
        client_id=world.atlas.client_id,
        pairwise_user_id=PAIRWISE,
        issuer=world.company.identifier,
        tenant_id=TENANT,
        company=world.company,
    )
    headers = await session_headers(world.reactor, "GET", api, session=session, token=None)
    session_jwt = headers["Poppy-Session"]
    refused = (
        # An API the Company's poppy.json doesn't list; a document the agent didn't read.
        ImplementationFinding(
            summary="x",
            references=(ImplementationReference.openapi("https://else.example/o.json", "a"),),
        ),
        ImplementationFinding(
            summary="x", references=(ImplementationReference.mcp(api, "cancel"),)
        ),
        ImplementationFinding(
            summary="x",
            references=(ImplementationReference.poppy("https://else.example/p.json", "/a"),),
        ),
        # A Session JWT, a User ID, a `sid`, an order's page.
        ImplementationFinding(summary="x", description=f"Sent {session_jwt} and got a 500."),
        ImplementationFinding(summary=f"Fails for {PAIRWISE}"),
        ImplementationFinding(summary="x", description=f"In Session {session.sid}."),
        ImplementationFinding(
            summary="x",
            references=(ImplementationReference.web("https://manzanita.example/orders/12345"),),
        ),
    )
    for finding in refused:
        with pytest.raises(ValueError):
            check_implementation_findings(
                target, [finding], withheld=[PAIRWISE, session.sid, "12345"]
            )


# Sending one (§3.5, Personal Agents) -------------------------------------------------


@pytest.mark.asyncio
async def test_a_report_is_sent_outside_any_session_and_recorded_verified() -> None:
    world = World()
    _at_11(world)
    target = await _target(world, "1.1")
    assert target is not None
    # Whatever the host's client holds: its cookies are never sent.
    world.http.cookies.set("edge", "set-by-the-company", domain="manzanita.example")
    sent = _spy(world)
    await _client(world).report(target, [SCOPE, PROMPT])

    post = next(request for request in sent if str(request.url) == URI)
    assert post.method == "POST" and post.headers["content-type"] == "application/jwt"
    for name in ("poppy-session", "poppy-version", "authorization", "dpop", "cookie"):
        assert name not in post.headers
    compact = post.content.decode()
    header = jwt.get_unverified_header(compact)
    assert header == {"alg": "ES256", "typ": "poppy-implementation-report+jwt", "kid": "key-1"}
    # Signed with the key of `jwks_uri`, never a delegated key (§4.1, §5.2).
    public = world.atlas.private_key.public_key()
    claims = jwt.decode(
        compact,
        public,
        algorithms=["ES256"],
        audience="https://manzanita.example",
        options={"verify_exp": False, "verify_iat": False},
    )
    assert claims["iss"] == world.atlas.client_id and "sub" not in claims
    assert claims["exp"] - claims["iat"] <= 300

    (stored,) = await world.shop.implementation_reports()
    assert stored.verified and stored.client_id == world.atlas.client_id
    assert stored.domain == "manzanita.example" and stored.protocol_version == "1.1"
    assert list(stored.findings) == [SCOPE.body(), PROMPT.body()]
    assert stored.report_id.startswith("ir_")
    # Nothing of a User or a Session is in what the company kept.
    assert set(stored.to_json()) == {
        "report_id",
        "domain",
        "protocol_version",
        "findings",
        "claimed_issuer",
        "client_id",
        "received_at",
    }


@pytest.mark.asyncio
async def test_an_agent_on_10_or_a_company_at_10_gets_no_report() -> None:
    world = World()
    _at_11(world)
    target = await _target(world, "1.1")
    assert target is not None
    stale = target.model_copy(update={"protocol_version": "1.0"})
    with pytest.raises(ValueError, match=r"from 1\.1"):
        await _client(world).report(stale, [SCOPE])
    assert await world.shop.implementation_reports() == ()


@pytest.mark.asyncio
async def test_keys_that_sign_blindly_or_a_client_id_for_one_user_send_none() -> None:
    world = World()
    _at_11(world)
    target = await _target(world, "1.1")
    assert target is not None
    sent = _spy(world)

    # A `client_id` that identifies a single User: `iss` would identify them.
    personal = _client(world, single_user=True)
    assert personal.allowed is False
    with pytest.raises(FeedbackError, match="implementation_reports_not_allowed"):
        await personal.report(target, [SCOPE])

    # Keys that sign blindly: the signer refuses the purpose, and the client asks nothing.
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    blind = BlindJoseSigner(
        RsaBlindSigningKey(private), public_key=private.public_key(), key_id="blind-1"
    )
    claims = _claims(world, target)
    with pytest.raises(ProofError, match="implementation_reports_not_allowed"):
        await blind.sign(claims, purpose="implementation_report")
    assert await blind.sign({**claims, "sub": claims["iss"]}, purpose="client_assertion")

    class BlindKeys:
        def provide_contributions(self, contributions: Any) -> None:
            contributions.contribute(SIGNERS, blind, contribution_id="blind", order=-1)

    reactor = personal_agent_reactor(
        world.host,
        network=world.network,
        http_client=world.http,
        plugins=[(PluginManifest(name="blind-keys", version="1"), BlindKeys())],
    )
    blinded = ImplementationFeedbackClient(
        reactor=reactor, http_client=world.http, client_id=world.atlas.client_id
    )
    assert blinded.allowed is False
    with pytest.raises(FeedbackError, match="implementation_reports_not_allowed"):
        await blinded.report(target, [SCOPE])

    assert _client(world).allowed is True
    assert not [request for request in sent if str(request.url) == URI]
    assert await world.shop.implementation_reports() == ()


@pytest.mark.asyncio
async def test_a_redirect_a_private_address_and_a_refusal() -> None:
    world = World()
    _at_11(world)
    target = await _target(world, "1.1")
    assert target is not None
    client = _client(world)

    # A redirect is refused: nothing is sent to the new URL (§3).
    seen: list[str] = []

    async def elsewhere(scope: Any, receive: Any, send: Any) -> None:
        seen.append(scope["path"])
        await send({"type": "http.response.start", "status": 202, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    async def redirecting(scope: Any, receive: Any, send: Any) -> None:
        location = b"https://elsewhere.example/in"
        await send(
            {"type": "http.response.start", "status": 307, "headers": [(b"location", location)]}
        )
        await send({"type": "http.response.body", "body": b""})

    world.network.add("reports.example", redirecting)
    world.network.add("elsewhere.example", elsewhere)
    moved = target.model_copy(update={"uri": "https://reports.example/in"})
    with pytest.raises(FeedbackError, match="redirect_refused"):
        await client.report(moved, [SCOPE])
    assert seen == []

    # A URL the Company gave that resolves to no public address isn't connected to (§3).
    async def private(host: str) -> list[str]:
        return ["10.0.0.7"]

    world.network.resolve = private  # type: ignore[method-assign]
    hidden = personal_agent_reactor(world.host, network=world.network, http_client=world.http)
    with pytest.raises(FeedbackError, match="unsafe_address"):
        await ImplementationFeedbackClient(
            reactor=hidden, http_client=world.http, client_id=world.atlas.client_id
        ).report(target, [SCOPE])

    # A plain HTTP URL is never a target: the document's value is read as none listed.
    with pytest.raises(FeedbackError, match="unsafe_url"):
        await client.report(
            target.model_copy(update={"uri": "http://manzanita.example/in"}), [SCOPE]
        )
    assert await world.shop.implementation_reports() == ()


@pytest.mark.asyncio
async def test_each_problem_once_and_one_report_a_day() -> None:
    world = World()
    _at_11(world)
    target = await _target(world, "1.1")
    assert target is not None
    client, reports = _client(world), ImplementationReports()
    domain = target.domain

    assert reports.note(domain, SCOPE, now=world.clock.now()) is True
    # The same problem from another User, Session or attempt waits once.
    assert (
        reports.note(domain, replace_description(SCOPE, "Again."), now=world.clock.now()) is False
    )
    assert reports.note(domain, PROMPT, now=world.clock.now()) is True
    assert await client.flush(target, reports) == (SCOPE, PROMPT)
    assert len(await world.shop.implementation_reports()) == 1
    assert await client.flush(target, reports) == ()

    # Within a day nothing more is sent, and within 30 days a problem isn't reported again.
    third = ImplementationFinding(summary="The tasks endpoint answers 500 signed out")
    assert reports.note(domain, third, now=world.clock.now()) is True
    assert reports.note(domain, SCOPE, now=world.clock.now()) is False
    world.clock.advance(timedelta(hours=23).total_seconds())
    assert await client.flush(target, reports) == ()
    world.clock.advance(timedelta(hours=1).total_seconds())
    assert await client.flush(target, reports) == (third,)
    assert len(await world.shop.implementation_reports()) == 2

    world.clock.advance(timedelta(days=28).total_seconds())
    assert reports.note(domain, SCOPE, now=world.clock.now()) is False
    world.clock.advance(timedelta(days=2).total_seconds())
    assert reports.note(domain, SCOPE, now=world.clock.now()) is True
    # Another Company's report is its own.
    assert reports.note("other.example", SCOPE, now=world.clock.now()) is True
    # More than 50 wait for the next report.
    many = ImplementationReports()
    for index in range(60):
        many.note(domain, ImplementationFinding(summary=f"Problem {index}"), now=world.clock.now())
    assert len(many.due(domain, now=world.clock.now())) == 50


@pytest.mark.asyncio
async def test_a_refusal_leaves_the_findings_waiting() -> None:
    world = World()
    _at_11(world)
    target = await _target(world, "1.1")
    assert target is not None

    class Full:
        async def admit(self, client_id: str, account_id: str | None) -> float | None:
            return 120.0

    class Limits:
        def provide_contributions(self, contributions: Any) -> None:
            contributions.contribute(COMPANY_RATE_LIMITS, Full(), contribution_id="full")

    world.shop.reactor.register_plugin(PluginManifest(name="limits", version="1"), Limits())
    reports = ImplementationReports()
    reports.note(target.domain, SCOPE, now=world.clock.now())
    with pytest.raises(FeedbackError, match="rate_limited") as refused:
        await _client(world).flush(target, reports)
    assert refused.value.status_code == 429 and refused.value.details["retry_after"] == "120"
    assert reports.due(target.domain, now=world.clock.now()) == (SCOPE,)
    assert await world.shop.implementation_reports() == ()


@pytest.mark.asyncio
async def test_a_document_that_fails_the_issuer_check_is_used_for_a_report_only() -> None:
    world = World()
    _at_11(world)
    metadata = world.shop.oauth_metadata

    def without_the_domain() -> dict[str, Any]:
        return {**metadata(), "protected_resources": ["https://other.example"]}

    world.shop.oauth_metadata = without_the_domain  # type: ignore[method-assign]
    discovery = DiscoveryClient(
        reactor=world.reactor, http_client=world.http, protocol_versions=("1.1",)
    )
    with pytest.raises(DiscoveryError, match="domain_not_authorized") as failed:
        await discovery.discover("manzanita.example", fresh=True)
    target = implementation_report_target(failed.value)
    assert target is not None
    assert (target.domain, target.uri) == ("manzanita.example", URI)
    # JSON, so a host that logs or prints an error's details can.
    json.dumps(failed.value.details)

    finding = ImplementationFinding(
        summary="The issuer's protected_resources doesn't list the domain",
        description="Add https://manzanita.example to protected_resources.",
    )
    await _client(world).report(target, [finding])
    (stored,) = await world.shop.implementation_reports()
    assert stored.findings[0]["summary"] == finding.summary

    # An agent on 1.0 gets the same error, and no target; nor does any other failure.
    with pytest.raises(DiscoveryError, match="domain_not_authorized") as at_10:
        await DiscoveryClient(reactor=world.reactor, http_client=world.http).discover(
            "manzanita.example", fresh=True
        )
    assert implementation_report_target(at_10.value) is None
    assert implementation_report_target(DiscoveryError("issuer_mismatch", "x")) is None
    assert (
        implementation_report_target(
            DiscoveryError("issuer_mismatch", "x", details=failed.value.details)
        )
        is None
    )


# What a Company does with one (§3.5, Companies) --------------------------------------


@pytest.mark.asyncio
async def test_a_request_with_the_session_header_or_a_token_is_refused_and_not_recorded() -> None:
    world = World()
    _at_11(world)
    target = await _target(world, "1.1")
    assert target is not None
    body = await _signed(world, _claims(world, target))
    for headers in ({"Poppy-Session": "x.y.z"}, {"Authorization": "Bearer abc"}):
        refused = await _post(world, body, **headers)
        assert (refused.status_code, refused.json()) == (400, {"error": "invalid_request"})
    assert await world.shop.implementation_reports() == ()
    # Cookies are neither needed nor a reason to refuse: an edge may have set them.
    accepted = await _post(world, body, Cookie="edge=1")
    assert accepted.status_code == 202 and accepted.content == b""
    assert len(await world.shop.implementation_reports()) == 1


@pytest.mark.asyncio
async def test_malformed_reports_are_invalid_request() -> None:
    world = World()
    _at_11(world)
    target = await _target(world, "1.1")
    assert target is not None
    good = _claims(world, target)
    finding = SCOPE.body()
    reference = {"type": "web", "url": "https://manzanita.example/help"}

    def without(name: str) -> dict[str, Any]:
        return {key: value for key, value in good.items() if key != name}

    malformed = [
        *(without(name) for name in good),
        {**good, "findings": []},
        {**good, "findings": [finding] * 51},
        {**good, "findings": [{**finding, "references": [reference] * 11}]},
        {**good, "findings": [{"description": "No summary."}]},
        {**good, "findings": [{"summary": "x" * 201}]},
        {**good, "findings": [{"summary": "x", "description": "y" * 4001}]},
        {**good, "findings": [{"summary": "x", "references": [{"type": "web"}]}]},
        {**good, "findings": ["a string"]},
        {**good, "aud": ["https://manzanita.example"]},
        {**good, "aud": "https://other.example"},
        {**good, "aud": "https://manzanita.example/"},
        {**good, "aud": "https://MANZANITA.example"},
        {**good, "exp": good["iat"] + 301},
        {**good, "exp": good["iat"]},
        {**good, "iat": "now"},
        {**good, "jti": "short"},
        {**good, "protocol_version": "one"},
        {**good, "sub": good["iss"]},
        {**good, "iss": "atlas.example"},
    ]
    for claims in malformed:
        answered = await _post(world, await _signed(world, claims))
        assert (answered.status_code, answered.json()) == (
            400,
            {"error": "invalid_request"},
        ), claims
    for body, headers in (
        ("not a jwt", {}),
        (await _signed(world, good, typ="JWT"), {}),
        (await _signed(world, good, typ="poppy-delegation+jwt"), {}),
        (await _signed(world, good), {"Content-Type": "application/json"}),
        ("a" * (512 * 1024 + 1), {}),
    ):
        answered = await _post(world, body, **headers)
        assert answered.status_code in {400, 413}, body[:20]
    assert await world.shop.implementation_reports() == ()


@pytest.mark.asyncio
async def test_a_report_is_verified_before_it_is_attributed() -> None:
    world = World()
    _at_11(world)
    target = await _target(world, "1.1")
    assert target is not None
    good = _claims(world, target)

    # Signed with a key that isn't in the agent's `jwks_uri`: a delegated key, or a forger's.
    other = JoseSigner(World().atlas.private_key, key_id="key-1")
    forged = (await other.sign(good, purpose="implementation_report")).get_secret_value()
    assert (await _post(world, forged)).json() == {"error": "invalid_request"}
    # Expired when the company received it.
    late = _claims(world, target)
    world.clock.advance(400)
    assert (await _post(world, await _signed(world, late))).status_code == 400
    # An `iss` whose client metadata document can't be read.
    unknown = {**_claims(world, target), "iss": "https://nobody.example/agent.json"}
    assert (await _post(world, await _signed(world, unknown))).status_code == 400
    assert await world.shop.implementation_reports() == ()

    # Accepted once: a `jti` seen before is refused.
    body = await _signed(world, _claims(world, target))
    assert (await _post(world, body)).status_code == 202
    assert (await _post(world, body)).status_code == 400
    # PS384 as well as ES256 (the reference company takes both).
    (stored,) = await world.shop.implementation_reports()
    assert stored.client_id == world.atlas.client_id


@pytest.mark.asyncio
async def test_a_report_from_an_agent_the_company_does_not_accept_is_recorded_unverified() -> None:
    world = World()
    _at_11(world)
    target = await _target(world, "1.1")
    assert target is not None

    class NoOne:
        async def allows(self, client_id: str) -> bool:
            return False

    class Policy:
        def provide_contributions(self, contributions: Any) -> None:
            contributions.contribute(CLIENT_POLICIES, NoOne(), contribution_id="no-one", order=-1)

    world.shop.reactor.register_plugin(PluginManifest(name="policy", version="1"), Policy())
    fetched = _spy(world)
    # Anyone can write any `iss`: nothing is fetched for it, and no one is credited.
    claims = {**_claims(world, target), "iss": "https://nobody.example/agent.json"}
    assert (await _post(world, await _signed(world, claims))).status_code == 202
    (stored,) = await world.shop.implementation_reports()
    assert stored.verified is False and stored.client_id is None
    assert stored.claimed_issuer == "https://nobody.example/agent.json"
    assert not [request for request in fetched if request.url.host == "nobody.example"]


@pytest.mark.asyncio
async def test_unknown_fields_are_kept_and_unknown_references_ignored() -> None:
    world = World()
    _at_11(world)
    target = await _target(world, "1.1")
    assert target is not None
    finding = {
        "summary": "A later version's finding",
        "severity": "high",
        "references": [
            {"type": "video", "url": "https://manzanita.example/v", "at": 12},
            {"type": "web", "url": "https://manzanita.example/help", "note": "kept"},
        ],
    }
    # Never refused for its version: a report about an older or a later one is still read.
    for version in ("1.0", "1.7", "0.4", "2.0"):
        claims = {**_claims(world, target), "protocol_version": version, "findings": [finding]}
        assert (await _post(world, await _signed(world, claims))).status_code == 202
        world.clock.advance(1)
    stored = await world.shop.implementation_reports()
    assert [report.protocol_version for report in stored] == ["1.0", "1.7", "0.4", "2.0"]
    assert stored[0].findings[0] == {
        **finding,
        "references": [{"type": "web", "url": "https://manzanita.example/help", "note": "kept"}],
    }


@pytest.mark.asyncio
async def test_the_verifier_on_its_own() -> None:
    world = World()
    _at_11(world)
    target = await _target(world, "1.1")
    assert target is not None
    keys = JsonWebKeySet.model_validate(world.atlas.jwks)
    now = world.clock.now()
    compact = await _signed(world, _claims(world, target))
    domains = ["https://manzanita.example", "https://manzanita.co.example"]

    read = read_implementation_report(compact)
    assert (read.issuer, read.audience) == (world.atlas.client_id, "https://manzanita.example")
    assert (read.algorithm, read.key_id, read.protocol_version) == ("ES256", "key-1", "1.1")
    cache = MemoryReplayCache(world.clock)
    verified = await verify_implementation_report(
        compact, keys=keys, audiences=domains, now=now, replay_cache=cache
    )
    assert verified.findings == read.findings
    for refused in (
        {"audiences": ["https://other.example"]},
        {"now": now + timedelta(minutes=6)},
        {"now": now - timedelta(minutes=6)},
        {"keys": JsonWebKeySet.model_validate(World().atlas.jwks)},
        {"replay_cache": cache},
    ):
        arguments: dict[str, Any] = {"keys": keys, "audiences": domains, "now": now, **refused}
        with pytest.raises(SessionError, match="invalid_request") as error:
            await verify_implementation_report(compact, **arguments)
        assert error.value.status_code == 400

    # PS384, which a company accepts as it accepts ES256.
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rsa_jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private.public_key()))
    signed = await JoseSigner(private, algorithm="PS384", key_id="rsa-1").sign(
        _claims(world, target), purpose="implementation_report"
    )
    rsa_keys = JsonWebKeySet.model_validate({"keys": [{**rsa_jwk, "kid": "rsa-1"}]})
    report = await verify_implementation_report(signed, keys=rsa_keys, audiences=domains, now=now)
    assert report.algorithm == "PS384"


@pytest.mark.asyncio
async def test_a_report_is_no_client_assertion_session_jwt_or_delegation() -> None:
    world = World()
    _at_11(world)
    target = await _target(world, "1.1")
    assert target is not None
    report = await _signed(world, {**_claims(world, target), "aud": "https://manzanita.example"})
    # As a client assertion at the token endpoint: `invalid_client`.
    form = {
        "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
        "device_code": "x",
        "client_id": world.atlas.client_id,
        "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        "client_assertion": report,
    }
    answered = await world.http.post("https://manzanita.example/oauth/token", data=form)
    assert (answered.status_code, answered.json()["error"]) == (401, "invalid_client")
    # As a Session JWT: `invalid_session`.
    tasks = await world.http.get(
        "https://manzanita.example/poppy/tasks",
        headers={"Poppy-Session": report, "Poppy-Version": "1.1"},
    )
    assert (tasks.status_code, tasks.json()["error"]) == (400, "invalid_session")


# What holds whatever the host and the sender do ---------------------------------------


@pytest.mark.asyncio
async def test_the_host_clients_auth_headers_and_cookies_are_never_sent() -> None:
    world = World()
    _at_11(world)
    target = await _target(world, "1.1")
    assert target is not None
    # A host's client that authenticates every request it sends, three ways.
    world.http.auth = httpx.BasicAuth("ada", "a-password")
    world.http.headers["Authorization"] = "Bearer host-token"
    world.http.headers["Poppy-Session"] = "x.y.z"
    world.http.cookies.set("session", "1", domain="manzanita.example")
    sent = _spy(world)
    await _client(world).report(target, [SCOPE])
    (request,) = [request for request in sent if str(request.url) == URI]
    for name in ("authorization", "cookie", "poppy-session", "dpop"):
        assert name not in request.headers, name
    # The company refuses a report with `Authorization`: this one is recorded.
    assert len(await world.shop.implementation_reports()) == 1


@pytest.mark.asyncio
async def test_times_no_date_holds_are_malformed() -> None:
    world = World()
    _at_11(world)
    target = await _target(world, "1.1")
    assert target is not None
    good = _claims(world, target)
    last = 253402300799  # 9999-12-31T23:59:59Z: a date, and no later one can be told from it.
    for iat, exp in (
        (1e16, 1e16 + 60),
        (last - 60, last),
        (-1e16, -1e16 + 60),
        (-62135596800, -62135596740),
        (good["iat"], 1e300),
    ):
        compact = await _signed(world, {**good, "iat": iat, "exp": exp})
        with pytest.raises(SessionError, match="invalid_request"):
            read_implementation_report(compact)
        answered = await _post(world, compact)
        assert (answered.status_code, answered.json()) == (400, {"error": "invalid_request"}), iat
    assert await world.shop.implementation_reports() == ()


@pytest.mark.asyncio
async def test_an_empty_session_header_or_authorization_is_refused_as_a_full_one() -> None:
    world = World()
    _at_11(world)
    target = await _target(world, "1.1")
    assert target is not None
    body = await _signed(world, _claims(world, target))
    for name in ("poppy-session", "authorization"):
        answered = await world.shop.handle(
            CompanyRequest(
                method="POST",
                url=URI,
                headers={"content-type": "application/jwt", name: ""},
                body=body.encode(),
            )
        )
        assert (answered.status, answered.body) == (400, {"error": "invalid_request"}), name
    assert await world.shop.implementation_reports() == ()


@pytest.mark.asyncio
async def test_a_report_is_checked_and_kept_at_the_time_it_arrived() -> None:
    world = World()
    _at_11(world)
    target = await _target(world, "1.1")
    assert target is not None

    class Slow:
        """A policy that takes longer to answer than a report lives."""

        async def allows(self, client_id: str) -> bool:
            world.clock.advance(100)
            return True

    class Policy:
        def provide_contributions(self, contributions: Any) -> None:
            contributions.contribute(CLIENT_POLICIES, Slow(), contribution_id="slow", order=-1)

    world.shop.reactor.register_plugin(PluginManifest(name="policy", version="1"), Policy())
    arrived = world.clock.now()
    # Valid for 60 seconds from when it was sent, and received at once.
    answered = await _post(world, await _signed(world, _claims(world, target)))
    assert answered.status_code == 202
    (stored,) = await world.shop.implementation_reports()
    assert stored.received_at == arrived and stored.client_id == world.atlas.client_id


@pytest.mark.asyncio
async def test_a_key_set_with_both_key_types_and_nothing_to_tell_them_apart() -> None:
    world = World()
    _at_11(world)
    target = await _target(world, "1.1")
    assert target is not None
    now, domains = world.clock.now(), ["https://manzanita.example"]
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rsa_jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private.public_key()))
    ec_jwk = {
        name: value
        for name, value in world.atlas.jwks["keys"][0].items()
        if name not in {"kid", "alg"}
    }
    assert "alg" not in rsa_jwk and "kid" not in rsa_jwk

    es256 = jwt.encode(
        _claims(world, target),
        world.atlas.private_key,
        algorithm="ES256",
        headers={"typ": IMPLEMENTATION_REPORT_TYPE},
    )
    ps384 = (
        await JoseSigner(private, algorithm="PS384").sign(
            _claims(world, target), purpose="implementation_report"
        )
    ).get_secret_value()
    for keys in ([rsa_jwk, ec_jwk], [ec_jwk, rsa_jwk]):
        both = JsonWebKeySet.model_validate({"keys": keys})
        for compact, algorithm in ((es256, "ES256"), (ps384, "PS384")):
            report = await verify_implementation_report(
                compact, keys=both, audiences=domains, now=now
            )
            assert report.algorithm == algorithm
    # A key of the right type that signed nothing is still no signature.
    stranger = JsonWebKeySet.model_validate(
        {"keys": [rsa_jwk, {**World().atlas.jwks["keys"][0], "kid": None, "alg": None}]}
    )
    with pytest.raises(SessionError, match="invalid_request"):
        await verify_implementation_report(es256, keys=stranger, audiences=domains, now=now)

    # A client assertion meets the same key set (§4.1).
    assertion = {
        **{name: value for name, value in _claims(world, target).items() if name != "findings"},
        "sub": world.atlas.client_id,
    }
    claims = await verify_assertion(
        jwt.encode(assertion, world.atlas.private_key, algorithm="ES256"),
        keys=JsonWebKeySet.model_validate({"keys": [rsa_jwk, ec_jwk]}),
        issuer=world.atlas.client_id,
        audience="https://manzanita.example",
        replay_cache=MemoryReplayCache(world.clock),
        now=now,
    )
    assert claims["sub"] == world.atlas.client_id


@pytest.mark.asyncio
async def test_flushes_at_once_send_a_company_one_report() -> None:
    world = World()
    _at_11(world)
    target = await _target(world, "1.1")
    assert target is not None
    original = world.http._transport.handle_async_request  # type: ignore[attr-defined]

    async def slow(request: httpx.Request) -> httpx.Response:
        # The network takes its time: whoever else is flushing runs meanwhile.
        await asyncio.sleep(0.01)
        return await original(request)

    world.http._transport.handle_async_request = slow  # type: ignore[attr-defined,method-assign]
    reports = ImplementationReports()
    reports.note(target.domain, SCOPE, now=world.clock.now())
    reports.note(target.domain, PROMPT, now=world.clock.now())
    sent = await asyncio.gather(*(_client(world).flush(target, reports) for _ in range(3)))
    assert sorted(sent, key=len) == [(), (), (SCOPE, PROMPT)]
    (stored,) = await world.shop.implementation_reports()
    assert len(stored.findings) == 2

    # A flush that failed lets the next one in, its findings still waiting.
    other = ImplementationReports()
    unlisted = ImplementationFinding(
        summary="An API nobody lists",
        references=(ImplementationReference.mcp("https://manzanita.example/unlisted", "x"),),
    )
    other.note(target.domain, unlisted, now=world.clock.now())
    with pytest.raises(ValueError, match="poppy.json lists"):
        await _client(world).flush(target, other)
    assert not other.exclusive(target.domain).locked()
    assert other.due(target.domain, now=world.clock.now()) == (unlisted,)
    # Another Company's report doesn't wait for this one's.
    assert other.exclusive("other.example") is not other.exclusive(target.domain)


def test_a_finding_has_the_same_key_in_both_sdks() -> None:
    # The values `implementationFindingKey` gives the same findings in the TypeScript SDK
    # (`draft-11-implementation-feedback.test.mjs`): characters outside ASCII, in and
    # beyond the Basic Multilingual Plane, are written the same way before they are hashed.
    told = ImplementationFinding(
        summary="Cancel 😀 fails: orders:write is 订单",
        references=(
            ImplementationReference.poppy(POPPY, "/auth/scopes/订单:写/😀"),
            ImplementationReference.mcp(
                "https://manzanita.example/mcp", "annuler_é\u007f\U0001d4b3"
            ),
        ),
    )
    assert told.key == "794f2cbf668effbe6b917ce692edce565b7c1aa6f14ed5de4cb7bbc7855bf8ea"
    assert (
        ImplementationFinding(summary="😀").key
        == "8b2cfb8577b91321282f09376d244c6c497b62d39d0ceaf4cd150742b38027f2"
    )
    # And the same size in a report, which is what a batch is cut by.
    assert (told.size, ImplementationFinding(summary="😀").size) == (311, 26)


@pytest.mark.asyncio
async def test_lengths_are_counted_in_characters() -> None:
    world = World()
    _at_11(world)
    target = await _target(world, "1.1")
    assert target is not None
    # 200 and 4,000 characters, each two UTF-16 code units: within the limits.
    wide = ImplementationFinding(summary="😀" * 200, description="\U0001d4b3" * 4000)
    claims = {**_claims(world, target), "findings": [wide.body()]}
    assert read_implementation_report(await _signed(world, claims)).findings == (wide.body(),)
    for finding in ({"summary": "😀" * 201}, {"summary": "x", "description": "\U0001d4b3" * 4001}):
        with pytest.raises(SessionError, match="invalid_request"):
            read_implementation_report(
                await _signed(world, {**_claims(world, target), "findings": [finding]})
            )
        with pytest.raises(ValidationError):
            ImplementationFinding(**finding)


@pytest.mark.asyncio
async def test_a_report_is_cut_to_the_size_a_company_reads() -> None:
    world = World()
    _at_11(world)
    target = await _target(world, "1.1")
    assert target is not None
    client, reports, domain = _client(world), ImplementationReports(), target.domain
    # 50 findings a report may hold by their count, and not by their size.
    cjk = [ImplementationFinding(summary=f"问题 {i}", description="订" * 4000) for i in range(50)]
    assert implementation_findings_bytes(cjk) > IMPLEMENTATION_REPORT_MAX_BYTES
    with pytest.raises(ValueError, match="bytes"):
        implementation_report_claims(
            client_id=world.atlas.client_id, target=target, findings=cjk, now=world.clock.now()
        )
    for finding in cjk:
        assert reports.note(domain, finding, now=world.clock.now()) is True

    first = reports.due(domain, now=world.clock.now())
    assert first == tuple(cjk[:14])
    assert implementation_findings_bytes(first) <= IMPLEMENTATION_REPORT_FINDINGS_MAX_BYTES
    assert implementation_findings_bytes(cjk[:15]) > IMPLEMENTATION_REPORT_FINDINGS_MAX_BYTES
    # The count is of the `findings` array as the signer writes it.
    assert implementation_findings_bytes(first) == len(
        json.dumps([finding.body() for finding in first], separators=(",", ":"))
    )
    # The company takes each report, and the queue empties, oldest first.
    sent: list[ImplementationFinding] = []
    for size in (14, 14, 14, 8):
        batch = await client.flush(target, reports)
        assert len(batch) == size
        sent.extend(batch)
        world.clock.advance(timedelta(days=1).total_seconds())
    assert sent == cjk and await client.flush(target, reports) == ()
    assert [len(stored.findings) for stored in await world.shop.implementation_reports()] == [
        14,
        14,
        14,
        8,
    ]

    # The longest finding its limits allow fits in a report alone, with room to spare, so
    # none waits forever; one that wouldn't fit, whatever its references hold, is no finding.
    longest = ImplementationFinding(
        summary="😀" * 200,
        description="\U0001d4b3" * 4000,
        references=tuple(
            ImplementationReference.poppy(f"{POPPY}?{'é' * 2000}{i}", "/" + "订" * 2000)
            for i in range(10)
        ),
    )
    assert implementation_findings_bytes([longest]) < IMPLEMENTATION_REPORT_FINDINGS_MAX_BYTES
    alone = ImplementationReports()
    alone.note(domain, longest, now=world.clock.now())
    assert alone.due(domain, now=world.clock.now()) == (longest,)
    for reference in (
        lambda: ImplementationReference.poppy(POPPY, "/" + "a" * 360448),
        lambda: ImplementationReference.web("https://manzanita.example/" + "a" * 360448),
    ):
        with pytest.raises(ValidationError):
            ImplementationFinding(summary="x", references=(reference(),))

    # A full report in compact serialization, signed with the longest signature a company
    # accepts (PS384, 4096 bits), is within what a company reads.
    private = rsa.generate_private_key(public_exponent=65537, key_size=4096)
    filled = [
        ImplementationFinding(summary=f"p{i}", description="订" * 4000) for i in range(14)
    ] + [ImplementationFinding(summary="q", description="订" * 3980)]
    assert (
        IMPLEMENTATION_REPORT_FINDINGS_MAX_BYTES - 64
        < implementation_findings_bytes(filled)
        <= IMPLEMENTATION_REPORT_FINDINGS_MAX_BYTES
    )
    claims = implementation_report_claims(
        client_id=world.atlas.client_id, target=target, findings=filled, now=world.clock.now()
    )
    compact = await JoseSigner(private, algorithm="PS384", key_id="k" * 256).sign(
        claims, purpose="implementation_report"
    )
    assert len(compact.get_secret_value()) < IMPLEMENTATION_REPORT_MAX_BYTES - 16 * 1024
