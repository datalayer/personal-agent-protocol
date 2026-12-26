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
    implementation_report_claims,
    implementation_report_target,
)
from personal_agent_protocol.blind import BlindJoseSigner, RsaBlindSigningKey
from personal_agent_protocol.company import (
    COMPANY_RATE_LIMITS,
    CompanyConfig,
    read_implementation_report,
    verify_implementation_report,
)
from personal_agent_protocol.company.points import MemoryReplayCache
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
    from personal_agent_protocol.company.points import CLIENT_POLICIES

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
