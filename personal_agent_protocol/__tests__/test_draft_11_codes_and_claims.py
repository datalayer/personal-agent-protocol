# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""What upstream's draft 1.1 added from d607f4e to 1eef4ec (4 to 19 December 2026), both
sides; `src/__tests__/draft-11-codes-and-claims.test.mjs` ports it.

Extension claims in the Session JWT (§3.3, §5.2); one-time codes in operations
(Operations 3, 5, 6, 8.1, 8.3); a `poppy.json` response that isn't a JSON object (§3);
the same host for `jwks_uri` and `redirect_uris` (§4.1); errors fetching a service's
metadata (§4.5); a rounded delegation `iat` (§5.2); an `iat` in the future (§5.3); and a
429 with no body (§5.6). Each is off until a caller turns it on, and 1.0 is unchanged.
"""

from __future__ import annotations

import json
from dataclasses import replace
from datetime import timedelta
from typing import Any

import httpx
import jwt
import pytest
from pydantic import SecretStr, ValidationError

from personal_agent_protocol import (
    EXTENSION_CLAIMS_SINCE,
    NO_DOCUMENT_SINCE,
    OPERATION_REQUIREMENTS_SINCE,
    SERVICE_METADATA_ERRORS_SINCE,
    Approval,
    ClientMetadata,
    DiscoveryClient,
    DiscoveryError,
    OperationError,
    ProofError,
    ProtocolValidationError,
    approval_header,
    check_one_time_code,
    operation_requirements_allowed,
    parse_approval_header,
    without_satisfies,
)
from personal_agent_protocol.crypto import (
    DelegatedSessionSigner,
    InMemoryDelegatedKeys,
    jwk_thumbprint,
    rounded_down,
    session_jwt_claims,
)
from personal_agent_protocol.demo.kit import ScriptedApprovals
from personal_agent_protocol.demo.manzanita import CONFIG
from personal_agent_protocol.extensions import claim_extension, extension_session_claims
from personal_agent_protocol.models import OperationsContent
from personal_agent_protocol.operations import approval_from_meta
from personal_agent_protocol.transport import session_headers

from .test_company_end_to_end import World
from .test_delegated_keys import IDENTITY, Fixture, request
from .test_draft_11 import _serving, _session
from .test_operations import NOW, SHOP, Script, client_for, returned

GIFT_WRAP = "example.com/gift-wrap"
CODE = {
    "hint": "Enter the code we texted to ***1234",
    "format": {"characters": "digits", "length": 6},
}


def test_every_addition_is_draft_11() -> None:
    assert (
        EXTENSION_CLAIMS_SINCE
        == NO_DOCUMENT_SINCE
        == SERVICE_METADATA_ERRORS_SINCE
        == OPERATION_REQUIREMENTS_SINCE
        == "1.1"
    )


# Extension claims in the Session JWT (§3.3, §5.2) ----------------------------------------


def test_an_extension_claim_is_named_after_its_extension() -> None:
    assert claim_extension("example.com/gift-wrap/order") == GIFT_WRAP
    assert claim_extension("operations/hint") == "operations"
    # The protocol's own claims have plain names: no extension's.
    assert claim_extension("sub") is None
    assert claim_extension("example.com/gift-wrap/") is None
    assert claim_extension("Not An/extension") is None


def test_extension_claims_go_only_at_11_and_only_for_a_declared_extension() -> None:
    declared = {GIFT_WRAP: "1", "operations": "3"}
    claims = {f"{GIFT_WRAP}/order": "ord_1"}
    assert extension_session_claims(claims, extensions=declared, protocol_version="1.1") == claims
    assert extension_session_claims({}, extensions=declared, protocol_version="1.0") == {}
    with pytest.raises(ProofError) as at_10:
        extension_session_claims(claims, extensions=declared, protocol_version="1.0")
    assert at_10.value.code == "extension_claims_not_defined"
    with pytest.raises(ProofError) as undeclared:
        extension_session_claims(claims, extensions={"operations": "3"}, protocol_version="1.1")
    assert undeclared.value.code == "extension_not_declared"
    with pytest.raises(ProofError) as plain:
        extension_session_claims({"order": "ord_1"}, extensions=declared, protocol_version="1.1")
    assert plain.value.code == "invalid_extension_claim"
    # Mediated Sign-In is recognized from the request, never declared: no claims for it.
    with pytest.raises(ProofError):
        extension_session_claims(
            {"mediated-sign-in/x": 1},
            extensions={"mediated-sign-in": "1"},
            protocol_version="1.1",
        )


def test_an_extension_claim_never_replaces_a_protocol_claim() -> None:
    with pytest.raises(ProofError):
        session_jwt_claims(request(extension_claims={"sub": "someone"}), issued_at=NOW)
    claims = session_jwt_claims(request(extension_claims={f"{GIFT_WRAP}/order": 1}), issued_at=NOW)
    assert claims[f"{GIFT_WRAP}/order"] == 1 and claims["sub"] == "usr_1"


@pytest.mark.asyncio
async def test_a_session_at_11_signs_the_claims_of_the_extensions_it_declares() -> None:
    world = World()
    _serving(world, replace(CONFIG, protocol_versions=("1.1",)))
    session = await _session(world, "1.1")
    assert session.protocol_version == "1.1"
    session.extensions = {**session.extensions, GIFT_WRAP: "1"}
    url = "https://manzanita.example/api/orders"
    headers = await session_headers(
        world.reactor,
        "GET",
        url,
        session=session,
        token=None,
        extension_claims={f"{GIFT_WRAP}/order": "ord_7Hk2"},
    )
    claims = jwt.decode(headers["Poppy-Session"], options={"verify_signature": False})
    assert claims[f"{GIFT_WRAP}/order"] == "ord_7Hk2"
    assert f'"{GIFT_WRAP}";v="1"' in headers["Poppy-Extensions"]
    plain = await session_headers(world.reactor, "GET", url, session=session, token=None)
    assert not any(
        "/" in name
        for name in jwt.decode(plain["Poppy-Session"], options={"verify_signature": False})
    )


@pytest.mark.asyncio
async def test_a_session_at_10_sends_no_extension_claims() -> None:
    world = World()
    session = await _session(world)
    assert session.protocol_version == "1.0"
    session.extensions = {**session.extensions, GIFT_WRAP: "1"}
    with pytest.raises(ProofError) as refused:
        await session_headers(
            world.reactor,
            "GET",
            "https://manzanita.example/api/orders",
            session=session,
            token=None,
            extension_claims={f"{GIFT_WRAP}/order": "ord_7Hk2"},
        )
    assert refused.value.code == "extension_claims_not_defined"


@pytest.mark.asyncio
async def test_a_company_ignores_claims_it_does_not_recognize_and_keeps_extensions() -> None:
    world = Fixture()
    signed = await world.signer.sign(
        request(extension_claims={f"{GIFT_WRAP}/order": "ord_1", "example.org/other/x": 2})
    )
    verified = await world.verify(signed.get_secret_value())
    assert verified.extension_claims == {f"{GIFT_WRAP}/order": "ord_1", "example.org/other/x": 2}
    assert verified.claims_of(GIFT_WRAP) == {f"{GIFT_WRAP}/order": "ord_1"}
    # A plain claim it doesn't recognize, such as a later minor version's, is ignored.
    delegation, private, public = await world.delegation(lifetime=timedelta(hours=1))
    claims = {**session_jwt_claims(request(), issued_at=world.clock.now()), "later": True}
    compact = jwt.encode(
        claims,
        private,
        algorithm="ES256",
        headers={
            "typ": "poppy-session+jwt",
            "kid": jwk_thumbprint(public),
            "poppy_dlg": delegation,
        },
    )
    accepted = await world.verify(compact)
    assert accepted.sub == "usr_1" and accepted.extension_claims == {}


# A rounded delegation `iat` (§5.2) and an `iat` in the future (§5.3) ------------------------


def test_rounding_down_to_the_hour() -> None:
    assert rounded_down(NOW + timedelta(minutes=47, seconds=3), timedelta(hours=1)) == NOW
    with pytest.raises(ValueError):
        rounded_down(NOW, timedelta(0))


@pytest.mark.asyncio
async def test_a_delegation_iat_rounded_down_verifies_at_the_company() -> None:
    world = Fixture()
    world.clock.advance(47 * 60 + 3)
    signer = DelegatedSessionSigner(
        InMemoryDelegatedKeys(),
        signer=IDENTITY.signer(),
        now=world.clock.now,
        delegation_lifetime=timedelta(hours=2),
        delegation_iat_rounding=timedelta(hours=1),
    )
    compact = (await signer.sign(request())).get_secret_value()
    delegation = jwt.decode(
        jwt.get_unverified_header(compact)["poppy_dlg"], options={"verify_signature": False}
    )
    assert delegation["iat"] % 3600 == 0
    assert delegation["iat"] < int(world.clock.now().timestamp())
    assert delegation["exp"] == delegation["iat"] + 7200
    assert (await world.verify(compact)).sub == "usr_1"
    # Off by default: the delegation's `iat` is the signing time.
    default = (await world.signer.sign(request(sub="usr_2"))).get_secret_value()
    issued = jwt.decode(
        jwt.get_unverified_header(default)["poppy_dlg"], options={"verify_signature": False}
    )["iat"]
    assert issued == int(world.clock.now().timestamp())


def test_a_rounding_that_would_rotate_at_once_is_refused() -> None:
    with pytest.raises(ValueError):
        DelegatedSessionSigner(
            InMemoryDelegatedKeys(),
            signer=IDENTITY.signer(),
            delegation_lifetime=timedelta(hours=1),
            delegation_iat_rounding=timedelta(hours=1),
        )


@pytest.mark.asyncio
async def test_a_delegation_issued_hours_ago_is_accepted_until_it_expires() -> None:
    """A Company checks a delegation's `exp` and lifetime, not an `iat` window (guides)."""

    world = Fixture()
    delegation, private, public = await world.delegation(
        lifetime=timedelta(hours=6), issued=world.clock.now() - timedelta(hours=5)
    )
    assert (await world.verify(world.forged(delegation, private, public))).sub == "usr_1"


@pytest.mark.asyncio
async def test_a_session_jwt_from_the_future_fails_like_one_from_the_past() -> None:
    world = Fixture()
    delegation, private, public = await world.delegation(lifetime=timedelta(hours=1))

    def signed_at(offset: int) -> str:
        claims = session_jwt_claims(
            request(), issued_at=world.clock.now() + timedelta(seconds=offset)
        )
        return jwt.encode(
            claims,
            private,
            algorithm="ES256",
            headers={
                "typ": "poppy-session+jwt",
                "kid": jwk_thumbprint(public),
                "poppy_dlg": delegation,
            },
        )

    assert (await world.verify(signed_at(30))).sub == "usr_1"
    for offset in (120, -120):
        with pytest.raises(Exception) as refused:
            await world.verify(signed_at(offset))
        assert getattr(refused.value, "code", None) == "invalid_session"


# Same host as `client_id` (§4.1) ---------------------------------------------------------


def test_jwks_uri_and_redirect_uris_are_on_the_client_id_host() -> None:
    base = {
        "client_id": "https://agent.example/client.json",
        "client_name": "Agent",
        "jwks_uri": "https://agent.example/jwks.json",
        "redirect_uris": ["https://agent.example/callback", "http://127.0.0.1/callback"],
    }
    assert ClientMetadata.model_validate(base).jwks_uri == base["jwks_uri"]
    # Hosts compare after lowercasing (RFC 3986 §6.2.2.1).
    upper = ClientMetadata.model_validate({**base, "jwks_uri": "https://AGENT.example/jwks.json"})
    assert upper.jwks_uri.startswith("https://")
    # A subdomain, or the parent domain, is a different host.
    for jwks in ("https://keys.agent.example/jwks.json", "https://example/jwks.json"):
        with pytest.raises(ValidationError):
            ClientMetadata.model_validate({**base, "jwks_uri": jwks})
    with pytest.raises(ValidationError):
        ClientMetadata.model_validate(
            {**base, "redirect_uris": ["https://app.agent.example/callback"]}
        )


# A `poppy.json` that isn't a JSON object (§3) ----------------------------------------------


def _site(body: bytes, content_type: str) -> Any:
    async def site(scope: dict[str, Any], receive: Any, send: Any) -> None:
        headers = [(b"content-type", content_type.encode()), (b"cache-control", b"no-store")]
        await send({"type": "http.response.start", "status": 200, "headers": headers})
        await send({"type": "http.response.body", "body": body})

    return site


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("body", "content_type", "at_10"),
    [
        (b"<!doctype html><title>Welcome</title>", "text/html", "invalid_content_type"),
        (b"<!doctype html><title>Welcome</title>", "application/json", "invalid_json"),
        (b"[1, 2]", "application/json", "invalid_discovery_document"),
        (b'"poppy"', "application/json", "invalid_discovery_document"),
    ],
)
async def test_a_body_that_is_no_json_object_means_no_document_at_11(
    body: bytes, content_type: str, at_10: str
) -> None:
    world = World()
    world.network.add("html.example", _site(body, content_type))
    with pytest.raises((DiscoveryError, ProtocolValidationError)) as as_10:
        await DiscoveryClient(reactor=world.reactor, http_client=world.http).discover(
            "html.example"
        )
    assert as_10.value.code == at_10
    agent = DiscoveryClient(
        reactor=world.reactor, http_client=world.http, protocol_versions=("1.1",)
    )
    assert agent.reads_no_document
    with pytest.raises(DiscoveryError) as as_11:
        await agent.discover("html.example")
    assert (as_11.value.code, as_11.value.status_code) == ("no_discovery_document", 200)


@pytest.mark.asyncio
async def test_a_cached_copy_that_is_no_json_object_means_no_document_at_11() -> None:
    # A reader at 1.0 kept the array before refusing it; a reader at 1.1 on the same cache
    # reads it as no document, as it would from the network.
    world = World()
    calls = 0

    async def site(scope: dict[str, Any], receive: Any, send: Any) -> None:
        nonlocal calls
        calls += 1
        headers = [(b"content-type", b"application/json"), (b"cache-control", b"max-age=600")]
        await send({"type": "http.response.start", "status": 200, "headers": headers})
        await send({"type": "http.response.body", "body": b"[1, 2]"})

    world.network.add("array.example", site)
    with pytest.raises((DiscoveryError, ProtocolValidationError)) as as_10:
        await DiscoveryClient(reactor=world.reactor, http_client=world.http).discover(
            "array.example"
        )
    assert as_10.value.code == "invalid_discovery_document"
    agent = DiscoveryClient(
        reactor=world.reactor, http_client=world.http, protocol_versions=("1.1",)
    )
    with pytest.raises(DiscoveryError) as as_11:
        await agent.discover("array.example")
    assert (as_11.value.code, as_11.value.status_code) == ("no_discovery_document", 200)
    assert calls == 1  # the second read came from the cache


@pytest.mark.asyncio
async def test_a_json_object_is_still_read_only_as_json_at_11() -> None:
    world = World()
    world.network.add("plain.example", _site(b'{"protocol_version": "1.1"}', "text/plain"))
    agent = DiscoveryClient(
        reactor=world.reactor, http_client=world.http, protocol_versions=("1.1",)
    )
    with pytest.raises(DiscoveryError) as refused:
        await agent.discover("plain.example")
    assert refused.value.code == "invalid_content_type"


# Errors fetching service metadata (§4.5) ---------------------------------------------------


def _metadata_site(answer: dict[str, Any]) -> Any:
    async def site(scope: dict[str, Any], receive: Any, send: Any) -> None:
        assert scope["path"] == "/.well-known/oauth-protected-resource/api"
        status, document = answer["status"], answer.get("metadata")
        headers = [(b"content-type", b"application/json"), (b"cache-control", b"max-age=600")]
        await send({"type": "http.response.start", "status": status, "headers": headers})
        await send({"type": "http.response.body", "body": json.dumps(document).encode()})

    return site


@pytest.mark.asyncio
async def test_metadata_for_another_resource_keeps_the_agent_signed_out_at_11() -> None:
    world = World()
    _serving(world, replace(CONFIG, protocol_versions=("1.1",)))
    service = "https://orders.example/api"
    answer: dict[str, Any] = {
        "status": 200,
        "metadata": {
            "resource": "https://orders.example/other",
            "authorization_servers": ["https://manzanita.example"],
        },
    }
    world.network.add("orders.example", _metadata_site(answer))
    agent = DiscoveryClient(
        reactor=world.reactor, http_client=world.http, protocol_versions=("1.1",)
    )
    company = await agent.discover("manzanita.example")
    assert company.session_version == "1.1"
    with pytest.raises(DiscoveryError) as refused:
        await agent.service_resource(company, service)
    assert refused.value.code == "service_metadata_unavailable"
    # Not kept: a later fetch that succeeds is used, without `fresh`.
    answer["metadata"]["resource"] = service
    assert await agent.service_resource(company, service) == service
    # The domain's own metadata at every path counts as absent: the default token works.
    answer["metadata"]["resource"] = "https://manzanita.example"
    assert await agent.service_resource(company, service, fresh=True) is None
    # A 404 is absent; any other status is no metadata to use.
    answer.update(status=404, metadata={"error": "not_found"})
    assert await agent.service_resource(company, service, fresh=True) is None
    answer.update(status=503)
    with pytest.raises(DiscoveryError) as failed:
        await agent.service_resource(company, service, fresh=True)
    assert (failed.value.code, failed.value.status_code) == ("http_error", 503)


@pytest.mark.asyncio
async def test_metadata_for_another_resource_is_still_absent_at_10() -> None:
    world = World()
    world.network.add(
        "orders.example",
        _metadata_site(
            {
                "status": 200,
                "metadata": {
                    "resource": "https://orders.example/other",
                    "authorization_servers": ["https://manzanita.example"],
                },
            }
        ),
    )
    agent = DiscoveryClient(reactor=world.reactor, http_client=world.http)
    company = await agent.discover("manzanita.example")
    assert await agent.service_resource(company, "https://orders.example/api") is None


# One-time codes (Operations 3, 5, 6, 8.1, 8.3) ---------------------------------------------


def coded(**code: Any) -> Any:
    return returned(requires={"one_time_code": {**CODE, **code}})


def test_an_operation_says_what_its_approval_has_to_carry() -> None:
    operation = coded(attempts_remaining=2)
    assert operation.requires is not None and operation.requires.one_time_code is not None
    assert operation.requires.one_time_code.hint == CODE["hint"]
    assert operation.requires.one_time_code.format is not None
    assert operation.requires.one_time_code.format.length == 6
    assert operation.requires.kinds == ("one_time_code",)
    dumped = operation.model_dump(mode="json")
    assert dumped["requires"] == {"one_time_code": {**CODE, "attempts_remaining": 2}}
    # `hint` and `format` only help show an input: one not well formed is left out.
    loose = returned(requires={"one_time_code": {"format": {"characters": "emoji", "length": 0}}})
    assert loose.model_dump(mode="json")["requires"] == {"one_time_code": {"format": {}}}
    assert "requires" not in returned().model_dump(mode="json")
    other = returned(requires={"example.com/biometric": {}})
    assert other.requires is not None and other.requires.unrecognized == ("example.com/biometric",)


def test_a_company_includes_requires_only_from_11() -> None:
    assert operation_requirements_allowed("1.1")
    assert not operation_requirements_allowed("1.0")
    assert not operation_requirements_allowed("0.4")


def test_the_approval_header_carries_a_code_and_a_resend() -> None:
    with_code = Approval(
        operation_id="vfy_3Hq8",
        revision="1791487200-a8Kd",
        approver="user",
        approved_at=1797117300,
        input_type="typed",
        satisfies={"one_time_code": {"value": "482910", "source": "user"}},
    )
    header = approval_header(with_code)
    assert header == (
        'operation_id="vfy_3Hq8", revision="1791487200-a8Kd", approver="user", '
        'approved_at=1797117300, input_type="typed", one_time_code="482910";source="user"'
    )
    assert parse_approval_header(header) == with_code
    resend = Approval.model_validate(
        {**with_code.model_dump(), "satisfies": {"one_time_code": {"resend": True}}}
    )
    assert approval_header(resend).endswith(", one_time_code;resend")
    parsed = parse_approval_header(approval_header(resend))
    assert parsed is not None and parsed.satisfies is not None
    assert parsed.satisfies.one_time_code is not None and parsed.satisfies.one_time_code.resend
    # The code is a secret: not in the approval's repr.
    assert "482910" not in repr(with_code)
    # A code that also asks for a resend, or a resend that names a source, is malformed, as
    # it is in JSON: the answer is left out, never read as the valid one it resembles.
    base = 'operation_id="vfy_3Hq8", revision="r1", approver="user", '
    for malformed in (
        'one_time_code="482910";source="user";resend',
        'one_time_code;resend;source="user"',
    ):
        left_out = parse_approval_header(base + malformed)
        assert left_out is not None and left_out.satisfies is None
        assert check_one_time_code(left_out, "482910") == "missing"


def test_a_satisfies_not_well_formed_is_left_out() -> None:
    for satisfies in (
        {"one_time_code": {"value": "482910"}},
        {"one_time_code": {"value": "482910", "source": "model"}},
        {"one_time_code": {"resend": True, "value": "482910"}},
        {"one_time_code": {"resend": False}},
        "482910",
    ):
        approval = Approval.model_validate(
            {
                "operation_id": "vfy_3Hq8",
                "revision": "r1",
                "approver": "user",
                "satisfies": satisfies,
            }
        )
        assert approval.satisfies is None
        assert check_one_time_code(approval, "482910") == "missing"


def test_the_company_checks_the_code_it_sent() -> None:
    def approval(satisfies: object) -> Approval:
        return Approval.model_validate(
            {
                "operation_id": "vfy_3Hq8",
                "revision": "r1",
                "approver": "user",
                "satisfies": satisfies,
            }
        )

    right = approval({"one_time_code": {"value": "482910", "source": "user"}})
    assert check_one_time_code(right, "482910") == "passed"
    assert check_one_time_code(right, SecretStr("482910")) == "passed"
    assert check_one_time_code(right, "000000") == "wrong"
    assert check_one_time_code(approval({"one_time_code": {"resend": True}}), "482910") == "resend"
    assert check_one_time_code(approval(None), "482910") == "missing"


def test_a_company_leaves_satisfies_out_of_what_it_records() -> None:
    message = {
        "author": {"type": "agent"},
        "text": "The user entered the code.",
        "extensions": {
            "operations": {
                "approval": {
                    "operation_id": "vfy_3Hq8",
                    "revision": "r1",
                    "approver": "user",
                    "satisfies": {"one_time_code": {"value": "482910", "source": "user"}},
                }
            }
        },
    }
    recorded = without_satisfies(message)
    assert "482910" not in json.dumps(recorded)
    assert recorded["extensions"]["operations"]["approval"]["operation_id"] == "vfy_3Hq8"
    assert message["extensions"]["operations"]["approval"]["satisfies"]  # type: ignore[index]
    assert without_satisfies({"text": "hello"}) == {"text": "hello"}
    # The approval travels in a message and in MCP `_meta` with its `satisfies`.
    content = OperationsContent.model_validate(message["extensions"]["operations"])  # type: ignore[index]
    assert content.approval is not None and content.approval.satisfies is not None
    meta = {"personalagentprotocol.org/approval": message["extensions"]["operations"]["approval"]}  # type: ignore[index]
    from_meta = approval_from_meta(meta)
    assert from_meta is not None and from_meta.satisfies is not None


@pytest.mark.asyncio
async def test_the_user_approves_with_the_code_the_host_collected() -> None:
    surface = ScriptedApprovals(always=True)
    client = client_for(surface)
    operation = coded()
    with pytest.raises(OperationError) as without:
        await client.ask_user(operation, organization=SHOP, tenant_id="t")
    assert without.value.code == "one_time_code_required"
    approval = await client.ask_user(
        operation, organization=SHOP, tenant_id="t", one_time_code=SecretStr("482910")
    )
    assert approval.satisfies is not None and approval.satisfies.one_time_code is not None
    assert (approval.satisfies.one_time_code.value, approval.satisfies.one_time_code.source) == (
        "482910",
        "user",
    )
    # The surface was shown the Company's hint.
    assert surface.asked[-1].one_time_code.hint == CODE["hint"]
    resend = await client.ask_user(operation, organization=SHOP, tenant_id="t", resend_code=True)
    assert resend.satisfies is not None and resend.satisfies.one_time_code is not None
    assert resend.satisfies.one_time_code.resend is True


@pytest.mark.asyncio
async def test_a_code_goes_only_in_the_approval_that_asked_for_it() -> None:
    client = client_for(ScriptedApprovals(always=True))
    with pytest.raises(OperationError) as refused:
        await client.ask_user(returned(), organization=SHOP, tenant_id="t", one_time_code="482910")
    assert refused.value.code == "no_code_required"
    with pytest.raises(OperationError) as unknown:
        await client.ask_user(
            returned(requires={"example.com/biometric": {}}), organization=SHOP, tenant_id="t"
        )
    assert unknown.value.code == "unsupported_requirement"


@pytest.mark.asyncio
async def test_a_wrong_code_returns_the_same_revision_and_is_never_sent_again() -> None:
    client = client_for(ScriptedApprovals(always=True))
    operation = coded()
    approval = await client.ask_user(
        operation, organization=SHOP, tenant_id="t", one_time_code="111111"
    )
    same = coded(attempts_remaining=2)

    class Answer:
        def __init__(self, operation: object) -> None:
            self.operation = operation
            self.declined = None

    sent = await client.send(Script(Answer(same)), approval)
    assert sent.status == "code_rejected" and sent.operation is same
    # The User is asked again: the agent approves no other code on its own.
    assert sent.ask_user and operation.operation_id in client.user_only
    # The saved approval is not sent again either: the request is never made.
    never = Script(Answer(same))
    with pytest.raises(OperationError) as saved:
        await client.send(never, approval)
    assert saved.value.code == "code_rejected" and not never.sent
    assert sent.operation.requires.one_time_code.attempts_remaining == 2  # type: ignore[union-attr]
    with pytest.raises(OperationError) as again:
        await client.ask_user(operation, organization=SHOP, tenant_id="t", one_time_code="111111")
    assert again.value.code == "code_rejected"
    other = await client.ask_user(
        operation, organization=SHOP, tenant_id="t", one_time_code="482910"
    )
    assert other.satisfies is not None
    # Without a code, the same revision back is still an error, never a loop.
    with pytest.raises(OperationError) as looping:
        await client.send(
            Script(Answer(returned())),
            Approval.model_validate(
                {
                    "operation_id": returned().operation_id,
                    "revision": returned().revision,
                    "approver": "user",
                }
            ),
        )
    assert looping.value.code == "invalid_operation"


@pytest.mark.asyncio
async def test_an_agent_approval_carries_the_code_with_source_agent() -> None:
    from .test_operations_v3 import ANYTHING

    client = client_for()
    approval = await client.approve_as_agent(coded(), instruction=ANYTHING, one_time_code="482910")
    assert approval.satisfies is not None and approval.satisfies.one_time_code is not None
    assert approval.satisfies.one_time_code.source == "agent"


@pytest.mark.asyncio
async def test_the_reference_company_records_no_code() -> None:
    from personal_agent_protocol import Author, Message, operations_content

    from .test_operations import _exchange_in_a_conversation, _world

    world, session, token, _ = await _world()
    conversation, operation = await _exchange_in_a_conversation(world, session, token)
    endpoint = world.company.document.agent.protocols[0].endpoint  # type: ignore[union-attr]
    approval = Approval.model_validate(
        {
            "operation_id": operation.operation_id,
            "revision": operation.revision,
            "approver": "user",
            "satisfies": {"one_time_code": {"value": "482910", "source": "user"}},
        }
    )
    message = Message(
        id=world.message("x").id,
        author=Author(type="agent"),
        extensions=operations_content(approval=approval),
    )
    await world.conversations.send(
        endpoint, conversation, message, session=session, token=token, wait=0
    )
    record = await world.shop.conversation_record(conversation)
    payloads = [event.payload for event in record.events]
    assert any("approval" in json.dumps(payload) for payload in payloads)
    assert "482910" not in json.dumps(payloads)


# The default resource (§4.5, §4.7) -------------------------------------------------------------


def test_the_default_token_is_for_the_domain_and_its_scopes_need_no_resource() -> None:
    world = World()
    shop = world.shop
    # The default token is issued for the resource the services share, `https://{domain}`; a
    # token request naming it, or naming no resource, gets that token.
    metadata = shop.domain_resource_metadata()
    assert metadata["resource"] == f"https://{shop.config.domain}"
    assert metadata["scopes_supported"] == list(shop.config.offered_scopes)
    assert shop._resource({}) is None
    assert shop._resource({"resource": f"https://{shop.config.domain}"}) is None


# A 429 needs no body (§5.6) ------------------------------------------------------------------


def test_a_429_without_a_body_is_a_rate_limit() -> None:
    from personal_agent_protocol.refusals import refusal_code, refusal_details

    response = httpx.Response(429, headers={"Retry-After": "30"})
    assert refusal_code(response, None, "invalid_request") == "rate_limited"
    assert refusal_details(response, None) == {"retry_after": "30"}
