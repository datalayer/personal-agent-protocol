# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""The personal agent's side of the shared conformance fixtures, checked locally.

Fixture cases with a `check` are decided by the SDK alone (parsing, URL
safety, discovery over a mocked network). Cases with the `company` role are
run by the conformance runner against a company (`test_conformance.py`).
"""

from __future__ import annotations

import asyncio
import base64
import json
from collections.abc import AsyncIterator, Iterable
from datetime import datetime, timezone
from typing import Any

import httpcore
import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from pydantic import SecretStr

from personal_agent_protocol import (
    DiscoveryClient,
    DpopProofRequest,
    InMemoryDpopKeys,
    JoseDpopProver,
    SessionClient,
    SessionHttpClient,
)
from personal_agent_protocol.accounts import RefreshTokenClient, RefreshTokenContext
from personal_agent_protocol.apis import ApiClient, conversation_endpoint, known_apis
from personal_agent_protocol.conformance import load_fixture_cases
from personal_agent_protocol.crypto import DelegatedSessionSigner, InMemoryDelegatedKeys
from personal_agent_protocol.demo.kit import (
    AgentIdentity,
    InProcessNetwork,
    MemoryVault,
    MutableClock,
    PersonalAgentHost,
    personal_agent_reactor,
)
from personal_agent_protocol.errors import (
    PersonalAgentProtocolError,
    ProtocolValidationError,
    SessionError,
)
from personal_agent_protocol.extensions import (
    extension_name_kind,
    extension_required,
    format_extensions_header,
    negotiate_extensions,
    parse_extensions_header,
)
from personal_agent_protocol.json import loads_strict
from personal_agent_protocol.models import (
    Author,
    ClientMetadata,
    ConversationEvent,
    ConversationEventPage,
    DiscoveryDocument,
    ExtensionDescriptor,
    Message,
    Operation,
    ProtectedResourceMetadata,
    effective_context,
)
from personal_agent_protocol.operator_signatures import (
    content_digest,
    operator_directory,
    operator_key_from,
    operator_signature_base,
    sign_operator_request,
    verify_operator_signature,
)
from personal_agent_protocol.reactor import (
    OperatorSignatureRequest,
    PublicUrlSafetyPolicy,
    SessionJwtRequest,
)
from personal_agent_protocol.refusals import refusal_code, refusal_details
from personal_agent_protocol.tasks import tasks_endpoint

LOCAL = [case for case in load_fixture_cases() if case.check is not None]


def _mock_network(responses: dict[str, dict[str, Any]]) -> httpx.AsyncClient:
    async def handler(request: httpx.Request) -> httpx.Response:
        answer = responses.get(str(request.url))
        if answer is None:
            return httpx.Response(404, json={"error": "not_found"})
        headers = dict(answer.get("headers", {}))
        if "json" in answer:
            body = json.dumps(answer["json"]).encode()
            body += b" " * int(answer.get("padding_bytes", 0))
            headers.setdefault("content-type", answer.get("content_type", "application/json"))
            if "trickle" in answer:
                return httpx.Response(
                    answer["status"], headers=headers, stream=_Trickle(body, **answer["trickle"])
                )
        else:
            body = str(answer.get("text", "")).encode()
            headers.setdefault("content-type", answer.get("content_type", "text/plain"))
        return httpx.Response(answer["status"], headers=headers, content=body)

    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


class _Trickle(httpx.AsyncByteStream):
    """A body sent a few bytes at a time: a slow (or slowloris) server."""

    def __init__(self, body: bytes, *, chunk_bytes: int, interval_seconds: float) -> None:
        self.body, self.size, self.interval = body, chunk_bytes, interval_seconds

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for start in range(0, len(self.body), self.size):
            await asyncio.sleep(self.interval)
            yield self.body[start : start + self.size]


class _RecordingBackend(httpcore.AsyncNetworkBackend):
    """Record where each connection would go; connect nowhere."""

    def __init__(self) -> None:
        self.hosts: list[str] = []

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        self.hosts.append(host)
        raise httpcore.ConnectError("the test network connects nowhere")


async def _public(_: str) -> list[str]:
    return ["93.184.216.34"]


def _descriptors(values: dict[str, Any]) -> dict[str, list[ExtensionDescriptor]]:
    return {
        name: [ExtensionDescriptor.model_validate(entry) for entry in entries]
        for name, entries in values.items()
    }


async def _check(case: Any) -> None:  # noqa: C901 - one branch per fixture check
    given, expect = case.input, case.expect
    if case.check == "discovery_document":
        if not expect["valid"]:
            with pytest.raises(ValueError):
                DiscoveryDocument.model_validate(given)
            return
        document = DiscoveryDocument.model_validate(given)
        for key, value in expect.get("extra", {}).items():
            assert (document.model_extra or {})[key] == value
        if "known_api_types" in expect:
            assert [api.type for api in known_apis(document)] == expect["known_api_types"]
        if "conversation_endpoint" in expect:
            assert conversation_endpoint(document) == expect["conversation_endpoint"]
        if "account_access" in expect:
            assert document.agent is not None
            protocols = document.agent.protocols
            assert [item.account_access for item in protocols] == expect["account_access"]
        if "tasks_endpoint" in expect:
            assert tasks_endpoint(document) == expect["tasks_endpoint"]
            # What 0.4 as published moved to the tasks response is not read from poppy.json.
            for moved in ("feedback", "excluded_tasks", "skill_index"):
                assert moved not in type(document).model_fields
        if "browsing_disabled" in expect:
            assert document.browsing_disabled is expect["browsing_disabled"]
        if "browser_sign_in_unscoped" in expect:
            assert document.browser_sign_in_unscoped is expect["browser_sign_in_unscoped"]
        if "browser_sign_in_scopes" in expect:
            assert list(document.browser_sign_in_scopes) == expect["browser_sign_in_scopes"]
        if "agent_terms" in expect:
            assert document.agent is not None
            assert [item.tos_uri for item in document.agent.protocols] == expect["agent_terms"]
        if "api_terms" in expect:
            assert [api.terms_of_service() for api in document.apis] == expect["api_terms"]
        if "monogram" in expect:
            assert document.organization.monogram == expect["monogram"]
    elif case.check == "client_metadata":
        if not expect["valid"]:
            with pytest.raises(ValueError):
                ClientMetadata.model_validate(given)
            return
        metadata = ClientMetadata.model_validate(given)
        assert metadata.poppy is not None
        for version, implemented in expect.get("implements", {}).items():
            assert metadata.poppy.implements(version) is implemented, version
        for name, version in expect.get("extensions", {}).items():
            assert metadata.poppy.implements_extension(name, version)
    elif case.check == "extension_negotiation":
        negotiated = negotiate_extensions(_descriptors(given["company"]))
        assert negotiated == expect["negotiated"]
        assert format_extensions_header(negotiated) == expect["declared"]
    elif case.check == "extensions_header":
        assert format_extensions_header(given["declared"]) == expect["header"]
        for header, declared in given["parse"].items():
            assert parse_extensions_header(header) == declared, header
        assert parse_extensions_header(None) == {}
    elif case.check == "extension_names":
        kinds: dict[str, list[str]] = {"plain": [], "third-party": [], "invalid": []}
        for name in given:
            kinds[extension_name_kind(name)].append(name)
        assert sorted(kinds["third-party"]) == expect["third_party"]
        assert sorted(kinds["plain"]) == expect["plain"]
        assert sorted(kinds["invalid"]) == sorted(expect["invalid"])
        preserved = _descriptors(
            {k: v for k, v in given.items() if extension_name_kind(k) != "invalid"}
        )
        assert preserved["example.com/gift-wrap"][0].model_extra == {"color": "red"}
    elif case.check == "extension_required":
        # The JSON body only: a challenge is never read for it (§3.3, §7).
        assert extension_required(given["status"], given["body"]) == expect["extension"]
        if "www_authenticate" in given:
            refused = httpx.Response(
                given["status"], headers={"WWW-Authenticate": given["www_authenticate"]}
            )
            assert refusal_code(refused, given["body"], "refused") == "refused"
            assert "extension" not in refusal_details(refused, given["body"])
    elif case.check == "conversation_page":
        page = ConversationEventPage.model_validate(given)
        assert [event.type for event in page.events if event.known] == expect["known_types"]
        assert [event.type for event in page.events if not event.known] == expect["unknown_types"]
        assert (page.model_extra or {}) == {"region": "eu"}
    elif case.check == "message_context":
        for context in given["valid"]:
            assert (
                Message(id="msg_ctx", author=Author(type="agent"), context=context).context
                == context
            )
        for context in given["invalid"]:
            with pytest.raises(ValueError):
                Message(id="msg_ctx", author=Author(type="agent"), context=context)
    elif case.check == "message_tolerance":
        messages = [Message.model_validate(value) for value in given]
        assert [message.role for message in messages] == expect["roles"]
        assert [message.author.type for message in messages] == expect["author_types"]
    elif case.check == "authorization_event":
        event = ConversationEvent.model_validate(given)
        assert list(event.sign_in_scopes) == expect["sign_in_scopes"]
    elif case.check == "effective_context":
        messages = [Message(author=Author(type="agent"), context=value) for value in given]
        assert effective_context(messages) == expect["context"]
    elif case.check == "operation":
        if not expect["valid"]:
            with pytest.raises(ValueError):
                Operation.model_validate(given)
            return
        operation = Operation.model_validate(given)
        for key, value in expect.get("extra", {}).items():
            assert (operation.model_extra or {})[key] == value
    elif case.check == "discovery":
        http = _mock_network(given["responses"])
        client = DiscoveryClient(
            http_client=http,
            address_resolver=_public,
            timeout=float(given.get("timeout_seconds", 5.0)),
            allow_ports=bool(given.get("allow_ports", False)),
        )
        try:
            if "error" in expect:
                with pytest.raises(PersonalAgentProtocolError) as raised:
                    await client.discover(given["domain"])
                assert raised.value.code == expect["error"]
                return
            company = await client.discover(given["domain"])
        finally:
            await http.aclose()
        if "issuer" in expect and expect["issuer"] is None:
            # No issuer: the domain is its identifier, and nothing of OAuth (§3.2).
            assert company.oauth_metadata is None and company.resource_metadata is None
            assert company.identifier == expect.get("identifier", company.resource)
        elif "issuer" in expect:
            assert company.oauth_metadata is not None
            assert company.oauth_metadata.issuer == expect["issuer"]
        if "organization_domain" in expect:
            assert company.document.organization.domain == expect["organization_domain"]
        if "protocol_version" in expect:
            assert company.protocol_version == expect["protocol_version"]
        if "discovery_url" in expect:
            assert company.discovery_url == expect["discovery_url"]
    elif case.check == "url_safety":

        async def resolve(_: str) -> list[str]:
            return list(given["addresses"])

        policy = PublicUrlSafetyPolicy(resolve)
        if expect.get("safe"):
            await policy.assert_safe(given["url"])
            return
        with pytest.raises(PersonalAgentProtocolError) as raised:
            await policy.assert_safe(given["url"])
        assert raised.value.code == expect["error"]
    elif case.check == "pinned_connect":
        answers = [list(answer) for answer in given["answers"]]
        resolutions = 0

        async def rebinding(_: str) -> list[str]:
            nonlocal resolutions
            resolutions += 1
            return answers.pop(0)

        backend = _RecordingBackend()
        socket_transport = httpx.AsyncHTTPTransport()
        socket_transport._pool._network_backend = backend
        async with httpx.AsyncClient(transport=socket_transport) as http:
            client = DiscoveryClient(http_client=http, address_resolver=rebinding)
            with pytest.raises(PersonalAgentProtocolError) as raised:
                await client.discover(httpx.URL(given["url"]).host)
        assert raised.value.code == "request_failed"
        assert backend.hosts == expect["connects_to"]
        assert resolutions == expect["resolutions"]
    elif case.check == "strict_json":
        for document in given:
            with pytest.raises(ProtocolValidationError) as raised:
                loads_strict(document)
            assert raised.value.code == expect["error"]
    elif case.check == "rate_limited":

        async def limited(_: httpx.Request) -> httpx.Response:
            return httpx.Response(given["status"], headers=given["headers"], json=given["body"])

        identity = AgentIdentity(domain="atlas.example", name="Atlas")
        network = InProcessNetwork()
        http = httpx.AsyncClient(transport=httpx.MockTransport(limited))
        reactor = personal_agent_reactor(
            PersonalAgentHost(identity, MutableClock()), network=network, http_client=http
        )
        sessions = SessionClient(reactor=reactor, http_client=http)
        with pytest.raises(PersonalAgentProtocolError) as raised:
            await sessions.token_request(
                client_id=identity.client_id,
                issuer="https://shop.example",
                token_endpoint="https://shop.example/oauth/token",  # noqa: S106 - a URL
                form=lambda: {"grant_type": "refresh_token", "refresh_token": "rt_rate_limited"},
                error=SessionError,
                tenant_id="t",
                dpop_signing_algs=None,
            )
        assert raised.value.code == expect["error"]
        assert raised.value.details == {"retry_after": expect["retry_after"]}
        # An API call is not retried either: the caller is told how long to wait.
        session = await sessions.start(
            client_id=identity.client_id,
            pairwise_user_id="usr_rate_limited_0000000",
            issuer="https://shop.example",
            tenant_id="t",
        )
        with pytest.raises(PersonalAgentProtocolError) as refused:
            await ApiClient(transport=SessionHttpClient(reactor=reactor, http_client=http)).call(
                "GET", "https://shop.example/api/orders", session=session
            )
        await http.aclose()
        assert refused.value.code == expect["error"]
        assert refused.value.details == {"retry_after": expect["retry_after"]}
    elif case.check == "delegated_key_per_user_id":
        identity = AgentIdentity(domain="agent.example", name="Agent")
        signer = DelegatedSessionSigner(InMemoryDelegatedKeys(), signer=identity.signer())
        keys, delegations = set(), set()
        for item in given["requests"]:
            request = SessionJwtRequest(
                method="GET",
                url=f"{item['issuer']}/api/orders",
                tenant_id="t",
                issuer=item["issuer"],
                client_id=identity.client_id,
                sid="c2lkX2Zvcl90aGVfZml4dHVyZQ",
                sub=item["sub"],
            )
            header = jwt.get_unverified_header((await signer.sign(request)).get_secret_value())
            keys.add(header["kid"])
            delegations.add(
                jwt.decode(header["poppy_dlg"], options={"verify_signature": False})["jti"]
            )
        assert len(keys) == expect["keys"]
        assert len(delegations) == expect["delegations"]
    elif case.check == "dpop_token_request":
        await _dpop_token_requests(case)
    elif case.check == "dpop_mcp_token":
        await _dpop_mcp_tokens(case)
    elif case.check == "dpop_proof_shape":
        await _dpop_proof_shape(case)
    elif case.check == "operator_signature_base":
        _operator_signature_base(case)
    elif case.check == "operator_signature_sign":
        await _operator_signature_sign(case)
    elif case.check == "operator_signature_oauth":
        await _operator_signature_oauth(case)
    else:  # pragma: no cover - a fixture with a check this test does not know
        raise AssertionError(f"unknown fixture check {case.check!r}")


def _recording(sent: list[httpx.Request], answer: dict[str, Any]) -> Any:
    def respond(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        return httpx.Response(200, json=answer)

    return respond


def _operator_signature_base(case: Any) -> None:
    """The draft's vector: its base, and its signature over that base (Web Bot Auth E.2.1)."""

    given = case.input
    base = operator_signature_base(given["method"], given["url"], given["headers"])
    assert base.decode() == case.expect["base"]
    value = given["headers"]["signature"].split("=:", 1)[1].rstrip(":")
    public = base64.urlsafe_b64decode(given["x"] + "=" * (-len(given["x"]) % 4))
    Ed25519PublicKey.from_public_bytes(public).verify(base64.b64decode(value), base)


async def _operator_signature_sign(case: Any) -> None:
    """Both SDKs write these headers, and the base they sign covers §5.3's fields."""

    for given, expect in zip(case.input, case.expect, strict=True):
        secret = base64.urlsafe_b64decode(given["d"] + "=" * (-len(given["d"]) % 4))
        key = operator_key_from(Ed25519PrivateKey.from_private_bytes(secret))
        authorization = given["authorization"]
        signed = await sign_operator_request(
            OperatorSignatureRequest(
                method=given["method"],
                url=given["url"],
                tenant_id="vector",
                session_jwt=SecretStr(given["session_jwt"]),
                authorization=None if authorization is None else SecretStr(authorization),
            ),
            key,
            signature_agent=given["signature_agent"],
            created=given["created"],
            expires=given["expires"],
            nonce=given["nonce"],
        )
        assert {
            "signature_agent": signed.signature_agent,
            "signature_input": signed.signature_input,
            "signature": signed.signature,
        } == expect


async def _operator_signature_oauth(case: Any) -> None:
    """A request to an OAuth endpoint: both SDKs write this digest and these headers,
    covering `content-digest`, and verify them over the body alone (§5.3, RFC 9530)."""

    for given, expect in zip(case.input, case.expect, strict=True):
        secret = base64.urlsafe_b64decode(given["d"] + "=" * (-len(given["d"]) % 4))
        key = operator_key_from(Ed25519PrivateKey.from_private_bytes(secret))
        body = given["body"].encode()
        digest = content_digest(body)
        signed = await sign_operator_request(
            OperatorSignatureRequest(
                method=given["method"], url=given["url"], tenant_id="vector", content_digest=digest
            ),
            key,
            signature_agent=given["signature_agent"],
            created=given["created"],
            expires=given["expires"],
            nonce=given["nonce"],
        )
        assert {
            "content_digest": digest,
            "signature_agent": signed.signature_agent,
            "signature_input": signed.signature_input,
            "signature": signed.signature,
        } == expect
        headers = {
            "content-digest": expect["content_digest"],
            "signature-agent": expect["signature_agent"],
            "signature-input": expect["signature_input"],
            "signature": expect["signature"],
        }

        async def keys(agent: str, keyid: str) -> list[dict[str, Any]]:
            return list(operator_directory([key])["keys"])  # noqa: B023 - awaited in the loop

        async def outcome(content: bytes | None) -> str:
            verdict = await verify_operator_signature(
                method=given["method"],  # noqa: B023 - awaited in the loop
                url=given["url"],  # noqa: B023
                headers=headers,  # noqa: B023
                keys=keys,
                now=datetime.fromtimestamp(given["created"], tz=timezone.utc),  # noqa: B023
                content=content,
            )
            return verdict.outcome

        assert await outcome(body) == "verified"
        # Another body, or no body to check the digest against: nothing is bound.
        assert await outcome(body + b"&scope=more") == "invalid"
        assert await outcome(None) == "invalid"


async def _dpop_token_requests(case: Any) -> None:
    """Whether a token request proves, and what becomes of its answer (§4.5)."""

    for given, expect in zip(case.input, case.expect, strict=True):
        sent: list[httpx.Request] = []
        answer = {"access_token": "t", "token_type": given["token_type"], "expires_in": 60}
        http = httpx.AsyncClient(transport=httpx.MockTransport(_recording(sent, answer)))
        identity = AgentIdentity(domain="atlas.example", name="Atlas")
        host = PersonalAgentHost(identity, MutableClock())
        reactor = personal_agent_reactor(host, network=InProcessNetwork(), http_client=http)
        request = SessionClient(reactor=reactor, http_client=http).token_request(
            client_id=identity.client_id,
            issuer="https://shop.example",
            token_endpoint="https://shop.example/oauth/token",  # noqa: S106 - a URL
            form=lambda: {"grant_type": "refresh_token", "refresh_token": "rt"},
            error=SessionError,
            tenant_id="t",
            dpop_signing_algs=given["algs"],
            pairwise_user_id="usr_ada",
        )
        if "error" in expect:
            with pytest.raises(SessionError) as refused:
                await request
            assert refused.value.code == expect["error"]
        else:
            await request
        assert ("dpop" in sent[0].headers) is expect["proof"]


async def _dpop_mcp_tokens(case: Any) -> None:
    """Which list decides a proof: the MCP server's for its token, the issuer's otherwise (§7)."""

    for given, expect in zip(case.input, case.expect, strict=True):
        sent: list[httpx.Request] = []
        answer = {
            "access_token": "t",
            "token_type": given["token_type"],
            "expires_in": 60,
            "scope": "orders:read",
        }
        http = httpx.AsyncClient(transport=httpx.MockTransport(_recording(sent, answer)))
        identity = AgentIdentity(domain="atlas.example", name="Atlas")
        vault = MemoryVault()
        await vault.put("refresh", SecretStr("rt"))
        host = PersonalAgentHost(identity, MutableClock(), vault=vault)
        reactor = personal_agent_reactor(host, network=InProcessNetwork(), http_client=http)
        context = RefreshTokenContext(
            token_endpoint="https://shop.example/oauth/token",  # noqa: S106 - a URL
            issuer="https://shop.example",
            client_id=identity.client_id,
            tenant_id="t",
            dpop_signing_algs=given["issuer"],
            pairwise_user_id="usr_ada",
        )
        server = ProtectedResourceMetadata(
            resource="https://shop.example/mcp",
            dpop_signing_alg_values_supported=given["server"],
        )
        await RefreshTokenClient(reactor=reactor, http_client=http).token_for_mcp(
            "refresh", context=context, server=server
        )
        assert ("dpop" in sent[0].headers) is expect["proof"]


async def _dpop_proof_shape(case: Any) -> None:
    """A proof's header and claims (RFC 9449 §4.2)."""

    given, expect = case.input, case.expect
    prover = JoseDpopProver(InMemoryDpopKeys())
    proof = await prover.prove(
        DpopProofRequest(
            method=given["method"],
            url=given["url"],
            tenant_id="t",
            issuer="https://shop.example",
            sub="usr_ada",
            access_token=SecretStr(given["access_token"]),
            nonce=given["nonce"],
        )
    )
    compact = proof.get_secret_value()
    header = jwt.get_unverified_header(compact)
    assert header["typ"] == "dpop+jwt" and header["alg"] == "ES256"
    assert set(header["jwk"]) == {"kty", "crv", "x", "y"}
    claims = jwt.decode(compact, options={"verify_signature": False})
    assert {name: claims[name] for name in expect} == expect
    assert len(claims["jti"]) >= 22


@pytest.mark.asyncio
@pytest.mark.parametrize("case", LOCAL, ids=[case.id for case in LOCAL])
async def test_local_fixture_case(case: Any) -> None:
    await _check(case)


def test_every_fixture_case_is_local_or_run_by_the_conformance_runner() -> None:
    from personal_agent_protocol.conformance import CASES

    for case in load_fixture_cases():
        if case.check is None:
            assert case.id in CASES, f"{case.id} has neither a local check nor a runner case"
    fixture_ids = {case.id for case in load_fixture_cases()}
    assert set(CASES) <= fixture_ids, "every runner case is described by a fixture"
