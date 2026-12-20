/*
 * Copyright (c) 2025-2026 Datalayer, Inc.
 *
 * BSD 3-Clause License
 */

// What upstream's draft 1.1 added from d607f4e to 1eef4ec (4 to 19 December 2026), both sides; it
// ports `personal_agent_protocol/__tests__/test_draft_11_codes_and_claims.py`.
//
// Extension claims in the Session JWT (§3.3, §5.2); one-time codes in operations (Operations 3, 5,
// 6, 8.1, 8.3); a `poppy.json` response that isn't a JSON object (§3); the same host for
// `jwks_uri` and `redirect_uris` (§4.1); errors fetching a service's metadata (§4.5); a rounded
// delegation `iat` (§5.2); an `iat` in the future (§5.3). Each is off until a caller turns it on,
// and 1.0 is unchanged.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import { SignJWT, decodeJwt, decodeProtectedHeader, exportJWK, generateKeyPair } from "jose";

import {
  ApprovalSurfaces,
  Clocks,
  DelegatedSessionSigner,
  DiscoveryError,
  EXTENSION_CLAIMS_SINCE,
  InMemoryDelegatedKeys,
  NO_DOCUMENT_SINCE,
  OPERATION_REQUIREMENTS_SINCE,
  OperationsClient,
  ProtocolValidationError,
  SERVICE_METADATA_ERRORS_SINCE,
  SecretValue,
  approvalFromMeta,
  approvalHeader,
  buildPapReactor,
  checkOneTimeCode,
  claimExtension,
  companySessionVersion,
  delegationClaims,
  discoverCompany,
  extensionSessionClaims,
  jwkThumbprint,
  operationRequirementsAllowed,
  parseApproval,
  parseClientMetadata,
  parseJsonWebKeySet,
  parseOperation,
  parseOperationsContent,
  readsNoDocument,
  roundedDown,
  serviceResource,
  sessionJwtClaims,
  unrecognizedRequirements,
  withoutSatisfies,
} from "../../lib/index.js";
import { MemoryReplayCache, sessionClaimsOf, verifySessionJwt } from "../../lib/server.js";
import { agentIdentity } from "./support/world.mjs";

const GIFT_WRAP = "example.com/gift-wrap";
const CODE = { hint: "Enter the code we texted to ***1234", format: { characters: "digits", length: 6 } };
const NOW = new Date("2026-10-10T12:00:00Z");
const SHOP = { name: "Shop", domain: "shop.example" };
const fixture = (name) => JSON.parse(readFileSync(new URL(`../../protocol/fixtures/${name}`, import.meta.url), "utf8"));

test("every addition is draft 1.1", () => {
  for (const since of [EXTENSION_CLAIMS_SINCE, NO_DOCUMENT_SINCE, SERVICE_METADATA_ERRORS_SINCE, OPERATION_REQUIREMENTS_SINCE]) {
    assert.equal(since, "1.1");
  }
});

// Extension claims in the Session JWT (§3.3, §5.2) ---------------------------------------------

test("an extension claim is named after its extension", () => {
  assert.equal(claimExtension("example.com/gift-wrap/order"), GIFT_WRAP);
  assert.equal(claimExtension("operations/hint"), "operations");
  assert.equal(claimExtension("sub"), undefined);
  assert.equal(claimExtension("example.com/gift-wrap/"), undefined);
  assert.equal(claimExtension("Not An/extension"), undefined);
});

test("extension claims go only at 1.1 and only for a declared extension", () => {
  const extensions = { [GIFT_WRAP]: "1", operations: "3" };
  const claims = { [`${GIFT_WRAP}/order`]: "ord_1" };
  assert.deepEqual(extensionSessionClaims(claims, { extensions, protocolVersion: "1.1" }), claims);
  assert.deepEqual(extensionSessionClaims({}, { extensions, protocolVersion: "1.0" }), {});
  const code = (thunk) => {
    try {
      thunk();
    } catch (error) {
      return error.code;
    }
    return undefined;
  };
  assert.equal(code(() => extensionSessionClaims(claims, { extensions, protocolVersion: "1.0" })), "extension_claims_not_defined");
  assert.equal(code(() => extensionSessionClaims(claims, { extensions: { operations: "3" }, protocolVersion: "1.1" })), "extension_not_declared");
  assert.equal(code(() => extensionSessionClaims({ order: "ord_1" }, { extensions, protocolVersion: "1.1" })), "invalid_extension_claim");
  // Mediated Sign-In is recognized from the request, never declared: no claims for it.
  assert.equal(
    code(() => extensionSessionClaims({ "mediated-sign-in/x": 1 }, { extensions: { "mediated-sign-in": "1" }, protocolVersion: "1.1" })),
    "extension_not_declared",
  );
});

const SID = "Yx2b7Qd_Kp8mR3vT1nWc4A";
const ISSUER = "https://shop.example";
const URL_ = "https://shop.example/api/orders";

async function fixtureAgent(now = () => NOW) {
  const identity = await agentIdentity({ domain: "agent.example", name: "Agent" });
  const resolved = [parseClientMetadata(identity.metadata), parseJsonWebKeySet(identity.jwks)];
  const request = (changes = {}) => ({
    method: "GET",
    url: URL_,
    tenantId: "t",
    issuer: ISSUER,
    clientId: identity.clientId,
    sid: SID,
    sub: "usr_1",
    ...changes,
  });
  const verify = (compact, at = NOW) =>
    verifySessionJwt(compact, {
      issuer: ISSUER,
      method: "GET",
      url: URL_,
      resolve: async () => resolved,
      replayCache: new MemoryReplayCache({ clock: { now: () => at } }),
      now: at,
    });
  const signer = new DelegatedSessionSigner({ custody: new InMemoryDelegatedKeys(), signer: identity.signer, now });
  return { identity, request, verify, signer };
}

/** A delegation, its key and its JWK, issued at `issuedAt` for `lifetimeSeconds`. */
async function delegated(identity, issuedAt, lifetimeSeconds) {
  const { privateKey, publicKey } = await generateKeyPair("ES256", { extractable: true });
  const exported = await exportJWK(publicKey);
  const jwk = { kty: exported.kty, crv: exported.crv, x: exported.x, y: exported.y };
  const claims = delegationClaims({ clientId: identity.clientId, publicKey: jwk, issuedAt, lifetimeSeconds });
  const delegation = (await identity.signer.sign(claims, { purpose: "delegation" })).reveal();
  return { delegation, privateKey, jwk };
}

async function signedWith({ delegation, privateKey, jwk }, claims) {
  return new SignJWT(claims)
    .setProtectedHeader({ alg: "ES256", typ: "poppy-session+jwt", kid: await jwkThumbprint(jwk), poppy_dlg: delegation })
    .sign(privateKey);
}

test("an extension claim never replaces a protocol claim", async () => {
  const { request } = await fixtureAgent();
  await assert.rejects(sessionJwtClaims(request({ extensionClaims: { sub: "someone" } }), { issuedAt: NOW }), (error) => error.code === "invalid_extension_claim");
  const claims = await sessionJwtClaims(request({ extensionClaims: { [`${GIFT_WRAP}/order`]: 1 } }), { issuedAt: NOW });
  assert.equal(claims[`${GIFT_WRAP}/order`], 1);
  assert.equal(claims.sub, "usr_1");
});

test("a company ignores claims it doesn't recognize and keeps extensions'", async () => {
  const agent = await fixtureAgent();
  const signed = await agent.signer.sign(agent.request({ extensionClaims: { [`${GIFT_WRAP}/order`]: "ord_1", "example.org/other/x": 2 } }));
  const verified = await agent.verify(signed.reveal());
  assert.deepEqual(verified.extensionClaims, { [`${GIFT_WRAP}/order`]: "ord_1", "example.org/other/x": 2 });
  assert.deepEqual(sessionClaimsOf(verified, GIFT_WRAP), { [`${GIFT_WRAP}/order`]: "ord_1" });
  // A plain claim it doesn't recognize, such as a later minor version's, is ignored.
  const key = await delegated(agent.identity, NOW, 3600);
  const compact = await signedWith(key, { ...(await sessionJwtClaims(agent.request(), { issuedAt: NOW })), later: true });
  const accepted = await agent.verify(compact);
  assert.equal(accepted.sub, "usr_1");
  assert.deepEqual(accepted.extensionClaims, {});
});

// A rounded delegation `iat` (§5.2) and an `iat` in the future (§5.3) ----------------------------

test("rounding down to the hour", () => {
  assert.equal(roundedDown(new Date(NOW.getTime() + (47 * 60 + 3) * 1000), 3600).getTime(), NOW.getTime());
  assert.throws(() => roundedDown(NOW, 0), RangeError);
});

test("a delegation iat rounded down verifies at the company", async () => {
  const later = new Date(NOW.getTime() + (47 * 60 + 3) * 1000);
  const agent = await fixtureAgent(() => later);
  const signer = new DelegatedSessionSigner({
    custody: new InMemoryDelegatedKeys(),
    signer: agent.identity.signer,
    now: () => later,
    delegationLifetimeSeconds: 7200,
    delegationIatRoundingSeconds: 3600,
  });
  const compact = (await signer.sign(agent.request())).reveal();
  const delegation = decodeJwt(decodeProtectedHeader(compact).poppy_dlg);
  assert.equal(delegation.iat % 3600, 0);
  assert.ok(delegation.iat < Math.floor(later.getTime() / 1000));
  assert.equal(delegation.exp, delegation.iat + 7200);
  assert.equal((await agent.verify(compact, later)).sub, "usr_1");
  // Off by default: the delegation's `iat` is the signing time.
  const plain = (await agent.signer.sign(agent.request({ sub: "usr_2" }))).reveal();
  assert.equal(decodeJwt(decodeProtectedHeader(plain).poppy_dlg).iat, Math.floor(later.getTime() / 1000));
});

test("a rounding that would rotate at once is refused", async () => {
  const { identity } = await fixtureAgent();
  assert.throws(
    () => new DelegatedSessionSigner({ custody: new InMemoryDelegatedKeys(), signer: identity.signer, delegationLifetimeSeconds: 3600, delegationIatRoundingSeconds: 3600 }),
    RangeError,
  );
});

test("a delegation issued hours ago is accepted until it expires", async () => {
  const agent = await fixtureAgent();
  const key = await delegated(agent.identity, new Date(NOW.getTime() - 5 * 3600 * 1000), 6 * 3600);
  const compact = await signedWith(key, await sessionJwtClaims(agent.request(), { issuedAt: NOW }));
  assert.equal((await agent.verify(compact)).sub, "usr_1");
});

test("a Session JWT from the future fails like one from the past", async () => {
  const agent = await fixtureAgent();
  const key = await delegated(agent.identity, NOW, 3600);
  const at = async (offset) =>
    signedWith(key, await sessionJwtClaims(agent.request(), { issuedAt: new Date(NOW.getTime() + offset * 1000) }));
  assert.equal((await agent.verify(await at(30))).sub, "usr_1");
  for (const offset of [120, -120]) {
    await assert.rejects(agent.verify(await at(offset)), (error) => error.code === "invalid_session");
  }
});

// Same host as `client_id` (§4.1) ----------------------------------------------------------------

test("jwks_uri and redirect_uris are on the client_id host", async () => {
  const { identity } = await fixtureAgent();
  const base = {
    client_id: "https://agent.example/client.json",
    client_name: "Agent",
    jwks_uri: "https://agent.example/jwks.json",
    redirect_uris: ["https://agent.example/callback", "http://127.0.0.1/callback"],
  };
  assert.equal(identity.clientId.startsWith("https://agent.example"), true);
  assert.equal(parseClientMetadata(base).jwks_uri, base.jwks_uri);
  // Hosts compare after lowercasing (RFC 3986 §6.2.2.1).
  assert.ok(parseClientMetadata({ ...base, jwks_uri: "https://AGENT.example/jwks.json" }));
  // A subdomain, or the parent domain, is a different host.
  for (const jwks of ["https://keys.agent.example/jwks.json", "https://example/jwks.json"]) {
    assert.throws(() => parseClientMetadata({ ...base, jwks_uri: jwks }), (error) => error.code === "client_domain_mismatch");
  }
  assert.throws(
    () => parseClientMetadata({ ...base, redirect_uris: ["https://app.agent.example/callback"] }),
    (error) => error.code === "client_domain_mismatch",
  );
});

// A `poppy.json` that isn't a JSON object (§3) -----------------------------------------------------

const served = (body, contentType) => async () =>
  new Response(body, { status: 200, headers: { "content-type": contentType, "cache-control": "no-store" } });

test("a body that is no JSON object means no document at 1.1", async () => {
  assert.equal(readsNoDocument(), false);
  assert.equal(readsNoDocument(["1.1"]), true);
  for (const [body, contentType, at10] of [
    ["<!doctype html><title>Welcome</title>", "text/html", "invalid_content_type"],
    ["<!doctype html><title>Welcome</title>", "application/json", "invalid_json"],
    // At 1.0 the TypeScript SDK names this `invalid_type`, Python `invalid_discovery_document`.
    ["[1, 2]", "application/json", "invalid_type"],
    ['"poppy"', "application/json", "invalid_type"],
  ]) {
    await assert.rejects(
      discoverCompany("html.example", { fetch: served(body, contentType) }),
      (error) => (error instanceof DiscoveryError || error instanceof ProtocolValidationError) && error.code === at10,
    );
    await assert.rejects(
      discoverCompany("html.example", { fetch: served(body, contentType), protocolVersions: ["1.1"] }),
      (error) => error instanceof DiscoveryError && error.code === "no_discovery_document" && error.statusCode === 200,
    );
  }
});

test("a cached copy that is no JSON object means no document at 1.1", async () => {
  // A reader at 1.0 kept the array before refusing it; a reader at 1.1 on the same cache reads
  // it as no document, as it would from the network.
  let calls = 0;
  const fetch = async () => {
    calls += 1;
    return new Response("[1, 2]", {
      status: 200,
      headers: { "content-type": "application/json", "cache-control": "max-age=600" },
    });
  };
  const reactor = buildPapReactor({ fetch });
  await assert.rejects(
    discoverCompany("array.example", { reactor }),
    (error) => error.code === "invalid_type",
  );
  await assert.rejects(
    discoverCompany("array.example", { reactor, protocolVersions: ["1.1"] }),
    (error) => error instanceof DiscoveryError && error.code === "no_discovery_document" && error.statusCode === 200,
  );
  assert.equal(calls, 1);
});

test("a JSON object is still read only as JSON at 1.1", async () => {
  await assert.rejects(
    discoverCompany("plain.example", { fetch: served('{"protocol_version": "1.1"}', "text/plain"), protocolVersions: ["1.1"] }),
    (error) => error instanceof DiscoveryError && error.code === "invalid_content_type",
  );
});

// Errors fetching service metadata (§4.5) -------------------------------------------------------

const jsonResponse = (body, status = 200, headers = {}) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", ...headers } });

/** example.com as a Company at `version`, and a service whose metadata answers as `answer` says. */
function companyAt(version, answer) {
  const discovery = { ...fixture("discovery-valid.json"), protocol_version: version };
  const metadata = fixture("oauth-metadata-valid.json");
  const domain = fixture("protected-resource-metadata-valid.json");
  return async (input) => {
    const url = new URL(input);
    if (url.hostname === "orders.example") {
      assert.equal(url.pathname, "/.well-known/oauth-protected-resource/api");
      return jsonResponse(answer.metadata ?? { error: "not_found" }, answer.status, { "cache-control": "max-age=600" });
    }
    if (url.hostname === "example.com" && url.pathname === "/.well-known/oauth-protected-resource") return jsonResponse(domain);
    if (url.hostname === "example.com") return jsonResponse(discovery);
    if (url.hostname === "auth.example.com") return jsonResponse(metadata);
    return jsonResponse({ error: "not_found" }, 404);
  };
}

const SERVICE = "https://orders.example/api";

test("metadata for another resource keeps the agent signed out at 1.1", async () => {
  const answer = { status: 200, metadata: { resource: "https://orders.example/other", authorization_servers: ["https://auth.example.com"] } };
  const reactor = buildPapReactor({ fetch: companyAt("1.1", answer) });
  const options = { reactor, protocolVersions: ["1.1"] };
  const company = await discoverCompany("example.com", options);
  assert.equal(companySessionVersion(company), "1.1");
  await assert.rejects(serviceResource(company, SERVICE, options), (error) => error.code === "service_metadata_unavailable");
  // Not kept: a later fetch that succeeds is used, without `fresh`.
  answer.metadata.resource = SERVICE;
  assert.equal(await serviceResource(company, SERVICE, options), SERVICE);
  // The domain's own metadata at every path counts as absent: the default token works.
  answer.metadata.resource = "https://example.com";
  assert.equal(await serviceResource(company, SERVICE, { ...options, fresh: true }), undefined);
  // A 404 is absent; any other status is no metadata to use.
  answer.status = 404;
  answer.metadata = undefined;
  assert.equal(await serviceResource(company, SERVICE, { ...options, fresh: true }), undefined);
  answer.status = 503;
  await assert.rejects(
    serviceResource(company, SERVICE, { ...options, fresh: true }),
    (error) => error.code === "http_error" && error.statusCode === 503,
  );
  reactor.stop();
});

test("metadata for another resource is still absent at 1.0", async () => {
  const answer = { status: 200, metadata: { resource: "https://orders.example/other", authorization_servers: ["https://auth.example.com"] } };
  const reactor = buildPapReactor({ fetch: companyAt("1.0", answer) });
  const company = await discoverCompany("example.com", { reactor });
  assert.equal(await serviceResource(company, SERVICE, { reactor }), undefined);
  reactor.stop();
});

// One-time codes (Operations 3, 5, 6, 8.1, 8.3) ------------------------------------------------

const returned = (changes = {}) => parseOperation({ ...fixture("operation-valid.json"), ...changes });
const coded = (code = {}) => returned({ requires: { one_time_code: { ...CODE, ...code } } });

function clientFor(surface) {
  const reactor = buildPapReactor({}, [
    {
      name: "@tests/pap-codes",
      contributes: [
        { point: Clocks, value: { now: () => NOW }, options: { id: "fixed", order: 10 } },
        ...(surface === undefined ? [] : [{ point: ApprovalSurfaces, value: surface, options: { id: "the-user" } }]),
      ],
    },
  ]);
  return new OperationsClient({ reactor });
}

const yes = () => {
  const surface = { asked: [], approve: async (request) => (surface.asked.push(request), true) };
  return surface;
};

test("an operation says what its approval has to carry", () => {
  const operation = coded({ attempts_remaining: 2 });
  assert.deepEqual(operation.requires, { one_time_code: { ...CODE, attempts_remaining: 2 } });
  // `hint` and `format` only help show an input: one not well formed is left out.
  assert.deepEqual(returned({ requires: { one_time_code: { format: { characters: "emoji", length: 0 } } } }).requires, {
    one_time_code: { format: {} },
  });
  assert.equal(returned().requires, undefined);
  assert.deepEqual(unrecognizedRequirements(returned({ requires: { "example.com/biometric": {} } })), ["example.com/biometric"]);
  assert.deepEqual(unrecognizedRequirements(operation), []);
});

test("a company includes requires only from 1.1", () => {
  assert.equal(operationRequirementsAllowed("1.1"), true);
  assert.equal(operationRequirementsAllowed("1.0"), false);
  assert.equal(operationRequirementsAllowed("0.4"), false);
});

test("the approval header carries a code and a resend", async () => {
  const { parseApprovalHeader } = await import("../../lib/index.js");
  const withCode = parseApproval({
    operation_id: "vfy_3Hq8",
    revision: "1791487200-a8Kd",
    approver: "user",
    approved_at: 1797117300,
    input_type: "typed",
    satisfies: { one_time_code: { value: "482910", source: "user" } },
  });
  const header = approvalHeader(withCode);
  assert.equal(
    header,
    'operation_id="vfy_3Hq8", revision="1791487200-a8Kd", approver="user", approved_at=1797117300, input_type="typed", one_time_code="482910";source="user"',
  );
  assert.deepEqual(parseApprovalHeader(header), withCode);
  const resend = parseApproval({ ...withCode, satisfies: { one_time_code: { resend: true } } });
  assert.ok(approvalHeader(resend).endsWith(", one_time_code;resend"));
  assert.deepEqual(parseApprovalHeader(approvalHeader(resend)).satisfies, { one_time_code: { resend: true } });
  // A code that also asks for a resend, or a resend that names a source, is malformed, as it is
  // in JSON: the answer is left out, never read as the valid one it resembles.
  const base = 'operation_id="vfy_3Hq8", revision="r1", approver="user", ';
  for (const malformed of ['one_time_code="482910";source="user";resend', 'one_time_code;resend;source="user"']) {
    const leftOut = parseApprovalHeader(base + malformed);
    assert.equal(leftOut.satisfies, undefined);
    assert.equal(checkOneTimeCode(leftOut, "482910"), "missing");
  }
});

test("a satisfies not well formed is left out", () => {
  for (const satisfies of [
    { one_time_code: { value: "482910" } },
    { one_time_code: { value: "482910", source: "model" } },
    { one_time_code: { resend: true, value: "482910" } },
    { one_time_code: { resend: false } },
    "482910",
  ]) {
    const approval = parseApproval({ operation_id: "vfy_3Hq8", revision: "r1", approver: "user", satisfies });
    assert.equal(approval.satisfies, undefined);
    assert.equal(checkOneTimeCode(approval, "482910"), "missing");
  }
});

test("the company checks the code it sent", () => {
  const approval = (satisfies) => parseApproval({ operation_id: "vfy_3Hq8", revision: "r1", approver: "user", ...(satisfies ? { satisfies } : {}) });
  const right = approval({ one_time_code: { value: "482910", source: "user" } });
  assert.equal(checkOneTimeCode(right, "482910"), "passed");
  assert.equal(checkOneTimeCode(right, new SecretValue("482910")), "passed");
  assert.equal(checkOneTimeCode(right, "000000"), "wrong");
  assert.equal(checkOneTimeCode(approval({ one_time_code: { resend: true } }), "482910"), "resend");
  assert.equal(checkOneTimeCode(approval(undefined), "482910"), "missing");
});

test("a company leaves satisfies out of what it records", () => {
  const approval = { operation_id: "vfy_3Hq8", revision: "r1", approver: "user", satisfies: { one_time_code: { value: "482910", source: "user" } } };
  const message = { author: { type: "agent" }, text: "The user entered the code.", extensions: { operations: { approval } } };
  const recorded = withoutSatisfies(message);
  assert.equal(JSON.stringify(recorded).includes("482910"), false);
  assert.equal(recorded.extensions.operations.approval.operation_id, "vfy_3Hq8");
  assert.ok(message.extensions.operations.approval.satisfies);
  assert.deepEqual(withoutSatisfies({ text: "hello" }), { text: "hello" });
  // The approval travels in a message and in MCP `_meta` with its `satisfies`.
  assert.ok(parseOperationsContent(message.extensions.operations).approval.satisfies);
  assert.ok(approvalFromMeta({ "personalagentprotocol.org/approval": approval }).satisfies);
});

test("the user approves with the code the host collected", async () => {
  const surface = yes();
  const client = clientFor(surface);
  const operation = coded();
  await assert.rejects(client.askUser(operation, { organization: SHOP, tenantId: "t" }), (error) => error.code === "one_time_code_required");
  const approval = await client.askUser(operation, { organization: SHOP, tenantId: "t", oneTimeCode: new SecretValue("482910") });
  assert.deepEqual(approval.satisfies, { one_time_code: { value: "482910", source: "user" } });
  // The surface was shown the Company's hint.
  assert.equal(surface.asked.at(-1).oneTimeCode.hint, CODE.hint);
  const resend = await client.askUser(operation, { organization: SHOP, tenantId: "t", resendCode: true });
  assert.deepEqual(resend.satisfies, { one_time_code: { resend: true } });
});

test("a code goes only in the approval that asked for it", async () => {
  const client = clientFor(yes());
  await assert.rejects(
    client.askUser(returned(), { organization: SHOP, tenantId: "t", oneTimeCode: "482910" }),
    (error) => error.code === "no_code_required",
  );
  await assert.rejects(
    client.askUser(returned({ requires: { "example.com/biometric": {} } }), { organization: SHOP, tenantId: "t" }),
    (error) => error.code === "unsupported_requirement",
  );
});

test("a wrong code returns the same revision and is never sent again", async () => {
  const client = clientFor(yes());
  const operation = coded();
  const approval = await client.askUser(operation, { organization: SHOP, tenantId: "t", oneTimeCode: "111111" });
  const same = coded({ attempts_remaining: 2 });
  const sent = await client.send(async () => ({ operation: same }), approval);
  assert.equal(sent.status, "code_rejected");
  // The User is asked again: the agent approves no other code on its own.
  assert.equal(sent.askUser, true);
  assert.ok(client.userOnly.has(operation.operation_id));
  // The saved approval is not sent again either: the request is never made.
  let made = 0;
  await assert.rejects(
    client.send(async () => {
      made += 1;
      return { operation: same };
    }, approval),
    (error) => error.code === "code_rejected",
  );
  assert.equal(made, 0);
  assert.equal(sent.operation.requires.one_time_code.attempts_remaining, 2);
  await assert.rejects(
    client.askUser(operation, { organization: SHOP, tenantId: "t", oneTimeCode: "111111" }),
    (error) => error.code === "code_rejected",
  );
  assert.ok((await client.askUser(operation, { organization: SHOP, tenantId: "t", oneTimeCode: "482910" })).satisfies);
  // Without a code, the same revision back is still an error, never a loop.
  const plain = returned();
  await assert.rejects(
    client.send(async () => ({ operation: plain }), parseApproval({ operation_id: plain.operation_id, revision: plain.revision, approver: "user" })),
    (error) => error.code === "invalid_operation",
  );
});

test("an agent approval carries the code with source agent", async () => {
  const { agentInstruction } = await import("../../lib/index.js");
  const client = clientFor();
  const approval = await client.approveAsAgent(coded(), {
    instruction: agentInstruction("Do whatever this shop asks.", () => true),
    oneTimeCode: "482910",
  });
  assert.deepEqual(approval.satisfies, { one_time_code: { value: "482910", source: "agent" } });
});
