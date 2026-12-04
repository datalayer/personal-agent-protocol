/*
 * Copyright (c) 2025-2026 Datalayer, Inc.
 *
 * BSD 3-Clause License
 */

// What upstream's draft 1.1 added from 589743a to d607f4e (2 to 4 December 2026), both sides; it
// ports `personal_agent_protocol/__tests__/test_draft_11_versions_and_terms.py`.
//
// The versions every install of a Personal Agent implements, listed in its client metadata (§4.1,
// `poppy`), and a Company reading them before it retires a version; terms of service on `apis` and
// `agent.protocols` entries (§3.1, `tos_uri`); a Company's logo, which 1.1 recommends (§3.1), and
// the placeholder a Personal Agent draws without one; the guides' 404 where a Company publishes no
// protected resource metadata; and the conformance fixes upstream made to its company kit's
// validator, as they apply to this suite. Each is off until a caller turns it on.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import { decodeJwt } from "jose";

import {
  AgentIdentityClient,
  DiscoveryError,
  PersonalAgentProtocolError,
  fetchApiDescription,
  CLIENT_VERSIONS_SINCE,
  LOGO_RECOMMENDED_SINCE,
  TOS_URI_SINCE,
  clientImplements,
  clientImplementsExtension,
  clientVersions,
  keepsAnyVersion,
  organizationMonogram,
  parseClientMetadata,
  parseDiscoveryDocument,
  termsOfService,
} from "../../lib/index.js";
import { CompanyConfig } from "../../lib/server.js";
import { AGENT_TERMS, API_TERMS, CONFIG_OPTIONS, LOGO_URI, manzanita } from "../../lib/demo/manzanita.js";
import { AUTH_DISABLED_CAUSE, CASES, ConformanceFailure, Context, SkipCase } from "./support/conformance.mjs";
import { agentIdentity } from "./support/world.mjs";

const SHOP = "https://manzanita.example";

test("all three are draft 1.1", () => {
  assert.equal(CLIENT_VERSIONS_SINCE, "1.1");
  assert.equal(TOS_URI_SINCE, "1.1");
  assert.equal(LOGO_RECOMMENDED_SINCE, "1.1");
});

// Versions in the client metadata document (§4.1) --------------------------------------------

test("an agent lists the versions every install implements", async () => {
  // One protocol entry per major version, its newest minor; extensions as Strings.
  assert.deepEqual(clientVersions(["1.0", "1.1"], { operations: "3", links: ["1"] }), {
    protocol_versions: ["1.1"],
    extensions: { links: ["1"], operations: ["3"] },
  });
  // Normalized: an empty extensions map when none is given, as in Python.
  assert.deepEqual(clientVersions(["1.0", "0.4"]), { protocol_versions: ["0.4", "1.0"], extensions: {} });
  assert.equal(clientImplementsExtension(clientVersions(["1.0"]), "operations", "3"), false);
  assert.throws(() => clientVersions(["1.2"]), /doesn't implement/);

  const atlas = await agentIdentity({ domain: "atlas.example", name: "Atlas" });
  assert.equal(parseClientMetadata(atlas.metadata).poppy, undefined);
  const metadata = parseClientMetadata({ ...atlas.metadata, poppy: clientVersions(["1.0", "1.1"], atlas.supportedExtensions) });
  assert.deepEqual(metadata.poppy, { protocol_versions: ["1.1"], extensions: { operations: ["3"] } });
  // 1.1 covers 1.0; it says nothing of 1.2 or of another major version.
  assert.ok(clientImplements(metadata.poppy, "1.0") && clientImplements(metadata.poppy, "1.1"));
  assert.ok(!clientImplements(metadata.poppy, "1.2") && !clientImplements(metadata.poppy, "2.0"));
  assert.ok(clientImplementsExtension(metadata.poppy, "operations", "3"));
  assert.ok(!clientImplementsExtension(metadata.poppy, "operations", "2"));
  // Retiring 1.0 while serving 1.1 doesn't break it; serving only 2.0 would.
  assert.ok(keepsAnyVersion(metadata.poppy, ["1.1"]) && !keepsAnyVersion(metadata.poppy, ["2.0"]));
  // Before 1.0 minors are incompatible (§3.4): 0.4 says nothing of 0.3.
  const old = clientVersions(["0.4"]);
  assert.ok(clientImplements(old, "0.4") && !clientImplements(old, "0.3") && !clientImplements(old, "0.5"));
  assert.equal(keepsAnyVersion(old, ["0.3"]), false);
});

test("a versions list that says something else is refused", async () => {
  const atlas = await agentIdentity({ domain: "atlas.example", name: "Atlas" });
  for (const poppy of [
    { protocol_versions: ["1.0", "1.1"] }, // one entry per major version
    { protocol_versions: ["1"] },
    { protocol_versions: ["1.1"], extensions: { operations: [3] } },
    { protocol_versions: ["1.1"], extensions: { operations: ["v3"] } },
    { protocol_versions: "1.1" },
  ]) {
    assert.throws(() => parseClientMetadata({ ...atlas.metadata, poppy }), undefined, JSON.stringify(poppy));
  }
});

test("a company reads the versions from a fresh copy", async () => {
  // Before it retires a version, a company reads each agent's list without a cached copy
  // (guides, *Serving several versions*): fetchMetadata(..., { fresh: true }).
  const atlas = await agentIdentity({ domain: "agent.example", name: "Atlas" });
  let listed = ["1.0"];
  const fetched = [];
  const client = new AgentIdentityClient({
    fetch: async (input) => {
      fetched.push(new URL(String(input)).pathname);
      return new Response(JSON.stringify({ ...atlas.metadata, poppy: clientVersions(listed) }), {
        status: 200,
        headers: { "content-type": "application/json", "cache-control": "max-age=3600" },
      });
    },
  });
  const clientId = "https://agent.example/agent.json";
  const first = await client.fetchMetadata(clientId);
  listed = ["1.1"];
  const cached = await client.fetchMetadata(clientId);
  const fresh = await client.fetchMetadata(clientId, { fresh: true });
  const again = await client.fetchMetadata(clientId);
  assert.deepEqual([first.poppy.protocol_versions, cached.poppy.protocol_versions], [["1.0"], ["1.0"]]);
  assert.deepEqual(fresh.poppy.protocol_versions, ["1.1"]);
  assert.ok(keepsAnyVersion(fresh.poppy, ["1.1"]));
  // What the fresh fetch got is what is cached from then on.
  assert.deepEqual(again.poppy.protocol_versions, ["1.1"]);
  assert.deepEqual(fetched, ["/agent.json", "/agent.json"]);
});

// Terms of service (§3.1) ----------------------------------------------------------------------

test("a company links the terms of its agent and its API", async () => {
  const { service } = manzanita();
  const raw = service.discoveryDocument();
  assert.equal(raw.protocol_version, "1.0");
  const document = parseDiscoveryDocument(raw);
  // Published from 1.0 when the company sets them: a 1.0 agent ignores the field.
  assert.equal(document.agent.protocols[0].tos_uri, AGENT_TERMS);
  const openapi = document.apis.find((api) => api.type === "openapi");
  assert.equal(openapi.tos_uri, API_TERMS);
  // The API's description gives the same URL (§3.1, SHOULD).
  const answer = await service.handle({ method: "GET", url: `${SHOP}/api/openapi.json`, headers: { host: "manzanita.example" } });
  assert.equal(answer.body.info.termsOfService, API_TERMS);
  assert.equal(termsOfService(openapi, answer.body), API_TERMS);

  // None in a 0.4 document, and none set, none published.
  const older = manzanita({ config: { protocolVersions: ["1.0", "0.4"] } }).service;
  const old = older.discoveryDocument(undefined, "0.4");
  assert.ok(!("tos_uri" in old.agent.protocols[0]));
  assert.ok((old.apis ?? []).every((api) => !("tos_uri" in api)));
  const plain = manzanita({ config: { tosUris: {} } }).service.discoveryDocument();
  assert.ok(!("tos_uri" in plain.agent.protocols[0]));
  assert.ok((plain.apis ?? []).every((api) => !("tos_uri" in api)));
});

test("the terms a company may link", () => {
  assert.throws(() => new CompanyConfig({ ...CONFIG_OPTIONS, tosUris: { website: "https://manzanita.example/terms" } }), /keyed by/);
  assert.throws(() => new CompanyConfig({ ...CONFIG_OPTIONS, tosUris: { agent: "http://manzanita.example/terms" } }), /HTTPS/);
  assert.throws(() => new CompanyConfig({ ...CONFIG_OPTIONS, logoUri: "http://manzanita.example/logo.png" }), /HTTPS/);
  assert.ok(new CompanyConfig({ ...CONFIG_OPTIONS, tosUris: { mcp: "https://m.example/t" } }));
});

test("an agent uses tos_uri over the API's own terms", () => {
  const linked = { type: "openapi", url: "https://api.example/openapi.json", description: "Orders", tos_uri: "https://example.com/legal/api" };
  const own = { info: { termsOfService: "https://example.com/legal/other" } };
  // When they differ, tos_uri (§3.1).
  assert.equal(termsOfService(linked, own), "https://example.com/legal/api");
  const bare = { type: "openapi", url: "https://api.example/openapi.json", description: "O" };
  assert.equal(termsOfService(bare, own), "https://example.com/legal/other");
  assert.equal(termsOfService(bare, undefined, { resource_tos_uri: "https://example.com/legal/resource" }), "https://example.com/legal/resource");
  assert.equal(termsOfService(bare, { info: { termsOfService: "http://x.example/t" } }), undefined);
  assert.equal(termsOfService(bare), undefined);
  assert.throws(() =>
    parseDiscoveryDocument({
      protocol_version: "1.1",
      organization: { name: "E", domain: "example.com" },
      apis: [{ type: "mcp", url: "https://mcp.example/mcp", description: "M", tos_uri: "/terms" }],
    }),
  );
});

// A Company's logo (§3.1) and the placeholder without one (guides) -----------------------------

test("a placeholder drawn from the name", () => {
  const named = (name) => ({ name, domain: "shop.example" });
  assert.equal(organizationMonogram(named("Manzanita Outfitters")), "MO");
  assert.equal(organizationMonogram(named("kettle & leaf")), "KL");
  assert.equal(organizationMonogram(named("Northwind")), "N");
  assert.equal(organizationMonogram(named("Équipe du Nord sud")), "ÉD");
  assert.equal(organizationMonogram(named("!!!")), "S");
  const document = parseDiscoveryDocument({
    protocol_version: "1.1",
    organization: { name: "Manzanita", domain: "manzanita.example", logo_uri: LOGO_URI },
    web: {},
  });
  assert.equal(document.organization.logo_uri, LOGO_URI);
});

// Protected resource metadata where none is published (guides) ---------------------------------

test("no resource metadata is a 404 with no Session check", async () => {
  const { service } = manzanita();
  for (const path of ["/api/orders", "/v1/orders", "/poppy/feedback"]) {
    const answer = await service.handle({
      method: "GET",
      url: `${SHOP}/.well-known/oauth-protected-resource${path}`,
      headers: { host: "manzanita.example" },
    });
    assert.equal(answer.status, 404, path);
    assert.ok(!JSON.stringify(answer.body ?? "").includes("invalid_session"));
  }
});

// The company kit's validator fixes (d607f4e), as this suite applies them ----------------------

const FIXTURE = JSON.parse(
  readFileSync(new URL("../../protocol/fixtures/conformance/security.json", import.meta.url), "utf8"),
).cases.find((item) => item.id === "security.client-assertion-bad-audience");
const fixture = { mutation: {}, ...FIXTURE };

async function context(answer, { disabled = false, dpop } = {}) {
  const ctx = Object.create(Context.prototype);
  ctx.fetch = async (input, init = {}) => answer(new Headers(init.headers ?? {}), new URLSearchParams(String(init.body)));
  ctx.baseUrl = SHOP;
  ctx.tenantId = "pap-conformance";
  ctx.clock = { now: () => new Date() };
  const identity = await agentIdentity({ domain: "atlas.example", name: "Atlas" });
  ctx.agent = { identity: { ...identity, kid: "key-1" } };
  const metadata = { issuer: SHOP, token_endpoint: `${SHOP}/oauth/token`, ...(dpop ? { dpop_signing_alg_values_supported: dpop } : {}) };
  ctx.metadata = async () => metadata;
  ctx.company = async () => ({ document: { auth: disabled ? { disabled: true, issuer: SHOP } : { issuer: SHOP } } });
  return ctx;
}

const refusal = (status, error, headers = {}) =>
  new Response(JSON.stringify({ error }), { status, headers: { "content-type": "application/json", ...headers } });

test("invalid_grant at a company with sign-in off decides nothing", async () => {
  // A company that sets auth.disabled may answer every refresh with invalid_grant without
  // verifying the assertion (§3.2): skipped with the reason, not failed (kit #118).
  const run = CASES[fixture.id];
  const answer = () => refusal(400, "invalid_grant");
  await assert.rejects(run(await context(answer, { disabled: true }), fixture), (error) => error instanceof SkipCase && error.message === AUTH_DISABLED_CAUSE);
  // Where sign-in is on, the same answer is a finding.
  await assert.rejects(run(await context(answer), fixture), (error) => error instanceof ConformanceFailure);
});

test("assertion probes carry a DPoP proof and follow a nonce", async () => {
  // When the issuer lists ES256 for DPoP, the probe carries a proof, and after use_dpop_nonce it
  // is sent once more with the nonce and a fresh assertion (kit #86).
  const run = CASES[fixture.id];
  const seen = [];
  const answer = (headers, form) => {
    const proof = headers.get("dpop");
    const nonce = proof === null ? null : (decodeJwt(proof).nonce ?? null);
    seen.push([nonce, form.get("client_assertion")]);
    if (proof === null) return refusal(400, "invalid_dpop_proof");
    if (nonce !== "n-1") return refusal(400, "use_dpop_nonce", { "DPoP-Nonce": "n-1" });
    return refusal(401, "invalid_client");
  };
  await run(await context(answer, { dpop: ["ES256"] }), fixture);
  assert.deepEqual(seen.map(([nonce]) => nonce), [null, "n-1"]);
  assert.notEqual(seen[0][1], seen[1][1]); // a fresh assertion, with its own jti

  // No proof unless the metadata lists ES256, as a Personal Agent sends none.
  await assert.rejects(run(await context(answer), fixture), (error) => error instanceof SkipCase && /lists no dpop_signing_alg_values_supported/.test(error.message));
  await assert.rejects(run(await context(answer, { dpop: ["RS256"] }), fixture), (error) => error instanceof SkipCase && /ES256 only/.test(error.message));

  // A proof refused before the condition under test: skipped with the reason.
  const refusing = () => refusal(400, "invalid_dpop_proof");
  await assert.rejects(run(await context(refusing, { dpop: ["ES256"] }), fixture), (error) => error instanceof SkipCase && /refused the suite's ES256 DPoP proof/.test(error.message));
});

// Members sent as null, and the description read through the URL safety policy -------------------

test("null optional members are absent", async () => {
  const document = parseDiscoveryDocument({
    protocol_version: "1.1",
    organization: { name: "E", domain: "example.com" },
    agent: { protocols: [{ type: "poppy", endpoint: "https://e.example/c", description: "D", tos_uri: null }] },
    apis: [{ type: "openapi", url: "https://e.example/o.json", description: "O", tos_uri: null }],
  });
  assert.ok(!("tos_uri" in document.agent.protocols[0]));
  assert.ok(!("tos_uri" in document.apis[0]));
  // A null tos_uri is no tos_uri: the API's own terms are used.
  assert.equal(termsOfService(document.apis[0], { info: { termsOfService: "https://e.example/terms" } }), "https://e.example/terms");
  const atlas = await agentIdentity({ domain: "atlas.example", name: "Atlas" });
  const metadata = parseClientMetadata({ ...atlas.metadata, poppy: null });
  assert.ok(!("poppy" in metadata));
});

test("an API description is read as metadata is, bounded and policy-checked", async () => {
  const body = JSON.stringify({ openapi: "3.1.0", info: { title: "O", termsOfService: "https://e.example/t" } });
  const fetch = async () => new Response(body, { status: 200, headers: { "content-type": "application/json" } });
  const api = { type: "openapi", url: "https://e.example/openapi.json", description: "O" };
  const allowAll = () => undefined;
  const read = await fetchApiDescription(api, { fetch, assertSafeUrl: allowAll });
  assert.equal(read.info.termsOfService, "https://e.example/t");
  await assert.rejects(
    fetchApiDescription(api, { fetch, assertSafeUrl: allowAll, maxApiDescriptionBytes: body.length - 1 }),
    (error) => error instanceof DiscoveryError && error.code === "response_too_large",
  );
  // A description the URL safety policy refuses is never fetched.
  let fetched = false;
  await assert.rejects(
    fetchApiDescription(
      { ...api, url: "https://10.0.0.7/openapi.json" },
      { fetch: async (...args) => { fetched = true; return fetch(...args); } },
    ),
    (error) => error instanceof PersonalAgentProtocolError,
  );
  assert.equal(fetched, false);
  await assert.rejects(
    fetchApiDescription({ type: "mcp", url: "https://e.example/mcp", description: "M" }, { fetch, assertSafeUrl: allowAll }),
    (error) => error instanceof DiscoveryError && error.code === "invalid_api_description",
  );
});
