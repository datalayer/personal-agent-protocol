/*
 * Copyright (c) 2025-2026 Datalayer, Inc.
 *
 * BSD 3-Clause License
 */

// Implementation feedback, which upstream's draft 1.1 added in 1dccb1c, both sides; it ports
// `personal_agent_protocol/__tests__/test_draft_11_implementation_feedback.py`.
//
// A Company lists `organization.implementation_feedback_uri` (§3.1); a Personal Agent sends
// implementation reports there, outside any Session, with no User data, signed with a key from
// its `jwks_uri` (§3.5, §4.1, §5.2, §10.4, §10.7). Off until a caller names 1.1, and 1.0 is
// unchanged.
import assert from "node:assert/strict";
import test from "node:test";

import { SignJWT, decodeJwt, decodeProtectedHeader, exportJWK, generateKeyPair, jwtVerify } from "jose";

import {
  BlindJoseSigner,
  DiscoveryError,
  FeedbackError,
  IMPLEMENTATION_FEEDBACK_SINCE,
  IMPLEMENTATION_REPORT_FINDINGS_MAX_BYTES,
  IMPLEMENTATION_REPORT_TYPE,
  ImplementationFeedbackClient,
  ImplementationReports,
  ProofError,
  ProtocolValidationError,
  RsaBlindSigningKey,
  SessionClient,
  SessionError,
  checkImplementationFindings,
  companyImplementationFeedback,
  discoverCompany,
  implementationFeedbackAudience,
  implementationFindingKey,
  implementationFindingsBytes,
  implementationReportClaims,
  implementationReportTarget,
  mcpReference,
  openapiReference,
  parseDiscoveryDocument,
  parseImplementationFinding,
  parseImplementationReference,
  poppyReference,
  sessionHeaders,
  webReference,
} from "../../lib/index.js";
import {
  ClientPolicies,
  CompanyRateLimits,
  IMPLEMENTATION_REPORT_MAX_BYTES,
  JoseSigner,
  MemoryReplayCache,
  readImplementationReport,
  verifyAssertion,
  verifyImplementationReport,
} from "../../lib/server.js";
import { manzanita } from "../../lib/demo/manzanita.js";
import { MutableClock, agentHost, agentIdentity, inProcessFetch } from "./support/world.mjs";

const TENANT = "atlas-demo";
const PAIRWISE = "usr_ada_at_manzanita_000000";
const URI = "https://manzanita.example/poppy/implementation-feedback";
const POPPY = "https://manzanita.example/.well-known/poppy.json";
const API = "https://manzanita.example/api/openapi.json";
const SCOPE = {
  summary: "orders:write doesn't mention cancellations",
  description:
    "cancelOrder needs orders:write, whose description names exchanges and returns but " +
    "not cancellations, so a User approving it can't tell what it allows.",
  references: [poppyReference(POPPY, "/auth/scopes/orders:write")],
};
const PROMPT = { summary: "cancelOrder doesn't say what it cancels" };
const AT_11 = { protocolVersions: ["1.1"] };

/** Atlas and Manzanita on one network; `sent` is every request the agent sends. */
async function world({ config = AT_11, plugins, blind = false, extra = [] } = {}) {
  const clock = new MutableClock();
  const sites = {};
  const sent = [];
  const network = inProcessFetch(sites);
  const fetch = async (input, init = {}) => {
    const headers = Object.fromEntries(
      [...new Headers(init.headers ?? {})].map(([name, value]) => [name.toLowerCase(), value]),
    );
    sent.push({ url: String(input), method: init.method ?? "GET", headers, body: init.body, init });
    return network(input, init);
  };
  const identity = await agentIdentity({
    domain: "atlas.example",
    name: "Atlas",
    ...(blind ? { algorithm: "PS384" } : {}),
  });
  sites["atlas.example"] = identity.documents;
  if (blind) {
    const [publicKey] = identity.jwks.keys;
    const key = new RsaBlindSigningKey(await exportJWK(identity.privateKey));
    identity.signer = new BlindJoseSigner({ key, publicKey, keyId: publicKey.kid });
  }
  const w = { clock, sites, sent, fetch, network, identity, plugins };
  serving(w, config);
  w.host = await agentHost({ identity, fetch, clock, extra });
  w.reactor = w.host.reactor;
  return w;
}

function serving(w, config) {
  const { service } = manzanita({
    fetch: w.network,
    clock: w.clock,
    ...(config ? { config } : {}),
    ...(w.plugins ? { plugins: w.plugins } : {}),
  });
  w.shop = service;
  w.sites["manzanita.example"] = service;
}

async function target(w, versions) {
  const company = await discoverCompany("manzanita.example", {
    reactor: w.reactor,
    fresh: true,
    ...(versions === undefined ? {} : { protocolVersions: versions }),
  });
  w.company = company;
  return companyImplementationFeedback(company);
}

const client = (w, more = {}) =>
  new ImplementationFeedbackClient({ reactor: w.reactor, fetch: w.fetch, clientId: w.identity.clientId, ...more });

/** A report signed with the agent's `jwks_uri` key, its claims and header as given. */
const signed = (w, claims, header = {}) =>
  new SignJWT(claims)
    .setProtectedHeader({ alg: "ES256", typ: IMPLEMENTATION_REPORT_TYPE, kid: "key-1", ...header })
    .sign(w.identity.privateKey);

const claimsOf = (w, to, changes = {}) => ({
  ...implementationReportClaims({ clientId: w.identity.clientId, target: to, findings: [SCOPE], now: w.clock.now() }),
  ...changes,
});

const post = (w, body, headers = {}) =>
  w.network(URI, { method: "POST", body, headers: { "Content-Type": "application/jwt", ...headers } });

const rejectsWith = (code, type = FeedbackError) => (error) => {
  assert.ok(error instanceof type, String(error));
  assert.equal(error.code, code);
  return true;
};

// What a Company lists (§3.1) -----------------------------------------------------------

test("implementation feedback is draft 1.1's", () => {
  assert.equal(IMPLEMENTATION_FEEDBACK_SINCE, "1.1");
  assert.equal(IMPLEMENTATION_REPORT_TYPE, "poppy-implementation-report+jwt");
});

test("a company lists the URI in its 1.1 document only", async () => {
  const w = await world({ config: null });
  // 1.0, the default: the document doesn't list it, and the endpoint isn't served.
  let document = await (await w.network(POPPY)).json();
  assert.ok(!("implementation_feedback_uri" in document.organization));
  assert.equal((await post(w, "x.y.z")).status, 404);
  assert.equal(await target(w), undefined);
  assert.equal(await target(w, ["1.1"]), undefined);

  serving(w, AT_11);
  document = await (await w.network(POPPY)).json();
  assert.equal(document.organization.implementation_feedback_uri, URI);
  // An agent on 1.0 reads the document as 1.0 defines: no report from it (§3.4).
  assert.equal(await target(w), undefined);
  const to = await target(w, ["1.1"]);
  assert.deepEqual([to.domain, to.uri, to.protocol_version], ["manzanita.example", URI, "1.1"]);
  assert.equal(implementationFeedbackAudience(to), "https://manzanita.example");
  assert.deepEqual(to.document_urls, [POPPY]);
  assert.ok(to.apis.some(([type, url]) => type === "openapi" && url === API));

  // A company may turn it off, and serves 1.1 all the same.
  serving(w, { ...AT_11, implementationFeedback: false });
  assert.equal(await target(w, ["1.1"]), undefined);
  assert.equal((await post(w, "x.y.z")).status, 404);
});

test("a company that serves 1.0 and 1.1 lists it in the 1.1 document", async () => {
  const w = await world({ config: { protocolVersions: ["1.0", "1.1"] } });
  const preferred = await (await w.network(POPPY)).json();
  assert.equal(preferred.protocol_version, "1.0");
  assert.ok(!("implementation_feedback_uri" in preferred.organization));
  const to = await target(w, ["1.1"]);
  // A `poppy` reference may name either document the agent read (§3.5).
  assert.deepEqual(to.document_urls, [POPPY, "https://manzanita.example/poppy/1.1.json"]);
});

test("a URI that is no HTTPS URL is read as none listed", () => {
  const document = (value) =>
    parseDiscoveryDocument(
      {
        protocol_version: "1.1",
        organization: { name: "Manzanita", domain: "manzanita.example", implementation_feedback_uri: value },
        web: {},
      },
      new Set(["1.1"]),
    ).organization;
  for (const value of ["http://manzanita.example/x", "not a url", 7, "https://u:p@manzanita.example/x"]) {
    assert.ok(!("implementation_feedback_uri" in document(value)), String(value));
  }
  // On any host: a provider's, for several Companies.
  assert.equal(
    document("https://reports.provider.example/in").implementation_feedback_uri,
    "https://reports.provider.example/in",
  );
});

// The report (§3.5) ---------------------------------------------------------------------

test("a finding and its references", () => {
  assert.deepEqual(parseImplementationFinding(SCOPE), {
    summary: SCOPE.summary,
    description: SCOPE.description,
    references: [{ type: "poppy", url: POPPY, pointer: "/auth/scopes/orders:write" }],
  });
  assert.deepEqual(parseImplementationFinding({ ...PROMPT, references: [] }), PROMPT);
  assert.deepEqual(openapiReference("https://a.example/o.json", "cancelOrder"), {
    type: "openapi",
    url: "https://a.example/o.json",
    operation_id: "cancelOrder",
  });
  assert.equal(mcpReference("https://a.example/mcp", "cancel").tool, "cancel");
  assert.deepEqual(webReference("https://a.example/help"), { type: "web", url: "https://a.example/help" });
  assert.equal(poppyReference(POPPY, "").pointer, "");
  const web = webReference("https://a.example/");
  for (const bad of [
    () => parseImplementationFinding({ summary: "" }),
    () => parseImplementationFinding({ summary: "x".repeat(201) }),
    () => parseImplementationFinding({ summary: "x", description: "y".repeat(4001) }),
    () => parseImplementationFinding({ summary: "x", references: Array(11).fill(web) }),
    () => parseImplementationFinding({ summary: "x", user: "Ada" }),
    () => parseImplementationReference({ type: "poppy", url: POPPY }),
    () => poppyReference(POPPY, "auth/scopes"),
    () => poppyReference(POPPY, "/a~2"),
    () => poppyReference("http://manzanita.example/p.json", "/a"),
    () => parseImplementationReference({ type: "web", url: "https://a.example/", tool: "x" }),
    () => parseImplementationReference({ type: "video", url: "https://a.example/" }),
  ]) {
    assert.throws(bad, ProtocolValidationError);
  }
  assert.equal(
    parseImplementationFinding({ summary: "x".repeat(200), description: "y".repeat(4000) }).summary.length,
    200,
  );
  // The same problem, however it is described, and another when it is elsewhere.
  const key = implementationFindingKey(SCOPE);
  assert.equal(implementationFindingKey({ ...SCOPE, description: "Said otherwise." }), key);
  assert.notEqual(implementationFindingKey({ summary: SCOPE.summary }), key);
  assert.equal(
    implementationFindingKey({ summary: " Orders:Write  doesn't mention cancellations", references: SCOPE.references }),
    key,
  );
  // The same key as Python's `ImplementationFinding.key`, for the same findings.
  assert.equal(key, "d28a8bed89b1468cde468d0035aad96ba8815c3d31a9c59ed0511d48b7355226");
  assert.equal(implementationFindingKey({ summary: "Café ☕ ne dit pas quoi" }), "4bbf201116a87efc196017a4f480a68f838ce74abbd1dc0212f491873ca408dd");
});

test("the claims of a report", async () => {
  const w = await world();
  const to = await target(w, ["1.1"]);
  const now = w.clock.now();
  const iat = Math.floor(now.getTime() / 1000);
  const claims = implementationReportClaims({
    clientId: w.identity.clientId,
    target: to,
    findings: [SCOPE, PROMPT],
    now,
  });
  assert.deepEqual(claims, {
    iss: "https://atlas.example/agent.json",
    aud: "https://manzanita.example",
    iat,
    exp: iat + 60,
    jti: claims.jti,
    protocol_version: "1.1",
    findings: [SCOPE, PROMPT],
  });
  // No `sub`: never a client assertion. A `jti` of 128 random bits, drawn each time.
  assert.ok(!("sub" in claims) && claims.jti.length === 22);
  const again = implementationReportClaims({ clientId: w.identity.clientId, target: to, findings: [SCOPE], now });
  assert.notEqual(again.jti, claims.jti);
  for (const [findings, lifetimeSeconds] of [
    [[], 60],
    [Array(51).fill(PROMPT), 60],
    [[PROMPT], 301],
    [[PROMPT], 0],
  ]) {
    assert.throws(
      () => implementationReportClaims({ clientId: w.identity.clientId, target: to, findings, now, lifetimeSeconds }),
      RangeError,
    );
  }
  assert.equal(
    implementationReportClaims({ clientId: w.identity.clientId, target: to, findings: Array(50).fill(PROMPT), now })
      .findings.length,
    50,
  );
});

test("what a report may not carry", async () => {
  const w = await world();
  const to = await target(w, ["1.1"]);
  checkImplementationFindings(
    to,
    [
      SCOPE,
      { summary: "x", references: [openapiReference(API, "cancelOrder")] },
      { summary: "y", references: [webReference("https://manzanita.example/")] },
    ],
    { withheld: [PAIRWISE, ""] },
  );
  const session = await new SessionClient({ reactor: w.reactor, fetch: w.fetch }).start({
    clientId: w.identity.clientId,
    pairwiseUserId: PAIRWISE,
    issuer: w.company.oauthMetadata.issuer,
    tenantId: TENANT,
    company: w.company,
  });
  const headers = await sessionHeaders(w.reactor, "GET", API, { session });
  const sessionJwt = headers["Poppy-Session"];
  assert.ok(sessionJwt);
  for (const finding of [
    // An API the Company's poppy.json doesn't list; a document the agent didn't read.
    { summary: "x", references: [openapiReference("https://else.example/o.json", "a")] },
    { summary: "x", references: [mcpReference(API, "cancel")] },
    { summary: "x", references: [poppyReference("https://else.example/p.json", "/a")] },
    // A Session JWT, a User ID, a `sid`, an order's page.
    { summary: "x", description: `Sent ${sessionJwt} and got a 500.` },
    { summary: `Fails for ${PAIRWISE}` },
    { summary: "x", description: `In Session ${session.sid}.` },
    { summary: "x", references: [webReference("https://manzanita.example/orders/12345")] },
  ]) {
    assert.throws(
      () => checkImplementationFindings(to, [finding], { withheld: [PAIRWISE, session.sid, "12345"] }),
      RangeError,
      JSON.stringify(finding).slice(0, 60),
    );
  }
});

// Sending one (§3.5, Personal Agents) ---------------------------------------------------

test("a report is sent outside any Session and recorded verified", async () => {
  const w = await world();
  const to = await target(w, ["1.1"]);
  await client(w).report(to, [SCOPE, PROMPT]);

  const sent = w.sent.find((request) => request.url === URI);
  assert.equal(sent.method, "POST");
  assert.equal(sent.headers["content-type"], "application/jwt");
  for (const name of ["poppy-session", "poppy-version", "authorization", "dpop", "cookie"]) {
    assert.ok(!(name in sent.headers), name);
  }
  // Never the host's cookies, and no redirect followed.
  assert.deepEqual([sent.init.credentials, sent.init.redirect], ["omit", "manual"]);
  const compact = String(sent.body);
  assert.deepEqual(decodeProtectedHeader(compact), {
    alg: "ES256",
    typ: "poppy-implementation-report+jwt",
    kid: "key-1",
  });
  // Signed with the key of `jwks_uri`, never a delegated key (§4.1, §5.2).
  const { payload } = await jwtVerify(compact, w.identity.jwks.keys[0], {
    audience: "https://manzanita.example",
    currentDate: w.clock.now(),
  });
  assert.ok(payload.iss === w.identity.clientId && !("sub" in payload));
  assert.ok(payload.exp - payload.iat <= 300);

  const [stored, ...rest] = await w.shop.implementationReports();
  assert.equal(rest.length, 0);
  assert.equal(stored.clientId, w.identity.clientId);
  assert.deepEqual([stored.domain, stored.protocolVersion], ["manzanita.example", "1.1"]);
  assert.deepEqual(stored.findings, [parseImplementationFinding(SCOPE), PROMPT]);
  assert.ok(stored.reportId.startsWith("ir_"));
  // Nothing of a User or a Session is in what the company kept.
  assert.deepEqual(
    Object.keys(stored).sort(),
    ["claimedIssuer", "clientId", "domain", "findings", "protocolVersion", "receivedAt", "reportId"],
  );
});

test("an agent on 1.0 or a company at 1.0 gets no report", async () => {
  const w = await world();
  const to = await target(w, ["1.1"]);
  await assert.rejects(client(w).report({ ...to, protocol_version: "1.0" }, [SCOPE]), /from 1\.1/u);
  assert.deepEqual(await w.shop.implementationReports(), []);
});

test("keys that sign blindly or a client_id for one user send none", async () => {
  const w = await world();
  const to = await target(w, ["1.1"]);
  // A `client_id` that identifies a single User: `iss` would identify them.
  const personal = client(w, { singleUser: true });
  assert.equal(personal.allowed, false);
  await assert.rejects(personal.report(to, [SCOPE]), rejectsWith("implementation_reports_not_allowed"));
  assert.equal(client(w).allowed, true);

  // Keys that sign blindly: the signer refuses the purpose, and the client asks nothing.
  const blind = await world({ blind: true });
  const blindTo = await target(blind, ["1.1"]);
  const claims = claimsOf(blind, blindTo);
  await assert.rejects(
    blind.identity.signer.sign(claims, { purpose: "implementation_report" }),
    rejectsWith("implementation_reports_not_allowed", ProofError),
  );
  assert.ok(await blind.identity.signer.sign({ ...claims, sub: claims.iss }, { purpose: "client_assertion" }));
  const blinded = client(blind);
  assert.equal(blinded.allowed, false);
  await assert.rejects(blinded.report(blindTo, [SCOPE]), rejectsWith("implementation_reports_not_allowed"));

  for (const each of [w, blind]) {
    assert.deepEqual(each.sent.filter((request) => request.url === URI), []);
    assert.deepEqual(await each.shop.implementationReports(), []);
  }
});

test("a redirect, a private address and a plain HTTP URL", async () => {
  const w = await world();
  const to = await target(w, ["1.1"]);
  // A redirect is refused: nothing is sent to the new URL (§3).
  const seen = [];
  w.sites["reports.example"] = {
    handle: async () => ({ status: 307, headers: { location: "https://elsewhere.example/in" } }),
  };
  w.sites["elsewhere.example"] = {
    handle: async (request) => {
      seen.push(request.url);
      return { status: 202, headers: {} };
    },
  };
  await assert.rejects(
    client(w).report({ ...to, uri: "https://reports.example/in" }, [SCOPE]),
    rejectsWith("redirect_refused"),
  );
  assert.deepEqual(seen, []);
  // A URL the Company gave that names no public address isn't connected to (§3).
  await assert.rejects(client(w).report({ ...to, uri: "https://10.0.0.7/in" }, [SCOPE]), rejectsWith("unsafe_address"));
  // A plain HTTP URL is never a target: the document's value is read as none listed.
  await assert.rejects(
    client(w).report({ ...to, uri: "http://manzanita.example/in" }, [SCOPE]),
    rejectsWith("unsafe_url"),
  );
  assert.deepEqual(await w.shop.implementationReports(), []);
});

test("each problem once and one report a day", async () => {
  const w = await world();
  const to = await target(w, ["1.1"]);
  const [sender, reports] = [client(w), new ImplementationReports()];
  const { domain } = to;
  const now = () => ({ now: w.clock.now() });
  const scope = parseImplementationFinding(SCOPE);

  assert.equal(reports.note(domain, SCOPE, now()), true);
  // The same problem from another User, Session or attempt waits once.
  assert.equal(reports.note(domain, { ...SCOPE, description: "Again." }, now()), false);
  assert.equal(reports.note(domain, PROMPT, now()), true);
  assert.deepEqual(await sender.flush(to, reports), [scope, PROMPT]);
  assert.equal((await w.shop.implementationReports()).length, 1);
  assert.deepEqual(await sender.flush(to, reports), []);

  // Within a day nothing more is sent, and within 30 days a problem isn't reported again.
  const third = { summary: "The tasks endpoint answers 500 signed out" };
  assert.equal(reports.note(domain, third, now()), true);
  assert.equal(reports.note(domain, SCOPE, now()), false);
  w.clock.advance(23 * 3600);
  assert.deepEqual(await sender.flush(to, reports), []);
  w.clock.advance(3600);
  assert.deepEqual(await sender.flush(to, reports), [third]);
  assert.equal((await w.shop.implementationReports()).length, 2);

  w.clock.advance(28 * 86400);
  assert.equal(reports.note(domain, SCOPE, now()), false);
  w.clock.advance(2 * 86400);
  assert.equal(reports.note(domain, SCOPE, now()), true);
  // Another Company's report is its own.
  assert.equal(reports.note("other.example", SCOPE, now()), true);
  // More than 50 wait for the next report.
  const many = new ImplementationReports();
  for (let index = 0; index < 60; index += 1) many.note(domain, { summary: `Problem ${index}` }, now());
  assert.equal(many.due(domain, now()).length, 50);
});

test("a refusal leaves the findings waiting", async () => {
  const w = await world({
    plugins: [
      {
        name: "limits",
        contributes: [{ point: CompanyRateLimits, value: { admit: async () => 120 }, options: { id: "full" } }],
      },
    ],
  });
  const to = await target(w, ["1.1"]);
  const reports = new ImplementationReports();
  reports.note(to.domain, SCOPE, { now: w.clock.now() });
  await assert.rejects(client(w).flush(to, reports), (error) => {
    assert.ok(error instanceof FeedbackError);
    assert.deepEqual([error.code, error.statusCode, error.details], ["rate_limited", 429, { retry_after: "120" }]);
    return true;
  });
  assert.deepEqual(reports.due(to.domain, { now: w.clock.now() }), [parseImplementationFinding(SCOPE)]);
  assert.deepEqual(await w.shop.implementationReports(), []);
});

test("a document that fails the issuer check is used for a report only", async () => {
  const w = await world();
  const metadata = w.shop.oauthMetadata.bind(w.shop);
  w.shop.oauthMetadata = () => ({ ...metadata(), protected_resources: ["https://other.example"] });
  const discover = (versions) =>
    discoverCompany("manzanita.example", {
      reactor: w.reactor,
      fresh: true,
      ...(versions ? { protocolVersions: versions } : {}),
    });
  let failed;
  await assert.rejects(discover(["1.1"]), (error) => {
    failed = error;
    return error instanceof DiscoveryError && error.code === "domain_not_authorized";
  });
  const to = implementationReportTarget(failed);
  assert.deepEqual([to.domain, to.uri], ["manzanita.example", URI]);
  // JSON, the same as Python's, so a host that logs or prints an error's details can.
  assert.deepEqual(Object.keys(JSON.parse(JSON.stringify(failed.details)).implementation_feedback).sort(), [
    "apis",
    "document_urls",
    "domain",
    "protocol_version",
    "uri",
  ]);

  const finding = {
    summary: "The issuer's protected_resources doesn't list the domain",
    description: "Add https://manzanita.example to protected_resources.",
  };
  await client(w).report(to, [finding]);
  const [stored] = await w.shop.implementationReports();
  assert.equal(stored.findings[0].summary, finding.summary);

  // An agent on 1.0 gets the same error, and no target; nor does any other failure.
  let at10;
  await assert.rejects(discover(), (error) => {
    at10 = error;
    return error.code === "domain_not_authorized";
  });
  assert.equal(implementationReportTarget(at10), undefined);
  assert.equal(implementationReportTarget(new DiscoveryError("issuer_mismatch", "x")), undefined);
  assert.equal(
    implementationReportTarget(new DiscoveryError("issuer_mismatch", "x", { details: failed.details })),
    undefined,
  );
});

// What a Company does with one (§3.5, Companies) ----------------------------------------

test("a request with the Session header or a token is refused and not recorded", async () => {
  const w = await world();
  const to = await target(w, ["1.1"]);
  const body = await signed(w, claimsOf(w, to));
  for (const headers of [{ "Poppy-Session": "x.y.z" }, { Authorization: "Bearer abc" }]) {
    const refused = await post(w, body, headers);
    assert.deepEqual([refused.status, await refused.json()], [400, { error: "invalid_request" }]);
  }
  assert.deepEqual(await w.shop.implementationReports(), []);
  // Cookies are neither needed nor a reason to refuse: an edge may have set them.
  const accepted = await post(w, body, { Cookie: "edge=1" });
  assert.deepEqual([accepted.status, await accepted.text()], [202, ""]);
  assert.equal((await w.shop.implementationReports()).length, 1);
});

test("malformed reports are invalid_request", async () => {
  const w = await world();
  const to = await target(w, ["1.1"]);
  const good = claimsOf(w, to);
  const finding = parseImplementationFinding(SCOPE);
  const reference = { type: "web", url: "https://manzanita.example/help" };
  const without = (name) => Object.fromEntries(Object.entries(good).filter(([key]) => key !== name));
  const malformed = [
    ...Object.keys(good).map(without),
    { ...good, findings: [] },
    { ...good, findings: Array(51).fill(finding) },
    { ...good, findings: [{ ...finding, references: Array(11).fill(reference) }] },
    { ...good, findings: [{ description: "No summary." }] },
    { ...good, findings: [{ summary: "x".repeat(201) }] },
    { ...good, findings: [{ summary: "x", description: "y".repeat(4001) }] },
    { ...good, findings: [{ summary: "x", references: [{ type: "web" }] }] },
    { ...good, findings: ["a string"] },
    { ...good, aud: ["https://manzanita.example"] },
    { ...good, aud: "https://other.example" },
    { ...good, aud: "https://manzanita.example/" },
    { ...good, aud: "https://MANZANITA.example" },
    { ...good, exp: good.iat + 301 },
    { ...good, exp: good.iat },
    { ...good, iat: "now" },
    { ...good, jti: "short" },
    { ...good, protocol_version: "one" },
    { ...good, sub: good.iss },
    { ...good, iss: "atlas.example" },
  ];
  for (const claims of malformed) {
    const answered = await post(w, await signed(w, claims));
    assert.deepEqual(
      [answered.status, await answered.json()],
      [400, { error: "invalid_request" }],
      JSON.stringify(claims).slice(0, 120),
    );
  }
  for (const [body, headers] of [
    ["not a jwt", {}],
    [await signed(w, good, { typ: "JWT" }), {}],
    [await signed(w, good, { typ: "poppy-delegation+jwt" }), {}],
    [await signed(w, good), { "Content-Type": "application/json" }],
    ["a".repeat(512 * 1024 + 1), {}],
  ]) {
    assert.equal((await post(w, body, headers)).status, 400, body.slice(0, 20));
  }
  assert.deepEqual(await w.shop.implementationReports(), []);
});

test("a report is verified before it is attributed", async () => {
  const w = await world();
  const to = await target(w, ["1.1"]);
  // Signed with a key that isn't in the agent's `jwks_uri`: a delegated key, or a forger's.
  const other = await generateKeyPair("ES256");
  const forged = await new JoseSigner({ privateKey: other.privateKey, keyId: "key-1" }).sign(claimsOf(w, to), {
    purpose: "implementation_report",
  });
  assert.deepEqual(await (await post(w, forged.reveal())).json(), { error: "invalid_request" });
  // Expired when the company received it.
  const late = claimsOf(w, to);
  w.clock.advance(400);
  assert.equal((await post(w, await signed(w, late))).status, 400);
  // An `iss` whose client metadata document can't be read.
  const unknown = { ...claimsOf(w, to), iss: "https://nobody.example/agent.json" };
  assert.equal((await post(w, await signed(w, unknown))).status, 400);
  assert.deepEqual(await w.shop.implementationReports(), []);

  // Accepted once: a `jti` seen before is refused.
  const body = await signed(w, claimsOf(w, to));
  assert.equal((await post(w, body)).status, 202);
  assert.equal((await post(w, body)).status, 400);
  const [stored] = await w.shop.implementationReports();
  assert.equal(stored.clientId, w.identity.clientId);
});

test("a report from an agent the company does not accept is recorded unverified", async () => {
  const fetched = [];
  const w = await world({
    plugins: [
      {
        name: "policy",
        contributes: [{ point: ClientPolicies, value: { allows: async () => false }, options: { id: "no-one", order: 1 } }],
      },
    ],
  });
  const to = await target(w, ["1.1"]);
  w.sites["nobody.example"] = {
    handle: async (request) => {
      fetched.push(request.url);
      return { status: 404, headers: {} };
    },
  };
  // Anyone can write any `iss`: nothing is fetched for it, and no one is credited.
  const claims = { ...claimsOf(w, to), iss: "https://nobody.example/agent.json" };
  assert.equal((await post(w, await signed(w, claims))).status, 202);
  const [stored] = await w.shop.implementationReports();
  assert.ok(!("clientId" in stored));
  assert.equal(stored.claimedIssuer, "https://nobody.example/agent.json");
  assert.deepEqual(fetched, []);
});

test("unknown fields are kept and unknown references ignored", async () => {
  const w = await world();
  const to = await target(w, ["1.1"]);
  const finding = {
    summary: "A later version's finding",
    severity: "high",
    references: [
      { type: "video", url: "https://manzanita.example/v", at: 12 },
      { type: "web", url: "https://manzanita.example/help", note: "kept" },
    ],
  };
  // Never refused for its version: a report about an older or a later one is still read.
  for (const version of ["1.0", "1.7", "0.4", "2.0"]) {
    const claims = { ...claimsOf(w, to), protocol_version: version, findings: [finding] };
    assert.equal((await post(w, await signed(w, claims))).status, 202, version);
    w.clock.advance(1);
  }
  const stored = await w.shop.implementationReports();
  assert.deepEqual(
    stored.map((report) => report.protocolVersion),
    ["1.0", "1.7", "0.4", "2.0"],
  );
  assert.deepEqual(stored[0].findings[0], {
    ...finding,
    references: [{ type: "web", url: "https://manzanita.example/help", note: "kept" }],
  });
});

test("the verifier on its own", async () => {
  const w = await world();
  const to = await target(w, ["1.1"]);
  const keys = w.identity.jwks;
  const now = w.clock.now();
  const compact = await signed(w, claimsOf(w, to));
  const audiences = ["https://manzanita.example", "https://manzanita.co.example"];

  const read = readImplementationReport(compact);
  assert.deepEqual([read.issuer, read.audience], [w.identity.clientId, "https://manzanita.example"]);
  assert.deepEqual([read.algorithm, read.keyId, read.protocolVersion], ["ES256", "key-1", "1.1"]);
  assert.deepEqual(decodeJwt(compact).findings, read.findings);
  const replayCache = new MemoryReplayCache({ clock: w.clock });
  const verified = await verifyImplementationReport(compact, { keys, audiences, now, replayCache });
  assert.deepEqual(verified.findings, read.findings);
  const stranger = await agentIdentity({ domain: "stranger.example", name: "Stranger" });
  for (const refused of [
    { audiences: ["https://other.example"] },
    { now: new Date(now.getTime() + 6 * 60_000) },
    { now: new Date(now.getTime() - 6 * 60_000) },
    { keys: stranger.jwks },
    { replayCache },
  ]) {
    await assert.rejects(
      verifyImplementationReport(compact, { keys, audiences, now, ...refused }),
      (error) => error instanceof SessionError && error.code === "invalid_request" && error.statusCode === 400,
      Object.keys(refused)[0],
    );
  }

  // PS384, which a company accepts as it accepts ES256.
  const rsa = await agentIdentity({ domain: "rsa.example", name: "Rsa", algorithm: "PS384", kid: "rsa-1" });
  const report = await rsa.signer.sign(claimsOf(w, to), { purpose: "implementation_report" });
  const viaRsa = await verifyImplementationReport(report, { keys: rsa.jwks, audiences, now });
  assert.equal(viaRsa.algorithm, "PS384");
});

test("a report is no client assertion, Session JWT or delegation", async () => {
  const w = await world();
  const to = await target(w, ["1.1"]);
  const report = await signed(w, claimsOf(w, to));
  // As a client assertion at the token endpoint: `invalid_client`.
  const form = new URLSearchParams({
    grant_type: "urn:ietf:params:oauth:grant-type:device_code",
    device_code: "x",
    client_id: w.identity.clientId,
    client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    client_assertion: report,
  });
  const answered = await w.network("https://manzanita.example/oauth/token", { method: "POST", body: form });
  assert.deepEqual([answered.status, (await answered.json()).error], [401, "invalid_client"]);
  // As a Session JWT: `invalid_session`.
  const tasks = await w.network("https://manzanita.example/poppy/tasks", {
    headers: { "Poppy-Session": report, "Poppy-Version": "1.1" },
  });
  assert.deepEqual([tasks.status, (await tasks.json()).error], [400, "invalid_session"]);
});

// What holds whatever the host and the sender do -----------------------------------------

const invalidRequest = (error) =>
  error instanceof SessionError && error.code === "invalid_request" && error.statusCode === 400;

test("times no date holds are malformed", async () => {
  const w = await world();
  const to = await target(w, ["1.1"]);
  const good = claimsOf(w, to);
  const last = 253402300799; // 9999-12-31T23:59:59Z: the last date Python's SDK holds.
  for (const [iat, exp] of [
    [1e16, 1e16 + 60],
    [last - 60, last],
    [-1e16, -1e16 + 60],
    [-62135596800, -62135596740],
    [good.iat, 1e300],
  ]) {
    const compact = await signed(w, { ...good, iat, exp });
    assert.throws(() => readImplementationReport(compact), invalidRequest, String(iat));
    await assert.rejects(
      verifyImplementationReport(compact, {
        keys: w.identity.jwks,
        audiences: ["https://manzanita.example"],
        now: w.clock.now(),
        replayCache: new MemoryReplayCache({ clock: w.clock }),
      }),
      invalidRequest,
    );
    const answered = await post(w, compact);
    assert.deepEqual([answered.status, await answered.json()], [400, { error: "invalid_request" }], String(iat));
  }
  assert.deepEqual(await w.shop.implementationReports(), []);
});

test("an empty Session header or Authorization is refused as a full one", async () => {
  const w = await world();
  const to = await target(w, ["1.1"]);
  const body = await signed(w, claimsOf(w, to));
  for (const name of ["poppy-session", "authorization"]) {
    const answered = await w.shop.handle({
      method: "POST",
      url: URI,
      headers: { "content-type": "application/jwt", [name]: "" },
      body,
    });
    assert.deepEqual([answered.status, answered.body], [400, { error: "invalid_request" }], name);
  }
  assert.deepEqual(await w.shop.implementationReports(), []);
});

test("a report is checked and kept at the time it arrived", async () => {
  const slow = { clock: undefined };
  const w = await world({
    plugins: [
      {
        name: "policy",
        contributes: [
          {
            point: ClientPolicies,
            // A policy that takes longer to answer than a report lives.
            value: {
              allows: async () => {
                slow.clock?.advance(100);
                return true;
              },
            },
            options: { id: "slow", order: 1 },
          },
        ],
      },
    ],
  });
  const to = await target(w, ["1.1"]);
  const body = await signed(w, claimsOf(w, to));
  const arrived = w.clock.now();
  slow.clock = w.clock;
  // Valid for 60 seconds from when it was sent, and received at once.
  assert.equal((await post(w, body)).status, 202);
  assert.ok(w.clock.now().getTime() - arrived.getTime() >= 100_000);
  const [stored] = await w.shop.implementationReports();
  assert.deepEqual([stored.receivedAt, stored.clientId], [arrived.toISOString(), w.identity.clientId]);
});

test("a key set with both key types and nothing to tell them apart", async () => {
  const w = await world();
  const to = await target(w, ["1.1"]);
  const [now, audiences] = [w.clock.now(), ["https://manzanita.example"]];
  const rsa = await agentIdentity({ domain: "rsa.example", name: "Rsa", algorithm: "PS384" });
  const bare = ({ kid: _kid, alg: _alg, ...key }) => key;
  const [ecJwk, rsaJwk] = [bare(w.identity.jwks.keys[0]), bare(rsa.jwks.keys[0])];
  const sign = (alg, key) =>
    new SignJWT(claimsOf(w, to)).setProtectedHeader({ alg, typ: IMPLEMENTATION_REPORT_TYPE }).sign(key);
  const [es256, ps384] = [await sign("ES256", w.identity.privateKey), await sign("PS384", rsa.privateKey)];
  for (const keys of [[rsaJwk, ecJwk], [ecJwk, rsaJwk]]) {
    for (const [compact, algorithm] of [[es256, "ES256"], [ps384, "PS384"]]) {
      const report = await verifyImplementationReport(compact, { keys: { keys }, audiences, now });
      assert.equal(report.algorithm, algorithm);
    }
  }
  // A key of the right type that signed nothing is still no signature, and one that can't be
  // imported doesn't hide the key that signed.
  const stranger = await agentIdentity({ domain: "stranger.example", name: "Stranger" });
  await assert.rejects(
    verifyImplementationReport(es256, { keys: { keys: [rsaJwk, bare(stranger.jwks.keys[0])] }, audiences, now }),
    invalidRequest,
  );
  const broken = { ...ecJwk, x: "AA", y: "AA" };
  const report = await verifyImplementationReport(es256, { keys: { keys: [broken, ecJwk] }, audiences, now });
  assert.equal(report.algorithm, "ES256");

  // A client assertion meets the same key set (§4.1).
  const { findings: _findings, ...claims } = claimsOf(w, to);
  const assertion = await new SignJWT({ ...claims, sub: w.identity.clientId })
    .setProtectedHeader({ alg: "ES256" })
    .sign(w.identity.privateKey);
  const verified = await verifyAssertion(assertion, {
    keys: { keys: [rsaJwk, ecJwk] },
    issuer: w.identity.clientId,
    audience: "https://manzanita.example",
    replayCache: new MemoryReplayCache({ clock: w.clock }),
    now,
  });
  assert.equal(verified.sub, w.identity.clientId);
});

test("flushes at once send a company one report", async () => {
  const w = await world();
  const to = await target(w, ["1.1"]);
  // The network takes its time: whoever else is flushing runs meanwhile.
  const slow = async (input, init) => {
    await new Promise((resolve) => setTimeout(resolve, 10));
    return w.fetch(input, init);
  };
  const reports = new ImplementationReports();
  reports.note(to.domain, SCOPE, { now: w.clock.now() });
  reports.note(to.domain, PROMPT, { now: w.clock.now() });
  const sent = await Promise.all([1, 2, 3].map(() => client(w, { fetch: slow }).flush(to, reports)));
  assert.deepEqual(
    sent.map((findings) => findings.length).sort(),
    [0, 0, 2],
  );
  const stored = await w.shop.implementationReports();
  assert.deepEqual(stored.map((report) => report.findings.length), [2]);

  // A flush that failed lets the next one in, its findings still waiting.
  const other = new ImplementationReports();
  const unlisted = { summary: "An API nobody lists", references: [mcpReference("https://manzanita.example/unlisted", "x")] };
  other.note(to.domain, unlisted, { now: w.clock.now() });
  await assert.rejects(client(w).flush(to, other), RangeError);
  await assert.rejects(client(w).flush(to, other), RangeError);
  assert.deepEqual(other.due(to.domain, { now: w.clock.now() }), [unlisted]);
  // Another Company's report doesn't wait for this one's.
  let release;
  const held = other.exclusive(to.domain, () => new Promise((resolve) => (release = resolve)));
  assert.equal(await other.exclusive("other.example", async () => "ran"), "ran");
  release("done");
  assert.equal(await held, "done");
});

test("a finding has the same key in both SDKs", () => {
  // The values Python's `ImplementationFinding.key` gives the same findings
  // (`test_draft_11_implementation_feedback.py`): characters outside ASCII, in and beyond the
  // Basic Multilingual Plane, are written the same way before they are hashed.
  const told = {
    summary: "Cancel 😀 fails: orders:write is 订单",
    references: [
      poppyReference(POPPY, "/auth/scopes/订单:写/😀"),
      mcpReference("https://manzanita.example/mcp", "annuler_é\u007f𝒳"),
    ],
  };
  assert.equal(implementationFindingKey(told), "794f2cbf668effbe6b917ce692edce565b7c1aa6f14ed5de4cb7bbc7855bf8ea");
  assert.equal(
    implementationFindingKey({ summary: "😀" }),
    "8b2cfb8577b91321282f09376d244c6c497b62d39d0ceaf4cd150742b38027f2",
  );
  // And the same size in a report, which is what a batch is cut by: 2 for the array's brackets.
  assert.deepEqual(
    [implementationFindingsBytes([told]), implementationFindingsBytes([{ summary: "😀" }])],
    [311 + 2, 26 + 2],
  );
});

test("lengths are counted in characters", async () => {
  const w = await world();
  const to = await target(w, ["1.1"]);
  // 200 and 4,000 characters, each two UTF-16 code units: within the limits, as in Python.
  const wide = { summary: "😀".repeat(200), description: "𝒳".repeat(4000) };
  assert.deepEqual(parseImplementationFinding(wide), wide);
  assert.deepEqual(parseImplementationFinding({ summary: "😀".repeat(101) }), { summary: "😀".repeat(101) });
  const compact = await signed(w, { ...claimsOf(w, to), findings: [wide] });
  assert.deepEqual(readImplementationReport(compact).findings, [wide]);
  assert.equal((await post(w, compact)).status, 202);
  for (const finding of [{ summary: "😀".repeat(201) }, { summary: "x", description: "𝒳".repeat(4001) }]) {
    assert.throws(() => parseImplementationFinding(finding), ProtocolValidationError);
    const refused = await signed(w, { ...claimsOf(w, to), findings: [finding] });
    assert.throws(() => readImplementationReport(refused), invalidRequest);
  }
});

test("a report is cut to the size a company reads", async () => {
  const w = await world();
  const to = await target(w, ["1.1"]);
  const [sender, reports] = [client(w), new ImplementationReports()];
  const { domain } = to;
  const now = () => ({ now: w.clock.now() });
  // 50 findings a report may hold by their count, and not by their size.
  const cjk = Array.from({ length: 50 }, (_, index) => ({
    summary: `问题 ${index}`,
    description: "订".repeat(4000),
  }));
  assert.ok(implementationFindingsBytes(cjk) > IMPLEMENTATION_REPORT_MAX_BYTES);
  assert.throws(
    () => implementationReportClaims({ clientId: w.identity.clientId, target: to, findings: cjk, now: w.clock.now() }),
    /bytes/u,
  );
  for (const finding of cjk) assert.equal(reports.note(domain, finding, now()), true);

  // The same cut as Python's SDK makes: 14, of 336,649 bytes.
  const first = reports.due(domain, now());
  assert.deepEqual(first, cjk.slice(0, 14));
  assert.equal(implementationFindingsBytes(first), 336649);
  assert.equal(implementationFindingsBytes(cjk.slice(0, 15)), 360696);
  assert.ok(360696 > IMPLEMENTATION_REPORT_FINDINGS_MAX_BYTES);
  // The company takes each report, and the queue empties, oldest first.
  const sent = [];
  for (const size of [14, 14, 14, 8]) {
    const batch = await sender.flush(to, reports);
    assert.equal(batch.length, size);
    sent.push(...batch);
    w.clock.advance(86400);
  }
  assert.deepEqual(sent, cjk);
  assert.deepEqual(await sender.flush(to, reports), []);
  assert.deepEqual(
    (await w.shop.implementationReports()).map((report) => report.findings.length),
    [14, 14, 14, 8],
  );

  // The longest finding its limits allow fits in a report alone, with room to spare, so none
  // waits forever; one that wouldn't fit, whatever its references hold, is no finding.
  const longest = {
    summary: "😀".repeat(200),
    description: "𝒳".repeat(4000),
    references: Array.from({ length: 10 }, (_, index) =>
      poppyReference(`${POPPY}?${"é".repeat(2000)}${index}`, `/${"订".repeat(2000)}`),
    ),
  };
  assert.ok(implementationFindingsBytes([longest]) < IMPLEMENTATION_REPORT_FINDINGS_MAX_BYTES);
  const alone = new ImplementationReports();
  alone.note(domain, longest, now());
  assert.deepEqual(alone.due(domain, now()), [longest]);
  for (const reference of [
    { type: "poppy", url: POPPY, pointer: `/${"a".repeat(360448)}` },
    { type: "web", url: `https://manzanita.example/${"a".repeat(360448)}` },
  ]) {
    assert.throws(() => parseImplementationFinding({ summary: "x", references: [reference] }), ProtocolValidationError);
    assert.throws(() => alone.note(domain, { summary: "x", references: [reference] }, now()), ProtocolValidationError);
  }

  // A full report in compact serialization is within what a company reads, with room for the
  // longest signature a company accepts and a long `kid`.
  const filled = [
    ...Array.from({ length: 14 }, (_, index) => ({ summary: `p${index}`, description: "订".repeat(4000) })),
    { summary: "q", description: "订".repeat(3980) },
  ];
  assert.equal(implementationFindingsBytes(filled), IMPLEMENTATION_REPORT_FINDINGS_MAX_BYTES - 54);
  const claims = implementationReportClaims({ clientId: w.identity.clientId, target: to, findings: filled, now: w.clock.now() });
  const compact = (await w.identity.signer.sign(claims, { purpose: "implementation_report" })).reveal();
  assert.ok(compact.length < IMPLEMENTATION_REPORT_MAX_BYTES - 16 * 1024);
  // As Python's signer writes it, every character outside ASCII escaped: the longest form.
  const escaped = Math.ceil(((IMPLEMENTATION_REPORT_FINDINGS_MAX_BYTES + 2048) * 4) / 3) + 1024 + 683;
  assert.ok(escaped < IMPLEMENTATION_REPORT_MAX_BYTES - 16 * 1024);
});
