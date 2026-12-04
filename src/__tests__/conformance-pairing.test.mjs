/*
 * Copyright (c) 2025-2026 Datalayer, Inc.
 *
 * BSD 3-Clause License
 */

// The conformance cases as the TypeScript personal agent against the TypeScript company,
// over real TCP and TLS (TypeScript agent ↔ TypeScript company). The other pairings run
// from personal_agent_protocol/__tests__/test_cross_language.py.
import assert from "node:assert/strict";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";
import { PROTOCOL_PROFILE, operationShown } from "../../lib/index.js";

import { exportJWK, generateKeyPair } from "jose";

import { Context, companyCases, identityFrom, runConformance, worldConfig } from "./support/conformance.mjs";
import { serveCompany } from "./support/tls-company.mjs";
import { MutableClock, certificates, tlsFetch } from "./support/world.mjs";

const scenario = JSON.parse(
  readFileSync(new URL("../../protocol/scenarios/manzanita-conformance.json", import.meta.url), "utf8"),
);

async function agent(domain, name, extensions) {
  const pair = await generateKeyPair("ES256", { extractable: true });
  return identityFrom({ domain, name, extensions, privateJwk: await exportJWK(pair.privateKey) });
}

/** The cases this pairing does not pass yet, with why (kept exact: a fix shows here). */
const GAPS = {};

/** Run `cases` (every company case by default) against Manzanita, changed by `config`. */
async function runPairing({ config, cases, protocolVersions } = {}) {
  const atlas = await agent("atlas.example", "Atlas", ["operations"]);
  const plain = await agent("plain.example", "Plain", []);
  const clock = new MutableClock();
  const tls = certificates(["manzanita.example", atlas.domain, plain.domain]);
  const company = await serveCompany({
    ...tls,
    clock,
    ...(config === undefined ? {} : { config }),
    agents: { [atlas.domain]: atlas.documents, [plain.domain]: plain.documents },
  });
  const executors = [company.plugin.executor, company.plugin.giftWrap, company.plugin.returns, company.plugin.repairs];
  // The agent's own browser: its own connections and cookie jar.
  const browserFetch = tlsFetch({ port: company.port, ca: tls.ca, domains: company.domains });
  try {
    const context = new Context({
      baseUrl: "https://manzanita.example",
      identity: atlas,
      otherIdentity: plain,
      fetch: tlsFetch({ port: company.port, ca: tls.ca, domains: company.domains }),
      browserFetch,
      scenario,
      clock,
      ...(protocolVersions === undefined ? {} : { protocolVersions }),
      driver: {
        capabilities: new Set(["revise", "forget_events", "disconnect", "performed", "clock", "second_identity", "direct_sign_in"]),
        accounts: ["acct_ada", "acct_ada_business"],
        /** The user opens the consent page and allows: the callback URL their browser goes to. */
        async approveAuthorization(url, { account, scopes }) {
          const page = await (await browserFetch(url, { method: "GET" })).text();
          const requestId = page.split('name="request_id" value="')[1].split('"')[0];
          return company.service.approveAuthorization(requestId, { accountId: account, ...(scopes ? { scopes } : {}) });
        },
        async approveDevice(userCode, { account, scopes }) {
          await company.service.approveDevice(userCode, { accountId: account, ...(scopes ? { scopes } : {}) });
        },
        async wait(seconds) {
          clock.advance(seconds);
        },
        async revise(operationId) {
          const current = (await company.service.operationRecord(operationId)).revisions.at(-1);
          await company.service.revise(operationId, {
            summary: `${operationShown(current)} Ships in 5 days instead of 2.`,
            terms: { ...current.terms, ships_in_days: 5 },
          });
        },
        async forgetEvents(conversationId) {
          await company.service.forgetEvents(conversationId, { keep: 1 });
        },
        async disconnect(clientId, account) {
          await company.service.disconnect(clientId, account);
        },
        async performed(operationId) {
          return executors.flatMap((executor) => executor.performed).filter((id) => id === operationId).length;
        },
      },
    });
    return await runConformance(context, cases === undefined ? {} : { cases });
  } finally {
    await company.close();
  }
}

test("the conformance cases: TypeScript agent ↔ TypeScript company over TLS", async () => {
  const report = await runPairing();
  // Kept for the compatibility report (scripts/conformance_report.py), when asked.
  const reports = process.env.PAP_CONFORMANCE_REPORTS;
  if (reports) {
    mkdirSync(reports, { recursive: true });
    writeFileSync(join(reports, "typescript-agent-typescript-company.json"), `${JSON.stringify(report, null, 2)}\n`);
  }
  const failed = Object.fromEntries(report.cases.filter((item) => item.outcome === "failed").map((item) => [item.id, item.message]));
  assert.deepEqual(Object.keys(failed), Object.keys(GAPS), JSON.stringify(failed));
  assert.deepEqual(report.summary, { passed: report.cases.length, failed: 0, skipped: 0 });
});

test("the conformance cases at 0.4 as published: TypeScript agent ↔ TypeScript company over TLS", async () => {
  // Both sides opt in: the company serves only 0.4, the agent implements only 0.4.
  const versions = [PROTOCOL_PROFILE];
  const report = await runPairing({ config: { protocolVersions: versions }, protocolVersions: versions });
  const failed = Object.fromEntries(report.cases.filter((item) => item.outcome === "failed").map((item) => [item.id, item.message]));
  assert.deepEqual(failed, {});
  assert.equal(report.profile, "0.4");
  // What only 1.0 or 1.1 defines has nothing to check at 0.4: a 0.4 document links no terms.
  const skipped = report.cases.filter((item) => item.outcome === "skipped").map((item) => item.id);
  assert.deepEqual(skipped.sort(), [
    "protocol.agent-protocols-described",
    "protocol.listed-tasks-not-at-10",
    "protocol.terms-of-service",
  ]);
  assert.deepEqual(report.summary, { passed: report.cases.length - 3, failed: 0, skipped: 3 });
});

test("the conformance cases at draft 1.1: TypeScript agent ↔ TypeScript company over TLS", async () => {
  // Both sides opt in: the company serves upstream's draft 1.1 and the agent names it. There
  // the cases the draft adds run, which the default run at 1.0 checks as 1.0 defines.
  const versions = ["1.1"];
  const report = await runPairing({ config: { protocolVersions: versions }, protocolVersions: versions });
  const failed = Object.fromEntries(report.cases.filter((item) => item.outcome === "failed").map((item) => [item.id, item.message]));
  assert.deepEqual(failed, {});
  assert.equal(report.profile, "1.1");
  const outcomes = Object.fromEntries(report.cases.map((item) => [item.id, item.outcome]));
  for (const added of ["protocol.feedback-listed-tasks", "protocol.feedback-report-forms"]) {
    assert.equal(outcomes[added], "passed");
  }
  assert.deepEqual(report.summary, { passed: report.cases.length, failed: 0, skipped: 0 });
});

test("the DPoP cases: TypeScript agent ↔ TypeScript company over TLS, in the world that binds", async () => {
  const world = "dpop-binding";
  const cases = companyCases(world);
  assert.ok(cases.length >= 20);
  const report = await runPairing({ config: worldConfig(world), cases });
  const reports = process.env.PAP_CONFORMANCE_REPORTS;
  if (reports) {
    mkdirSync(reports, { recursive: true });
    writeFileSync(join(reports, `typescript-agent-typescript-company.${world}.json`), `${JSON.stringify(report, null, 2)}\n`);
  }
  const failed = Object.fromEntries(report.cases.filter((item) => item.outcome === "failed").map((item) => [item.id, item.message]));
  assert.deepEqual(failed, {});
  assert.deepEqual(report.summary, { passed: cases.length, failed: 0, skipped: 0 });
  assert.deepEqual(new Set(report.cases.map((item) => item.kind)), new Set(["positive", "negative", "recovery"]));
});

test("the pushed-requests cases: TypeScript agent ↔ TypeScript company over TLS, PAR required", async () => {
  // Manzanita requires Pushed Authorization Requests and binds refresh tokens to their DPoP key
  // (§4.2, §4.4, RFC 9126).
  const world = "pushed-requests";
  const cases = companyCases(world);
  assert.ok(cases.length >= 2);
  const report = await runPairing({ config: worldConfig(world), cases });
  const reports = process.env.PAP_CONFORMANCE_REPORTS;
  if (reports) {
    mkdirSync(reports, { recursive: true });
    writeFileSync(join(reports, `typescript-agent-typescript-company.${world}.json`), `${JSON.stringify(report, null, 2)}\n`);
  }
  const failed = Object.fromEntries(report.cases.filter((item) => item.outcome === "failed").map((item) => [item.id, item.message]));
  assert.deepEqual(failed, {});
  assert.deepEqual(report.summary, { passed: cases.length, failed: 0, skipped: 0 });
});

for (const world of ["operator-signatures", "operator-signatures-required"]) {
  test(`the operator cases: TypeScript agent ↔ TypeScript company over TLS, in ${world}`, async () => {
    const cases = companyCases(world);
    assert.ok(cases.length >= 7);
    const report = await runPairing({ config: worldConfig(world), cases });
    const reports = process.env.PAP_CONFORMANCE_REPORTS;
    if (reports) {
      mkdirSync(reports, { recursive: true });
      writeFileSync(join(reports, `typescript-agent-typescript-company.${world}.json`), `${JSON.stringify(report, null, 2)}\n`);
    }
    const failed = Object.fromEntries(report.cases.filter((item) => item.outcome === "failed").map((item) => [item.id, item.message]));
    assert.deepEqual(failed, {});
    assert.deepEqual(report.summary, { passed: cases.length, failed: 0, skipped: 0 });
  });
}

test("the no-issuer cases: TypeScript agent ↔ TypeScript company over TLS, with no OAuth server", async () => {
  const world = "no-issuer";
  const cases = companyCases(world);
  assert.ok(cases.length >= 11);
  const report = await runPairing({ config: worldConfig(world), cases });
  const reports = process.env.PAP_CONFORMANCE_REPORTS;
  if (reports) {
    mkdirSync(reports, { recursive: true });
    writeFileSync(join(reports, `typescript-agent-typescript-company.${world}.json`), `${JSON.stringify(report, null, 2)}\n`);
  }
  const failed = Object.fromEntries(report.cases.filter((item) => item.outcome === "failed").map((item) => [item.id, item.message]));
  assert.deepEqual(failed, {});
  assert.deepEqual(report.summary, { passed: cases.length, failed: 0, skipped: 0 });
  assert.deepEqual(new Set(report.cases.map((item) => item.kind)), new Set(["positive", "negative"]));
});

test("every case belongs to one world", () => {
  const fixtures = ["protocol", "security", "lifecycle", "conversations", "operations", "dpop", "operator", "no-issuer"].flatMap((suite) =>
    JSON.parse(readFileSync(new URL(`../../protocol/fixtures/conformance/${suite}.json`, import.meta.url), "utf8"))
      .cases.filter((item) => item.check === undefined),
  );
  const worlds = [undefined, "dpop-binding", "pushed-requests", "no-issuer", "operator-signatures", "operator-signatures-required"];
  const selected = worlds.flatMap((world) => companyCases(world)).map((item) => item.id);
  assert.deepEqual(selected.sort(), fixtures.map((item) => item.id).sort());
});

test("the MCP cases pass with a token for the server's url (§4.5, §7)", async () => {
  const mcp = companyCases().filter((item) => item.id.includes(".mcp-") || item.id === "operations.cross-channel-mcp");
  assert.deepEqual(mcp.map((item) => item.id).sort(), [
    "lifecycle.mcp-protected-resource-metadata",
    "lifecycle.mcp-sign-out-takes-effect",
    "lifecycle.mcp-token-for-its-url",
    "lifecycle.mcp-token-only-at-mcp",
    "operations.cross-channel-mcp",
    "operations.mcp-approval",
  ]);
  const report = await runPairing({ cases: mcp });
  const failed = Object.fromEntries(report.cases.filter((item) => item.outcome === "failed").map((item) => [item.id, item.message]));
  assert.deepEqual(failed, {});
  assert.deepEqual(report.summary, { passed: mcp.length, failed: 0, skipped: 0 });
});

test("a company with no Device Sign-In: the driver plays the user at Direct Sign-In", async () => {
  const cases = companyCases().filter((item) => item.id.startsWith("lifecycle.sign-"));
  assert.ok(cases.length >= 4);
  const report = await runPairing({ config: { device: false }, cases });
  const failed = Object.fromEntries(report.cases.filter((item) => item.outcome === "failed").map((item) => [item.id, item.message]));
  assert.deepEqual(failed, {});
  assert.deepEqual(report.summary, { passed: cases.length, failed: 0, skipped: 0 });
});
