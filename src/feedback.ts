/*
 * Copyright (c) 2025-2026 Datalayer, Inc.
 *
 * BSD 3-Clause License
 */

/**
 * Feedback: telling a company what its users couldn't do through the protocol (§8), as
 * in Python's `personal_agent_protocol.feedback`.
 *
 * A company that wants to know lists `feedback.endpoint` in its tasks response, which the
 * agent gets per Session from `tasks.endpoint` (§9, `TasksClient`). When a
 * user's task can't be done — not with the Company Agent, not with its APIs, not on its
 * website in a browser session — the personal agent MAY send one `FeedbackReport` for
 * that task with the Session header and, signed in, the access token:
 *
 * ```ts
 * const tasks = await new TasksClient({ transport }).get(company.document, { session });
 * const endpoint = tasks.feedbackEndpoint;
 * if (endpoint !== undefined) {
 *   await new FeedbackClient({ transport }).report(
 *     endpoint,
 *     { task: "Pay with a gift card", description: "..." },
 *     { token, ...who },
 *   );
 * }
 * ```
 *
 * From 1.1 a company can list the tasks it already knows can't be done
 * (`SessionTasks.listedTasks`, each an `id` and a `task` phrase). When the user's task matches
 * one, the agent reports its ID instead of describing it (`listedReport(id, ...)`), and may
 * gather the IDs of a Session into one report, sent before the Session ends. A report has one
 * form or the other, never both.
 *
 * A free-text report describes the task, never the user: no names, contact details, order or
 * account numbers (SHOULD NOT), and never a secret (MUST NOT). The Session already
 * tells the company which personal agent and which user sent it. Errors are reported,
 * never retried here: send one report per task, not one per attempt.
 *
 * Implementation feedback (§3.5, from 1.1) is the other kind: a problem with the Company's
 * implementation as a whole, the same for every User, such as a scope description that doesn't
 * say what the scope allows, or a tool description too thin for an approval prompt. It is sent
 * outside any Session, with no User data, to `organization.implementation_feedback_uri`, as a
 * JWT signed with a key from the agent's `jwks_uri`:
 *
 * ```ts
 * const target = companyImplementationFeedback(company); // undefined: no URL listed, or not at 1.1
 * if (target !== undefined) {
 *   reports.note(target.domain, {
 *     summary: "orders:write doesn't mention cancellations",
 *     references: [poppyReference(company.discoveryUrl, "/auth/scopes/orders:write")],
 *   });
 *   await new ImplementationFeedbackClient({ reactor, clientId }).flush(target, reports);
 * }
 * ```
 *
 * `ImplementationReports` keeps what was reported: each problem once, not again to the same
 * Company within 30 days, at most one report a day for each Company, each report within the
 * size a Company reads. A Personal Agent whose keys sign blindly, or whose `client_id` stands
 * for a single User, sends none.
 */
import type { ReactorPlatformView } from "@datalayer/reactor";

import { base64Url } from "./crypto.js";
import { DiscoveryError, PersonalAgentProtocolError, ProtocolValidationError } from "./errors.js";
import { parseJsonStrict } from "./json.js";
import { readLimited } from "./limits.js";
import {
  IMPLEMENTATION_FEEDBACK_SINCE,
  LISTED_TASK_ID,
  LISTED_TASKS_SINCE,
  companyImplementationFeedback,
  httpsUrl,
  implementationFeedbackAudience,
  parseAlternative,
  versionDefines,
  type Alternative,
  type DiscoveredCompany,
  type ImplementationFeedbackTarget,
} from "./models.js";
import {
  Clocks,
  RandomSources,
  Signers,
  UrlSafetyPolicies,
  firstContribution,
  optionalContribution,
} from "./reactor.js";
import { refusalCode, refusalDetails, refuseRedirect } from "./refusals.js";
import type { AccessToken, PapSession } from "./sessions.js";
import type { SessionFetchClient } from "./transport.js";

/** The longest `task` a report carries (§8). */
export const FEEDBACK_TASK_MAX_LENGTH = 200;
/** The longest `description` a report carries (§8). */
export const FEEDBACK_DESCRIPTION_MAX_LENGTH = 2000;

/** The company refused a feedback report: `invalid_request`, `rate_limited`, a token error. */
export class FeedbackError extends PersonalAgentProtocolError {
  constructor(
    code: string,
    message: string,
    options: { statusCode?: number; details?: Readonly<Record<string, unknown>>; cause?: unknown } = {},
  ) {
    super(code, message, options);
    this.name = "FeedbackError";
  }
}

/**
 * One report of what the company offers no way to do through the protocol (§9.3).
 *
 * In one of two forms, never both: `task` and `description`, a task in free text (nothing
 * about the user, no identifiers, no secret), or, from 1.1, `task_ids`, the IDs of one or more
 * tasks the company lists in `feedback.tasks`, each once (`listedReport`). The object is the
 * request body: the one form the report has, and nothing else.
 */
export type FeedbackReport =
  | { readonly task: string; readonly description: string }
  | { readonly task_ids: readonly string[] };

const REPORT_FIELDS = new Set(["task", "description", "task_ids"]);

/** A report of listed tasks, by their IDs from `SessionTasks.listedTasks` (§9.3). */
export function listedReport(...taskIds: string[]): FeedbackReport {
  return parseFeedbackReport({ task_ids: taskIds });
}

/**
 * A report to send, checked: `task` 1..200 and `description` 1..2000, or `task_ids`, one or
 * more listed task IDs, each once; one form or the other, not both.
 */
export function parseFeedbackReport(value: {
  readonly task?: string;
  readonly description?: string;
  readonly task_ids?: readonly string[];
}): FeedbackReport {
  if (typeof value !== "object" || value === null || Object.keys(value).some((key) => !REPORT_FIELDS.has(key))) {
    throw new ProtocolValidationError(
      "invalid_feedback",
      "a feedback report has task_ids, or task and description, only",
    );
  }
  const { task, description } = value;
  const taskIds = value.task_ids;
  if (taskIds !== undefined) {
    if (task !== undefined || description !== undefined) {
      throw new ProtocolValidationError(
        "invalid_feedback",
        "a report has task_ids, or task and description, not both",
      );
    }
    if (!Array.isArray(taskIds) || taskIds.length === 0) {
      throw new ProtocolValidationError("invalid_feedback", "task_ids names at least one listed task");
    }
    if (new Set(taskIds).size !== taskIds.length) {
      throw new ProtocolValidationError("invalid_feedback", "task_ids names each listed task once");
    }
    if (taskIds.some((id) => typeof id !== "string" || !LISTED_TASK_ID.test(id))) {
      throw new ProtocolValidationError(
        "invalid_feedback",
        "a listed task's ID is lowercase letters, digits, - and _",
      );
    }
    return { task_ids: [...taskIds] };
  }
  if (typeof task !== "string" || task.length < 1 || task.length > FEEDBACK_TASK_MAX_LENGTH) {
    throw new ProtocolValidationError("invalid_feedback", "task is 1 to 200 characters");
  }
  if (
    typeof description !== "string" ||
    description.length < 1 ||
    description.length > FEEDBACK_DESCRIPTION_MAX_LENGTH
  ) {
    throw new ProtocolValidationError("invalid_feedback", "description is 1 to 2000 characters");
  }
  return { task, description };
}

export interface FeedbackClientOptions {
  readonly transport: SessionFetchClient;
  readonly maxResponseBytes?: number;
}

export interface FeedbackReportOptions {
  readonly session: PapSession;
  /** Signed in with it, signed out without. */
  readonly token?: AccessToken | undefined;
  readonly signal?: AbortSignal;
}

/** Send feedback reports in a Session, signed in or out. */
export class FeedbackClient {
  readonly #transport: SessionFetchClient;
  readonly #maxResponseBytes: number;

  constructor(options: FeedbackClientOptions) {
    const limit = options.maxResponseBytes ?? 16 * 1024;
    if (!Number.isInteger(limit) || limit <= 0) throw new RangeError("maxResponseBytes must be positive");
    this.#transport = options.transport;
    this.#maxResponseBytes = limit;
  }

  /**
   * `POST {feedback.endpoint}`: accepted, or answered with a way to do it (§9.3).
   *
   * `202` with no body returns `undefined`; `200` with an alternative (§9.2) returns it,
   * as content from the company, its references for the caller to filter with
   * `usableReferences`. Anything else is a `FeedbackError`. Don't report a task the
   * company lists as excluded (§9.1).
   *
   * A report of listed tasks (`task_ids`) is 1.1's: `RangeError` in a Session that names an
   * earlier version, which sends a Company nothing its version doesn't define (§3.4). The
   * company answers it with `202`, and ignores IDs it no longer lists.
   *
   * A refusal is never retried here: a 429 carries its `Retry-After` in
   * `details.retry_after`, and the caller waits at least that long (§5.6).
   */
  async report(
    endpoint: string,
    report: FeedbackReport,
    options: FeedbackReportOptions,
  ): Promise<Alternative | undefined> {
    const checked = parseFeedbackReport(report);
    if ("task_ids" in checked && !versionDefines(options.session.protocolVersion, LISTED_TASKS_SINCE)) {
      throw new RangeError(
        `listed tasks are reported by ID from ${LISTED_TASKS_SINCE}: this Session names ${options.session.protocolVersion}`,
      );
    }
    const response = await this.#transport.request("POST", endpoint, {
      session: options.session,
      token: options.token,
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify(checked),
      ...(options.signal === undefined ? {} : { signal: options.signal }),
    });
    if (response.status === 202) {
      await response.body?.cancel().catch(() => undefined);
      return undefined;
    }
    const payload = await this.#payload(response);
    if (response.status === 200) {
      try {
        return parseAlternative(payload);
      } catch (cause) {
        throw new FeedbackError(
          "invalid_alternative",
          "the company answered with a malformed alternative",
          { statusCode: 200, cause },
        );
      }
    }
    const details = refusalDetails(response, payload);
    throw new FeedbackError(
      // In the JSON body, or a token error in WWW-Authenticate (§3.3, §7).
      refusalCode(response, payload, "feedback_request_failed"),
      "the company refused the feedback report",
      { statusCode: response.status, ...(Object.keys(details).length > 0 ? { details } : {}) },
    );
  }

  async #payload(response: Response): Promise<unknown> {
    const bytes = await readLimited(response, this.#maxResponseBytes);
    if (bytes.byteLength === 0 || bytes.byteLength > this.#maxResponseBytes) return undefined;
    try {
      return parseJsonStrict(new TextDecoder().decode(bytes));
    } catch {
      return undefined;
    }
  }
}

// Implementation feedback (§3.5, from 1.1) ----------------------------------------------

/** The most findings one implementation report holds (§3.5). */
export const IMPLEMENTATION_REPORT_MAX_FINDINGS = 50;
/** The longest `summary` and `description` of a finding, and the most references (§3.5). */
export const IMPLEMENTATION_FINDING_SUMMARY_MAX_LENGTH = 200;
export const IMPLEMENTATION_FINDING_DESCRIPTION_MAX_LENGTH = 4000;
export const IMPLEMENTATION_FINDING_MAX_REFERENCES = 10;
/**
 * A Personal Agent sends a Company at most one report in this long, and doesn't report the
 * same problem to it again within `IMPLEMENTATION_FINDING_INTERVAL_SECONDS` (§3.5, SHOULD).
 */
export const IMPLEMENTATION_REPORT_INTERVAL_SECONDS = 24 * 60 * 60;
export const IMPLEMENTATION_FINDING_INTERVAL_SECONDS = 30 * 24 * 60 * 60;
/**
 * The most bytes the `findings` of one report take, counted as compact JSON with every
 * non-ASCII character escaped (`\uXXXX`), the longest form a signer writes them in. A Company
 * reads a report of at most 512 KiB in JWT compact serialization, base64url making four bytes
 * of three: 352 KiB of findings leave about 32 KiB for the header, the other claims and the
 * signature. A finding always fits in a report alone (`parseImplementationFinding` refuses one
 * that wouldn't), so none waits forever.
 */
export const IMPLEMENTATION_REPORT_FINDINGS_MAX_BYTES = 352 * 1024;
/** The media type of the request body: the report in JWT compact serialization (§3.5). */
export const IMPLEMENTATION_REPORT_CONTENT_TYPE = "application/jwt";
/** The longest a report is valid for: as a client assertion, at most 5 minutes (§3.5, §4.1). */
export const IMPLEMENTATION_REPORT_MAX_LIFETIME_SECONDS = 300;

/** The member of a `domain_not_authorized` error's `details` that holds the target (§3). */
const TARGET_DETAIL = "implementation_feedback";
/** What a reference of each type has (§9.2, and `poppy`, §3.5). */
const REFERENCE_FIELDS: Readonly<Record<string, readonly string[]>> = {
  openapi: ["url", "operation_id"],
  mcp: ["url", "tool"],
  web: ["url"],
  poppy: ["url", "pointer"],
};
/** A JSON Pointer (RFC 6901): empty, or `/`-led tokens whose `~` is `~0` or `~1`. */
const JSON_POINTER = /^(\/([^~]|~[01])*)*$/u;
/** Something that reads as a JWT in compact serialization: a Session JWT, a token. */
const COMPACT_JWT = /eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*/u;

function invalidFinding(message: string): ProtocolValidationError {
  return new ProtocolValidationError("invalid_implementation_finding", message);
}

/**
 * Where a problem is (§3.5): an OpenAPI operation, an MCP tool or a page, as in §9.2, or a
 * field of a Company document, a `poppy` reference with the `url` of the document the Personal
 * Agent read and a JSON Pointer into it.
 *
 * A reference can carry User data too: a page whose URL identifies a User, account, order or
 * Session is never linked. Link a page that shows the same problem without identifying anyone,
 * or leave the reference out.
 */
export interface ImplementationReference {
  readonly type: "openapi" | "mcp" | "web" | "poppy";
  readonly url: string;
  readonly operation_id?: string;
  readonly tool?: string;
  readonly pointer?: string;
}

/**
 * One problem with a Company's implementation of the protocol (§3.5).
 *
 * `summary` is the problem in a short phrase; `description` what the Personal Agent expected,
 * what it found, and what would fix it; `references` where it is. Nothing about a User: no
 * personal data, account or order identifiers, content from a User's requests or
 * conversations, User ID, Agent ID, `sid` or Session JWT, and no secret. A request or response
 * it quotes has its values replaced with placeholders. The object is what the report carries:
 * only the fields it has.
 */
export interface ImplementationFinding {
  readonly summary: string;
  readonly description?: string;
  readonly references?: readonly ImplementationReference[];
}

const REFERENCE_NAMES = new Set(["type", "url", "operation_id", "tool", "pointer"]);
const FINDING_NAMES = new Set(["summary", "description", "references"]);

/** A reference to send, checked: a type the protocol defines, with the fields its type has. */
export function parseImplementationReference(value: ImplementationReference): ImplementationReference {
  if (typeof value !== "object" || value === null || Object.keys(value).some((key) => !REFERENCE_NAMES.has(key))) {
    throw invalidFinding("a reference has type, url, and the fields its type has, only");
  }
  const source = value as unknown as Record<string, unknown>;
  const fields = typeof source.type === "string" ? REFERENCE_FIELDS[source.type] : undefined;
  if (fields === undefined) throw invalidFinding("a reference is of type openapi, mcp, web or poppy");
  try {
    httpsUrl(source.url, "a reference URL");
  } catch (cause) {
    throw new ProtocolValidationError(
      "invalid_implementation_finding",
      "a reference URL must be an HTTPS URL without user information",
      { cause },
    );
  }
  const checked: Record<string, unknown> = { type: source.type, url: source.url };
  for (const name of ["operation_id", "tool", "pointer"]) {
    const given = source[name];
    if ((given !== undefined) !== fields.includes(name)) {
      throw invalidFinding(`a ${String(source.type)} reference has ${fields.join(", ")}`);
    }
    if (given === undefined) continue;
    if (typeof given !== "string" || (name !== "pointer" && given.length === 0)) {
      throw invalidFinding(`a reference's ${name} is a string`);
    }
    checked[name] = given;
  }
  if (typeof checked.pointer === "string" && !JSON_POINTER.test(checked.pointer)) {
    throw invalidFinding("pointer is a JSON Pointer (RFC 6901)");
  }
  return checked as unknown as ImplementationReference;
}

/** A field of a Company document: the document's URL as read, and a JSON Pointer. */
export function poppyReference(url: string, pointer: string): ImplementationReference {
  return parseImplementationReference({ type: "poppy", url, pointer });
}

/** An operation of an OpenAPI API the Company's `poppy.json` lists. */
export function openapiReference(url: string, operationId: string): ImplementationReference {
  return parseImplementationReference({ type: "openapi", url, operation_id: operationId });
}

/** A tool of an MCP server the Company's `poppy.json` lists. */
export function mcpReference(url: string, tool: string): ImplementationReference {
  return parseImplementationReference({ type: "mcp", url, tool });
}

/** A page that shows the problem and identifies no one. */
export function webReference(url: string): ImplementationReference {
  return parseImplementationReference({ type: "web", url });
}

/**
 * A finding to send, checked: `summary` 1..200 characters, `description` 1..4000 when given
 * (characters as Python counts them, an emoji one, not the two code units it takes), at most 10
 * references, nothing else, and of a size that fits in a report alone
 * (`IMPLEMENTATION_REPORT_FINDINGS_MAX_BYTES`). What comes back is the finding as the report
 * carries it.
 */
export function parseImplementationFinding(value: ImplementationFinding): ImplementationFinding {
  if (typeof value !== "object" || value === null || Object.keys(value).some((key) => !FINDING_NAMES.has(key))) {
    throw invalidFinding("a finding has summary, description and references, only");
  }
  const { summary, description, references } = value;
  if (
    typeof summary !== "string" ||
    summary.length < 1 ||
    [...summary].length > IMPLEMENTATION_FINDING_SUMMARY_MAX_LENGTH
  ) {
    throw invalidFinding("summary is 1 to 200 characters");
  }
  if (
    description !== undefined &&
    (typeof description !== "string" ||
      description.length < 1 ||
      [...description].length > IMPLEMENTATION_FINDING_DESCRIPTION_MAX_LENGTH)
  ) {
    throw invalidFinding("description is 1 to 4000 characters");
  }
  if (
    references !== undefined &&
    (!Array.isArray(references) || references.length > IMPLEMENTATION_FINDING_MAX_REFERENCES)
  ) {
    throw invalidFinding("a finding has at most 10 references");
  }
  const checked: ImplementationFinding = {
    summary,
    ...(description === undefined ? {} : { description }),
    ...(references === undefined || references.length === 0
      ? {}
      : { references: references.map(parseImplementationReference) }),
  };
  // Whatever its references hold, a finding fits in a report alone.
  if (2 + findingBytes(checked) > IMPLEMENTATION_REPORT_FINDINGS_MAX_BYTES) {
    throw invalidFinding(`a finding takes at most ${IMPLEMENTATION_REPORT_FINDINGS_MAX_BYTES} bytes in a report`);
  }
  return checked;
}

/**
 * JSON as Python's `json.dumps` writes it with `ensure_ascii`, keys sorted: byte for byte, so
 * what is hashed or measured from it is the same in both SDKs.
 */
function pythonJson(value: unknown, compact: boolean): string {
  const [item, key] = compact ? [",", ":"] : [", ", ": "];
  // Each UTF-16 code unit past `~` as `\uxxxx`, DEL included as Python escapes it, a character
  // beyond the Basic Multilingual Plane as its two surrogates: the pattern has no `u` flag, so
  // it matches code units.
  const text = (given: string): string =>
    JSON.stringify(given).replace(
      /[\u007f-\uffff]/g,
      (unit) => `\\u${unit.charCodeAt(0).toString(16).padStart(4, "0")}`,
    );
  if (typeof value === "string") return text(value);
  if (Array.isArray(value)) return `[${value.map((entry) => pythonJson(entry, compact)).join(item)}]`;
  const entries = Object.entries(value as Record<string, unknown>).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return `{${entries.map(([name, entry]) => `${text(name)}${key}${pythonJson(entry, compact)}`).join(item)}}`;
}

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98,
  0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
  0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8,
  0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
  0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819,
  0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
  0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
  0xc67178f2,
]);

/** SHA-256 in hex, without Web Crypto's promise: a finding's key is asked for synchronously. */
function sha256Hex(message: Uint8Array): string {
  const length = message.length;
  const padded = new Uint8Array(((length + 9 + 63) >> 6) << 6);
  padded.set(message);
  padded[length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(padded.length - 8, Math.floor((length * 8) / 2 ** 32));
  view.setUint32(padded.length - 4, (length * 8) >>> 0);
  const state = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
  ]);
  const words = new Uint32Array(64);
  const rotate = (value: number, bits: number): number => (value >>> bits) | (value << (32 - bits));
  for (let offset = 0; offset < padded.length; offset += 64) {
    for (let index = 0; index < 16; index += 1) words[index] = view.getUint32(offset + index * 4);
    for (let index = 16; index < 64; index += 1) {
      const w15 = words[index - 15] as number;
      const w2 = words[index - 2] as number;
      const s0 = rotate(w15, 7) ^ rotate(w15, 18) ^ (w15 >>> 3);
      const s1 = rotate(w2, 17) ^ rotate(w2, 19) ^ (w2 >>> 10);
      words[index] = ((words[index - 16] as number) + s0 + (words[index - 7] as number) + s1) >>> 0;
    }
    let [a, b, c, d, e, f, g, h] = state as unknown as number[] as [
      number, number, number, number, number, number, number, number,
    ];
    for (let index = 0; index < 64; index += 1) {
      const s1 = rotate(e, 6) ^ rotate(e, 11) ^ rotate(e, 25);
      const t1 = (h + s1 + ((e & f) ^ (~e & g)) + (SHA256_K[index] as number) + (words[index] as number)) >>> 0;
      const s0 = rotate(a, 2) ^ rotate(a, 13) ^ rotate(a, 22);
      const t2 = (s0 + ((a & b) ^ (a & c) ^ (b & c))) >>> 0;
      [h, g, f, e, d, c, b, a] = [g, f, e, (d + t1) >>> 0, c, b, a, (t1 + t2) >>> 0];
    }
    const next = [a, b, c, d, e, f, g, h];
    for (let index = 0; index < 8; index += 1) state[index] = ((state[index] as number) + (next[index] as number)) >>> 0;
  }
  return [...state].map((word) => word.toString(16).padStart(8, "0")).join("");
}

/**
 * What makes it the same problem (§3.5): its summary and where it is, whatever the description
 * says. `ImplementationReports` reports a key once in 30 days. The same value as Python's
 * `ImplementationFinding.key` for a summary whose lowercase is its case fold.
 */
export function implementationFindingKey(finding: ImplementationFinding): string {
  const told = {
    summary: finding.summary.toLowerCase().trim().split(/\s+/u).join(" "),
    references: (finding.references ?? []).map((reference) => pythonJson(reference, false)).sort(),
  };
  return sha256Hex(new TextEncoder().encode(pythonJson(told, true)));
}

/** The bytes one checked finding takes in a report: ASCII only, so its length. */
function findingBytes(finding: ImplementationFinding): number {
  return pythonJson(finding, true).length;
}

/**
 * The bytes `findings` take in a report: the `findings` array as compact JSON with every
 * non-ASCII character escaped, the longest form a signer writes it in, and the same count as
 * Python's `implementation_findings_bytes`. A report holds at most
 * `IMPLEMENTATION_REPORT_FINDINGS_MAX_BYTES` of them.
 */
export function implementationFindingsBytes(findings: readonly ImplementationFinding[]): number {
  const sizes = findings.map((finding) => findingBytes(parseImplementationFinding(finding)));
  return 2 + sizes.reduce((total, size) => total + size, 0) + Math.max(sizes.length - 1, 0);
}

function findingStrings(finding: ImplementationFinding): string[] {
  const values = [finding.summary, finding.description ?? ""];
  for (const reference of finding.references ?? []) values.push(...Object.values(reference).map(String));
  return values;
}

/**
 * Where to send implementation reports about what discovery found (§3, §3.5), or `undefined`.
 *
 * A discovered Company's `companyImplementationFeedback`; or, from a `domain_not_authorized`
 * error, the target of a document that passed the host check and failed the issuer check,
 * which is used for this and nothing else. Any other discovery error gives `undefined`: a
 * document that failed the host check speaks for no one.
 */
export function implementationReportTarget(
  source: DiscoveredCompany | DiscoveryError | ImplementationFeedbackTarget,
): ImplementationFeedbackTarget | undefined {
  if (source instanceof DiscoveryError) {
    const detail = source.details[TARGET_DETAIL];
    if (source.code !== "domain_not_authorized" || typeof detail !== "object" || detail === null) {
      return undefined;
    }
    return detail as ImplementationFeedbackTarget;
  }
  if ("document" in source) return companyImplementationFeedback(source);
  return source;
}

export interface ImplementationReportClaimsOptions {
  readonly clientId: string;
  readonly target: ImplementationFeedbackTarget;
  readonly findings: readonly ImplementationFinding[];
  readonly now?: Date;
  readonly lifetimeSeconds?: number;
  readonly randomBytes?: (length: number) => Uint8Array;
}

/**
 * The unsigned claims of an implementation report (§3.5): no `sub`, so no token endpoint takes
 * it for a client assertion.
 *
 * `iss` is the Personal Agent's `client_id`; `aud` `https://{organization.domain}` of the
 * document the report is about, one string; `iat`, `exp` and `jti` as in a client assertion,
 * the `jti` drawn here; `protocol_version` the version the agent implements that is compatible
 * with the document's; `findings`, one to 50, of at most
 * `IMPLEMENTATION_REPORT_FINDINGS_MAX_BYTES` together: more would make a report longer than a
 * Company reads.
 */
export function implementationReportClaims(
  options: ImplementationReportClaimsOptions,
): Record<string, unknown> {
  const lifetime = options.lifetimeSeconds ?? 60;
  if (!(lifetime > 0 && lifetime <= IMPLEMENTATION_REPORT_MAX_LIFETIME_SECONDS)) {
    throw new RangeError("a report's lifetime is between 1 and 300 seconds");
  }
  const count = options.findings.length;
  if (!(count > 0 && count <= IMPLEMENTATION_REPORT_MAX_FINDINGS)) {
    throw new RangeError(`a report holds one to ${IMPLEMENTATION_REPORT_MAX_FINDINGS} findings`);
  }
  const findings = options.findings.map(parseImplementationFinding);
  if (implementationFindingsBytes(findings) > IMPLEMENTATION_REPORT_FINDINGS_MAX_BYTES) {
    throw new RangeError(`a report's findings take at most ${IMPLEMENTATION_REPORT_FINDINGS_MAX_BYTES} bytes`);
  }
  const random = options.randomBytes ?? ((length) => globalThis.crypto.getRandomValues(new Uint8Array(length)));
  const entropy = random(16);
  if (entropy.length < 16) throw new RangeError("a report's jti needs at least 128 random bits");
  const issuedAt = Math.floor((options.now ?? new Date()).getTime() / 1000);
  return {
    iss: options.clientId,
    aud: implementationFeedbackAudience(options.target),
    iat: issuedAt,
    exp: issuedAt + lifetime,
    jti: base64Url(entropy),
    protocol_version: options.target.protocol_version,
    findings,
  };
}

/**
 * What a Personal Agent checks before it signs a report (§3.5): `RangeError` otherwise.
 *
 * An `openapi` or `mcp` reference names an API of that type the Company's `poppy.json` lists,
 * and a `poppy` reference a document the agent read. No string holds anything that reads as a
 * JWT (a Session JWT, a token), nor one of `withheld`: the values the caller knows identify a
 * User or a Session, such as User IDs, Agent IDs, `sid`s, account and order identifiers. What
 * else is User data only the caller can tell.
 */
export function checkImplementationFindings(
  target: ImplementationFeedbackTarget,
  findings: readonly ImplementationFinding[],
  options: { readonly withheld?: Iterable<string> } = {},
): void {
  const listed = new Set(target.apis.map(([type, url]) => `${type} ${url}`));
  const withheld = [...(options.withheld ?? [])].filter((value) => value);
  for (const finding of findings.map(parseImplementationFinding)) {
    for (const reference of finding.references ?? []) {
      if (
        (reference.type === "openapi" || reference.type === "mcp") &&
        !listed.has(`${reference.type} ${reference.url}`)
      ) {
        throw new RangeError(`an ${reference.type} reference names an API the Company's poppy.json lists`);
      }
      if (reference.type === "poppy" && !target.document_urls.includes(reference.url)) {
        throw new RangeError("a poppy reference names the URL of the document the Personal Agent read");
      }
    }
    for (const value of findingStrings(finding)) {
      if (COMPACT_JWT.test(value)) {
        throw new RangeError("an implementation report carries no token or Session JWT");
      }
      if (withheld.some((secret) => value.includes(secret))) {
        throw new RangeError("an implementation report carries nothing that identifies a User or a Session");
      }
    }
  }
}

/**
 * What a Personal Agent found and reported, for every Company (§3.5): in one process.
 *
 * `note` keeps a finding for a Company's next report, unless the same problem (its key) is
 * waiting already or was reported to that Company within 30 days: each problem once, not once
 * for each User, Session, or attempt. `due` gives the findings to send now, the oldest first,
 * at most 50 and at most `IMPLEMENTATION_REPORT_FINDINGS_MAX_BYTES` of them, and none when a
 * report went to the Company within a day; `sent` records that they went; `exclusive` runs
 * what goes from `due` to `sent`, one at a time for each Company, so two flushes at once send
 * a Company one report, not the same findings twice. Kept by domain, with nothing about a User.
 * A Personal Agent with more than one process keeps the same four methods over its own storage,
 * `exclusive` then excluding its other processes too.
 */
export class ImplementationReports {
  readonly #sending = new Map<string, Promise<void>>();
  readonly #waiting = new Map<string, Map<string, ImplementationFinding>>();
  readonly #reported = new Map<string, Map<string, number>>();
  readonly #lastReport = new Map<string, number>();

  /**
   * Keep `finding` for the next report about `domain`: `false` when the same problem is
   * waiting already or was reported within 30 days.
   */
  note(domain: string, finding: ImplementationFinding, options: { readonly now: Date }): boolean {
    const checked = parseImplementationFinding(finding);
    const key = implementationFindingKey(checked);
    const reported = this.#reported.get(domain)?.get(key);
    const now = options.now.getTime();
    if (reported !== undefined && now - reported < IMPLEMENTATION_FINDING_INTERVAL_SECONDS * 1000) return false;
    let waiting = this.#waiting.get(domain);
    if (waiting === undefined) {
      waiting = new Map();
      this.#waiting.set(domain, waiting);
    }
    if (waiting.has(key)) return false;
    waiting.set(key, checked);
    return true;
  }

  /**
   * The findings to send `domain` now: none within a day of the last report.
   *
   * The oldest first, as many as one report holds: at most 50, and at most
   * `IMPLEMENTATION_REPORT_FINDINGS_MAX_BYTES` together. The rest wait for the next report. The
   * first always fits, so a waiting finding is sent in the end.
   */
  due(domain: string, options: { readonly now: Date }): readonly ImplementationFinding[] {
    const last = this.#lastReport.get(domain);
    if (last !== undefined && options.now.getTime() - last < IMPLEMENTATION_REPORT_INTERVAL_SECONDS * 1000) {
      return [];
    }
    const batch: ImplementationFinding[] = [];
    let bytes = 2;
    for (const finding of this.#waiting.get(domain)?.values() ?? []) {
      bytes += findingBytes(finding) + (batch.length === 0 ? 0 : 1);
      if (batch.length === IMPLEMENTATION_REPORT_MAX_FINDINGS || bytes > IMPLEMENTATION_REPORT_FINDINGS_MAX_BYTES) {
        break;
      }
      batch.push(finding);
    }
    return batch;
  }

  /**
   * Run `send`, which makes and sends a report about `domain` (from `due` to `sent`), once
   * every earlier one for that Company has finished: one at a time for each Company, whoever
   * flushes. What `send` returns or throws is the caller's; a failure lets the next one in.
   */
  exclusive<T>(domain: string, send: () => Promise<T>): Promise<T> {
    const result = (this.#sending.get(domain) ?? Promise.resolve()).then(send);
    const settled = result.then(
      () => undefined,
      () => undefined,
    );
    this.#sending.set(domain, settled);
    void settled.then(() => {
      if (this.#sending.get(domain) === settled) this.#sending.delete(domain);
    });
    return result;
  }

  /** A report with `findings` went to `domain`: they wait no longer. */
  sent(domain: string, findings: readonly ImplementationFinding[], options: { readonly now: Date }): void {
    const waiting = this.#waiting.get(domain);
    let reported = this.#reported.get(domain);
    if (reported === undefined) {
      reported = new Map();
      this.#reported.set(domain, reported);
    }
    for (const finding of findings) {
      const key = implementationFindingKey(finding);
      waiting?.delete(key);
      reported.set(key, options.now.getTime());
    }
    this.#lastReport.set(domain, options.now.getTime());
  }
}

export interface ImplementationFeedbackClientOptions {
  readonly reactor: ReactorPlatformView;
  readonly fetch?: typeof globalThis.fetch;
  /** The Personal Agent's `client_id`, the report's `iss`. */
  readonly clientId: string;
  /**
   * The `client_id` identifies a single User, as an agent that one person runs for themselves
   * does: such an agent sends no implementation report, since `iss` would identify the User.
   */
  readonly singleUser?: boolean;
  readonly maxResponseBytes?: number;
}

/**
 * Send implementation reports to a Company, outside any Session (§3.5, from 1.1).
 *
 * An agent whose `clientId` identifies a single User (`singleUser`) sends none, and neither
 * does one whose `pap.signer` signs blindly. Both report problems in feedback reports in a
 * Session (`FeedbackClient`) instead.
 *
 * The report is signed by `pap.signer` with the purpose `implementation_report`: a key from the
 * agent's `jwks_uri`, `ES256` or `PS384`, never a delegated key. The request carries no Session
 * header, access token or cookies, goes only where `pap.urlSafetyPolicy` allows, and a redirect
 * is refused: nothing is sent to the new URL.
 */
export class ImplementationFeedbackClient {
  readonly #reactor: ReactorPlatformView;
  readonly #fetch: typeof globalThis.fetch;
  readonly #clientId: string;
  readonly #singleUser: boolean;
  readonly #maxResponseBytes: number;

  constructor(options: ImplementationFeedbackClientOptions) {
    const limit = options.maxResponseBytes ?? 16 * 1024;
    if (!Number.isInteger(limit) || limit <= 0) throw new RangeError("maxResponseBytes must be positive");
    const fetcher = options.fetch ?? globalThis.fetch;
    if (!fetcher) throw new FeedbackError("fetch_unavailable", "A fetch implementation is required");
    this.#reactor = options.reactor;
    this.#fetch = fetcher;
    this.#clientId = options.clientId;
    this.#singleUser = options.singleUser ?? false;
    this.#maxResponseBytes = limit;
  }

  /**
   * Whether this Personal Agent may send implementation reports at all (§3.5): not with a
   * `client_id` that identifies a single User, nor with keys that sign blindly.
   */
  get allowed(): boolean {
    const signer = optionalContribution(this.#reactor, Signers, "signer") as
      | { readonly signsBlindly?: boolean }
      | undefined;
    return !this.#singleUser && signer?.signsBlindly !== true;
  }

  /**
   * `POST {organization.implementation_feedback_uri}` with one report: accepted (202).
   *
   * `FeedbackError` otherwise: `implementation_reports_not_allowed` before anything is signed
   * or sent when this agent sends none; the Company's `invalid_request`; `rate_limited` with
   * `Retry-After` in `details.retry_after` (§5.6); `redirect_refused`. `RangeError` for
   * findings a report can't carry (`checkImplementationFindings`, with `withheld`). Never
   * retried here.
   */
  async report(
    target: ImplementationFeedbackTarget,
    findings: readonly ImplementationFinding[],
    options: { readonly withheld?: Iterable<string>; readonly signal?: AbortSignal } = {},
  ): Promise<void> {
    if (!this.allowed) {
      throw new FeedbackError(
        "implementation_reports_not_allowed",
        "A Personal Agent whose keys sign blindly, or whose client_id identifies a single User, sends no implementation report",
      );
    }
    if (!versionDefines(target.protocol_version, IMPLEMENTATION_FEEDBACK_SINCE)) {
      throw new RangeError(
        `implementation reports are sent from ${IMPLEMENTATION_FEEDBACK_SINCE}: this Company is used at ${target.protocol_version}`,
      );
    }
    checkImplementationFindings(target, findings, options.withheld === undefined ? {} : { withheld: options.withheld });
    const claims = implementationReportClaims({
      clientId: this.#clientId,
      target,
      findings,
      now: this.#now(),
      randomBytes: (length) => firstContribution(this.#reactor, RandomSources, "random source").bytes(length),
    });
    const compact = await firstContribution(this.#reactor, Signers, "signer").sign(claims, {
      purpose: "implementation_report",
    });
    let url: URL;
    try {
      url = new URL(target.uri);
      await firstContribution(this.#reactor, UrlSafetyPolicies, "URL safety policy").assertSafe(url);
    } catch (cause) {
      throw new FeedbackError(
        cause instanceof PersonalAgentProtocolError ? cause.code : "unsafe_url",
        "the implementation feedback URL is not used",
        { cause },
      );
    }
    let response: Response;
    try {
      // No Session header, access token or cookies, whatever the host holds.
      response = await this.#fetch(url, {
        method: "POST",
        headers: { "Content-Type": IMPLEMENTATION_REPORT_CONTENT_TYPE },
        body: compact.reveal(),
        credentials: "omit",
        redirect: "manual",
        ...(options.signal === undefined ? {} : { signal: options.signal }),
      });
    } catch (cause) {
      throw new FeedbackError("request_failed", "the implementation report could not be sent", { cause });
    }
    await refuseRedirect(response, FeedbackError);
    if (response.status === 202) {
      await response.body?.cancel().catch(() => undefined);
      return;
    }
    const payload = await this.#payload(response);
    const details = refusalDetails(response, payload);
    throw new FeedbackError(
      refusalCode(response, payload, "implementation_report_refused"),
      "the company refused the implementation report",
      { statusCode: response.status, ...(Object.keys(details).length > 0 ? { details } : {}) },
    );
  }

  /**
   * Send the findings `reports` holds for the Company as one report, and return them: none,
   * and nothing sent, when none is waiting or a report went within a day. A refusal leaves
   * them waiting. Flushes that share `reports` take turns for a Company, so the second finds
   * what the first sent already gone.
   */
  async flush(
    target: ImplementationFeedbackTarget,
    reports: ImplementationReports,
    options: { readonly withheld?: Iterable<string>; readonly signal?: AbortSignal } = {},
  ): Promise<readonly ImplementationFinding[]> {
    return reports.exclusive(target.domain, async () => {
      const now = this.#now();
      const findings = reports.due(target.domain, { now });
      if (findings.length === 0) return [];
      await this.report(target, findings, options);
      reports.sent(target.domain, findings, { now });
      return findings;
    });
  }

  #now(): Date {
    return firstContribution(this.#reactor, Clocks, "clock").now();
  }

  async #payload(response: Response): Promise<unknown> {
    const bytes = await readLimited(response, this.#maxResponseBytes);
    if (bytes.byteLength === 0 || bytes.byteLength > this.#maxResponseBytes) return undefined;
    try {
      return parseJsonStrict(new TextDecoder().decode(bytes));
    } catch {
      return undefined;
    }
  }
}
