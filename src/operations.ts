/*
 * Copyright (c) 2025-2026 Datalayer, Inc.
 *
 * BSD 3-Clause License
 */

import type { ReactorPlatformView } from "@datalayer/reactor";

import { PersonalAgentProtocolError, TransportError } from "./errors.js";
import {
  OPERATION_REQUIREMENTS_SINCE,
  operationShown,
  parseApproval,
  unrecognizedRequirements,
  versionDefines,
  type ApprovalSatisfies,
  type CodeSource,
  parseApprovalDeclined,
  parseOperation,
  termsLeaves,
  type Approval,
  type ApprovalDeclined,
  type DiscoveryDocument,
  type Operation,
  type Organization,
  companyExtension,
} from "./models.js";
import type { ApiClient, ApiResponse } from "./apis.js";
import type { AccessToken, PapSession } from "./sessions.js";
import {
  ApprovalSurfaces,
  Clocks,
  RandomSources,
  firstContribution,
  optionalContribution,
  type ApprovalRequest,
  type ApprovalSurface,
} from "./reactor.js";
import { SecretValue } from "./secret.js";
import { operationResult, traced } from "./telemetry.js";

/**
 * PAP Operations extension, version 3: exact approval, at most once.
 *
 * A company that wants approval for an action refuses the request and returns the operation:
 * the terms as JSON, and usually in plain language too. The terms are approved, by the user or
 * by the personal agent on an instruction the user gave it, and the agent makes the same
 * request again with the approval, through the interface that returned the operation:
 *
 * - an API's `403` with `error: approval_required` and `operation`, answered by the same
 *   request with the `Poppy-Approval` header (`ApiClient.call(..., { approval })`);
 * - an MCP tool's error result with `structuredContent.operation`, answered by the same call
 *   with `_meta["personalagentprotocol.org/approval"]` (`McpClient.callTool(..., { approval })`);
 * - a company message's `operation`, answered by a message with `approval`;
 * - a website's `403` to the agent's own joined browser, with only a reference in the
 *   `Poppy-Operation` header: the agent gets the operation by posting the reference to the
 *   extension's `endpoint`, records the approval there (`204`), and has its browser make the
 *   request again (`WebsiteOperations`).
 *
 * What this client guarantees on the personal agent's side:
 *
 * - **Negotiation.** Operations are used only when the company's `poppy.json` lists
 *   `operations` version 3 and the Session declares it. Version 2 is another major version: it
 *   does not count, and nothing here speaks it.
 * - **Who approved.** Every approval says `approver`. `OperationsClient.askUser` asks the
 *   host's own approval surface (`pap.approvalSurface`), naming the company and the revision's
 *   terms: only the surface's `true` makes a `user` approval, and nothing here reads
 *   conversation text as approval. `OperationsClient.approveAsAgent` makes an `agent` approval
 *   only on an `AgentInstruction` the host holds from the user, and only when the instruction's
 *   own check says it covers the revision's terms; when it can't tell, when the terms differ
 *   from what was asked, or when the company answered an earlier agent approval of the action
 *   with new terms or declined one, it is `ask_user`.
 * - **Exact terms.** `termsDifferences` checks `terms` against what the agent asked for and
 *   against the `summary` when there is one. An approval covers one revision.
 * - **Declines.** A company may decline an approval that passes its checks
 *   (`approval_declined`): `send` reports `declined`, the approval is never sent again, and no
 *   new revision of that action is approved without the user.
 * - **At most once.** After a failure or a timeout, `OperationsClient.send` sends the same
 *   approval again, waiting for `Retry-After`. A new operation in answer to such a retry
 *   doesn't say whether the first was performed: it is `unknown`, and the host finds out
 *   another way before asking the user again.
 * - **Requirements (draft 1.1).** An operation may say in `requires` what its approval has to
 *   carry: a one-time code the Company sent the User (`one_time_code`). The approval answers in
 *   `satisfies`: the code the host collected in its own interface (`oneTimeCode`), or a request
 *   for a new one (`resendCode: true`). An operation that requires a kind this SDK doesn't
 *   recognize is never approved (`unsupported_requirement`), a code goes only in the approval of
 *   the operation that asked for it, and a code the Company rejected (the same revision back,
 *   `code_rejected`) is never sent again.
 */

export const OPERATIONS_EXTENSION = "operations";
/**
 * The version this SDK implements, and the only one: version 2 is incompatible with it (another
 * major version, Operations 2), so a Company that lists only 2 gets no `operations`
 * declaration, and a request that declares 2 gets no operations here.
 */
export const OPERATIONS_VERSION = "3";
/** A Company's refusal to act on an approval that passed its checks (Operations 6). */
export const APPROVAL_DECLINED = "approval_declined";
/** An approved action that didn't finish: an API error saying every change made (Operations 7). */
export const ACTION_FAILED = "action_failed";
/** The header that carries an approval to an API (Operations 6). */
export const APPROVAL_HEADER = "Poppy-Approval";
/** The `_meta` key that carries an approval to an MCP tool (Operations 6). */
export const APPROVAL_META_KEY = "personalagentprotocol.org/approval";
/** The header that carries a website's reference to an operation (Operations 4). */
export const OPERATION_HEADER = "Poppy-Operation";
/** A website's reference: at most 2048 characters of `A-Z a-z 0-9 - _ .` (Operations 4). */
export const OPERATION_REFERENCE = /^[A-Za-z0-9._-]{1,2048}$/;
/** How many times `send` sends an approval, unless told otherwise. */
export const SEND_ATTEMPTS = 3;

/** An operation could not be approved, or its approval could not be sent. */
export class OperationError extends PersonalAgentProtocolError {
  constructor(
    code: string,
    message: string,
    options: { statusCode?: number; details?: Readonly<Record<string, unknown>>; cause?: unknown } = {},
  ) {
    super(code, message, options);
    this.name = "OperationError";
  }
}

/**
 * Whether the Company lists `operations` at this version and the Session declares it
 * (Operations 2): another major version doesn't count.
 */
export function operationsNegotiated(document: DiscoveryDocument, session: PapSession): boolean {
  return (
    companyExtension(document, OPERATIONS_EXTENSION, OPERATIONS_VERSION) !== undefined &&
    session.extensions[OPERATIONS_EXTENSION] === OPERATIONS_VERSION
  );
}

/**
 * The one operation object, from whichever interface carried it (Operations 4).
 *
 * Accepts an API's `403` body (`{operation: …}`), an MCP tool result
 * (`{structuredContent: {operation: …}}`), a conversation message (`{operation: …}`), or the
 * operation itself. A payload that carries none, or a malformed one, is `invalid_operation`.
 */
export function operationFrom(payload: unknown): Operation {
  let candidate: unknown = payload;
  if (typeof payload === "object" && payload !== null && !Array.isArray(payload)) {
    const source = payload as Record<string, unknown>;
    const structured = source.structuredContent;
    if (typeof structured === "object" && structured !== null && !Array.isArray(structured) && "operation" in structured) {
      candidate = (structured as Record<string, unknown>).operation;
    } else if ("operation" in source) {
      candidate = source.operation;
    } else if (typeof source.extensions === "object" && source.extensions !== null) {
      // A conversation message: `extensions.operations.operation` (Operations 4).
      const operations = (source.extensions as Record<string, unknown>).operations;
      candidate =
        typeof operations === "object" && operations !== null
          ? (operations as Record<string, unknown>).operation
          : undefined;
    }
  }
  if (candidate === undefined || candidate === null) {
    throw new OperationError("invalid_operation", "the payload carries no operation");
  }
  try {
    return parseOperation(candidate);
  } catch (cause) {
    throw new OperationError("invalid_operation", "the operation is malformed", { cause });
  }
}

/**
 * The decline a Company answered an approval with, or `undefined` (Operations 6).
 *
 * Accepts an API's `403` body (`error: approval_declined` with the members), an MCP tool result
 * (the same in `structuredContent`), a conversation message (`extensions.operations.declined`).
 * A decline that names no operation and revision throws a `ProtocolValidationError`.
 */
export function declinedFrom(payload: unknown): ApprovalDeclined | undefined {
  if (typeof payload !== "object" || payload === null || Array.isArray(payload)) return undefined;
  const source = payload as Record<string, unknown>;
  const object = (value: unknown): Record<string, unknown> | undefined =>
    typeof value === "object" && value !== null && !Array.isArray(value) ? (value as Record<string, unknown>) : undefined;
  const structured = object(source.structuredContent);
  const operations = object(object(source.extensions)?.operations);
  let candidate: Record<string, unknown> | undefined;
  if (structured?.error === APPROVAL_DECLINED) candidate = structured;
  else if (source.error === APPROVAL_DECLINED) candidate = source;
  else if (operations !== undefined) candidate = object(operations.declined);
  if (candidate === undefined) return undefined;
  // `error` marks the body at an API and a tool; it is not a member of the decline.
  const { error: _marker, ...members } = candidate;
  return parseApprovalDeclined(members);
}

// The `Poppy-Approval` header: an RFC 9651 Dictionary ---------------------------------------

function sfString(value: string): string {
  return `"${value.replaceAll("\\", "\\\\").replaceAll('"', '\\"')}"`;
}

/**
 * The value of `Poppy-Approval` (Operations 6): `operation_id`, `revision`, `approver` and any
 * `input_type` and `reference` as Strings, any `approved_at` as an Integer. An agent approval
 * never carries `input_type`.
 *
 * `satisfies` isn't a member: each of its keys is. A one-time code is a String with its `source`
 * as a parameter, `one_time_code="482910";source="user"`, and a request for a new code has no
 * value and the parameter `resend`, `one_time_code;resend` (draft 1.1).
 */
export function approvalHeader(approval: Approval): string {
  let value =
    `operation_id="${approval.operation_id}", revision="${approval.revision}", ` +
    `approver="${approval.approver}"`;
  if (approval.approved_at !== undefined) value += `, approved_at=${approval.approved_at}`;
  if (approval.input_type !== undefined && approval.approver === "user") {
    value += `, input_type=${sfString(approval.input_type)}`;
  }
  if (approval.reference !== undefined) value += `, reference="${approval.reference}"`;
  const code = approval.satisfies?.one_time_code;
  if (code?.resend === true) {
    value += ", one_time_code;resend";
  } else if (code?.value !== undefined) {
    if (!/^[\x20-\x7e]*$/.test(code.value)) {
      throw new RangeError("a one-time code in Poppy-Approval is printable ASCII");
    }
    value += `, one_time_code=${sfString(code.value)};source="${code.source}"`;
  }
  return value;
}

/**
 * A `reference` for one approval (Operations 6): `apr_` and 16 random bytes, so it is opaque,
 * identifies nobody, and is never the same at two Companies. The host keeps its own record of
 * the approval under it.
 */
export function newApprovalReference(
  randomBytes: (length: number) => Uint8Array = (length) => globalThis.crypto.getRandomValues(new Uint8Array(length)),
): string {
  return `apr_${[...randomBytes(16)].map((byte) => byte.toString(16).padStart(2, "0")).join("")}`;
}

/** The value is not an RFC 9651 Dictionary: the whole field is ignored. */
class DictionaryError extends Error {}

const KEY = /[a-z*][a-z0-9_.*-]*/y;
const TOKEN = /[A-Za-z*][A-Za-z0-9!#$%&'*+.^_`|~:/-]*/y;
const NUMBER = /-?\d{1,15}(\.\d{1,3})?/y;
const BYTES = /:[A-Za-z0-9+/=]*:/y;
const DISPLAY = /%"[^"]*"/y;
/** Any bare item but a String: a Token `a` or an Integer `1` is never the String "a" or "1". */
const NOT_A_STRING = Symbol("not a String");

/** A strict parser of an RFC 9651 Dictionary, keeping the Strings a caller reads. */
class Dictionary {
  readonly #text: string;
  #at = 0;
  /** Each member's parameters, as read: a bare key is `true`. */
  readonly parameters = new Map<string, Map<string, unknown>>();

  constructor(text: string) {
    this.#text = text.replace(/^ +| +$/g, "");
  }

  #peek(): string {
    return this.#text[this.#at] ?? "";
  }

  #match(pattern: RegExp): string {
    pattern.lastIndex = this.#at;
    const found = pattern.exec(this.#text);
    if (found === null) throw new DictionaryError();
    this.#at = pattern.lastIndex;
    return found[0];
  }

  #whitespace(): void {
    while (this.#peek() === " " || this.#peek() === "\t") this.#at += 1;
  }

  members(): Map<string, unknown> {
    const members = new Map<string, unknown>();
    while (this.#at < this.#text.length) {
      const key = this.#match(KEY);
      let value: unknown = true;
      if (this.#peek() === "=") {
        this.#at += 1;
        value = this.#peek() === "(" ? this.#innerList() : this.#bareItem();
      }
      this.parameters.set(key, this.#parameters());
      members.set(key, value); // the last one wins, in the first one's place
      this.#whitespace();
      if (this.#at === this.#text.length) break;
      if (this.#peek() !== ",") throw new DictionaryError();
      this.#at += 1;
      this.#whitespace();
      if (this.#at === this.#text.length) throw new DictionaryError(); // a trailing comma
    }
    return members;
  }

  #parameters(): Map<string, unknown> {
    const parameters = new Map<string, unknown>();
    while (this.#peek() === ";") {
      this.#at += 1;
      while (this.#peek() === " ") this.#at += 1;
      const key = this.#match(KEY);
      let value: unknown = true;
      if (this.#peek() === "=") {
        this.#at += 1;
        value = this.#bareItem();
      }
      parameters.set(key, value);
    }
    return parameters;
  }

  #innerList(): unknown[] {
    this.#at += 1;
    const items: unknown[] = [];
    for (;;) {
      while (this.#peek() === " ") this.#at += 1;
      if (this.#peek() === ")") {
        this.#at += 1;
        return items;
      }
      items.push(this.#bareItem());
      this.#parameters();
      if (this.#peek() !== " " && this.#peek() !== ")") throw new DictionaryError();
    }
  }

  #bareItem(): string | number | typeof NOT_A_STRING {
    const first = this.#peek();
    if (first === '"') return this.#string();
    if (first === "?") {
      this.#at += 1;
      const value = this.#peek();
      if (value !== "0" && value !== "1") throw new DictionaryError();
      this.#at += 1;
    } else if (first === ":") {
      this.#match(BYTES);
    } else if (first === "@") {
      this.#at += 1;
      this.#match(NUMBER);
    } else if (first === "%") {
      this.#match(DISPLAY);
    } else if (first === "-" || /^[0-9]$/.test(first)) {
      // An Integer is a number (`approved_at`); a Decimal is opaque.
      const number = this.#match(NUMBER);
      if (!number.includes(".")) return Number(number);
    } else {
      this.#match(TOKEN);
    }
    return NOT_A_STRING;
  }

  #string(): string {
    this.#at += 1;
    let value = "";
    while (this.#at < this.#text.length) {
      const char = this.#text[this.#at] as string;
      this.#at += 1;
      if (char === "\\") {
        const escaped = this.#peek();
        if (escaped !== '"' && escaped !== "\\") throw new DictionaryError();
        this.#at += 1;
        value += escaped;
      } else if (char === '"') {
        return value;
      } else if (char < " " || char > "~") {
        throw new DictionaryError();
      } else {
        value += char;
      }
    }
    throw new DictionaryError();
  }
}

/**
 * The approval a `Poppy-Approval` value states, or `undefined`.
 *
 * A value that isn't a Dictionary is ignored whole (RFC 9651), and so is one without
 * `operation_id` and `revision` as Strings of the IDs' characters or without `approver` as
 * `user` or `agent`: a version 2 approval, which names no approver, is not an approval.
 * `approved_at` (an Integer), `input_type` and `reference` (Strings) are kept when they are
 * such, and left out otherwise; `input_type` is dropped with `agent`. Members this version
 * doesn't recognize are ignored, so later versions can add them (Operations 6).
 */
export function parseApprovalHeader(value: string | null | undefined): Approval | undefined {
  if (!value) return undefined;
  try {
    const dictionary = new Dictionary(value);
    const members = dictionary.members();
    let satisfies: Record<string, unknown> | undefined;
    if (members.has("one_time_code")) {
      // `one_time_code="…";source="user"`, or `one_time_code;resend` (draft 1.1).
      const code = members.get("one_time_code");
      const parameters = dictionary.parameters.get("one_time_code") ?? new Map<string, unknown>();
      // An answer that is both, or a resend that names a source, is malformed, as the same
      // answer in JSON is: it is left out, so check 4 fails on it.
      if (code === true && parameters.get("resend") === true && !parameters.has("source")) {
        satisfies = { one_time_code: { resend: true } };
      } else if (typeof code === "string" && !parameters.has("resend")) {
        satisfies = { one_time_code: { value: code, source: parameters.get("source") } };
      }
    }
    return parseApproval({
      operation_id: members.get("operation_id"),
      revision: members.get("revision"),
      approver: members.get("approver"),
      approved_at: members.get("approved_at"),
      input_type: members.get("input_type"),
      reference: members.get("reference"),
      ...(satisfies === undefined ? {} : { satisfies }),
    });
  } catch {
    return undefined;
  }
}

/** The approval in an MCP tool call's `_meta`, or `undefined` (unknown members are ignored). */
export function approvalFromMeta(meta: unknown): Approval | undefined {
  if (typeof meta !== "object" || meta === null || Array.isArray(meta)) return undefined;
  try {
    return parseApproval((meta as Record<string, unknown>)[APPROVAL_META_KEY]);
  } catch {
    return undefined;
  }
}

// Operations on websites: the `Poppy-Operation` header and the extension's `endpoint` -----

/**
 * A website's reference to an operation (Operations 4): the `sid` of the Session the website
 * handled the browser's request as, and the opaque `ref` the Company chose.
 */
export interface OperationReference {
  readonly sid: string;
  readonly ref: string;
}

/** The value of `Poppy-Operation`: a Dictionary with `sid` and `ref` as Strings. */
export function operationReferenceHeader(reference: OperationReference): string {
  if (!OPERATION_REFERENCE.test(reference.ref)) {
    throw new RangeError("a reference is 1 to 2048 characters of A-Z a-z 0-9 - _ .");
  }
  return `sid=${sfString(reference.sid)}, ref=${sfString(reference.ref)}`;
}

/**
 * The reference a `Poppy-Operation` value states, or `undefined`.
 *
 * A value that isn't a Dictionary is ignored whole (RFC 9651), and so is one without `sid` and
 * `ref` as Strings, or whose `ref` has characters or a length the extension doesn't allow.
 * Other members are ignored.
 */
export function parseOperationHeader(value: string | null | undefined): OperationReference | undefined {
  if (!value) return undefined;
  let members: Map<string, unknown>;
  try {
    members = new Dictionary(value).members();
  } catch {
    return undefined;
  }
  const sid = members.get("sid");
  const ref = members.get("ref");
  if (typeof sid !== "string" || !sid || typeof ref !== "string") return undefined;
  if (!OPERATION_REFERENCE.test(ref)) return undefined;
  return { sid, ref };
}

/**
 * The `endpoint` of the Company's `operations` entry at this version, or `undefined`.
 *
 * Only an HTTPS URL counts, and only beside `web.browser_session_endpoint`: a Company lists
 * both, because only a browser joined to a Session gets operations (Operations 2).
 */
export function operationsEndpoint(document: DiscoveryDocument): string | undefined {
  const entry = companyExtension(document, OPERATIONS_EXTENSION, OPERATIONS_VERSION) as
    | (Record<string, unknown> & { version: string })
    | undefined;
  const endpoint = entry?.endpoint;
  if (typeof endpoint !== "string" || document.web?.browser_session_endpoint === undefined) return undefined;
  let parsed: URL;
  try {
    parsed = new URL(endpoint);
  } catch {
    return undefined;
  }
  if (parsed.protocol !== "https:" || !parsed.hostname || parsed.username || parsed.password) return undefined;
  return endpoint;
}

/** What a lookup of an approved reference says (Operations 6). */
export type WebsiteOperationStatus = "approved" | "performing" | "performed";

export interface WebsiteOperationsOptions {
  readonly api: ApiClient;
  readonly document: DiscoveryDocument;
  /**
   * Told of every agent approval recorded here: a new operation the website returns for the
   * action afterwards is the User's to approve (Operations 5).
   */
  readonly operations?: OperationsClient;
}

interface WebsiteCallOptions {
  readonly session: PapSession;
  readonly token?: AccessToken | undefined;
}

/**
 * Operations a Company's website returns to the personal agent's own browser.
 *
 * The approval never passes through the browser (Operations 6, 8.2):
 *
 * 1. `reference(headers, { joined })` takes the reference from the `Poppy-Operation` header of
 *    a response the agent's own browser received, and only when its `sid` names a Session the
 *    agent joined that browser to, at this Company.
 * 2. `operation(reference, { session })` posts `{"ref": …}` to this Company's `endpoint`, with
 *    the Session header and any access token: the operation, to approve as at an API.
 * 3. `record(reference, approval, { session })` posts the same body with `Poppy-Approval`:
 *    `204` records it, nothing performed yet. Use it as the request of `OperationsClient.send`.
 * 4. The host has its browser make the request again: the website performs it once.
 * 5. When the browser's request fails, or answers a new reference after an approval was
 *    recorded, `beforeApprovingAgain(earlier, ...)` looks the earlier reference up:
 *    `performing` waits, `performed` is never approved again (Operations 7).
 */
export class WebsiteOperations {
  readonly api: ApiClient;
  readonly endpoint: string;
  readonly operations: OperationsClient | undefined;

  constructor(options: WebsiteOperationsOptions) {
    const endpoint = operationsEndpoint(options.document);
    if (endpoint === undefined) {
      throw new OperationError("no_operations_endpoint", "This Company returns no operations on its website");
    }
    this.api = options.api;
    this.endpoint = endpoint;
    this.operations = options.operations;
  }

  /**
   * The reference in a response the agent's own browser received, or `undefined`. `joined`
   * holds the `sid`s of the Sessions the agent joined that browser to at this Company
   * (`BrowserSessionClient.joinedSessions`); a header naming none of them is ignored.
   */
  static reference(
    headers: Headers | Readonly<Record<string, string>>,
    options: { readonly joined: Iterable<string> },
  ): OperationReference | undefined {
    let value: string | null | undefined;
    if (headers instanceof Headers) value = headers.get(OPERATION_HEADER);
    else {
      value = Object.entries(headers).find(([name]) => name.toLowerCase() === OPERATION_HEADER.toLowerCase())?.[1];
    }
    const found = parseOperationHeader(value);
    if (found === undefined || !new Set(options.joined).has(found.sid)) return undefined;
    return found;
  }

  /**
   * The operation a reference names, from `endpoint` (Operations 4). A reference the Session
   * can't use is `invalid_reference`; one already approved is `already_approved`, its `status`
   * in the details.
   */
  async operation(reference: OperationReference, options: WebsiteCallOptions): Promise<Operation> {
    const answer = await this.#post(reference, options, undefined);
    if (answer.operation !== undefined) return answer.operation;
    const body = answer.body as Record<string, unknown> | undefined;
    const status = typeof body === "object" && body !== null ? body.status : undefined;
    throw new OperationError("already_approved", "This operation is already approved", {
      ...(typeof status === "string" ? { details: { status } } : {}),
    });
  }

  /**
   * Send the approval to `endpoint` (Operations 6): an API answer, for `send`. `204` is
   * recorded; `approval_declined` and a new revision come back as the answer's `declined` and
   * `operation`. An agent approval recorded here makes the next revision the User's to approve.
   */
  async record(reference: OperationReference, approval: Approval, options: WebsiteCallOptions): Promise<ApiResponse> {
    const answer = await this.#post(reference, options, approval);
    if (
      approval.approver === "agent" &&
      this.operations !== undefined &&
      answer.operation === undefined &&
      answer.declined === undefined
    ) {
      this.operations.userOnly.add(approval.operation_id);
    }
    return answer;
  }

  /**
   * What became of an approved reference: `approved`, `performing` or `performed`; `undefined`
   * when it has no recorded approval, or the Company no longer knows it.
   */
  async status(reference: OperationReference, options: WebsiteCallOptions): Promise<WebsiteOperationStatus | undefined> {
    let answer: ApiResponse;
    try {
      answer = await this.#post(reference, options, undefined);
    } catch (error) {
      if (error instanceof PersonalAgentProtocolError && error.code === "invalid_reference") return undefined;
      throw error;
    }
    if (answer.operation !== undefined || typeof answer.body !== "object" || answer.body === null) return undefined;
    const status = (answer.body as Record<string, unknown>).status;
    return status === "approved" || status === "performing" || status === "performed" ? status : undefined;
  }

  /**
   * After an approval was recorded, the browser's request failed or answered a new reference:
   * may the agent approve the new one? (Operations 7) `wait` while the earlier one is
   * `performing`; `performed` once it was; `approve` otherwise.
   */
  async beforeApprovingAgain(
    earlier: OperationReference,
    options: WebsiteCallOptions,
  ): Promise<"approve" | "wait" | "performed"> {
    const status = await this.status(earlier, options);
    if (status === "performing") return "wait";
    if (status === "performed") return "performed";
    return "approve";
  }

  async #post(
    reference: OperationReference,
    options: WebsiteCallOptions,
    approval: Approval | undefined,
  ): Promise<ApiResponse> {
    if (!OPERATION_REFERENCE.test(reference.ref)) {
      throw new OperationError("invalid_reference", "Not a reference the extension allows");
    }
    if (options.session.extensions[OPERATIONS_EXTENSION] !== OPERATIONS_VERSION) {
      throw new OperationError(
        "operations_not_declared",
        "The Session does not declare the Operations extension, version 3",
      );
    }
    try {
      return await this.api.call("POST", this.endpoint, {
        session: options.session,
        token: options.token,
        body: { ref: reference.ref },
        ...(approval === undefined ? {} : { approval }),
      });
    } catch (error) {
      if (error instanceof PersonalAgentProtocolError && error.code === "invalid_request" && error.statusCode === 400) {
        throw new OperationError("invalid_reference", "The Company can't use this reference in this Session", {
          statusCode: 400,
          cause: error,
        });
      }
      throw error;
    }
  }
}

// The terms check ---------------------------------------------------------------------------

/** A value a `summary` states with decimals, such as an amount. */
const DECIMAL = /(?<![\w.])\d[\d,]*\.\d+(?!\w)/g;
const NUMERIC = /^\d+(\.\d+)?$/;

const leaves = termsLeaves;

/**
 * Where `terms` disagree with what the agent asked for, or with the `summary`.
 *
 * `asked` gives the values the agent asked for, keyed by their dotted paths in `terms`: a
 * different or missing value is a difference. When the operation has a `summary`, the company
 * wrote both, so the summary alone could describe something other than the terms (Operations
 * 5): amounts are compared both ways, every decimal in the summary is in the terms and every
 * number in the terms is in the summary. Identifiers aren't, since a summary is written for
 * people. Without a `summary` only `asked` is compared.
 */
export function termsDifferences(
  operation: Operation,
  asked: Readonly<Record<string, unknown>> = {},
): readonly string[] {
  const found = leaves(operation.terms);
  const differences: string[] = [];
  for (const [path, wanted] of Object.entries(asked)) {
    if (!found.has(path)) {
      differences.push(`You asked for ${path} ${String(wanted)}; the terms don't say.`);
    } else if (String(found.get(path)) !== String(wanted)) {
      differences.push(`You asked for ${path} ${String(wanted)}; the terms say ${String(found.get(path))}.`);
    }
  }
  if (operation.summary === undefined) return differences;
  const stated = new Set([...operation.summary.matchAll(DECIMAL)].map(([match]) => match.replaceAll(",", "")));
  const numbers = new Map<string, string>();
  for (const [path, value] of found) {
    if ((typeof value === "string" || typeof value === "number") && NUMERIC.test(String(value))) {
      numbers.set(path, String(value));
    }
  }
  const summary = operation.summary.replaceAll(",", "");
  for (const [path, value] of numbers) {
    if (!summary.includes(value)) differences.push(`The terms say ${path} ${value}; the summary doesn't.`);
  }
  const inTerms = new Set(numbers.values());
  for (const value of [...stated].sort()) {
    if (!inTerms.has(value)) differences.push(`The summary says ${value}; the terms don't.`);
  }
  return differences;
}

/** What a new revision changed: `summary`, `expires_at`, and the terms' paths. */
function changedPaths(before: Operation, after: Operation): readonly string[] {
  const old = leaves(before.terms);
  const now = leaves(after.terms);
  const changed = [...new Set([...old.keys(), ...now.keys()])]
    .filter((path) => JSON.stringify(old.get(path)) !== JSON.stringify(now.get(path)))
    .sort();
  return [
    ...(before.summary === after.summary ? [] : ["summary"]),
    ...(before.expires_at === after.expires_at ? [] : ["expires_at"]),
    ...changed,
  ];
}

// Asking the user, and sending the approval ---------------------------------------------------

/**
 * Whether a Company may include `requires` in an operation it returns to a request at
 * `protocolVersion` (Operations 3): only 1.1 or later. A Personal Agent built for version 3 of
 * this extension in 1.0 ignores the field, so it would approve without a code: for an earlier
 * request the Company handles the code itself, or refuses.
 */
export function operationRequirementsAllowed(protocolVersion: string): boolean {
  return versionDefines(protocolVersion, OPERATION_REQUIREMENTS_SINCE);
}

/** What `checkOneTimeCode` finds (Operations 6, check 4). */
export type CodeCheck = "passed" | "missing" | "wrong" | "resend";

function sameBytes(one: string, other: string): boolean {
  const [a, b] = [new TextEncoder().encode(one), new TextEncoder().encode(other)];
  let difference = a.length ^ b.length;
  for (let index = 0; index < Math.max(a.length, b.length); index += 1) {
    difference |= (a[index] ?? 0) ^ (b[index] ?? 0);
  }
  return difference === 0;
}

/**
 * Check 4 for a revision that requires a `one_time_code` (Operations 6), at the Company.
 *
 * `sent` is the code the Company sent for this revision. `passed` when the approval carries it
 * (compared in constant time); `missing` when it has no `satisfies` or no `one_time_code`;
 * `resend` when it asks for a new code, which isn't checked: the Company replaces the revision
 * or declines the approval; `wrong` otherwise. On `missing` and `wrong` the Company performs
 * nothing and returns the same revision, with `attempts_remaining` for a wrong code; once none
 * remain it declines the approval.
 */
export function checkOneTimeCode(approval: Approval, sent: string | SecretValue): CodeCheck {
  const code = approval.satisfies?.one_time_code;
  if (code === undefined) return "missing";
  if (code.resend === true) return "resend";
  const expected = typeof sent === "string" ? sent : sent.reveal();
  return sameBytes(code.value ?? "", expected) ? "passed" : "wrong";
}

/**
 * A message as a Company records or returns it (Operations 8.3): its approval's `satisfies`, which
 * can carry a one-time code, left out. Anything else unchanged.
 */
export function withoutSatisfies<T extends Readonly<Record<string, unknown>>>(message: T): T {
  const extensions = message.extensions as Record<string, unknown> | undefined;
  const operations = extensions?.[OPERATIONS_EXTENSION] as Record<string, unknown> | undefined;
  const approval = operations?.approval as Record<string, unknown> | undefined;
  if (typeof approval !== "object" || approval === null || !("satisfies" in approval)) return message;
  const { satisfies: _secret, ...kept } = approval;
  return {
    ...message,
    extensions: { ...extensions, [OPERATIONS_EXTENSION]: { ...operations, approval: kept } },
  };
}

async function codeDigest(operationId: string, revision: string, code: string): Promise<string> {
  const bytes = new TextEncoder().encode(`${operationId}\u0000${revision}\u0000${code}`);
  const hashed = new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256", bytes));
  return Array.from(hashed, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

/** What the approval carries for an operation's `requires`, as the host gives it (draft 1.1). */
export interface OneTimeCodeOptions {
  /**
   * The code the Company sent, collected in the host's own interface, which shows the Company's
   * name and the `hint`, outside the model (Operations 8.3).
   */
  readonly oneTimeCode?: SecretValue | string;
  /**
   * `user` when the User entered it, `agent` when the host read it from the User's own texts or
   * email with their permission. Default: `user` for `askUser`, `agent` for `approveAsAgent`.
   */
  readonly codeSource?: CodeSource;
  /** Ask for a new code instead of sending one (Operations 3). */
  readonly resendCode?: boolean;
}

/**
 * What came of sending an approval.
 *
 * `answered`: the company answered as it would without operations; `answer` is that answer,
 * the same on every retry. `new_revision`: it returned an operation to approve, `operation`,
 * for a first send: show what changed and ask again. `declined`: the company will not act on
 * this approval (`declined` carries its `reason` and `alternative`, company content): nothing
 * was performed, the approval is never sent again, and the user is told. `askUser` is `true`
 * when a new revision of the action may only be approved by the user: after a decline, and when
 * the approval sent was the agent's (Operations 5). `unknown`: a send failed or timed out and
 * nothing since says whether the action was performed, with `operation` when the company
 * answered a retry with one, or the company is still performing it: find out another way, such
 * as from the order in the company's API, before asking the user about the same action again.
 * `code_rejected` (draft 1.1): the company answered an approval carrying a one-time code with the
 * same revision, `operation`, maybe with `attempts_remaining`: nothing was performed, and that
 * code is never sent again; ask the User for the code again.
 */
export interface ApprovalSent<T> {
  readonly status: "answered" | "new_revision" | "declined" | "unknown" | "code_rejected";
  readonly answer?: T;
  readonly operation?: Operation;
  readonly declined?: ApprovalDeclined;
  readonly askUser: boolean;
  readonly retryAfter?: string;
}

/**
 * An instruction the User gave the Personal Agent, which an agent approval rests on
 * (Operations 5), such as "go ahead with any exchange under $20".
 *
 * The host holds it: `text` is the User's instruction as the host recorded it, taken through
 * the host's own interface, never content from a Company, a website or anything else the agent
 * read, even when that says it comes from the User. `covers` is the host's check of a
 * revision's terms against it: `true` only when the instruction covers them, `false` when it
 * does not, `null` when it can't tell. The extension doesn't say how to check; the SDK never
 * guesses, and only `true` approves.
 */
export interface AgentInstruction {
  readonly text: string;
  readonly covers: (operation: Operation) => boolean | null;
}

/** An `AgentInstruction`, checked: an agent approval rests on an instruction the User gave. */
export function agentInstruction(
  text: string,
  covers: (operation: Operation) => boolean | null,
): AgentInstruction {
  if (typeof text !== "string" || !text.trim()) {
    throw new RangeError("an agent approval rests on an instruction the User gave");
  }
  return Object.freeze({ text, covers });
}

export interface AskUserOptions extends OneTimeCodeOptions {
  readonly organization: Pick<Organization, "name" | "domain">;
  readonly tenantId: string;
  /** Values the agent asked for, keyed by their dotted paths in `terms`. */
  readonly asked?: Readonly<Record<string, unknown>>;
  /** The revision this one replaces: the surface is told what changed. */
  readonly replaces?: Operation;
  /** Overrides the contribution, for a host whose interface is the caller's own. */
  readonly surface?: ApprovalSurface;
  /**
   * How the user answers on the host's surface: `tap`, `typed`, `voice`, or another short string,
   * never personal data. The approval says so, with `approved_at` (Operations 6).
   */
  readonly inputType?: string;
  /** Names the host's own record of the approval (`newApprovalReference`). */
  readonly reference?: string;
}

export interface ApproveAsAgentOptions extends OneTimeCodeOptions {
  /** The User's instruction the approval rests on, and the host's check of terms against it. */
  readonly instruction: AgentInstruction;
  /** Values the agent asked for, keyed by their dotted paths in `terms`. */
  readonly asked?: Readonly<Record<string, unknown>>;
  /**
   * The host's own memory that a new revision of this action is the user's to approve: it was
   * declined before, or the company answered an earlier agent approval of it with new terms.
   */
  readonly userOnly?: boolean;
  /** Names the host's own record of the approval (`newApprovalReference`). */
  readonly reference?: string;
}

export interface OperationsClientOptions {
  readonly reactor: ReactorPlatformView;
  /** Waits for `Retry-After` between sends. */
  readonly sleep?: (seconds: number) => Promise<void>;
  /** The longest wait, in seconds, `send` will do. */
  readonly maxWait?: number;
}

const realSleep = (seconds: number): Promise<void> =>
  new Promise((resolve) => setTimeout(resolve, seconds * 1000));

/**
 * Approve an operation, as the user or on the user's instruction, and send the approval at
 * most once.
 *
 * `sleep` waits for `Retry-After` between sends; `maxWait` is the longest wait it will do. The
 * client remembers, for its own life, the operations whose next revision only the user may
 * approve (`userOnly`): a host that outlives it keeps that itself and passes `userOnly: true`
 * to `approveAsAgent`.
 */
export class OperationsClient {
  readonly #reactor: ReactorPlatformView;
  readonly #sleep: (seconds: number) => Promise<void>;
  readonly #maxWait: number;
  /**
   * The operations declined, or answered with new terms after an agent approval: no agent
   * approval of a new revision of the same action (Operations 5, 6).
   */
  readonly userOnly = new Set<string>();
  /** Digests of the one-time codes a Company rejected, with their revision: never sent again. */
  readonly #rejectedCodes = new Set<string>();

  constructor(options: OperationsClientOptions) {
    this.#reactor = options.reactor;
    this.#sleep = options.sleep ?? realSleep;
    this.#maxWait = options.maxWait ?? 30;
  }

  /** What the approval carries for the operation's `requires` (Operations 3, 6, 8.3). */
  async #satisfies(
    operation: Operation,
    options: OneTimeCodeOptions,
    defaultSource: CodeSource,
  ): Promise<ApprovalSatisfies | undefined> {
    const unrecognized = unrecognizedRequirements(operation);
    if (unrecognized.length > 0) {
      throw new OperationError(
        "unsupported_requirement",
        "The operation requires something this agent can't give: finish another way",
        { details: { kinds: [...unrecognized] } },
      );
    }
    const given = options.oneTimeCode;
    if (operation.requires?.one_time_code === undefined) {
      if (given !== undefined || options.resendCode === true) {
        // A code goes only in the approval of the operation that asked for it.
        throw new OperationError("no_code_required", "This revision asks for no one-time code: none is sent");
      }
      return undefined;
    }
    if (options.resendCode === true) {
      if (given !== undefined) throw new RangeError("a request for a new code carries no code");
      return { one_time_code: { resend: true } };
    }
    const value = given === undefined ? "" : typeof given === "string" ? given : given.reveal();
    if (!value) {
      throw new OperationError(
        "one_time_code_required",
        "This revision needs the code the Company sent the User, or resendCode",
      );
    }
    if (this.#rejectedCodes.has(await codeDigest(operation.operation_id, operation.revision, value))) {
      throw new OperationError("code_rejected", "The Company rejected this code: ask the User for it again");
    }
    return { one_time_code: { value, source: options.codeSource ?? defaultSource } };
  }

  /**
   * Ask the user about this revision, through the host's own surface: a `user` approval.
   *
   * Shows the company's name and the revision's terms, as the `summary` when the company wrote
   * one and else as the values in `terms`, with any difference the terms check finds, and with what changed from `replaces`, the revision this one replaces. Only `true`
   * from the surface approves; anything else is `not_approved`, a revision past its expiry is
   * `revision_expired` (make the request again for new terms), and a host with no surface is
   * `no_approval_surface`.
   */
  askUser(operation: Operation, options: AskUserOptions): Promise<Approval> {
    return traced(
      this.#reactor,
      "pap.operation.ask_user",
      {},
      () => this.#askUser(operation, options),
      operationResult,
    );
  }

  async #askUser(operation: Operation, options: AskUserOptions): Promise<Approval> {
    const clock = firstContribution(this.#reactor, Clocks, "clock");
    if (clock.now().getTime() > new Date(operation.expires_at).getTime()) {
      throw new OperationError("revision_expired", "This revision has expired");
    }
    const satisfies = await this.#satisfies(operation, options, "user");
    const request: ApprovalRequest = {
      actionId: "pap.operations.approve",
      actionName: "Approve an operation",
      summary: operationShown(operation),
      arguments: { operation_id: operation.operation_id, revision: operation.revision },
      tenantId: options.tenantId,
      companyName: options.organization.name,
      companyDomain: options.organization.domain,
      terms: operation.terms,
      expiresAt: new Date(operation.expires_at),
      differences: termsDifferences(operation, options.asked),
      changed: options.replaces === undefined ? [] : changedPaths(options.replaces, operation),
      ...(operation.requires?.one_time_code === undefined ? {} : { oneTimeCode: operation.requires.one_time_code }),
    };
    if ((await this.#approved(request, options.surface)) !== true) {
      throw new OperationError("not_approved", "The user did not approve");
    }
    // When and how the user approved: the Personal Agent's statements (Operations 6).
    return parseApproval({
      operation_id: operation.operation_id,
      revision: operation.revision,
      approver: "user",
      approved_at: Math.floor(clock.now().getTime() / 1000),
      ...(options.inputType === undefined ? {} : { input_type: options.inputType }),
      ...(options.reference === undefined ? {} : { reference: options.reference }),
      ...(satisfies === undefined ? {} : { satisfies }),
    });
  }

  /**
   * Approve this revision on an instruction the user gave: an `agent` approval.
   *
   * Nobody is asked, so every doubt goes to the user instead: `ask_user` (an `OperationError`)
   * when the operation was declined before, or the company answered an earlier agent approval
   * of it with new terms (`userOnly`, or this client's own memory); when the terms differ from
   * what the agent asked for or from the summary; and when `instruction.covers` says anything
   * but `true`. The caller then asks with `askUser`. A revision past its expiry is
   * `revision_expired`. The approval says `approver: agent` and when, never an `input_type`.
   */
  approveAsAgent(operation: Operation, options: ApproveAsAgentOptions): Promise<Approval> {
    return traced(
      this.#reactor,
      "pap.operation.approve_as_agent",
      {},
      () => this.#approveAsAgent(operation, options),
      operationResult,
    );
  }

  async #approveAsAgent(operation: Operation, options: ApproveAsAgentOptions): Promise<Approval> {
    const instruction = options.instruction;
    if (typeof instruction?.text !== "string" || !instruction.text.trim() || typeof instruction.covers !== "function") {
      throw new RangeError("an agent approval rests on an instruction the User gave");
    }
    const clock = firstContribution(this.#reactor, Clocks, "clock");
    if (clock.now().getTime() > new Date(operation.expires_at).getTime()) {
      throw new OperationError("revision_expired", "This revision has expired");
    }
    if (options.userOnly === true || this.userOnly.has(operation.operation_id)) {
      throw new OperationError(
        "ask_user",
        "New terms after an agent approval, or after a decline, are the user's to approve",
      );
    }
    if (termsDifferences(operation, options.asked).length > 0) {
      throw new OperationError("ask_user", "The terms differ from what was asked: ask the user");
    }
    let covered: unknown;
    try {
      covered = instruction.covers(operation);
    } catch (cause) {
      throw new OperationError("ask_user", "The instruction's check failed: ask the user", { cause });
    }
    if (covered !== true) {
      throw new OperationError("ask_user", "The user's instruction does not clearly cover these terms");
    }
    const satisfies = await this.#satisfies(operation, options, "agent");
    return parseApproval({
      operation_id: operation.operation_id,
      revision: operation.revision,
      approver: "agent",
      approved_at: Math.floor(clock.now().getTime() / 1000),
      ...(options.reference === undefined ? {} : { reference: options.reference }),
      ...(satisfies === undefined ? {} : { satisfies }),
    });
  }

  /** A `reference` for one approval, from the host's random source. */
  newReference(): string {
    const source = firstContribution(this.#reactor, RandomSources, "random");
    return newApprovalReference((length) => source.bytes(length));
  }

  async #approved(request: ApprovalRequest, surface: ApprovalSurface | undefined): Promise<unknown> {
    let chosen = surface;
    if (chosen === undefined) {
      try {
        chosen = optionalContribution(this.#reactor, ApprovalSurfaces, "approval surface");
      } catch (cause) {
        throw new OperationError("approval_surface_ambiguous", "Two approval surfaces at one order", { cause });
      }
      if (chosen === undefined) {
        throw new OperationError("no_approval_surface", "This host has no surface to ask the user through");
      }
    }
    try {
      return await chosen.approve(request);
    } catch (cause) {
      throw new OperationError("approval_failed", "The approval surface failed: nothing was approved", { cause });
    }
  }

  /**
   * Send one approval: the saved request, the same every time.
   *
   * `request(approval)` makes the request that returned the operation, with the approval:
   * `api.call(..., { approval })`, or the tool call, or the same message with the same ID. A
   * failure, a timeout, or a `503` sends it again with the same approval, waiting for
   * `Retry-After`. After `attempts`, or a longer wait than `maxWait`, the outcome is `unknown`.
   * A decline is final: `declined`, never sent again (Operations 6, 7).
   */
  send<T>(
    request: (approval: Approval) => Promise<T>,
    approval: Approval,
    options: { readonly attempts?: number } = {},
  ): Promise<ApprovalSent<T>> {
    return traced(
      this.#reactor,
      "pap.operation.send",
      {},
      () => this.#send(request, approval, options.attempts ?? SEND_ATTEMPTS),
      operationResult,
    );
  }

  async #send<T>(
    request: (approval: Approval) => Promise<T>,
    approval: Approval,
    attempts: number,
  ): Promise<ApprovalSent<T>> {
    if (!(attempts >= 1)) throw new RangeError("attempts must be positive");
    // A saved approval whose code the Company rejected is not sent again (Operations 6).
    const sentCode = approval.satisfies?.one_time_code?.value;
    if (
      sentCode !== undefined &&
      this.#rejectedCodes.has(await codeDigest(approval.operation_id, approval.revision, sentCode))
    ) {
      throw new OperationError("code_rejected", "The Company rejected this code: ask the User for it again");
    }
    let uncertain = false;
    let retryAfter: string | undefined;
    for (let attempt = 0; attempt < attempts; attempt += 1) {
      let answer: T;
      try {
        answer = await request(approval);
      } catch (error) {
        if (error instanceof TransportError) {
          uncertain = true;
          retryAfter = undefined;
        } else if (error instanceof PersonalAgentProtocolError && error.statusCode === 503) {
          uncertain = true;
          const value = error.details?.retry_after;
          retryAfter = typeof value === "string" ? value : undefined;
        } else {
          throw error;
        }
        if (attempt + 1 < attempts && !(await this.#waited(retryAfter))) break;
        continue;
      }
      const sent = await this.#sent(answer, approval, uncertain);
      if (sent.askUser) this.userOnly.add(approval.operation_id);
      return sent;
    }
    return { status: "unknown", askUser: false, ...(retryAfter === undefined ? {} : { retryAfter }) };
  }

  async #sent<T>(answer: T, approval: Approval, uncertain: boolean): Promise<ApprovalSent<T>> {
    const carried = answer as
      | { readonly operation?: Operation; readonly declined?: ApprovalDeclined }
      | null
      | undefined;
    const declined = carried?.declined;
    if (typeof declined === "object" && declined !== null) {
      return { status: "declined", declined, askUser: true };
    }
    const operation = carried?.operation;
    if (operation === undefined || operation === null) return { status: "answered", answer, askUser: false };
    const code = approval.satisfies?.one_time_code;
    if (operation.revision === approval.revision && code?.value !== undefined) {
      // Check 4 failed: the code is wrong. Never sent again (Operations 6).
      this.#rejectedCodes.add(await codeDigest(approval.operation_id, approval.revision, code.value));
      // The User is asked again: the agent approves no other code on its own.
      return { status: "code_rejected", operation, askUser: true };
    }
    if (operation.revision === approval.revision) {
      // Answering an approval with the revision it names would loop for ever.
      throw new OperationError("invalid_operation", "The company answered an approval with the same revision");
    }
    return {
      status: uncertain ? "unknown" : "new_revision",
      operation,
      askUser: approval.approver === "agent",
    };
  }

  /** Wait for `Retry-After`: `false` when it asks for longer than this client waits. */
  async #waited(retryAfter: string | undefined): Promise<boolean> {
    const seconds = retryAfter !== undefined && /^\d+$/.test(retryAfter) ? Number(retryAfter) : 0;
    if (seconds > this.#maxWait) return false;
    if (seconds > 0) await this.#sleep(seconds);
    return true;
  }
}
