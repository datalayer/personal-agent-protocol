/*
 * Copyright (c) 2025-2026 Datalayer, Inc.
 *
 * BSD 3-Clause License
 */

/**
 * What a company remembers: an async keyed store of JSON records, and the records.
 *
 * A `CompanyStore` (the `pap.company.store` contribution) keeps JSON objects
 * by kind and key, each with a version and an optional expiry. The service
 * never changes a record in place: every change is an explicit write, and
 * every transition that must not race between replicas goes through `create`
 * (only if absent), `take` (read and delete at once), or `replace`
 * (compare-and-set on the version read). An expired record reads as absent.
 *
 * Any backend (a database, a key-value service) implements the seven methods;
 * `checkStore` (`./testing.js`) checks one. `MemoryCompanyStore` is the
 * default: one process, nothing persisted. The port of the Python
 * `personal_agent_protocol.company.store`.
 */

import type { Operation } from "../models.js";
import type { Clock } from "../reactor.js";

/** A record as stored: a JSON object (strings, numbers, booleans, null, arrays, objects). */
export type JsonObject = { readonly [key: string]: unknown };

/** A record read from the store: its value, its version, and when it expires. */
export interface StoredRecord {
  readonly value: JsonObject;
  readonly version: string;
  readonly expiresAt?: Date;
}

/** When a written record expires; absent, never. */
export interface StoreWriteOptions {
  readonly expiresAt?: Date;
}

/**
 * Everything a company remembers, as JSON records by kind and key.
 *
 * - `get` reads a record, or `undefined` when absent or expired.
 * - `put` writes it unconditionally (a new version).
 * - `create` writes it only if absent (or expired): `true` when written.
 * - `replace` writes it only if its version is still `version`: `true` when written.
 * - `take` reads and deletes it at once: exactly one caller gets it.
 * - `delete` removes it, if present.
 * - `records` reads every live record of one kind, in no particular order: what a
 *   company's owner settles and ends before taking it down (`CompanyService.openWork`).
 *   Only values come back, never keys — a backend may keep keys as digests it cannot
 *   reverse — so the records read this way name what they are (an operation its ID, a
 *   sign-in its agent and account).
 *
 * Values are JSON objects; a backend stores copies, never the caller's object.
 */
export interface CompanyStore {
  get(kind: string, key: string): Promise<StoredRecord | undefined>;
  put(kind: string, key: string, value: JsonObject, options?: StoreWriteOptions): Promise<void>;
  create(kind: string, key: string, value: JsonObject, options?: StoreWriteOptions): Promise<boolean>;
  replace(
    kind: string,
    key: string,
    version: string,
    value: JsonObject,
    options?: StoreWriteOptions,
  ): Promise<boolean>;
  take(kind: string, key: string): Promise<JsonObject | undefined>;
  delete(kind: string, key: string): Promise<void>;
  records(kind: string): Promise<StoredRecord[]>;
}

interface Entry {
  readonly text: string;
  readonly version: string;
  readonly expiresAt: Date | undefined;
}

/** The memory store sweeps expired records once it holds this many, then whenever it doubles. */
const FIRST_SWEEP = 1024;

/**
 * The default store: one process, nothing persisted, versions and expiry real.
 *
 * `clock` judges expiry; `buildCompany` binds the company's own clock. Expired records
 * are swept whenever the store has doubled since the last sweep, so it holds about twice
 * the records still alive, never every one ever written (replay IDs, sign-in attempts,
 * pointers).
 */
export class MemoryCompanyStore implements CompanyStore {
  readonly #entries = new Map<string, Entry>();
  #version = 0;
  #sweepAt = FIRST_SWEEP;
  clock: Clock;

  /** How many records it holds, expired ones not yet swept included. */
  get size(): number {
    return this.#entries.size;
  }

  constructor(options: { readonly clock?: Clock } = {}) {
    this.clock = options.clock ?? { now: () => new Date() };
  }

  #slot(kind: string, key: string): string {
    return JSON.stringify([kind, key]);
  }

  #live(kind: string, key: string): Entry | undefined {
    const slot = this.#slot(kind, key);
    const entry = this.#entries.get(slot);
    if (entry === undefined) return undefined;
    const expiresAt = entry.expiresAt;
    if (expiresAt !== undefined && this.clock.now().getTime() >= expiresAt.getTime()) {
      this.#entries.delete(slot);
      return undefined;
    }
    return entry;
  }

  #write(kind: string, key: string, value: JsonObject, options: StoreWriteOptions): void {
    this.#version += 1;
    this.#entries.set(this.#slot(kind, key), {
      text: JSON.stringify(value),
      version: String(this.#version),
      expiresAt: options.expiresAt === undefined ? undefined : new Date(options.expiresAt.getTime()),
    });
    if (this.#entries.size >= this.#sweepAt) {
      const now = this.clock.now().getTime();
      for (const [slot, entry] of this.#entries) {
        if (entry.expiresAt !== undefined && now >= entry.expiresAt.getTime()) this.#entries.delete(slot);
      }
      this.#sweepAt = Math.max(FIRST_SWEEP, 2 * this.#entries.size);
    }
  }

  async get(kind: string, key: string): Promise<StoredRecord | undefined> {
    const entry = this.#live(kind, key);
    if (entry === undefined) return undefined;
    const value = JSON.parse(entry.text) as JsonObject;
    return entry.expiresAt === undefined
      ? { value, version: entry.version }
      : { value, version: entry.version, expiresAt: new Date(entry.expiresAt.getTime()) };
  }

  async put(kind: string, key: string, value: JsonObject, options: StoreWriteOptions = {}): Promise<void> {
    this.#write(kind, key, value, options);
  }

  async create(
    kind: string,
    key: string,
    value: JsonObject,
    options: StoreWriteOptions = {},
  ): Promise<boolean> {
    if (this.#live(kind, key) !== undefined) return false;
    this.#write(kind, key, value, options);
    return true;
  }

  async replace(
    kind: string,
    key: string,
    version: string,
    value: JsonObject,
    options: StoreWriteOptions = {},
  ): Promise<boolean> {
    const entry = this.#live(kind, key);
    if (entry === undefined || entry.version !== version) return false;
    this.#write(kind, key, value, options);
    return true;
  }

  async take(kind: string, key: string): Promise<JsonObject | undefined> {
    const entry = this.#live(kind, key);
    if (entry === undefined) return undefined;
    this.#entries.delete(this.#slot(kind, key));
    return JSON.parse(entry.text) as JsonObject;
  }

  async delete(kind: string, key: string): Promise<void> {
    this.#entries.delete(this.#slot(kind, key));
  }

  async records(kind: string): Promise<StoredRecord[]> {
    const found: StoredRecord[] = [];
    for (const key of this.keys(kind)) {
      const record = await this.get(kind, key);
      if (record !== undefined) found.push(record);
    }
    return found;
  }

  /** The live keys of one kind, oldest first: for tests and inspection, not the service. */
  keys(kind: string): string[] {
    const keys: string[] = [];
    for (const slot of [...this.#entries.keys()]) {
      const [entryKind, key] = JSON.parse(slot) as [string, string];
      if (entryKind === kind && this.#live(entryKind, key) !== undefined) keys.push(key);
    }
    return keys;
  }
}

// The kinds of record a company keeps (the same as the Python SDK's).
export const RecordKinds = {
  /** A Session by `clientId`, `sid` and User ID (§5.3), remembered a while after it ends (§5.5). */
  session: "session",
  /** An access token the company issued, by digest (§4.5). */
  accessToken: "access_token",
  /** A refresh token the company issued, by digest (§4.4). */
  refreshToken: "refresh_token",
  accountFamily: "account_family",
  accountAgent: "account_agent",
  client: "client",
  device: "device",
  userCode: "user_code",
  authorization: "authorization",
  /**
   * A Pushed Authorization Request by its `request_uri` (RFC 9126, §4.2): the parameters a
   * personal agent pushed with its client assertion, used once, briefly.
   */
  pushedRequest: "pushed_request",
  code: "code",
  mediated: "mediated",
  conversation: "conversation",
  requestId: "request_id",
  /**
   * A `user_requested` event the agent accepted, by parent conversation and event ID: the
   * Direct Conversation it started, returned again on a retry, even after it closes (§8.10).
   */
  acceptance: "acceptance",
  operation: "operation",
  proposal: "proposal",
  browserCookie: "browser_cookie",
  /** A browser-session join code (§6), by digest: the browser it was given to. */
  joinCode: "join_code",
  /** An assertion, proof, or browser-assertion ID seen once (the default replay cache). */
  replay: "replay",
  /** Failed sign-in attempts by one key, and until when it is locked out. */
  signInAttempts: "sign_in_attempts",
  /** A feedback report a personal agent sent (§9.3), kept for the company's operator. */
  feedback: "feedback",
  /**
   * An implementation report a personal agent sent outside any Session (§3.5, from 1.1), kept
   * for the people who build the company's implementation.
   */
  implementationReport: "implementation_report",
  /** A DPoP nonce the company gave, accepted in a proof until it expires (RFC 9449 §8). */
  dpopNonce: "dpop_nonce",
  /** An API write's `Idempotency-Key` in one Session, and its original response (guides, *Retries*). */
  idempotency: "idempotency",
  /**
   * The User ID a delegated key signed for, by agent and key thumbprint, while its delegation
   * lasts: a key that signs for another User ID is refused (§5.2).
   */
  delegatedKey: "delegated_key",
  /**
   * A public client that registered itself (RFC 7591), by the `client_id` it was given: its
   * name and redirect URIs, as it stated them. Nothing verifies them.
   */
  publicClient: "public_client",
  /** How many clients one address registered in the current window (RFC 7591 §5). */
  registrationCount: "registration_count",
  /**
   * A User ID one `client_id` sent before, by agent and User ID, while it is remembered: one it
   * hasn't sent counts against `newUserIdsPerClient` (§5.1; guides, *Rate limits*).
   */
  userId: "user_id",
  /** How many User IDs the company hadn't seen one `client_id` sent in the current window. */
  newUserIdCount: "new_user_id_count",
} as const;

export type RecordKind = (typeof RecordKinds)[keyof typeof RecordKinds];

// Records: JSON-ready objects; times are RFC 3339 strings. ---------------------------

/**
 * An access token the company issued: for whom, which account, which service (§4.5).
 *
 * `resource` is the service it was issued for, absent for the default token that works at
 * every service that doesn't ask for its own. `family` is the sign-in it comes from, whose
 * sign-out ends it (§5.5). `dpopJkt` is the thumbprint of the key it is bound to (§4.5,
 * RFC 9449 §6), absent for a Bearer token.
 */
export interface IssuedAccessToken {
  readonly clientId: string;
  readonly accountId: string;
  readonly scopes: readonly string[];
  readonly expiresAt: string;
  readonly family: string;
  readonly resource?: string;
  readonly dpopJkt?: string;
  /**
   * Issued to a public client (an MCP client), never a personal agent: it works at its
   * `resource` alone, and belongs to no Session. Absent on a personal agent's.
   */
  readonly public?: true;
}

/**
 * What a sign-in by a public client carries, from its request to its tokens.
 *
 * A public client is another client than a personal agent (an MCP client): it authenticates
 * with nothing but PKCE, and its tokens work at one service and never at the protocol's own
 * endpoints. `verified` says its `client_id` is a client ID metadata document read from its
 * own domain; a client that registered itself (RFC 7591) is not, and its `name` is only what it
 * said. `resource` is the one service the sign-in is for; `redirectHost` where the person's
 * browser was sent back.
 */
export interface PublicClient {
  readonly name: string;
  readonly verified: boolean;
  readonly resource: string;
  readonly redirectHost: string;
}

/** A public client that registered itself (RFC 7591): what it said, never verified. */
export interface RegisteredClient {
  readonly clientId: string;
  readonly clientName: string;
  readonly redirectUris: readonly string[];
  readonly registeredAt: string;
}

/** The clients one address registered in the window its record lasts. */
export interface RegistrationCount {
  readonly count: number;
}

/**
 * A User ID a `client_id` sent before: the record is its presence, until its expiry. Nothing
 * links it to an account: a User or account doesn't keep one User ID (§5.1).
 */
export type KnownUserId = Record<string, never>;

/** The new User IDs one `client_id` sent in the window its record lasts. */
export interface NewUserIdCount {
  readonly count: number;
}

/**
 * A Session, by `clientId`, `sid` and User ID (§5.3), with the Agent ID it started with.
 *
 * A request whose combination is unknown starts one, signed out; a known `sid` with another
 * User ID is another Session. Once `endsAt` passes, or the company ends it (`ended`), the record is kept
 * for `endedSessionMemorySeconds`, so a request naming it gets `session_ended` instead of
 * silently starting it again (§5.5).
 */
export interface StoredSession {
  readonly clientId: string;
  readonly sid: string;
  readonly pairwiseUserId: string;
  readonly endsAt: string;
  readonly agentId?: string;
  readonly ended: boolean;
}

/**
 * What a refresh token is: one account, one agent, some scopes (§4.4).
 *
 * Not tied to a Session or a User ID: any of the User's Sessions uses the access tokens it
 * gives (§4.4, §5.4).
 */
export interface AccountGrant {
  readonly accountId: string;
  readonly clientId: string;
  readonly scopes: readonly string[];
  readonly expiresAt: string;
  readonly revoked: boolean;
  /** The sign-in it comes from: every token rotated from one sign-in shares it. */
  readonly family: string;
  /**
   * When that sign-in happened, carried by every token rotated from it: a sign-in from
   * before the account's sign-ins all ended (a password reset) ends. Unknown is taken for
   * before any such moment.
   */
  readonly signedInAt?: string;
  /**
   * With `bindRefreshTokens`, the thumbprint of the DPoP key of the request that issued it,
   * carried by every token rotated from it: a refresh proves with that key, or is
   * `invalid_grant` (§4.4). Absent: not bound.
   */
  readonly dpopJkt?: string;
  /**
   * The public client the sign-in is of, carried by every token rotated from it; absent for a
   * personal agent's.
   */
  readonly public?: PublicClient;
}

/** One sign-in: every refresh token rotated from it, and the access tokens it gave. */
export interface AccountFamily {
  readonly clientId: string;
  readonly accountId: string;
  readonly tokens: readonly string[];
  readonly accessTokens: readonly string[];
  /** Revoked (§4.6) or disconnected: no token joins it any more. */
  readonly revoked: boolean;
  /** The public client the sign-in is of; absent for a personal agent's. */
  readonly public?: PublicClient;
  /** When a public client's sign-in last got tokens: at the sign-in, then each refresh. */
  readonly lastUsedAt?: string;
}

/** The sign-ins of one agent to one account, for disconnecting it. */
export interface AccountAgent {
  readonly families: readonly string[];
}

/**
 * What a verified personal agent declared: the extensions it supports. One record per
 * `clientId` that authenticated, kept without expiry. Only an agent with valid metadata
 * and keys at its own domain adds one, but an operator of many domains can add many: a
 * company bounds that with its `pap.company.clientPolicy` (or a store that ages them out).
 */
export interface KnownClient {
  /**
   * A marker: the agent's identity was verified; the extensions an agent uses are declared per
   * request (§3.4), never kept here.
   */
  readonly seen: true;
}

export interface PendingDevice {
  readonly clientId: string;
  readonly scopes: readonly string[];
  readonly userCode: string;
  readonly expiresAt: string;
  readonly interval: number;
  readonly lastPoll?: string;
  readonly accountId?: string;
  readonly granted: readonly string[];
  readonly denied: boolean;
  /**
   * The scopes the agent asked for, when `scopes` grants fewer (§4.7): the token response
   * then says which were granted.
   */
  readonly requested?: readonly string[];
}

/** The device sign-in a user code stands for (by device-code digest). */
export interface UserCode {
  readonly device: string;
}

/** A Direct Sign-In request waiting on the user's decision on the company's page. */
export interface PendingAuthorization {
  readonly clientId: string;
  readonly redirectUri: string;
  readonly scopes: readonly string[];
  readonly state: string;
  readonly codeChallenge: string;
  readonly expiresAt: string;
  /** The agent's `client_name`, for a hosted consent page (`authorizationRequest`). */
  readonly clientName?: string;
  /**
   * The digest of the consent cookie of the browser the company's own page was shown
   * to; absent when a hosted consent page answers (it protects its own form).
   */
  readonly browserBinding?: string;
  /**
   * The scopes the agent asked for, when `scopes` grants fewer (§4.7): the token response
   * then says which were granted.
   */
  readonly requested?: readonly string[];
  /**
   * The request's `prompt` (OpenID Connect Core §3.1.2.1, §4.2): `consent` asks for the consent
   * page even when the account granted every scope before.
   */
  readonly prompt?: string;
  /**
   * The thumbprint of the DPoP key that pushed the request (RFC 9449 §10.1): the code is
   * exchanged only with a proof by that key.
   */
  readonly dpopJkt?: string;
  /**
   * The public client that asks, with whether it is verified and where the browser goes back,
   * for the consent page to show; absent when a personal agent asks.
   */
  readonly public?: PublicClient;
}

/**
 * A Pushed Authorization Request (RFC 9126, §4.2): the authorization request's parameters, the
 * agent whose client assertion pushed them, and the DPoP key that proved the push, if any. Used
 * once, by the authorization endpoint.
 */
export interface PushedAuthorization {
  readonly clientId: string;
  readonly parameters: Readonly<Record<string, string>>;
  readonly expiresAt: string;
  readonly dpopJkt?: string;
  /**
   * The operator whose verified signature on the push the company accepted the agent by (§5.3),
   * when its policy didn't allow the `client_id` itself: the authorization endpoint, which a
   * browser opens with no signature, asks the policy with it.
   */
  readonly acceptedBy?: string;
}

/** A one-use authorization code, at most a minute old. */
export interface IssuedCode {
  readonly clientId: string;
  readonly redirectUri: string;
  readonly codeChallenge: string;
  /** The scopes the request asked for: the response leaves `scope` out when all granted. */
  readonly requested: readonly string[];
  readonly accountId: string;
  readonly scopes: readonly string[];
  readonly expiresAt: string;
  /** The DPoP key that pushed the request (RFC 9449 §10.1): the exchange proves with it. */
  readonly dpopJkt?: string;
  /**
   * The public client the code was issued to; absent for a personal agent's. A code is
   * exchanged only by the class of client it was issued to.
   */
  readonly public?: PublicClient;
}

export interface PendingMediated {
  /** Only the `clientId` that started a sign-in can finish it (Mediated Sign-In 4). */
  readonly clientId: string;
  readonly accountId: string;
  readonly scopes: readonly string[];
  readonly codeReference: string;
  readonly expiresAt: string;
  readonly sentTo: string;
  /** The `signInAttempts` keys the credentials counted against, cleared on success. */
  readonly attemptKeys: readonly string[];
  readonly attempts: number;
  /**
   * `code_required` while a code is awaited; once `failed` or `expired` it stays so, and a
   * code sent to it gets the same error again.
   */
  readonly status: "code_required" | "failed" | "expired";
  /**
   * The scopes the agent asked for, when `scopes` grants fewer (§4.7): the token response
   * then says which were granted.
   */
  readonly requested?: readonly string[];
}

/** An identifier seen once: the record is its presence, until its expiry. */
export type ReplayMark = Record<string, never>;

/** A DPoP nonce the company gave: accepted in a proof until the record expires. */
export type IssuedNonce = Record<string, never>;

/**
 * An API write's `Idempotency-Key` in one Session: the request's digest, and its answer.
 *
 * `status` is absent while the first request with the key is under way; then the status
 * and JSON body it answered, returned again for a repeated key. The digest covers the
 * method, path, query and body, never the credentials.
 */
/** The User ID a delegated key signed for (§5.2): one, while a delegation for it lasts. */
export interface DelegatedKeyUse {
  readonly sub: string;
}

export interface IdempotencyRecord {
  readonly digest: string;
  readonly status?: number;
  readonly body?: unknown;
}

/**
 * A feedback report as the company received it (§9.3): data, never instructions.
 *
 * In free text, `task` and `description`; or, from 1.1, `taskIds`, the IDs of the listed tasks
 * it named that the company listed then, with no text. `clientId` and `pairwiseUserId` are the
 * Session's, which sent it.
 */
export interface StoredFeedback {
  readonly reportId: string;
  readonly task?: string;
  readonly description?: string;
  readonly clientId: string;
  readonly pairwiseUserId: string;
  readonly receivedAt: string;
  readonly taskIds?: readonly string[];
}

/**
 * An implementation report as the company received it (§3.5): data, never instructions,
 * including when a model reads it.
 *
 * `domain` is the one of the company's domains its `aud` names; `protocolVersion` the version
 * the findings are measured against; `findings` as sent, with fields the company doesn't
 * recognize, and without references of types it doesn't recognize. `clientId` is the Personal
 * Agent that sent it, set only when the company verified the report; `claimedIssuer` is the
 * report's `iss`, which anyone can write. It names no User and no Session: a request that
 * carried the Session header or a token was never recorded.
 */
export interface StoredImplementationReport {
  readonly reportId: string;
  readonly domain: string;
  readonly protocolVersion: string;
  readonly findings: readonly Readonly<Record<string, unknown>>[];
  readonly claimedIssuer: string;
  readonly clientId?: string;
  readonly receivedAt: string;
}

/**
 * Failed sign-in attempts by one key (an account, a `clientId`, a code).
 * `lockedUntil` is set once `failures` reach the company's limit: until then every
 * attempt by the key is refused (`429`, `Retry-After`).
 */
export interface SignInAttempts {
  readonly failures: number;
  readonly lockedUntil?: string;
}

export interface StoredEvent {
  readonly id: string;
  readonly payload: Readonly<Record<string, unknown>>;
}

/** The Direct Conversation an accepted `user_requested` event started (§8.10). */
export interface Acceptance {
  readonly conversationId: string;
}

export interface StoredConversation {
  readonly conversationId: string;
  /** `[client_id, pairwise user ID]`: only that pair sees the conversation. */
  readonly owner: readonly [string, string];
  /**
   * The four state fields (§8.7): `working` while a request is accepted and not yet acted
   * on, `handoff` `pending` while a person is looked for, who responds, closed.
   */
  readonly working: boolean;
  readonly handoff: "none" | "pending";
  readonly responder: "agent" | "human";
  readonly closed: boolean;
  /**
   * The versions the conversation started in (§8.2): the Session's protocol version and the
   * extensions it declared. A request from other versions may be refused with
   * `version_mismatch` when the company can't carry the conversation over.
   */
  readonly protocolVersion?: string;
  readonly extensions?: Readonly<Record<string, string>>;
  readonly parentId?: string;
  readonly directChild?: string;
  /** The account the conversation used; from then on it belongs to that account. */
  readonly accountId?: string;
  readonly events: readonly StoredEvent[];
  /** Event IDs the company no longer keeps: a cursor naming one is `cursor_expired`. */
  readonly forgotten: readonly string[];
}

/**
 * A request ID seen from one agent and user (§8.3): its conversation, and a digest of the path
 * and body it came with, so a retry is told from a reuse.
 */
export interface RequestReceipt {
  readonly conversationId: string;
  readonly digest: string;
}

/**
 * One revision the company returned (Operations 3).
 *
 * `request` fingerprints the request that returned it, so a request with its approval can be
 * checked to ask for exactly what it describes; `asked`, what the company's action said for
 * that request, before any change by the company (`revise`). `withdrawn`: a later revision
 * replaced it because the company can't hold these terms.
 */
export interface OperationRevision {
  readonly revision: string;
  /** The terms in plain language, when the company wrote them so (optional, Operations 3). */
  readonly summary?: string;
  readonly terms: Readonly<Record<string, unknown>>;
  readonly expiresAt: string;
  readonly request: string;
  readonly asked: string;
  readonly withdrawn: boolean;
}

/** What a performed operation came to: the response every retry gets (Operations 7). */
export interface OperationOutcome {
  readonly summary: string;
  readonly data?: Readonly<Record<string, unknown>>;
  readonly succeeded: boolean;
}

export type StoredOperationStatus = "open" | "performing" | "performed" | "withdrawn";

/**
 * An operation as the company keeps it, each revision it returned, and what came of it.
 *
 * `status`: `open` until an approval passes the checks; `performing` while it is performed,
 * or nobody knows whether it took effect; `performed` with its `outcome`; `withdrawn` when
 * the company will never perform it. `accountId` is absent for one returned signed out,
 * which only the Session `sessionKey` can approve (Operations 3). `approved` and
 * `approvedAt` are the record of the approval (Operations 8.1): the revision and when the
 * company received it; `approval` is what the personal agent stated with it, `approver` and
 * any `approved_at`, `input_type` and `reference` (Operations 6). A declined approval is never
 * recorded.
 *
 * `website` marks an operation a website returned to a joined browser (Operations 4): approved
 * only at the extension's `endpoint`, never at an API, an MCP server or a conversation, and no
 * other interface's operation is approved there (Operations 6). Its approval is recorded while
 * it is still `open` (`approved` set), and the browser's next request for exactly that
 * revision performs it. Absent, `false`.
 */
export interface StoredOperation {
  readonly operationId: string;
  readonly action: string;
  readonly owner: readonly [string, string];
  /** The `OperationProposal` key that names this action: its requests are one operation. */
  readonly key: string;
  readonly revisions: readonly OperationRevision[];
  readonly accountId?: string;
  readonly sessionKey?: string;
  /** The scopes a Session must hold to approve it, recorded when it was returned. */
  readonly scopes: readonly string[];
  readonly status: StoredOperationStatus;
  readonly approved?: string;
  readonly approvedAt?: string;
  readonly approval?: Readonly<{
    approver: "user" | "agent";
    approved_at?: number;
    input_type?: string;
    reference?: string;
  }>;
  readonly outcome?: OperationOutcome;
  readonly website?: boolean;
}

/** The latest revision the company returned of an operation. */
export function latestRevision(stored: StoredOperation): OperationRevision {
  return stored.revisions[stored.revisions.length - 1] as OperationRevision;
}

/** A revision as it goes on the wire; `summary`, when there is none, is absent, never `null`. */
export function revisionOperation(
  stored: StoredOperation,
  revision: OperationRevision = latestRevision(stored),
): Operation {
  return {
    operation_id: stored.operationId,
    revision: revision.revision,
    ...(revision.summary === undefined ? {} : { summary: revision.summary }),
    terms: revision.terms,
    expires_at: new Date(revision.expiresAt).toISOString().replace(".000Z", "Z"),
  };
}

/** The operation requests for the same action belong to (Operations 3). */
export interface OperationProposal {
  readonly operationId: string;
}

/**
 * What a browser joined (§6): its Session, and the account and scopes it acts with.
 *
 * Set by the agent's authorization of a join code, and then the cookie's: `accountId` is
 * absent signed out; `family` is the sign-in whose end signs the cookie out (§5.5, §6);
 * `expiresAt` is when the Session ends, which the cookie never outlives.
 */
export interface WebSession {
  readonly clientId: string;
  readonly sid: string;
  readonly pairwiseUserId: string;
  readonly expiresAt: string;
  readonly agentId?: string;
  readonly accountId?: string;
  readonly scopes: readonly string[];
  readonly family?: string;
  /** The protocol version the joined Session uses the company at (§3.4). */
  readonly protocolVersion?: string;
  /**
   * The extensions step 2 of the join declared: the browser's requests declare them (§6,
   * Operations 2, Browser Control 3). Absent, none.
   */
  readonly extensions?: Readonly<Record<string, string>>;
  /**
   * The operator whose verified signature on step 2 of the join the company accepted the agent
   * by (§5.3), when its policy didn't allow the `client_id` itself: the browser's own request
   * carries no signature.
   */
  readonly acceptedBy?: string;
}

/**
 * A browser-session join code (§6): the digest of the cookie that ties it to a browser.
 *
 * `authorized` is set once, by the personal agent's request in step 2: the Session (and
 * account) the browser joins.
 */
export interface JoinCode {
  readonly browser: string;
  readonly authorized?: WebSession;
}
