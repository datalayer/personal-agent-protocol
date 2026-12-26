/*
 * Copyright (c) 2025-2026 Datalayer, Inc.
 *
 * BSD 3-Clause License
 */

/**
 * A framework-neutral PAP company: discovery, Sessions, sign-in, conversations, operations.
 *
 * `CompanyService.handle` takes a neutral request and returns a neutral
 * response, so any web framework can serve it (`node.ts` serves it over
 * `node:http` and `node:https`). Every part a company would replace is a
 * Reactor contribution (`points.ts`): its store, accounts, agent, operation
 * executors, client policy and resolver, and replay cache. It is the port of
 * the Python `personal_agent_protocol.company.service` and answers the same
 * requests with the same responses.
 *
 * What it implements of 0.4 as published (upstream 4803900) and Operations version 3:
 *
 * - Discovery (`/.well-known/poppy.json`), the domain's protected resource
 *   metadata naming the issuer (`/.well-known/oauth-protected-resource`), and
 *   OAuth metadata (`/.well-known/oauth-authorization-server`), one issuer on the
 *   company's own domain.
 * - Sessions (§5): the Session header on every request, verified in the spec's
 *   order (delegation, delegated key, claims, access token), Sessions kept by
 *   `client_id`, `sid` and User ID, ended ones remembered; any failure is
 *   `invalid_session` (HTTP 400); one for a Session that has ended `session_ended` (§5.5).
 *   Its own access token without the header is refused.
 * - OAuth (§4): access tokens, Bearer or, with `dpopBinding`, bound with DPoP (§4.5), and
 *   refresh tokens, bound to the same key only with `bindRefreshTokens` (§4.4); Direct Sign-In,
 *   with Pushed Authorization Requests when `pushedAuthorizationRequests` (RFC 9126), Device
 *   Sign-In with `authorization_pending` and `slow_down`, refresh with rotation,
 *   narrower scopes and `resource` (RFC 8707: `invalid_target` for one it doesn't
 *   serve), and revocation (RFC 7009) whose sign-in ends whole.
 * - The Mediated Sign-In extension v1, an extension grant at the token endpoint, with a
 *   one-time code, attempt limits, and uniform failures; credentials are checked by the
 *   account directory and dropped.
 * - Conversations (§8): idempotent messages, ordered cursor events, waited
 *   replies, SSE, handoff, Direct Conversations, `authorization` events, and
 *   closing; a conversation that is not yours is `conversation_not_found`.
 *   Once a conversation is handed to the company's people, one of them
 *   answers in it (`staffReply`), over the last event they read.
 * - Operations version 3, at no endpoint of their own (operations on websites are not
 *   served): a request for an action that needs
 *   approval is refused with the operation (`403 approval_required`, an MCP error
 *   result, a company message), and the same request with the approval
 *   (`Poppy-Approval`, `_meta`, a message's `approval`) is checked in the extension's
 *   order and performed at most once; a repeat gets the original response, a request
 *   while it is performed `503` and `Retry-After`, and a failed check a new revision.
 * - MCP (§7), when a `pap.company.mcp` contribution is present: a Streamable HTTP
 *   endpoint at `/mcp` accepting the Session header and access tokens issued for
 *   its url (`resource` = that url), its protected resource metadata (RFC 9728),
 *   and tools that return operations in `structuredContent` (Operations 4).
 *   A token issued for another resource is `invalid_token` with `resource_metadata`.
 * - Feedback (§9.3), with `feedback` (the default): reports of tasks the
 *   protocol can't do, kept for the company's operator (`feedbackReports`).
 * - Implementation feedback (§3.5, from 1.1), with `implementationFeedback` (the default) at
 *   a company that serves 1.1: `organization.implementation_feedback_uri` in its 1.1 document,
 *   and reports about its implementation, sent outside any Session, kept for the people who
 *   build it (`implementationReports`).
 * - Web browsing (§6), with `web: true`: the browser-session page with a one-time
 *   code, `{endpoint}/authorize` for the personal agent, and the company's own
 *   cookie for the Session.
 * - Rate limits (§5.6): HTTP 429 and `Retry-After`, no body.
 * - Taking a company down: its owner reads what is under way (`openWork`),
 *   settles each open operation (`settleOpenOperations`) and ends every
 *   sign-in (`endSignIns`), before its records go.
 */

import { AsyncLocalStorage } from "node:async_hooks";
import { createHash, createHmac, timingSafeEqual } from "node:crypto";

import type { ReactorPlatformView } from "@datalayer/reactor";

import { IDEMPOTENCY_KEY, WRITE_METHODS } from "../apis.js";
import { DPOP_ALGORITHM } from "../crypto.js";
import { OPERATOR_SIGNATURE_REFUSED, acceptSignature, verifyOperatorSignature } from "../operator-signatures.js";
import { ProofError, ProtocolValidationError, SessionError } from "../errors.js";
import { parseExtensionsHeader } from "../extensions.js";
import {
  UCP_AGENT_HEADER,
  UCP_EXTENSION,
  UCP_IDENTITY_LINKING,
  UCP_PROFILE_PATH,
  UCP_PROFILE_VERSION,
  UCP_SHOPPING,
  UCP_VERSION,
} from "../ucp.js";
import { parseJsonStrict } from "../json.js";
import { MEDIATED_EXTENSION, MEDIATED_VERSION } from "../mediated.js";
import {
  AUTHORIZATION_CODE_GRANT,
  BROWSER_SIGN_IN_SCOPE,
  MEDIATED_GRANT,
  parseAuthor,
  DEVICE_CODE_GRANT,
  MEDIATED_RESERVED_FIELDS,
  REFRESH_TOKEN_GRANT,
  parseMessage,
  redirectUriMatches,
  parsePublicClientMetadata,
  publicClientName,
  publicRedirectUri,
  publicRedirectUriMatches,
  redirectHost,
  usableRedirectUris,
  messageApproval,
  operationsContent,
  DISCLOSURES_EXTENSION,
  SKILL_INDEX_SCHEMA,
  DISCLOSURES_VERSION,
  LINKS_EXTENSION,
  LINKS_VERSION,
  parseApproval,
  parseApprovalDeclined,
  operationShown,
  type Approval,
  type ApprovalDeclined,
  type ClientMetadata,
  type ConversationEvent,
  type JsonWebKeySet,
  type Message,
  type Operation,
  type PublicClientMetadata,
  compatibleVersions,
  versionDefines,
  LISTED_TASK_ID,
  LISTED_TASKS_SINCE,
  IMPLEMENTATION_FEEDBACK_SINCE,
  MAX_LISTED_TASKS,
  OFFLINE_ACCESS_SCOPE,
  domainHost,
  effectiveContext,
  httpsUrl,
  parseVersion,
  protectedResourceMetadataUrl,
  splitDomain,
} from "../models.js";
import {
  APPROVAL_DECLINED,
  APPROVAL_HEADER,
  ACTION_FAILED,
  OPERATION_HEADER,
  OPERATION_REFERENCE,
  OPERATIONS_EXTENSION,
  OPERATIONS_VERSION,
  approvalFromMeta,
  operationReferenceHeader,
  parseApprovalHeader,
  withoutSatisfies,
} from "../operations.js";
import { BROWSER_CONTROL_EXTENSION, BROWSER_CONTROL_VERSION } from "../browser-control.js";
import { DEFAULT_PROTOCOL_VERSION } from "../profile.js";
import { Clocks, RandomSources, firstContribution, optionalContribution } from "../reactor.js";
import { SecretValue } from "../secret.js";
import { DPOP_NONCE_HEADER, JWT_CLIENT_ASSERTION } from "../sessions.js";
import { emit, telemetrySink, type TelemetryInterface } from "../telemetry.js";
import {
  ClientPolicies,
  ClientResolvers,
  OperatorDirectories,
  CompanyAccounts,
  CompanyAgents,
  CompanyApis,
  CompanyMcps,
  CompanyRateLimits,
  CompanyStores,
  CompanyWebsites,
  OperationExecutors,
  OperationFailed,
  OperationOutcomeUnknown,
  ReplayCaches,
  SignInRefused,
  type ActionResult,
  type Authenticated,
  type CompanyApi,
  type CompanyMcp,
  type CompanyWebsite,
  type Decline,
  type DeclineRequest,
  type ProposedOperation,
  type Reply,
  type ReplayCache,
  type WebResult,
} from "./points.js";
import {
  RecordKinds,
  latestRevision,
  revisionOperation,
  type StoredFeedback,
  type StoredImplementationReport,
  type AccountAgent,
  type AccountFamily,
  type AccountGrant,
  type CompanyStore,
  type DelegatedKeyUse,
  type IdempotencyRecord,
  type IssuedAccessToken,
  type IssuedCode,
  type IssuedNonce,
  type JoinCode,
  type JsonObject,
  type KnownClient,
  type RequestReceipt,
  type OperationOutcome,
  type OperationProposal,
  type OperationRevision,
  type PendingAuthorization,
  type PendingDevice,
  type PendingMediated,
  type PublicClient,
  type PushedAuthorization,
  type RegisteredClient,
  type KnownUserId,
  type NewUserIdCount,
  type RegistrationCount,
  type Acceptance,
  type SignInAttempts,
  type StoreWriteOptions,
  type StoredConversation,
  type StoredEvent,
  type StoredOperation,
  type StoredSession,
  type UserCode,
  type WebSession,
} from "./store.js";
import {
  DelegationCache,
  IMPLEMENTATION_REPORT_MAX_BYTES,
  readImplementationReport,
  unverifiedSessionIssuer,
  verifyAssertion,
  verifyImplementationReport,
  verifyDpopProof,
  verifySessionJwt,
  type ResolveClient,
  type VerifiedDpopProof,
  type VerifiedSessionJwt,
} from "./verify.js";

/** The `kid` a compact JWT's header names, if any (used only to look a key up). */
function keyId(compact: string): { readonly kid?: string } {
  try {
    const header: unknown = JSON.parse(
      Buffer.from(compact.split(".", 1)[0] ?? "", "base64url").toString("utf8"),
    );
    const kid = (header as { kid?: unknown } | null)?.kid;
    return typeof kid === "string" ? { kid } : {};
  } catch {
    return {};
  }
}

const PAGE = 50;
/** Ties a join code to the browser that loaded the join page (§6). */
export const JOIN_COOKIE = "__Host-poppy_join";
/** A join code lives at most this long (§6: no more than 60 seconds). */
const JOIN_LIFETIME_SECONDS = 60;
/** The header that carries the Session JWT (§5.2), as a neutral request names it. */
const SESSION_HEADER = "poppy-session";
/** The header that names the request's protocol version, with the Session header (§3.4). */
const VERSION_HEADER = "poppy-version";
/** The header that declares the request's extensions, one version each (§3.4). */
const EXTENSIONS_HEADER = "poppy-extensions";
/** The key prefix of a `client_id`'s Mediated Sign-In attempts: it has its own limit. */
const CLIENT_ATTEMPTS = "client:";
/** How long a Mediated Sign-In's one-time code can be sent, in seconds. */
const MEDIATED_CODE_LIFETIME_SECONDS = 5 * 60;
/** The error a Mediated Sign-In that ended answers with, for good. */
const MEDIATED_ENDED = { failed: "invalid_grant", expired: "expired_token" } as const;
/** How long a request for an operation being performed waits before trying again. */
const PERFORMING_RETRY_AFTER = "5";
/** The longest `wait` the company holds a read for; a larger one is held this long (§7.5). */
export const MAX_WAIT_SECONDS = 30;

export type MediatedFieldSpec = readonly [name: string, label: string, secret: boolean];

/** Whether a company binds its access tokens with DPoP (§4.5). */
export type DpopBinding = "off" | "optional" | "required";
/** Whether a company checks operator signatures (§5.3). */
export type OperatorSignatures = "off" | "optional" | "required";
/** Whether a company takes Pushed Authorization Requests for Direct Sign-In (RFC 9126, §4.2). */
export type PushedAuthorizationRequests = "off" | "offered" | "required";

export interface CompanyConfigOptions {
  readonly name: string;
  /**
   * The company's domain, `organization.domain` (§3.1): with its port when that isn't 443, such
   * as `shop.example:8443`, only when every protocol version it serves is 1.0 or later.
   */
  readonly domain: string;
  readonly scopes: readonly string[];
  /**
   * What the Company Agent can help with, in plain language: the `description` of its
   * `agent.protocols` entry (§3.1, §8.1), which a 1.0 document requires. It may say the agent can
   * help with anything.
   */
  readonly agentDescription: string;
  readonly writeScopes?: readonly string[];
  /** Mediated Sign-In's `fields`. None, it isn't offered. */
  readonly mediatedFields?: readonly MediatedFieldSpec[];
  /** The scopes Mediated Sign-In can grant, its `scopes`: none named, all of `scopes`. */
  readonly mediatedScopes?: readonly string[];
  readonly device?: boolean;
  readonly direct?: boolean;
  readonly operations?: boolean;
  /**
   * Whether the company offers personal agents no sign-in though it has an issuer
   * (`auth.disabled`, §3.2): its identifier stays the issuer, Direct and Device Sign-In stay in
   * the issuer's metadata for its other clients, and each grant's endpoint refuses a personal
   * agent with `unauthorized_client`.
   */
  readonly signInDisabled?: boolean;
  /**
   * The scopes the company grants personal agents, a subset of `scopes`; absent, every scope
   * asked for. A sign-in asking for more is granted these, the response's `scope` saying
   * which (§4.7, RFC 6749 §3.3); one asking for none of them is `invalid_scope`.
   */
  readonly agentScopes?: readonly string[];
  /**
   * After this long without an event, the company closes an open Direct Conversation itself
   * (§8.10: either party may, the Company after inactivity); absent, it stays open until a
   * party closes it. Checked when the conversation is next asked about.
   */
  readonly directConversationInactivitySeconds?: number;
  /**
   * Whether the company lists the Links extension, version 1, and sends the pages a reply
   * refers to in `extensions.links` to an agent that lists it too (Links 2, 3).
   */
  readonly links?: boolean;
  /**
   * Whether the company lists the Disclosures extension, version 1, and sends notices in
   * `extensions.disclosures` to an agent that lists it too; any other agent gets them in
   * `text` (Disclosures 2, 3).
   */
  readonly disclosures?: boolean;
  readonly humansAvailable?: boolean;
  /** How long a Session lasts (§5.5: the Company decides; default a day); then it has ended. */
  readonly sessionLifetimeSeconds?: number;
  /** How long an access token works (§4.5; guides: an hour). */
  readonly accessTokenLifetimeSeconds?: number;
  /** How long a sign-in's refresh tokens work (§4.4; default 90 days). */
  readonly refreshTokenLifetimeSeconds?: number;
  /**
   * Bind each refresh token to the DPoP key of the request that issued it, and the tokens rotated
   * from it (§4.4, a MAY from 1.0): a refresh whose proof is missing or by another key is
   * `invalid_grant`. Off by default; needs `dpopBinding`.
   */
  readonly bindRefreshTokens?: boolean;
  /**
   * Whether the issuer issues a refresh token only when a sign-in request includes the
   * `offline_access` scope (OpenID Connect Core §11, §4.4). Such a company lists it in the
   * issuer's `scopes_supported`, where a Personal Agent reads that it includes it in every
   * sign-in request; a sign-in that leaves it out gets an access token and no refresh token. It
   * is no account access: it is in no consent page, `auth.scopes`, protected resource metadata,
   * challenge or `authorization` event, and a sign-in grants at least one other scope (§4.7).
   * Off by default: every sign-in then returns a refresh token, and `offline_access` is an
   * unknown scope.
   */
  readonly offlineAccess?: boolean;
  /**
   * Pushed Authorization Requests for Direct Sign-In (RFC 9126, §4.2, a MAY from 1.0): `offered`
   * lists `pushed_authorization_request_endpoint` (`/oauth/par`), and `required` also sets
   * `require_pushed_authorization_requests`, so the authorization endpoint takes only a
   * `request_uri` the agent pushed. Off by default; needs `direct`.
   */
  readonly pushedAuthorizationRequests?: PushedAuthorizationRequests;
  /** How long a pushed request's `request_uri` lasts, in seconds (RFC 9126 §2.2: briefly; default 60). */
  readonly pushedRequestLifetimeSeconds?: number;
  /**
   * A refresh token used again after it was rotated ends its whole sign-in, as RFC 9700 §4.14.2
   * describes (guides, *Token lifetimes*): a copied refresh token's grant ends as soon as both
   * copies have been used. Off by default.
   */
  readonly refreshReuseRevokes?: boolean;
  readonly operationLifetimeSeconds?: number;
  readonly deviceInterval?: number;
  readonly maxCodeAttempts?: number;
  /**
   * Failed Mediated Sign-In attempts (credentials or codes) a key may make before it is
   * locked out: an account identifier, an account's codes.
   */
  readonly maxSignInFailures?: number;
  /** The same for all of a `client_id`'s attempts, which many users' sign-ins share. */
  readonly maxClientSignInFailures?: number;
  /**
   * How long the first lockout lasts; each failure past the limit doubles it (at most a
   * day), and the count is forgotten once a key has failed nothing for this long.
   */
  readonly signInLockoutSeconds?: number;
  /**
   * What each scope allows, in words a user and a model understand, published as
   * `auth.scopes` (§3.1, §4.4): every scope in `scopes` needs one.
   */
  readonly scopeDescriptions: Readonly<Record<string, string>>;
  /**
   * `auth.scope_hints` (§4.4): per scope, its most consequential operation's `changes`
   * (none, reversible, irreversible) and whether it touches personal data.
   */
  readonly scopeHints?: Readonly<Record<string, readonly [changes: string, personalData: boolean]>>;
  /**
   * The tasks the company chose not to offer through the protocol, listed in the tasks
   * response (§9.1): each a `task` and an optional `alternative`.
   */
  readonly excludedTasks?: readonly Readonly<Record<string, unknown>>[];
  /**
   * The tasks the company already knows can't be done and wants reports about, listed in the
   * tasks response's `feedback.tasks` (§9, §9.3, from 1.1): each an `id` (lowercase letters,
   * digits, `-` and `_`, at most 64 characters, unique, and the same for as long as the gap
   * lasts) and a `task` phrase of at most 200 characters. At most 50, with `feedback` on, and
   * none that is also in `excludedTasks` or has an answer in `feedbackAnswers`. Sent only to a
   * Personal Agent whose request names 1.1 or later (§3.4), which reports them by ID
   * (`feedbackTaskCounts`).
   */
  readonly feedbackTasks?: readonly Readonly<Record<string, string>>[];
  /**
   * An HTTPS URL of the company's logo, published as `organization.logo_uri` (§3.1), which a
   * company SHOULD list from 1.1: a square PNG or JPEG of at least 512 x 512 pixels (guides,
   * *Adopting the protocol*).
   */
  readonly logoUri?: string;
  /**
   * The terms of service of each interface the company lists (§3.1, from 1.1): the HTTPS URL of a
   * human-readable document, keyed by the entry it is published on, `agent` (the `poppy`
   * conversation protocol), `openapi` or `mcp`, as `tos_uri`. The same URL as the API's own
   * `info.termsOfService` or `resource_tos_uri` when it has one. Linking it informs the User and
   * isn't acceptance: get that at sign-in or in an operation's `terms`. Published in every
   * document from 1.0, which a 1.0 Personal Agent ignores as a field it doesn't recognize (§3.1);
   * none in a 0.4 document.
   */
  readonly tosUris?: Readonly<Partial<Record<TosEntry, string>>>;
  /**
   * The protocol versions the company serves (§3.4), the first the one it prefers:
   * `poppy.json` is that version's document, and each other version's document is served at
   * `/poppy/{version}.json` and listed in `supported_versions`. A request whose `Poppy-Version`
   * is none of them is `version_unsupported`. By default 1.0 as published
   * (`DEFAULT_PROTOCOL_VERSION`), which also takes requests that name a later 1.x and handles
   * them as 1.0 defines; `["1.1"]` serves upstream's unpublished draft 1.1 instead, which may
   * change; `["1.0", "0.4"]` also serves 0.4 as published, and `["0.4"]` 0.4 only.
   */
  readonly protocolVersions?: readonly string[];
  /**
   * Versions the company plans to stop serving, each with when it was deprecated and when it
   * goes away (ISO 8601): responses to requests in that version carry `Deprecation` (RFC 9745)
   * and `Sunset` (RFC 8594) (§3.4, a MAY).
   */
  readonly deprecatedVersions?: Readonly<Record<string, readonly [since: string, until: string]>>;
  /**
   * Whether a conversation continues in a Session on other protocol or extension versions than
   * it started in (§8.2). Off, the company can't carry it over: a message, handoff or cancel on
   * it from other versions is `version_mismatch` (409), naming the protocol version it started
   * in, and reads stay allowed so the user can see what happened.
   */
  readonly conversationCarryOver?: boolean;
  /**
   * Skills for personal agents acting for the user here (§9.4): each a name, a description and
   * the text of its `SKILL.md`, served at `/poppy/skills/{name}/SKILL.md` and listed in the
   * tasks response's `skill_index` with its SHA-256 digest.
   */
  readonly skills?: readonly (readonly [name: string, description: string, text: string])[];
  /**
   * Whether the conversation endpoint is a service of its own (§4.5, guides, *A conversation
   * endpoint at another provider*): it publishes protected resource metadata naming itself as
   * `resource`, with this company's issuer, the issuer lists it in `protected_resources` and
   * issues tokens for it, and it takes only those.
   */
  readonly conversationResource?: boolean;
  /**
   * Services of this company at URLs of their own that take its access tokens (§4.5, §7): an
   * MCP server on another host than the issuer's, each named by its `url` as `poppy.json` lists
   * it. The issuer lists each in `protected_resources` (§3.2) and issues Bearer tokens for it,
   * at the request that completes a sign-in or at refresh (RFC 8707); each publishes its own
   * protected resource metadata naming this issuer, and takes only the tokens issued for it
   * (`CompanyService.accessTokenFor`).
   */
  readonly resourceServers?: readonly string[];
  /**
   * Tasks a feedback report may name that can be done after all: the alternative (§8.2)
   * the company answers with, HTTP 200, keyed by task, compared ignoring case.
   */
  readonly feedbackAnswers?: Readonly<Record<string, Readonly<Record<string, unknown>>>>;
  /** A hosted Device Sign-In page (`verification_uri`); `&code=<user_code>` completes it. */
  readonly devicePage?: string;
  /** A hosted consent page with `{request_id}`: `GET /oauth/authorize` answers 303 to it. */
  readonly consentPage?: string;
  /** Web browsing (§6): a browser-session endpoint. */
  readonly web?: boolean;
  /**
   * Whether the website returns operations to a joined browser (Operations 2, 4): the
   * `operations` entry lists `endpoint` (`/poppy/operations`), beside the browser-session
   * endpoint. Only with `web` and `operations`: only a browser joined to a Session gets
   * operations (`servesWebsiteOperations`).
   */
  readonly websiteOperations?: boolean;
  /**
   * Whether the company lists the Browser Control extension, version 1 (Browser Control 3): its
   * website marks the steps it leaves to the User. Only with `web` (`listsBrowserControl`).
   */
  readonly browserControl?: boolean;
  /**
   * The website asks Personal Agents not to browse it (`web.disabled`, §6): the company lists no
   * browser-session endpoint and offers its agent and APIs instead. A preference the protocol
   * can't enforce.
   */
  readonly webDisabled?: boolean;
  /**
   * The website doesn't apply the company's other scopes (`web.unscoped`, §6):
   * `poppy:browser-sign-in` gives the account's full access there, is described as such, and is
   * asked of the User like any other scope.
   */
  readonly webUnscoped?: boolean;
  /**
   * The company speaks UCP (the UCP extension, version 1): `ucp` in `extensions`, its UCP profile
   * at `/.well-known/ucp`, and UCP REST endpoints under `/ucp/` that take the Session header and
   * serve UCP to any client UCP admits. `ucpProducts` is the catalog its UCP catalog search
   * answers from.
   */
  readonly ucp?: boolean;
  readonly ucpProducts?: readonly Readonly<Record<string, unknown>>[];
  /**
   * Other domains that are this company (§3): each publishes its discovery document, naming
   * itself as the organization's domain, and the issuer's metadata lists it in
   * `protected_resources`. Everything else stays on `domain`, the issuer's: an alias is never a
   * second identity, and answers nothing but its discovery document.
   */
  readonly aliases?: readonly string[];
  /** Accept feedback reports at `/poppy/feedback` and list it in the tasks response (§9, §9.3). */
  readonly feedback?: boolean;
  /**
   * Accept implementation reports at `/poppy/implementation-feedback`, and list it as
   * `organization.implementation_feedback_uri` (§3.1, §3.5, which 1.1 recommends). Only at a
   * company that serves 1.1, and only in its 1.1 document: 1.0 doesn't define it. On by default.
   */
  readonly implementationFeedback?: boolean;
  /**
   * The company's own decision on an approval that passed its checks (Operations 6): return a
   * `Decline` to perform nothing, or `undefined` to act on it. Off by default.
   */
  readonly decline?: (request: DeclineRequest) => Decline | undefined;
  /** How long an ended Session's `sid` is remembered and refused (§5.5; default 30 days). */
  readonly endedSessionMemorySeconds?: number;
  /** The acceptance window of a Session JWT's `iat` (§5.3: such as one minute). */
  readonly sessionJwtWindowSeconds?: number;
  /**
   * How long an API write's `Idempotency-Key` is remembered for the agent, the User and any account, with the
   * original response a repeated key gets again (guides, *Retries*: a set time; default a day).
   */
  readonly idempotencyLifetimeSeconds?: number;
  /**
   * Whether access tokens are bound with DPoP, the Company's choice (§4.5). `off` (the
   * default) lists no algorithm and issues Bearer tokens. `optional` binds a token when a
   * proof comes with its request. `required` also refuses a token request with no proof.
   */
  readonly dpopBinding?: DpopBinding;
  /** Proofs must carry a nonce the company gave (RFC 9449 §8, §9). */
  readonly dpopNonces?: boolean;
  /**
   * Whether the company has an OAuth issuer (§3.2, default true). Without one it runs no OAuth
   * server: its protected resource metadata and OAuth endpoints are 404, it publishes no `auth`,
   * `identifier` is its HTTPS domain, and every Session stays signed out.
   */
  readonly oauth?: boolean;
  /** How long a given nonce is accepted, in seconds (default five minutes). */
  readonly dpopNonceLifetimeSeconds?: number;
  /** The acceptance window of a proof's `iat`, in seconds (default a minute). */
  readonly dpopProofWindowSeconds?: number;
  /**
   * Whether requests' operator signatures are checked, the Company's choice (§5.3). `off` (the
   * default) ignores them. `optional` refuses an invalid one and accepts a request with none, or
   * with one it has no key to decide. `required` asks every request for a verified one.
   */
  readonly operatorSignatures?: OperatorSignatures;
  /** How far in the future an operator signature's `created` may be, in seconds (default a minute). */
  readonly operatorSignatureWindowSeconds?: number;
  /**
   * Whether clients that are no personal agents sign in: public clients, such as MCP clients,
   * which authenticate with nothing but PKCE (S256), by Direct Sign-In's authorization endpoint.
   * A client ID metadata document that names no key and says `token_endpoint_auth_method` is
   * `none` is one, verified by its domain. Their tokens are for one service (`resourceServers`,
   * the MCP server), never the default token: they have no Session, and every endpoint of the
   * protocol refuses them. Off by default; needs an issuer and `direct`.
   */
  readonly publicClients?: boolean;
  /**
   * Whether a public client may register itself (RFC 7591) at `/oauth/register`, for one that
   * has no client ID metadata document: what it says of itself is never verified, its redirect
   * URIs are loopback or HTTPS, and its consent page says so. Off by default; needs
   * `publicClients`.
   */
  readonly clientRegistration?: boolean;
  /**
   * How long a public client's sign-in lasts, in seconds (default 30 days): its refresh tokens
   * are rotated at every use, one used twice ends the sign-in whole whatever
   * `refreshReuseRevokes` says, and after this long the person signs in again.
   */
  readonly publicClientRefreshLifetimeSeconds?: number;
  /**
   * The scopes a public client may be granted, some of `scopes`; absent, all of them. Never
   * `poppy:browser-sign-in`, which is a personal agent's.
   */
  readonly publicClientScopes?: readonly string[];
  /**
   * How long a self-registered client is kept after it last signed in (default 90 days). One
   * that never signed in is forgotten an hour after it registered.
   */
  readonly clientRegistrationLifetimeSeconds?: number;
  /**
   * How many clients one address registers in an hour (default 10), whatever the host's own
   * `pap.company.rateLimit` allows besides (RFC 7591 §5).
   */
  readonly clientRegistrationsPerHour?: number;
  /**
   * How many User IDs it hasn't seen before the company accepts from one `client_id` in
   * `newUserIdWindowSeconds` (§5.1; guides, *Rate limits*). A User ID can change: a Personal
   * Agent replaces it when the User asks or after 28 days unused, anonymous browsing sessions get
   * new ones, and none of these can be told from a new User, so a company limits how many new
   * ones each `client_id` sends. Past the limit, a request that starts a Session with a new User
   * ID is HTTP 429 with `Retry-After` and no body (§5.6); User IDs seen before are served.
   * Counted only once the Session JWT's signature verified. Absent, the default: no limit.
   */
  readonly newUserIdsPerClient?: number;
  /** The window `newUserIdsPerClient` counts in, in seconds (default an hour). */
  readonly newUserIdWindowSeconds?: number;
  /** How long a User ID stays one the company has seen, after its first request (default 400 days). */
  readonly userIdMemorySeconds?: number;
}

function hostedPage(name: string, value: string | undefined): string | undefined {
  if (value === undefined) return undefined;
  let parsed: URL;
  try {
    parsed = new URL(value.replaceAll("{request_id}", "x"));
  } catch {
    throw new RangeError(`${name} must be an HTTPS URL without a fragment`);
  }
  if (parsed.protocol !== "https:" || !parsed.hostname || parsed.hash) {
    throw new RangeError(`${name} must be an HTTPS URL without a fragment`);
  }
  return value;
}

/** What the company publishes and allows. */
export class CompanyConfig {
  readonly name: string;
  readonly domain: string;
  readonly scopes: readonly string[];
  readonly agentDescription: string;
  readonly writeScopes: readonly string[];
  readonly mediatedFields: readonly MediatedFieldSpec[];
  readonly mediatedScopes: readonly string[];
  readonly device: boolean;
  readonly direct: boolean;
  readonly operations: boolean;
  readonly signInDisabled: boolean;
  readonly agentScopes: readonly string[] | undefined;
  readonly directConversationInactivitySeconds: number | undefined;
  readonly links: boolean;
  readonly disclosures: boolean;
  readonly humansAvailable: boolean;
  readonly sessionLifetimeSeconds: number;
  readonly accessTokenLifetimeSeconds: number;
  readonly refreshTokenLifetimeSeconds: number;
  readonly refreshReuseRevokes: boolean;
  readonly bindRefreshTokens: boolean;
  readonly pushedAuthorizationRequests: PushedAuthorizationRequests;
  readonly pushedRequestLifetimeSeconds: number;
  readonly operationLifetimeSeconds: number;
  readonly deviceInterval: number;
  readonly maxCodeAttempts: number;
  readonly maxSignInFailures: number;
  readonly maxClientSignInFailures: number;
  readonly signInLockoutSeconds: number;
  readonly scopeDescriptions: Readonly<Record<string, string>>;
  readonly scopeHints: Readonly<Record<string, readonly [string, boolean]>>;
  readonly excludedTasks: readonly Readonly<Record<string, unknown>>[];
  readonly logoUri: string | undefined;
  readonly tosUris: Readonly<Partial<Record<TosEntry, string>>>;
  readonly protocolVersions: readonly string[];
  readonly deprecatedVersions: Readonly<Record<string, readonly [since: string, until: string]>>;
  readonly conversationCarryOver: boolean;
  readonly skills: readonly (readonly [name: string, description: string, text: string])[];
  readonly conversationResource: boolean;
  readonly resourceServers: readonly string[];
  readonly feedbackAnswers: Readonly<Record<string, Readonly<Record<string, unknown>>>>;
  readonly devicePage: string | undefined;
  readonly consentPage: string | undefined;
  readonly web: boolean;
  readonly websiteOperations: boolean;
  readonly browserControl: boolean;
  readonly webDisabled: boolean;
  readonly webUnscoped: boolean;
  readonly ucp: boolean;
  readonly ucpProducts: readonly Readonly<Record<string, unknown>>[];
  readonly aliases: readonly string[];
  readonly feedback: boolean;
  readonly implementationFeedback: boolean;
  readonly decline: ((request: DeclineRequest) => Decline | undefined) | undefined;
  readonly endedSessionMemorySeconds: number;
  readonly sessionJwtWindowSeconds: number;
  readonly idempotencyLifetimeSeconds: number;
  readonly dpopBinding: DpopBinding;
  readonly dpopNonces: boolean;
  readonly oauth: boolean;
  readonly dpopNonceLifetimeSeconds: number;
  readonly dpopProofWindowSeconds: number;
  readonly operatorSignatures: OperatorSignatures;
  readonly operatorSignatureWindowSeconds: number;
  readonly publicClients: boolean;
  readonly clientRegistration: boolean;
  readonly publicClientRefreshLifetimeSeconds: number;
  readonly publicClientScopes: readonly string[] | undefined;
  readonly clientRegistrationLifetimeSeconds: number;
  readonly clientRegistrationsPerHour: number;
  readonly offlineAccess: boolean;
  readonly feedbackTasks: readonly Readonly<Record<string, string>>[];
  readonly newUserIdsPerClient: number | undefined;
  readonly newUserIdWindowSeconds: number;
  readonly userIdMemorySeconds: number;

  constructor(options: CompanyConfigOptions) {
    this.name = options.name;
    this.domain = options.domain;
    this.scopes = [...options.scopes];
    this.agentDescription = options.agentDescription;
    if (typeof this.agentDescription !== "string" || !this.agentDescription.trim()) {
      // Every conversation protocol says what its agent helps with (§3.1, §8.1).
      throw new RangeError("agentDescription says what the Company Agent can help with");
    }
    this.writeScopes = [...(options.writeScopes ?? [])];
    this.mediatedFields = [...(options.mediatedFields ?? [])];
    this.mediatedScopes = [...(options.mediatedScopes ?? [])];
    this.device = options.device ?? true;
    this.direct = options.direct ?? true;
    this.operations = options.operations ?? true;
    this.signInDisabled = options.signInDisabled ?? false;
    this.agentScopes = options.agentScopes === undefined ? undefined : [...options.agentScopes];
    if (this.signInDisabled && (!(options.oauth ?? true) || (options.mediatedFields ?? []).length)) {
      // Turning sign-in off keeps the issuer and lists no Mediated Sign-In (§3.2).
      throw new Error("signInDisabled needs an issuer, and lists no mediatedFields");
    }
    if (
      this.agentScopes !== undefined &&
      (!this.agentScopes.length || this.agentScopes.some((scope) => !this.scopes.includes(scope)))
    ) {
      throw new Error("agentScopes are some of scopes");
    }
    this.directConversationInactivitySeconds = options.directConversationInactivitySeconds;
    this.links = options.links ?? false;
    this.disclosures = options.disclosures ?? false;
    this.humansAvailable = options.humansAvailable ?? false;
    this.sessionLifetimeSeconds = options.sessionLifetimeSeconds ?? 24 * 60 * 60;
    this.accessTokenLifetimeSeconds = options.accessTokenLifetimeSeconds ?? 60 * 60;
    this.refreshTokenLifetimeSeconds = options.refreshTokenLifetimeSeconds ?? 90 * 24 * 60 * 60;
    this.refreshReuseRevokes = options.refreshReuseRevokes ?? false;
    this.bindRefreshTokens = options.bindRefreshTokens ?? false;
    this.pushedAuthorizationRequests = options.pushedAuthorizationRequests ?? "off";
    this.pushedRequestLifetimeSeconds = options.pushedRequestLifetimeSeconds ?? 60;
    this.operationLifetimeSeconds = options.operationLifetimeSeconds ?? 15 * 60;
    this.deviceInterval = options.deviceInterval ?? 5;
    this.maxCodeAttempts = options.maxCodeAttempts ?? 3;
    this.maxSignInFailures = options.maxSignInFailures ?? 5;
    this.maxClientSignInFailures = options.maxClientSignInFailures ?? 100;
    this.signInLockoutSeconds = options.signInLockoutSeconds ?? 15 * 60;
    this.scopeDescriptions = { ...options.scopeDescriptions };
    this.scopeHints = { ...(options.scopeHints ?? {}) };
    this.excludedTasks = [...(options.excludedTasks ?? [])];
    this.logoUri = options.logoUri;
    if (this.logoUri !== undefined) {
      try {
        httpsUrl(this.logoUri, "logoUri");
      } catch (cause) {
        throw new RangeError("logoUri must be an HTTPS URL without user information", { cause });
      }
    }
    this.tosUris = { ...(options.tosUris ?? {}) };
    for (const [entry, url] of Object.entries(this.tosUris)) {
      if (!(TOS_ENTRIES as readonly string[]).includes(entry)) {
        throw new RangeError(`tosUris are keyed by ${TOS_ENTRIES.join(", ")}`);
      }
      try {
        httpsUrl(url, `tosUris.${entry}`);
      } catch (cause) {
        throw new RangeError(`tosUris.${entry} must be an HTTPS URL without user information`, { cause });
      }
    }
    this.protocolVersions = [...(options.protocolVersions ?? [DEFAULT_PROTOCOL_VERSION])];
    if (!this.protocolVersions.length || new Set(this.protocolVersions).size !== this.protocolVersions.length) {
      throw new RangeError("protocolVersions lists each version the company serves once");
    }
    for (const version of this.protocolVersions) parseVersion(version);
    if (splitDomain(this.domain)[1] !== undefined && this.protocolVersions.some((version) => parseVersion(version)[0] < 1)) {
      // A domain names its port when that isn't 443 from 1.0 only (§3.1).
      throw new RangeError("a domain with a port is served at 1.0 or later only");
    }
    this.deprecatedVersions = { ...(options.deprecatedVersions ?? {}) };
    this.conversationCarryOver = options.conversationCarryOver ?? true;
    if (Object.keys(this.deprecatedVersions).some((version) => !this.protocolVersions.includes(version))) {
      throw new RangeError("deprecatedVersions are served versions");
    }
    this.skills = [...(options.skills ?? [])];
    this.conversationResource = options.conversationResource ?? false;
    this.resourceServers = [...(options.resourceServers ?? [])];
    this.feedbackAnswers = { ...(options.feedbackAnswers ?? {}) };
    this.devicePage = hostedPage("devicePage", options.devicePage);
    this.consentPage = hostedPage("consentPage", options.consentPage);
    this.web = options.web ?? false;
    this.websiteOperations = options.websiteOperations ?? false;
    this.browserControl = options.browserControl ?? false;
    this.webDisabled = options.webDisabled ?? false;
    this.webUnscoped = options.webUnscoped ?? false;
    if (this.scopes.includes(BROWSER_SIGN_IN_SCOPE)) {
      throw new RangeError("poppy:browser-sign-in is the protocol's: web and oauth offer it");
    }
    if (this.webDisabled && this.web) throw new RangeError("webDisabled lists no browser-session endpoint: web is off");
    if (this.webUnscoped && !this.web) throw new RangeError("webUnscoped needs the browser-session endpoint: web is on");
    this.ucp = options.ucp ?? false;
    this.ucpProducts = [...(options.ucpProducts ?? [])];
    if (this.ucp && (options.oauth ?? true) && !this.signInDisabled && !this.direct) {
      // Sign-in and identity linking are one: Direct Sign-In (UCP extension 4).
      throw new RangeError("ucp with sign-in offers Direct Sign-In: direct is on");
    }
    this.aliases = [...(options.aliases ?? [])];
    this.feedback = options.feedback ?? true;
    this.implementationFeedback = options.implementationFeedback ?? true;
    this.decline = options.decline;
    this.endedSessionMemorySeconds = options.endedSessionMemorySeconds ?? 30 * 24 * 60 * 60;
    this.sessionJwtWindowSeconds = options.sessionJwtWindowSeconds ?? 60;
    this.idempotencyLifetimeSeconds = options.idempotencyLifetimeSeconds ?? 24 * 60 * 60;
    this.dpopBinding = options.dpopBinding ?? "off";
    this.dpopNonces = options.dpopNonces ?? false;
    this.oauth = options.oauth ?? true;
    this.dpopNonceLifetimeSeconds = options.dpopNonceLifetimeSeconds ?? 5 * 60;
    this.dpopProofWindowSeconds = options.dpopProofWindowSeconds ?? 60;
    this.operatorSignatures = options.operatorSignatures ?? "off";
    this.operatorSignatureWindowSeconds = options.operatorSignatureWindowSeconds ?? 60;
    this.publicClients = options.publicClients ?? false;
    this.clientRegistration = options.clientRegistration ?? false;
    this.publicClientRefreshLifetimeSeconds = options.publicClientRefreshLifetimeSeconds ?? 30 * 24 * 60 * 60;
    this.publicClientScopes =
      options.publicClientScopes === undefined ? undefined : [...options.publicClientScopes];
    this.clientRegistrationLifetimeSeconds = options.clientRegistrationLifetimeSeconds ?? 90 * 24 * 60 * 60;
    this.clientRegistrationsPerHour = options.clientRegistrationsPerHour ?? 10;
    this.offlineAccess = options.offlineAccess ?? false;
    this.feedbackTasks = (options.feedbackTasks ?? []).map((task) => ({ ...task }));
    this.newUserIdsPerClient = options.newUserIdsPerClient;
    this.newUserIdWindowSeconds = options.newUserIdWindowSeconds ?? 60 * 60;
    this.userIdMemorySeconds = options.userIdMemorySeconds ?? 400 * 24 * 60 * 60;
    for (const [name, lifetime] of Object.entries({
      idempotencyLifetimeSeconds: this.idempotencyLifetimeSeconds,
      sessionLifetimeSeconds: this.sessionLifetimeSeconds,
      accessTokenLifetimeSeconds: this.accessTokenLifetimeSeconds,
      refreshTokenLifetimeSeconds: this.refreshTokenLifetimeSeconds,
      sessionJwtWindowSeconds: this.sessionJwtWindowSeconds,
      dpopNonceLifetimeSeconds: this.dpopNonceLifetimeSeconds,
      dpopProofWindowSeconds: this.dpopProofWindowSeconds,
      operatorSignatureWindowSeconds: this.operatorSignatureWindowSeconds,
      pushedRequestLifetimeSeconds: this.pushedRequestLifetimeSeconds,
      publicClientRefreshLifetimeSeconds: this.publicClientRefreshLifetimeSeconds,
      clientRegistrationLifetimeSeconds: this.clientRegistrationLifetimeSeconds,
      newUserIdWindowSeconds: this.newUserIdWindowSeconds,
      userIdMemorySeconds: this.userIdMemorySeconds,
    })) {
      if (!(lifetime > 0)) throw new RangeError(`${name} must be positive`);
    }
    checkFeedbackTasks(this);
    if (this.newUserIdsPerClient !== undefined && !(this.newUserIdsPerClient >= 1)) {
      throw new RangeError("newUserIdsPerClient is at least 1, or absent for no limit");
    }
    if (this.publicClients && !(this.oauth && this.direct)) {
      throw new RangeError("publicClients sign in at the authorization endpoint: direct is on");
    }
    if (this.publicClients && this.pushedAuthorizationRequests === "required") {
      // A pushed request carries a client assertion, which a public client has not.
      throw new RangeError("publicClients can't push requests: they are not required");
    }
    if (this.clientRegistration && !this.publicClients) {
      throw new RangeError("clientRegistration registers public clients: publicClients is on");
    }
    if (
      this.publicClientScopes !== undefined &&
      (this.publicClientScopes.length === 0 ||
        this.publicClientScopes.some((scope) => !this.scopes.includes(scope)))
    ) {
      throw new RangeError("publicClientScopes are some of scopes");
    }
    if (!(this.clientRegistrationsPerHour >= 1)) {
      throw new RangeError("clientRegistrationsPerHour is at least 1");
    }
    if (!["off", "offered", "required"].includes(this.pushedAuthorizationRequests)) {
      throw new RangeError("pushedAuthorizationRequests is off, offered or required");
    }
    if (this.pushedAuthorizationRequests !== "off" && !this.direct) {
      throw new RangeError("pushedAuthorizationRequests are Direct Sign-In's: direct is on");
    }
    if (this.bindRefreshTokens && this.dpopBinding === "off") {
      throw new RangeError("bindRefreshTokens needs dpopBinding");
    }
    if (
      !this.oauth &&
      (this.mediatedFields.length > 0 || this.operations || this.aliases.length > 0 || this.dpopBinding !== "off")
    ) {
      // Each needs an issuer: sign-in, an approving account, the domains it joins (§3.2).
      throw new RangeError("a company with no issuer has no mediatedFields, operations, aliases or DPoP");
    }
    if (!["off", "optional", "required"].includes(this.dpopBinding)) {
      throw new RangeError("dpopBinding is off, optional or required");
    }
    if (this.dpopNonces && this.dpopBinding === "off") throw new RangeError("dpopNonces need dpopBinding");
    if (!["off", "optional", "required"].includes(this.operatorSignatures)) {
      throw new RangeError("operatorSignatures is off, optional or required");
    }
    for (const alias of this.aliases) {
      if (!alias || alias !== alias.toLowerCase().replace(/\.$/, "") || alias.includes("/") || alias.includes(":")) {
        throw new RangeError("an alias is a DNS domain name, in small letters");
      }
    }
    if (this.aliases.includes(this.domain) || new Set(this.aliases).size !== this.aliases.length) {
      throw new RangeError("each alias is another domain, named once");
    }
    if (this.resourceServers.length > 0) {
      if (!this.oauth) {
        throw new RangeError("resourceServers take the issuer's tokens: a company with no issuer has none");
      }
      const own = new Set([
        ...[this.domain, ...this.aliases].map((domain) => `https://${domain}`),
        `https://${this.domain}/mcp`,
        `https://${this.domain}/poppy/conversations`,
      ]);
      for (const server of this.resourceServers) {
        // The rule the issuer's metadata is read with (`httpsUrl`: HTTPS, no user information),
        // since each is published in `protected_resources` and one entry a Personal Agent
        // refuses fails discovery for the whole company; then narrowed to what names one
        // service: a well-formed host in small letters, no query, no fragment.
        try {
          httpsUrl(server, "a resource server");
        } catch (cause) {
          throw new RangeError("a resource server is an HTTPS URL, without user information", { cause });
        }
        const authority = /^https:\/\/([^/?#]*)/.exec(server)?.[1] ?? "";
        if (!RESOURCE_AUTHORITY.test(authority) || new URL(server).host !== authority.replace(/:443$/, "")) {
          throw new RangeError("a resource server names a host in small letters, and no user information");
        }
        if (server.includes("?") || server.includes("#")) {
          throw new RangeError("a resource server is an HTTPS URL, without query or fragment");
        }
        if (own.has(server)) throw new RangeError("a resource server is another service than the company's own");
      }
      if (new Set(this.resourceServers).size !== this.resourceServers.length) {
        throw new RangeError("each resource server is named once");
      }
    }
    if (this.devicePage !== undefined) {
      const host = new URL(this.devicePage).hostname.toLowerCase();
      const own = domainHost(this.domain);
      if (!(host === own || host.endsWith(`.${own}`))) {
        // A personal agent shows the link only on the issuer's host or `organization.domain`,
        // or a subdomain of either (§4.3). The issuer is on `domain`, and an agent that found
        // the company at an alias knows only that alias as its domain, so a page on another
        // alias would be refused.
        throw new RangeError("devicePage must be on the company's domain or a subdomain");
      }
    }
    if (this.consentPage !== undefined && !this.consentPage.includes("{request_id}")) {
      throw new RangeError("consentPage must contain {request_id}");
    }
    if (this.writeScopes.some((scope) => !this.scopes.includes(scope))) {
      throw new RangeError("writeScopes must be among scopes");
    }
    const described = Object.keys(this.scopeDescriptions);
    if (
      described.length !== new Set(this.scopes).size ||
      this.scopes.some((scope) => !this.scopeDescriptions[scope])
    ) {
      // This company describes each scope it offers: a SHOULD it keeps (§4.7).
      throw new RangeError("scopeDescriptions must describe every scope, and only those");
    }
    for (const [name, [changes]] of Object.entries(this.scopeHints)) {
      if (!this.scopes.includes(name) || !["none", "reversible", "irreversible"].includes(changes)) {
        throw new RangeError("scopeHints name a scope and its changes");
      }
    }
    if (
      !(
        Number.isInteger(this.maxSignInFailures) &&
        this.maxSignInFailures >= 1 &&
        Number.isInteger(this.maxClientSignInFailures) &&
        this.maxClientSignInFailures >= 1 &&
        this.signInLockoutSeconds > 0
      )
    ) {
      throw new RangeError("sign-in attempts need a positive limit and lockout");
    }
    if (this.mediatedFields.some(([name]) => MEDIATED_RESERVED_FIELDS.has(name))) {
      // A field would overwrite the grant's own parameters (Mediated Sign-In 2).
      throw new RangeError("a Mediated Sign-In field can't use a reserved parameter name");
    }
    if (this.mediatedScopes.some((scope) => !this.scopes.includes(scope))) {
      throw new RangeError("mediatedScopes must be among scopes");
    }
    if (this.operations && !this.writeScopes.length) {
      // Approving an operation needs a write scope: without one, any signed-in Session,
      // whatever it was granted, could approve.
      throw new RangeError("operations need writeScopes: the scopes approving one requires");
    }
  }

  get base(): string {
    return `https://${this.domain}`;
  }
  /** The company's identifier (§3.2): its issuer, else its lowercase HTTPS domain. */
  get identifier(): string {
    return this.oauth ? this.base : `https://${this.domain.toLowerCase()}`;
  }
  /** The `Authorization` schemes a resource accepts, each challenged (§7). */
  get tokenSchemes(): readonly string[] {
    if (this.dpopBinding === "off") return ["Bearer"];
    return this.dpopBinding === "optional" ? ["Bearer", "DPoP"] : ["DPoP"];
  }
  /** The MCP server's schemes: Bearer, its baseline, and DPoP with binding on (§7). */
  get mcpTokenSchemes(): readonly string[] {
    return this.dpopBinding === "off" ? ["Bearer"] : ["Bearer", "DPoP"];
  }
  get tokenEndpoint(): string {
    return `${this.base}/oauth/token`;
  }
  get deviceEndpoint(): string {
    return `${this.base}/oauth/device`;
  }
  get authorizationEndpoint(): string {
    return `${this.base}/oauth/authorize`;
  }
  /** Where a Pushed Authorization Request goes (RFC 9126 §2). */
  get pushedAuthorizationRequestEndpoint(): string {
    return `${this.base}/oauth/par`;
  }
  get apiDescription(): string {
    return `${this.base}/api/openapi.json`;
  }
  get revocationEndpoint(): string {
    return `${this.base}/oauth/revoke`;
  }
  get registrationEndpoint(): string {
    return `${this.base}/oauth/register`;
  }
  /**
   * The scopes a public client may be granted: `publicClientScopes`, or every one of the
   * company's own. Never the protocol's `poppy:browser-sign-in`.
   */
  get publicScopes(): readonly string[] {
    return this.publicClientScopes ?? this.scopes;
  }
  /** The extension's `scopes`: what Mediated Sign-In can grant. */
  get mediatedGrantScopes(): readonly string[] {
    return this.mediatedScopes.length ? this.mediatedScopes : this.scopes;
  }
  /**
   * Every scope the company offers Personal Agents: its own and, with a website agents sign in
   * to, the protocol's `poppy:browser-sign-in` (§4.7, §6).
   */
  get offeredScopes(): readonly string[] {
    return this.web && this.oauth ? [...this.scopes, BROWSER_SIGN_IN_SCOPE] : this.scopes;
  }

  /**
   * What a scope allows, in words for the User (§4.7): the company's description, or the
   * protocol's for `poppy:browser-sign-in`, saying full access when `webUnscoped`.
   */
  describe(scope: string): string {
    if (scope === BROWSER_SIGN_IN_SCOPE) {
      return this.webUnscoped
        ? "Use the website as you, with full access to your account"
        : "Use the website signed in, with the other access you approve";
    }
    return this.scopeDescriptions[scope] ?? scope;
  }

  /** The version `poppy.json` is the document of (§3.4). */
  get preferredVersion(): string {
    return this.protocolVersions[0] as string;
  }

  /** Where another served version's document is (§3.4): on the company's own host. */
  versionDocumentUrl(version: string): string {
    return `${this.base}/poppy/${version}.json`;
  }

  /**
   * Whether a request in `version` is handled with what protocol version `since` added (§3.4):
   * the request's version defines it, and so does a version the company serves that is
   * compatible with it. A 1.0 request is handled as 1.0 defines, and a company that serves only
   * 1.0 sends nothing of 1.1 to anyone.
   */
  defines(version: string | undefined, since: string): boolean {
    if (version === undefined) return false;
    try {
      return (
        versionDefines(version, since) &&
        this.protocolVersions.some((served) => compatibleVersions(version, served) && versionDefines(served, since))
      );
    } catch {
      return false;
    }
  }

  /** Whether a request's `Poppy-Version` is compatible with a version served (§3.4). */
  servesVersion(version: string | undefined): boolean {
    if (version === undefined) return false;
    try {
      return this.protocolVersions.some((served) => compatibleVersions(version, served));
    } catch {
      return false;
    }
  }

  get conversationsEndpoint(): string {
    return `${this.base}/poppy/conversations`;
  }
  get mcpUrl(): string {
    return `${this.base}/mcp`;
  }
  get mcpResourceMetadata(): string {
    return `${this.base}/.well-known/oauth-protected-resource/mcp`;
  }
  /**
   * Where the conversation endpoint's own protected resource metadata is (RFC 9728 §3.1): the
   * well-known path, then the endpoint's path.
   */
  get conversationResourceMetadata(): string {
    return `${this.base}/.well-known/oauth-protected-resource/poppy/conversations`;
  }
  skillUrl(name: string): string {
    return `${this.base}/poppy/skills/${name}/SKILL.md`;
  }
  get browserSessionEndpoint(): string {
    return `${this.base}/poppy/browser-session`;
  }
  /** Whether the website returns operations: `websiteOperations` with `web` and `operations` (Operations 2). */
  get servesWebsiteOperations(): boolean {
    return this.websiteOperations && this.web && this.operations;
  }
  /** Whether Browser Control is listed: `browserControl` with `web` (Browser Control 3). */
  get listsBrowserControl(): boolean {
    return this.browserControl && this.web;
  }
  /** Where the agent gets the website's operations and records approvals (Operations 4). */
  get operationsEndpoint(): string {
    return `${this.base}/poppy/operations`;
  }
  get feedbackEndpoint(): string {
    return `${this.base}/poppy/feedback`;
  }
  get implementationFeedbackUri(): string {
    return `${this.base}/poppy/implementation-feedback`;
  }
  /**
   * Whether the company takes implementation reports (§3.5): with `implementationFeedback`,
   * when a version it serves defines them.
   */
  get servesImplementationFeedback(): boolean {
    return (
      this.implementationFeedback &&
      this.protocolVersions.some(
        (version) => parseVersion(version)[0] >= 1 && versionDefines(version, IMPLEMENTATION_FEEDBACK_SINCE),
      )
    );
  }
  /** Where the tasks response is served, per Session (§9); a skill's `url` resolves against it. */
  get tasksEndpoint(): string {
    return `${this.base}/poppy/tasks`;
  }
  /** Whether there is anything to say there: excluded tasks, skills, or feedback. */
  get servesTasks(): boolean {
    return this.excludedTasks.length > 0 || this.skills.length > 0 || this.feedback;
  }
}

/**
 * A scope on a consent page (§10.8): its words, and with the signed-in account known, whether it
 * granted the scope to this agent before (`granted_before`).
 */
export interface ConsentScope {
  readonly scope: string;
  readonly description: string;
  readonly granted_before?: boolean;
}

/** A request as any framework hands it over: full HTTPS URL, lower-case headers. */
export interface CompanyRequest {
  readonly method: string;
  readonly url: string;
  readonly headers: Readonly<Record<string, string>>;
  readonly body?: Uint8Array | string;
  /**
   * The address the request came from, when the host knows it: what client registration is
   * rate-limited by. A host behind a proxy names the address its proxy vouches for, never a
   * header anyone can set.
   */
  readonly clientAddress?: string;
}

/**
 * A response: a JSON `body`, an HTML page (a string `body` with its own
 * `Content-Type`), or an SSE `stream`.
 */
export interface CompanyResponse {
  readonly status: number;
  readonly body?: unknown;
  readonly headers: Readonly<Record<string, string>>;
  readonly stream?: AsyncIterable<Uint8Array>;
}

/** One of the company's people answered over events they had not read: read again. */
export class StaleConversationError extends Error {
  constructor(
    readonly conversationId: string,
    readonly after: string,
  ) {
    super(`${conversationId} has events after ${after}: read it again`);
    this.name = "StaleConversationError";
  }
}

/**
 * Who a verified request is from (§5.3): its Session, and its account when signed in.
 *
 * `sessionKey` names the Session in the store (`clientId`, `sid` and User ID). `accountId`, `scopes`,
 * `family` and `resource` are the access token's, for this request only: a Session is
 * signed in on each request that carries one (§5.4).
 */
export interface CallerSession {
  readonly sessionKey: string;
  readonly clientId: string;
  readonly sid: string;
  readonly pairwiseUserId: string;
  readonly agentId?: string;
  readonly accountId?: string;
  readonly scopes: readonly string[];
  readonly family?: string;
  readonly resource?: string;
  /** The protocol version the request is in, its `Poppy-Version` (§3.4). */
  readonly protocolVersion: string;
  /** The extensions the request declares, one version each, its `Poppy-Extensions` (§3.4). */
  readonly extensions: Readonly<Record<string, string>>;
}

class Refused extends Error {
  constructor(
    readonly status: number,
    readonly error: string,
    readonly extra: Readonly<Record<string, unknown>> = {},
    readonly headers: Readonly<Record<string, string>> = {},
  ) {
    super(error);
  }
}

/**
 * A 401 challenge with no error code: the request needs the account and has no access
 * token; its `scope` names the scopes needed (§7, RFC 6750 §3.1).
 */
const SIGNED_OUT = "";

/**
 * The refusal of a request that needs `scopes` of the account (§5.4, §7).
 *
 * Signed out (no access token): a 401 challenge with `scope` and no error code. Signed in
 * without them: `insufficient_scope` (HTTP 403), naming them.
 */
function needsAccount(accountId: string | undefined, scopes: readonly string[]): Refused {
  if (accountId === undefined) return new Refused(401, SIGNED_OUT, { scope: scopes.join(" ") });
  return new Refused(403, "insufficient_scope", { scope: scopes.join(" ") });
}

/** The host's rate limit refused the request: `429` and when to ask again (§5.6). */
class RateLimitedRefusal extends Refused {
  constructor(readonly retryAfter: number) {
    super(429, "rate_limited");
  }
}

const NO_STORE = { "Cache-Control": "no-store" } as const;

/** The device flow's progress: answered as errors by OAuth, never refusals (RFC 8628 §3.5). */
const PROGRESS = new Set(["authorization_pending", "slow_down"]);
/** The code a refusal without a body is reported under (§5.6). */
const NO_BODY_CODES: Readonly<Record<number, string>> = { 429: "rate_limited" };

/** The routes a request may be reported under: never a path's own words or an ID. */
const NAMED_ROUTES = new Set([
  "oauth_token",
  "oauth_authorize",
  "oauth_device",
  "oauth_revoke",
  "oauth_register",
  "poppy_browser_session",
  "poppy_conversations",
  "poppy_feedback",
  "poppy_implementation_feedback",
]);
const ROUTES: Readonly<Record<string, string>> = {
  api: "api",
  mcp: "mcp",
  ".well-known": "discovery",
};

/** What a request came to, so far: for the telemetry reported when it ends. */
interface Exchange {
  readonly started: number;
  readonly route: string;
  clientId?: string;
  replayed: boolean;
  /** The request's verified `Poppy-Version` (§3.4), once checked. */
  protocolVersion?: string;
  /** The request itself, for its operator signature (§5.3). */
  readonly request: CompanyRequest;
  /**
   * Per `client_id` the policy doesn't allow itself: the operator whose verified signature on
   * this request the policy accepts it by, or `undefined` (§5.3).
   */
  readonly acceptedBy: Map<string, string | undefined>;
}

/**
 * The entries of `poppy.json` a terms of service link is published on (§3.1): the `poppy`
 * conversation protocol of `agent.protocols`, and the OpenAPI and MCP `apis`.
 */
export const TOS_ENTRIES = ["agent", "openapi", "mcp"] as const;
export type TosEntry = (typeof TOS_ENTRIES)[number];

/**
 * `feedbackTasks` as §9.3 writes them: at most 50, each an `id` and a `task`, IDs unique, and
 * no task also excluded (§9.1) or answered with an alternative (§9.2).
 */
function checkFeedbackTasks(config: CompanyConfig): void {
  const listed = config.feedbackTasks;
  if (listed.length === 0) return;
  if (!config.feedback) throw new RangeError("feedbackTasks are listed with the feedback endpoint");
  if (listed.length > MAX_LISTED_TASKS) {
    throw new RangeError(`a company lists at most ${MAX_LISTED_TASKS} feedback tasks`);
  }
  for (const entry of listed) {
    const keys = Object.keys(entry);
    if (keys.length !== 2 || !("id" in entry) || !("task" in entry)) {
      throw new RangeError("a feedback task has an id and a task");
    }
    if (typeof entry.id !== "string" || !LISTED_TASK_ID.test(entry.id)) {
      throw new RangeError("a feedback task's id is lowercase letters, digits, - and _, at most 64");
    }
    if (typeof entry.task !== "string" || entry.task.length === 0 || entry.task.length > 200) {
      throw new RangeError("a feedback task's task is a phrase of at most 200 characters");
    }
  }
  if (new Set(listed.map((entry) => entry.id)).size !== listed.length) {
    throw new RangeError("each feedback task has an id of its own");
  }
  const elsewhere = new Set([
    ...config.excludedTasks.map((task) => String(task.task ?? "").toLowerCase()),
    ...Object.keys(config.feedbackAnswers).map((task) => task.toLowerCase()),
  ]);
  if (listed.some((entry) => elsewhere.has((entry.task as string).toLowerCase()))) {
    throw new RangeError(
      "a task is listed for feedback, or excluded, or answered with an alternative: never two of them",
    );
  }
}

const exchanges = new AsyncLocalStorage<Exchange>();

function bodyBytes(body: Uint8Array | string | undefined): Uint8Array {
  if (body === undefined) return new Uint8Array();
  return typeof body === "string" ? new TextEncoder().encode(body) : body;
}

function routeOf(path: string): string {
  const parts = path.split("/").filter((part) => part !== "");
  const [first, second] = parts;
  if (first === undefined) return "unknown";
  if ((first === "oauth" || first === "poppy") && second !== undefined) {
    const route = `${first}_${second.replaceAll("-", "_")}`;
    return NAMED_ROUTES.has(route) ? route : "unknown";
  }
  return Object.hasOwn(ROUTES, first) ? (ROUTES[first] as string) : "unknown";
}

/** The company's replay cache, noting on the request when it refused a replay. */
class WatchedReplayCache implements ReplayCache {
  readonly #cache: ReplayCache;

  constructor(cache: ReplayCache) {
    this.#cache = cache;
  }

  async markOnce(key: string, options: { readonly expiresAt: Date }): Promise<boolean> {
    const first = await this.#cache.markOnce(key, options);
    const exchange = exchanges.getStore();
    if (!first && exchange !== undefined) exchange.replayed = true;
    return first;
  }
}

/** A proof's refusals: challenged as `DPoP`, the one scheme that has proofs (RFC 9449 §7.1). */
/** What a company with no issuer doesn't serve (§3.2). */
const OAUTH_PATHS = ["/oauth/", "/.well-known/oauth-"];
const PROOF_REFUSALS = new Set(["invalid_dpop_proof", "use_dpop_nonce"]);
const CHALLENGED = new Set(["invalid_token", "insufficient_scope", SIGNED_OUT, ...PROOF_REFUSALS]);

/**
 * A JSON error; a token error at 401 or 403 in `WWW-Authenticate` too (§7).
 *
 * A signed-out request for the account gets the challenge alone: no error code, no body.
 * `invalid_session` and `session_ended` are a JSON body, HTTP 400 (§5.3, §5.5).
 */
function jsonError(
  status: number,
  error: string,
  extra: Readonly<Record<string, unknown>> = {},
  headers: Readonly<Record<string, string>> = {},
  schemes: readonly string[] = ["Bearer"],
): CompanyResponse {
  const out: Record<string, string> = { ...NO_STORE, ...headers };
  if (CHALLENGED.has(error) && (status === 401 || status === 403)) {
    out["WWW-Authenticate"] = challenges(schemes, error, extra);
  }
  if (error === SIGNED_OUT) return { status, headers: out };
  return { status, body: { error, ...extra }, headers: out };
}

/** One `WWW-Authenticate` challenge with the error's `scope`, `extension`, metadata URL. */
function challenge(scheme: string, error: string, extra: Readonly<Record<string, unknown>>): string {
  const parts = error ? [`error="${error}"`] : [];
  for (const name of ["scope", "extension", "resource_metadata"]) {
    const item = extra[name];
    if (typeof item === "string") parts.push(`${name}="${item}"`);
  }
  return parts.length ? `${scheme} ${parts.join(", ")}` : scheme;
}

/** A challenge for each scheme the resource accepts (§7). */
function challenges(schemes: readonly string[], error: string, extra: Readonly<Record<string, unknown>>): string {
  const named = PROOF_REFUSALS.has(error) ? ["DPoP"] : schemes;
  return named.map((scheme) => challenge(scheme, error, extra)).join(", ");
}

const IDENTIFIER = /^[A-Za-z0-9_-]{1,256}$/u;

/** A request's query parameters, blank ones kept (Python's `parse_qsl(keep_blank_values=True)`). */
function queryOf(request: CompanyRequest): Record<string, string> {
  const result: Record<string, string> = {};
  for (const [name, value] of new URL(request.url).searchParams) result[name] = value;
  return result;
}

/**
 * The `wait` query parameter: a whole number of seconds, 0 or more (§7.5).
 *
 * Anything else is `invalid_request`; a larger value than the company holds a request
 * for is held for its cap (`MAX_WAIT_SECONDS`), never refused.
 */
function waitOf(request: CompanyRequest): number | undefined {
  const value = queryOf(request).wait;
  if (value === undefined) return undefined;
  if (!/^[0-9]+$/u.test(value)) throw new Refused(400, "invalid_request");
  return Math.min(Number(value), MAX_WAIT_SECONDS);
}

/** A message as the personal agent sent it; a `role` it set is ignored (§7.4). */
/**
 * A message as the personal agent sent it (§8.4): its ID is its request's, and a `role` or `id`
 * it set is ignored, as are `author.id`, `name` and `image`, which only Company messages have.
 */
function incoming(value: unknown, requestId: string): Message {
  const { role: _role, id: _id, author, ...rest } = parseMessage(value);
  // `author.id`, `name` and `image` are Company messages' only (a later version may define
  // them here): ignored.
  return { ...rest, author: { type: author.type }, id: requestId } as Message;
}

/** The context the personal agent's messages in a conversation share (§8.4). */
function sharedContext(conversation: StoredConversation): Record<string, unknown> {
  return effectiveContext(
    conversation.events
      .map((event) => event.payload)
      .filter((payload) => payload.type === "message")
      .map((payload) => payload.message as Message | undefined)
      .filter((message): message is Message => message !== undefined && message.role === "user"),
  );
}

/** The request's `id` (§8.3): required, in the URL-safe base64 alphabet, else `invalid_request`. */
function requestIdOf(body: Record<string, unknown>): string {
  const value = body.id;
  if (typeof value !== "string" || !IDENTIFIER.test(value)) throw new Refused(400, "invalid_request");
  return value;
}

/**
 * What a request asked, for a retry to be told from a reuse of its ID (§8.3): its path and its
 * body, canonical. Query parameters, such as `cursor` and `wait`, are not part.
 */
function requestDigest(path: string, body: Record<string, unknown>): string {
  return digest(canonical([path, body]));
}

function rpcError(requestId: unknown, code: number, message: string): CompanyResponse {
  return {
    status: 200,
    body: { jsonrpc: "2.0", id: requestId ?? null, error: { code, message } },
    headers: {},
  };
}

function digest(token: string): string {
  return createHash("sha256").update(token).digest("hex");
}

function base64Url(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64url");
}

/** The consent page's cookie: `__Host-`, so no other host or path can set it. */
export const CONSENT_COOKIE = "__Host-poppy_consent";
/** The website's cookie for the agent's Session (§6): `__Host-`, so no other host or path can set it. */
export const WEB_COOKIE = "__Host-poppy_session";

/** What the user decided on the company's own consent page, checked by `consentDecision`. */
export interface ConsentDecision {
  readonly requestId: string;
  readonly allow: boolean;
}

/**
 * What a company has under way: what its owner settles and ends before taking it down.
 *
 * `operations` are those that can still be approved, or are being performed (one whose
 * revisions have all expired is not open); `signIns` are the agents and accounts, as
 * `[clientId, accountId]`, with a sign-in not ended — each one ended whole by
 * `CompanyService.disconnect`.
 */
export interface OpenWork {
  readonly operations: readonly Operation[];
  readonly signIns: readonly (readonly [clientId: string, accountId: string])[];
}

/** What a request asks for: the action, its terms now, and the request's fingerprint. */
interface Asked {
  readonly action: string;
  /** The `OperationProposal` key: requests with the same one are the same operation. */
  readonly key: string;
  readonly summary: string | undefined;
  readonly terms: Readonly<Record<string, unknown>>;
  readonly scopes: readonly string[];
  /** The request's fingerprint, and what the action said for it. */
  readonly request: string;
  readonly digest: string;
  /** Asked by a joined browser on the website (Operations 4). */
  readonly website?: boolean;
}

/**
 * What an operation's request comes to, whichever interface it came through.
 *
 * `operation`: ask for approval of this revision. `outcome`: it was performed, the response
 * as it would have been without operations. `declined`: the approval passed the checks and the
 * company will not act on it; nothing was performed or recorded. None of them: it is being
 * performed.
 */
interface Decision {
  readonly operation?: Operation | undefined;
  readonly outcome?: OperationOutcome | undefined;
  readonly declined?: ApprovalDeclined | undefined;
}

function byCodePoint(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

/** A form's CSRF token: only a page whose browser holds `secret` (a cookie) can know it. */
function bound(secret: string, purpose: string): string {
  return createHmac("sha256", secret).update(purpose).digest("base64url");
}

function cookie(request: CompanyRequest, name: string): string | undefined {
  for (const part of (request.headers.cookie ?? "").split(";")) {
    const at = part.indexOf("=");
    if (at > 0 && part.slice(0, at).trim() === name) {
      const value = part.slice(at + 1).trim();
      return value || undefined;
    }
  }
  return undefined;
}

/**
 * A POST a page of this site sent, never one another site's page made the browser send:
 * `Sec-Fetch-Site`, when sent, is `same-origin`, and `Origin`, when sent, the company's
 * own; the form's CSRF token is checked besides (Guides, consent pages).
 */
function fromThisSite(request: CompanyRequest, base: string): boolean {
  const site = request.headers["sec-fetch-site"];
  const origin = request.headers.origin;
  return (site === undefined || site === "same-origin") && (origin === undefined || origin === base);
}

function sameText(a: string, b: string): boolean {
  const left = Buffer.from(a);
  const right = Buffer.from(b);
  return left.length === right.length && timingSafeEqual(left, right);
}

/** Python's `parse_qsl` into a dict: blank values dropped, the last value wins. */
function pairs(query: string): Record<string, string> {
  const result: Record<string, string> = {};
  for (const [name, value] of new URLSearchParams(query)) {
    if (value) result[name] = value;
  }
  return result;
}

function text(body: Uint8Array | string | undefined): string {
  if (body === undefined) return "";
  return typeof body === "string" ? body : new TextDecoder().decode(body);
}

function words(value: unknown): string[] {
  return String(value ?? "")
    .split(" ")
    .filter(Boolean);
}

/** RFC 3339 in UTC with `Z`, without a fraction when there is none (Python's `isoformat`). */
function isoZ(date: Date): string {
  return date.toISOString().replace(".000Z", "Z");
}

function escapeHtml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#x27;");
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** A request body that must be one JSON object: anything else is `invalid_request`. */
/** The platform profile URL a `UCP-Agent` value names, or `undefined` (UCP extension 3). */
function ucpPlatformProfile(value: string | undefined): string | undefined {
  return /^\s*profile="(https:\/\/[^"\\\s]+)"\s*$/.exec(value ?? "")?.[1];
}

/** A UCP error: the code in the body, as UCP's messages carry it (UCP extension 9). */
function ucpError(status: number, code: string, headers: Readonly<Record<string, string>> = {}): CompanyResponse {
  return {
    status,
    body: { code, messages: [{ type: "error", code, severity: "recoverable" }] },
    headers: { "Cache-Control": "no-store", ...headers },
  };
}

function jsonObject(body: Uint8Array | string | undefined): Record<string, unknown> {
  const value = parseJsonStrict(text(body));
  if (!isObject(value)) throw new Refused(400, "invalid_request");
  return value;
}

function sameOwner(a: readonly [string, string], b: readonly [string, string]): boolean {
  return a[0] === b[0] && a[1] === b[1];
}

/** The message as stored and digested: absent members dropped (Python's `exclude_none`). */
function plain(message: Message): Record<string, unknown> {
  return JSON.parse(JSON.stringify(message)) as Record<string, unknown>;
}

/** How often a compare-and-set is retried against concurrent writers before giving up. */
const CAS_ATTEMPTS = 32;
/**
 * The `client_id` a public client gets when it registers itself (RFC 7591): never a URL, so it
 * is never taken for a client ID metadata document, or a personal agent.
 */
const REGISTERED_CLIENT_ID = /^mcpc_[A-Za-z0-9_-]{22}$/u;
/** A PKCE S256 challenge: the 43 characters a SHA-256 digest encodes to (RFC 7636 §4.2). */
const CODE_CHALLENGE = /^[A-Za-z0-9_-]{43}$/u;
/** A PKCE verifier (RFC 7636 §4.1). */
const CODE_VERIFIER = /^[A-Za-z0-9._~-]{43,128}$/u;
/** The largest registration request read (RFC 7591), and the most redirect URIs it names. */
const REGISTRATION_MAX_BYTES = 16 * 1024;
const REGISTRATION_MAX_REDIRECTS = 10;
/** The window `clientRegistrationsPerHour` counts in. */
const REGISTRATION_WINDOW_SECONDS = 60 * 60;
/**
 * How long a registration is kept before its client first signs in: long enough to register and
 * then ask the person, short enough that clients nobody used don't pile up.
 */
const REGISTRATION_UNUSED_SECONDS = 60 * 60;
/**
 * The methods a registration may ask for: each is registered as a public client, and the
 * response says so (RFC 7591 §3.2.1: the server may replace what was requested, and the client
 * uses what is returned). Left out, the same.
 */
const REGISTERED_AS_PUBLIC = new Set(["none", "client_secret_post", "client_secret_basic"]);
/** What a registration that can't be a public client's is told: exactly what to send. */
const REGISTER_AS_PUBLIC =
  "Every client registered here is a public client: it gets no secret, whatever " +
  'method it asked for, and the response says "token_endpoint_auth_method": "none". ' +
  'Leave the method out or send "none", with no "client_secret", "jwks" or ' +
  '"jwks_uri"; sign in with the authorization code grant and PKCE (S256).';
/** What a request that carries a client secret is told: no client here has one. */
const NO_CLIENT_SECRET =
  "This client has no secret: it was registered as a public client " +
  '("token_endpoint_auth_method": "none"). Send its client_id and no client_secret, ' +
  "with PKCE.";
/**
 * What a public client asking for an action that needs approval is told: operations are
 * approved by a personal agent in its Session, and a public client has neither.
 */
const PUBLIC_NEEDS_APPROVAL =
  "Not done. This needs the person's approval, which only a personal agent can ask for: " +
  "this client can't do it.";

/**
 * Who asks at the authorization endpoint: a personal agent, or a public client that is verified
 * by its domain or registered itself.
 */
interface AuthorizingClient {
  readonly name: string;
  readonly redirectUris: readonly string[];
  readonly public: boolean;
  readonly verified: boolean;
}

/** The domain a `client_id` that is a URL names; nothing for a registered client's. */
function clientDomain(clientId: string): string {
  try {
    return new URL(clientId).hostname;
  } catch {
    return "";
  }
}

/**
 * One sign-in of a public client that has not ended, for the company's owner to list and revoke
 * (`CompanyService.publicClientSignIns`, `revokePublicClientSignIn`).
 *
 * `signInId` names it. `verified` says the client's `client_id` is a client ID metadata document
 * read from its own domain; otherwise it registered itself, and `clientName` is only what it
 * said. `lastUsedAt` is when it last got tokens.
 */
export interface PublicClientSignIn {
  readonly signInId: string;
  readonly clientId: string;
  readonly clientName: string;
  readonly verified: boolean;
  readonly redirectHost: string;
  readonly resource: string;
  readonly accountId: string;
  readonly scopes: readonly string[];
  readonly signedInAt?: string;
  readonly lastUsedAt?: string;
  readonly expiresAt: string;
}

/** How long an expired device or Mediated sign-in is kept, to answer that it expired. */
const KEPT_EXPIRED_MS = 10 * 60 * 1000;
/**
 * How long the first request with an `Idempotency-Key` holds it: a repeat in that time is
 * told to wait (503, `Retry-After`); a holder that never answered lets it go then.
 */
const IDEMPOTENCY_HELD_SECONDS = 60;

/** A record as the store keeps it. */
function json(record: object): JsonObject {
  return record as JsonObject;
}

function expiry(at: Date | string | undefined): StoreWriteOptions {
  return at === undefined ? {} : { expiresAt: new Date(at) };
}

/**
 * The heading of a company's sign-in and consent pages (§10.8; guides, consent pages): it names
 * the personal agent and says it wants to connect, never "Sign in with …", which reads as
 * signing in with an account at the agent.
 */
/**
 * Where a service's protected resource metadata is (RFC 9728 §3.1): the well-known path between
 * its host and its own path.
 */
export function resourceMetadataUrl(resource: string): string {
  // The URL discovery reads it at (`protectedResourceMetadataUrl`, which this is): what a service
  // publishes and what a Personal Agent fetches cannot differ, a trailing slash included.
  return protectedResourceMetadataUrl(resource);
}

/**
 * A resource server's authority: DNS labels in small ASCII letters (an internationalized name as
 * its A-labels), and a port when it is not 443.
 */
const RESOURCE_AUTHORITY = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*(:[0-9]{1,5})?$/;

export function connectHeading(agent: string, company: string): string {
  return `${agent} wants to connect to your ${company} account`;
}

/**
 * What those pages tell the person before they go on: anyone can start a sign-in and send the
 * link, and nothing in the request says who did (§10.8).
 */
export function connectCaution(agent: string): string {
  return `Only continue if you asked ${agent} to do this just now.`;
}

/** A Session's record key: `client_id`, `sid` and User ID together (§5.3, §5.5). */
function sessionRecordKey(clientId: string, sid: string, pairwiseUserId: string): string {
  return composite(clientId, sid, pairwiseUserId);
}

/** One store key for several values (never ambiguous). */
function composite(...parts: readonly string[]): string {
  return digest(JSON.stringify(parts));
}

function withItem(items: readonly string[], item: string | undefined): readonly string[] {
  return item === undefined || items.includes(item) ? items : [...items, item];
}

/** JSON with every object's members sorted: equal values, equal text. */
function canonical(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  if (isObject(value)) {
    const members = Object.keys(value)
      .sort()
      .filter((key) => value[key] !== undefined)
      .map((key) => `${JSON.stringify(key)}:${canonical(value[key])}`);
    return `{${members.join(",")}}`;
  }
  return JSON.stringify(value) ?? "null";
}

/** A digest of what a request asks, or of what an action said: canonical JSON. */
function fingerprint(...parts: readonly unknown[]): string {
  return digest(canonical(parts));
}

/** One company's PAP endpoints over Reactor contributions. */
export class CompanyService {
  readonly config: CompanyConfig;
  readonly reactor: ReactorPlatformView;
  /** Verified delegations, until each expires (§5.2: a resource MAY cache them). */
  readonly delegations = new DelegationCache();

  constructor(options: { readonly config: CompanyConfig; readonly reactor: ReactorPlatformView }) {
    this.config = options.config;
    this.reactor = options.reactor;
  }

  // Contributions -------------------------------------------------------------------

  get store(): CompanyStore {
    return firstContribution(this.reactor, CompanyStores, "company store");
  }

  #now(): Date {
    return firstContribution(this.reactor, Clocks, "clock").now();
  }

  #id(prefix: string): string {
    const bytes = firstContribution(this.reactor, RandomSources, "random").bytes(16);
    if (bytes.byteLength < 16) {
      throw new Error("Opaque PAP identifiers require at least 128 random bits");
    }
    return `${prefix}_${base64Url(bytes)}`;
  }

  #replay(): ReplayCache {
    return new WatchedReplayCache(firstContribution(this.reactor, ReplayCaches, "replay cache"));
  }

  // Telemetry -----------------------------------------------------------------------

  /** One `pap.telemetry` event of this request, when the host contributes a sink. */
  #report(
    name: string,
    outcome: "ok" | "error",
    attributes: Readonly<Record<string, unknown>>,
  ): void {
    const sink = telemetrySink(this.reactor);
    if (sink === undefined) return;
    // Outside a request (the host signing an account out, say): no route, no agent.
    const exchange = exchanges.getStore();
    emit(sink, name, outcome, exchange === undefined ? 0 : performance.now() - exchange.started, {
      "pap.company.issuer": this.config.identifier,
      "pap.company.domain": this.config.domain,
      "pap.company.route": exchange?.route,
      "pap.client.id": exchange?.clientId,
      ...attributes,
    });
  }

  /** A request answered with an error: the protocol's code, never the body's text. */
  #reportRefusal(response: CompanyResponse): void {
    const body: Readonly<Record<string, unknown>> = isObject(response.body) ? response.body : {};
    const code = typeof body.error === "string" ? body.error : (NO_BODY_CODES[response.status] ?? "refused");
    // Progress, or a path the company does not serve.
    if (PROGRESS.has(code) || (response.status === 404 && code === "not_found")) return;
    this.#report("pap.company.refused", "error", {
      "pap.error": code,
      "pap.http.status": response.status,
      "pap.replayed": exchanges.getStore()?.replayed === true,
    });
  }

  /** A Session started here; or a request moved one to the MCP server or the website. */
  #reportSession(signedIn: boolean, to?: TelemetryInterface): void {
    if (to !== undefined) {
      this.#report("pap.company.interface.switch", "ok", {
        "pap.interface": to,
        "pap.session.signed_in": signedIn,
      });
      return;
    }
    this.#report("pap.company.session.start", "ok", { "pap.session.signed_in": signedIn });
  }

  #later(seconds: number): Date {
    return new Date(this.#now().getTime() + seconds * 1000);
  }

  #passed(at: string): boolean {
    return this.#now().getTime() >= new Date(at).getTime();
  }

  async #read<T>(kind: string, key: string): Promise<T | undefined> {
    const entry = await this.store.get(kind, key);
    return entry === undefined ? undefined : (entry.value as unknown as T);
  }

  /**
   * Compare-and-set: `change` maps the current record to the next, retried on conflict.
   *
   * Returns `[before, after]`, or `undefined` when the record is absent; a change
   * returning the same object writes nothing. Its expiry is kept.
   */
  async #change<T extends object>(
    kind: string,
    key: string,
    change: (current: T) => T,
  ): Promise<readonly [T, T] | undefined> {
    for (let attempt = 0; attempt < CAS_ATTEMPTS; attempt += 1) {
      const entry = await this.store.get(kind, key);
      if (entry === undefined) return undefined;
      const before = entry.value as unknown as T;
      const after = change(before);
      if (after === before) return [before, after];
      if (await this.store.replace(kind, key, entry.version, json(after), expiry(entry.expiresAt))) {
        return [before, after];
      }
    }
    throw new Refused(503, "temporarily_unavailable");
  }

  // Routing -------------------------------------------------------------------------

  /** Answer one request; what it came to is reported to `pap.telemetry`. */
  async handle(request: CompanyRequest): Promise<CompanyResponse> {
    const exchange: Exchange = {
      started: performance.now(),
      route: routeOf(new URL(request.url).pathname),
      replayed: false,
      request,
      acceptedBy: new Map(),
    };
    return exchanges.run(exchange, async () => {
      const response = await this.#dispatch(request);
      if (response.status >= 400) this.#reportRefusal(response);
      const deprecated = exchange.protocolVersion === undefined ? undefined : this.config.deprecatedVersions[exchange.protocolVersion];
      if (deprecated === undefined) return response;
      // A version the company plans to stop serving says so on its responses (§3.4):
      // `Deprecation` (RFC 9745) and `Sunset` (RFC 8594).
      const [since, until] = deprecated;
      return {
        ...response,
        headers: {
          ...response.headers,
          Deprecation: `@${Math.floor(new Date(since).getTime() / 1000)}`,
          Sunset: new Date(until).toUTCString(),
        },
      };
    });
  }

  async #dispatch(request: CompanyRequest): Promise<CompanyResponse> {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method.toUpperCase();
    if (url.searchParams.has("access_token")) {
      // A token in a URL is logged, cached, and leaked in Referer: never accepted, even
      // beside a header that would be (§5.6, RFC 6750 §2.3).
      if (path === "/mcp" && this.#mcp() !== undefined) return this.#mcpRefusal(400, "invalid_request");
      return jsonError(400, "invalid_request");
    }
    try {
      const host = (request.headers.host ?? "").split(":", 1)[0]?.toLowerCase() ?? "";
      if (!this.config.oauth && OAUTH_PATHS.some((prefix) => path.startsWith(prefix))) {
        // No issuer: a 404 is how an agent learns it (§3.2).
        return jsonError(404, "not_found");
      }
      if (this.config.aliases.includes(host)) {
        // An alias publishes the company's discovery document, and nothing else (§3).
        if (method === "GET" && path === "/.well-known/poppy.json") {
          return { status: 200, body: this.discoveryDocument(host), headers: {} };
        }
        if (method === "GET" && path === "/.well-known/oauth-protected-resource") {
          return { status: 200, body: this.domainResourceMetadata(host), headers: {} };
        }
        return jsonError(404, "not_found");
      }
      if (method === "GET" && path === "/.well-known/poppy.json") {
        return { status: 200, body: this.discoveryDocument(), headers: {} };
      }
      if (method === "GET" && path.startsWith("/poppy/") && path.endsWith(".json")) {
        // Another served version's document, where `supported_versions` lists it (§3.4).
        const version = path.slice("/poppy/".length, -".json".length);
        if (this.config.protocolVersions.slice(1).includes(version)) {
          return { status: 200, body: this.discoveryDocument(undefined, version), headers: {} };
        }
      }
      if (method === "GET" && path === "/.well-known/oauth-protected-resource") {
        return { status: 200, body: this.domainResourceMetadata(), headers: {} };
      }
      if (method === "GET" && path === "/.well-known/oauth-authorization-server") {
        return { status: 200, body: this.oauthMetadata(), headers: {} };
      }
      const mcp = this.#mcp();
      if (path === "/.well-known/oauth-protected-resource/mcp" && mcp !== undefined) {
        return { status: 200, body: this.protectedResourceMetadata(), headers: {} };
      }
      if (path === "/.well-known/oauth-protected-resource/poppy/conversations" && this.config.conversationResource) {
        return { status: 200, body: this.conversationResourceMetadataDocument(), headers: {} };
      }
      if (path === "/mcp" && mcp !== undefined) return await this.#mcpRoute(request, mcp);
      if (method === "GET" && path === "/poppy/browser-session" && this.config.web) {
        return await this.#joinPage();
      }
      if (method === "POST" && path === "/poppy/browser-session" && this.config.web) {
        return await this.#browserSession(request);
      }
      if (method === "POST" && path === "/poppy/browser-session/authorize" && this.config.web) {
        return await this.#authorizeJoin(request);
      }
      if (method === "POST" && path === "/poppy/operations" && this.config.servesWebsiteOperations) {
        return await this.#operationsEndpoint(request);
      }
      if (method === "GET" && path === "/poppy/tasks" && this.config.servesTasks) {
        return await this.#tasks(request);
      }
      if (method === "GET" && path.startsWith("/poppy/skills/")) {
        // A skill's artifact (§9.4): public, fetched with no credential.
        const skill = this.config.skills.find(([name]) => path === `/poppy/skills/${name}/SKILL.md`);
        if (skill !== undefined) {
          return { status: 200, body: skill[2], headers: { "Content-Type": "text/markdown; charset=utf-8" } };
        }
      }
      if (method === "POST" && path === "/oauth/token") return await this.#token(request);
      if (method === "GET" && path === "/oauth/authorize" && this.config.direct) {
        return await this.#authorize(request);
      }
      if (method === "POST" && path === "/oauth/par" && this.config.pushedAuthorizationRequests !== "off") {
        return await this.#pushedRequest(request);
      }
      const api = this.#api();
      if (method === "GET" && path === "/api/openapi.json" && api !== undefined) {
        return { status: 200, body: api.openapi(), headers: {} };
      }
      if (path.startsWith("/api/") && api !== undefined) {
        return await this.#apiCall(request, api, method, path);
      }
      if (method === "POST" && path === "/oauth/device" && this.config.device) {
        return await this.#device(request);
      }
      if (method === "POST" && path === "/oauth/revoke") return await this.#revoke(request);
      if (method === "POST" && path === "/oauth/register" && this.config.clientRegistration) {
        return await this.#register(request);
      }
      if (path === "/poppy/conversations" && method === "POST") {
        return await this.#startConversation(request);
      }
      if (path.startsWith("/poppy/conversations/")) {
        return await this.#conversationRoute(request, method, path);
      }
      if (method === "POST" && path === "/poppy/feedback" && this.config.feedback) {
        return await this.#feedback(request);
      }
      if (
        method === "POST" &&
        path === "/poppy/implementation-feedback" &&
        this.config.servesImplementationFeedback
      ) {
        return await this.#implementationFeedback(request);
      }
      if (this.config.ucp && method === "GET" && path === UCP_PROFILE_PATH) {
        return { status: 200, body: this.ucpProfile(), headers: {} };
      }
      if (this.config.ucp && path.startsWith("/ucp/")) return await this.#ucp(request, method, path);
      const website = this.#website();
      if (
        (method === "GET" || method === "POST") &&
        website !== undefined &&
        !["/poppy/", "/oauth/", "/.well-known/", "/api/"].some((prefix) => path.startsWith(prefix))
      ) {
        return await this.#websiteRoute(request, website, method, path);
      }
    } catch (error) {
      if (error instanceof RateLimitedRefusal) return rateLimited(error.retryAfter);
      if (error instanceof Refused) {
        return jsonError(error.status, error.error, error.extra, error.headers, this.config.tokenSchemes);
      }
      if (error instanceof SessionError || error instanceof ProofError) {
        // A JSON body, HTTP 400, whichever check failed (§5.3).
        // `invalid_session` whichever check failed (§5.3), `session_ended` for a Session
        // that has ended (§5.5): a JSON body, HTTP 400.
        if (error.code === "invalid_session" || error.code === "session_ended") return jsonError(400, error.code);
        const status = error.statusCode ?? (error.code === "invalid_client" ? 401 : 400);
        return jsonError(status, error.code);
      }
      // A body that is not JSON, or not the shape the protocol defines: the caller's
      // mistake, never the company's (no 500).
      if (error instanceof ProtocolValidationError) return jsonError(400, "invalid_request");
      throw error;
    }
    return jsonError(404, "not_found");
  }

  // UCP (the UCP extension, version 1) -------------------------------------------------

  /**
   * The company's UCP profile (UCP extension 2, 3): its shopping service over REST at `/ucp`,
   * catalog search and orders, and, with sign-in offered, identity linking whose scopes are among
   * `scopes_supported` (UCP extension 4).
   */
  ucpProfile(): Record<string, unknown> {
    const entry = (path: string, more: Record<string, unknown> = {}) => ({
      version: UCP_PROFILE_VERSION,
      spec: `https://ucp.dev/${UCP_PROFILE_VERSION}/specification/${path}/`,
      schema: `https://ucp.dev/${UCP_PROFILE_VERSION}/schemas/${path}.json`,
      ...more,
    });
    const capabilities: Record<string, unknown> = {
      "dev.ucp.shopping.catalog.search": [entry("shopping/catalog")],
      "dev.ucp.shopping.order": [entry("shopping/order")],
    };
    if (this.config.oauth && !this.config.signInDisabled) {
      capabilities[UCP_IDENTITY_LINKING] = [entry("common/identity_linking", { config: { scopes: { "orders:read": {} } } })];
    }
    return {
      ucp: {
        version: UCP_PROFILE_VERSION,
        services: {
          [UCP_SHOPPING]: [
            {
              version: UCP_PROFILE_VERSION,
              spec: `https://ucp.dev/${UCP_PROFILE_VERSION}/specification/overview/`,
              transport: "rest",
              endpoint: `${this.config.base}/ucp`,
              schema: `https://ucp.dev/${UCP_PROFILE_VERSION}/services/shopping/rest.openapi.json`,
            },
          ],
        },
        capabilities,
      },
    };
  }

  /**
   * A UCP REST request (UCP extension 4, 8, 9). `UCP-Agent` names the platform profile, as UCP
   * requires of every request. The Session header, when present, is verified before any of its
   * claims is used, and its access token signs the request in; without it the request is UCP used
   * independently of this extension, served signed out. Errors are UCP's: a Session error is HTTP
   * 400 with `code` naming it.
   */
  async #ucp(request: CompanyRequest, method: string, path: string): Promise<CompanyResponse> {
    if (ucpPlatformProfile(request.headers[UCP_AGENT_HEADER.toLowerCase()]) === undefined) {
      return ucpError(400, "invalid_profile_url");
    }
    let session: CallerSession | undefined;
    try {
      if (request.headers[SESSION_HEADER.toLowerCase()]) [, session] = await this.#caller(request);
      else if (request.headers.authorization) throw new Refused(401, "invalid_token");
    } catch (error) {
      if (error instanceof SessionError || error instanceof ProofError) return ucpError(400, error.code);
      if (error instanceof Refused) {
        return error.status === 400
          ? ucpError(400, error.error)
          : ucpError(error.status, error.error, this.#ucpChallenge({ error: error.error }));
      }
      throw error;
    }
    if (method === "POST" && path === "/ucp/catalog/search") {
      const query = String(jsonObject(request.body).query ?? "").toLowerCase();
      const products = this.config.ucpProducts.filter((product) =>
        String(product.title ?? "").toLowerCase().includes(query),
      );
      return { status: 200, body: { ucp: { version: UCP_PROFILE_VERSION }, products }, headers: {} };
    }
    if (method === "GET" && path === "/ucp/orders") {
      if (session?.accountId === undefined) {
        // Identity linking gates orders: the scopes are in the profile (UCP extension 4).
        return ucpError(401, "identity_required", this.#ucpChallenge());
      }
      const result = await (this.#api() as CompanyApi).handle({
        method: "GET",
        path: "/orders",
        query: {},
        body: undefined,
        accountId: session.accountId,
        scopes: session.scopes,
        clientId: session.clientId,
        carriesApproval: false,
      });
      if (result.status === 403) {
        return ucpError(403, "insufficient_scope", this.#ucpChallenge({ error: "insufficient_scope", scope: "orders:read" }));
      }
      const body = isObject(result.body) ? result.body : {};
      return { status: 200, body: { ucp: { version: UCP_PROFILE_VERSION }, ...body }, headers: {} };
    }
    return ucpError(404, "not_found");
  }

  /** A UCP challenge: the issuer as `realm`, and where its resource metadata is. */
  #ucpChallenge(parameters: Readonly<Record<string, string>> = {}): Record<string, string> {
    const fields = {
      realm: this.config.identifier,
      ...parameters,
      resource_metadata: `${this.config.base}/.well-known/oauth-protected-resource`,
    };
    const rendered = Object.entries(fields)
      .map(([name, value]) => `${name}="${value}"`)
      .join(", ");
    return { "WWW-Authenticate": `Bearer ${rendered}` };
  }

  // Discovery -----------------------------------------------------------------------

  /**
   * The discovery document published at `domain`: the company's own, or one of its aliases,
   * which it names as the organization's domain; its endpoints stay on `base`.
   *
   * Every domain's document has the same `auth`, which describes the issuer (§3.2).
   */
  /**
   * The discovery document published at `domain`: the company's own, or one of its aliases.
   *
   * `poppy.json` is the preferred version's document and maps each other served version to its
   * document in `supported_versions`; `version` names one of those documents, which has that
   * `protocol_version` and no `supported_versions` (§3.4).
   */
  discoveryDocument(domain?: string, version?: string): Record<string, unknown> {
    const config = this.config;
    if (domain !== undefined && domain !== config.domain && !config.aliases.includes(domain)) {
      throw new RangeError(`${domain} is not one of this company's domains`);
    }
    const protocolVersion = version ?? config.preferredVersion;
    const poppy: Record<string, unknown> = { type: "poppy", endpoint: config.conversationsEndpoint };
    if (parseVersion(protocolVersion)[0] >= 1) {
      // 1.0 requires it (§3.1, §8.1); 0.4 doesn't define it, so its document leaves it out:
      // each side sends only what the other's version defines (§3.4).
      poppy.description = config.agentDescription;
    }
    // Terms of service on each entry (§3.1, from 1.1): a field a 1.0 Personal Agent ignores, so
    // in every document from 1.0; 0.4 doesn't take unknown fields so lightly.
    const terms: Readonly<Partial<Record<TosEntry, string>>> =
      parseVersion(protocolVersion)[0] >= 1 ? config.tosUris : {};
    if (terms.agent !== undefined) poppy.tos_uri = terms.agent;
    const document: Record<string, unknown> = {
      protocol_version: protocolVersion,
      ...(version === undefined && config.protocolVersions.length > 1
        ? {
            supported_versions: Object.fromEntries(
              config.protocolVersions.slice(1).map((other) => [other, config.versionDocumentUrl(other)]),
            ),
          }
        : {}),
      organization: {
        name: config.name,
        domain: domain ?? config.domain,
        ...(config.logoUri === undefined ? {} : { logo_uri: config.logoUri }),
        // Where Personal Agents report problems with this implementation (§3.1, §3.5): in the
        // 1.1 document only, since 1.0 doesn't define it (§3.4).
        ...(config.implementationFeedback &&
        parseVersion(protocolVersion)[0] >= 1 &&
        versionDefines(protocolVersion, IMPLEMENTATION_FEEDBACK_SINCE)
          ? { implementation_feedback_uri: config.implementationFeedbackUri }
          : {}),
      },
      agent: { protocols: [poppy] },
    };
    if (config.oauth) {
      // Direct and Device Sign-In are the issuer's grants, not listed here (§3.2, §4.4).
      const auth: Record<string, unknown> = { issuer: config.base };
      if (config.signInDisabled) auth.disabled = true;
      auth.scopes = Object.fromEntries(config.offeredScopes.map((scope) => [scope, config.describe(scope)]));
      const hints: Record<string, unknown> = Object.fromEntries(
        Object.entries(config.scopeHints).map(([scope, [changes, personal]]) => [
          scope,
          { changes, personal_data: personal },
        ]),
      );
      // Full access on the website: its most consequential action (guides).
      if (config.webUnscoped) hints[BROWSER_SIGN_IN_SCOPE] = { changes: "irreversible", personal_data: true };
      if (Object.keys(hints).length) auth.scope_hints = hints;
      document.auth = auth;
    }
    const apis: Record<string, string>[] = [];
    const api = this.#api();
    if (api !== undefined) {
      apis.push({
        type: "openapi",
        url: config.apiDescription,
        description: api.description,
        ...(terms.openapi === undefined ? {} : { tos_uri: terms.openapi }),
      });
    }
    const mcp = this.#mcp();
    if (mcp !== undefined) {
      apis.push({
        type: "mcp",
        url: config.mcpUrl,
        description: mcp.description,
        ...(terms.mcp === undefined ? {} : { tos_uri: terms.mcp }),
      });
    }
    if (apis.length) document.apis = apis;
    if (config.web) {
      document.web = { browser_session_endpoint: config.browserSessionEndpoint, ...(config.webUnscoped ? { unscoped: true } : {}) };
    } else if (config.webDisabled) {
      document.web = { disabled: true };
    }
    // Excluded tasks, skills and the feedback endpoint are served per Session (§9).
    if (config.servesTasks) document.tasks = { endpoint: config.tasksEndpoint };
    const extensions: Record<string, unknown> = {};
    if (config.operations) {
      extensions[OPERATIONS_EXTENSION] = [
        {
          version: OPERATIONS_VERSION,
          ...(config.servesWebsiteOperations ? { endpoint: config.operationsEndpoint } : {}),
        },
      ];
    }
    if (config.listsBrowserControl) extensions[BROWSER_CONTROL_EXTENSION] = [{ version: BROWSER_CONTROL_VERSION }];
    if (config.links) extensions[LINKS_EXTENSION] = [{ version: LINKS_VERSION }];
    if (config.disclosures) extensions[DISCLOSURES_EXTENSION] = [{ version: DISCLOSURES_VERSION }];
    if (config.ucp) extensions[UCP_EXTENSION] = [{ version: UCP_VERSION }];
    if (config.mediatedFields.length) {
      extensions[MEDIATED_EXTENSION] = [
        {
          version: MEDIATED_VERSION,
          fields: config.mediatedFields.map(([name, label, secret]) => ({ name, label, secret })),
          scopes: [...config.mediatedGrantScopes],
        },
      ];
    }
    // Each extension a list, one entry per version the company supports (§3.3).
    if (Object.keys(extensions).length) document.extensions = extensions;
    return document;
  }

  /**
   * The tasks response (§9): the excluded tasks, the pinned Agent Skills discovery index with
   * absolute URLs (§9.4), the feedback endpoint and, from 1.1, the tasks listed for feedback
   * (§9.3). The same for every Session of this company at one protocol version:
   * `protocolVersion` is the request's `Poppy-Version`, the company's preferred version when
   * not given, and a request in 1.0 gets no `feedback.tasks`, which 1.0 doesn't define (§3.4).
   */
  tasksDocument(protocolVersion?: string): Record<string, unknown> {
    const config = this.config;
    const version = protocolVersion ?? config.preferredVersion;
    const document: Record<string, unknown> = {};
    if (config.excludedTasks.length) document.excluded_tasks = config.excludedTasks.map((task) => ({ ...task }));
    if (config.skills.length) {
      document.skill_index = {
        $schema: SKILL_INDEX_SCHEMA,
        skills: config.skills.map(([name, description, text]) => ({
          name,
          description,
          type: "skill-md",
          url: config.skillUrl(name),
          digest: `sha256:${createHash("sha256").update(text, "utf8").digest("hex")}`,
        })),
      };
    }
    if (config.feedback) {
      document.feedback = {
        endpoint: config.feedbackEndpoint,
        ...(config.feedbackTasks.length && config.defines(version, LISTED_TASKS_SINCE)
          ? { tasks: config.feedbackTasks.map((task) => ({ id: task.id, task: task.task })) }
          : {}),
      };
    }
    return document;
  }

  /**
   * `GET /poppy/tasks` (§9): the Session header verified, as at any endpoint.
   *
   * The response says what the company offers, not what an account holds, so the Session is
   * never signed in here. It is the same for every Session, and marked `private` all the same:
   * the reference never lets a shared cache hand one Session's response to another, which a
   * company that varies it MUST ensure.
   */
  async #tasks(request: CompanyRequest): Promise<CompanyResponse> {
    const [, session] = await this.#caller(request);
    return {
      status: 200,
      body: this.tasksDocument(session.protocolVersion),
      headers: { "Cache-Control": "private, max-age=300" },
    };
  }

  /**
   * RFC 9728 metadata of the conversation endpoint as a service of its own (§4.5): `resource`
   * is the endpoint URL, path included, and its authorization server this company's issuer.
   * Tokens for it come from the issuer with `resource` set to it.
   */
  conversationResourceMetadataDocument(): Record<string, unknown> {
    return {
      resource: this.config.conversationsEndpoint,
      authorization_servers: [this.config.base],
      scopes_supported: [...this.config.offeredScopes],
      bearer_methods_supported: ["header"],
    };
  }

  /**
   * RFC 9728 metadata for the MCP server: its `url`, and the company's issuer (§7).
   *
   * Its `resource` is the server's own: it accepts only access tokens issued for it (§4.5).
   */
  protectedResourceMetadata(): Record<string, unknown> {
    return {
      resource: this.config.mcpUrl,
      authorization_servers: [this.config.base],
      scopes_supported: [...this.config.offeredScopes],
      bearer_methods_supported: ["header"],
      ...(this.config.dpopBinding === "off" ? {} : { dpop_signing_alg_values_supported: [DPOP_ALGORITHM] }),
    };
  }

  /**
   * RFC 9728 metadata of `https://{domain}`, naming the issuer (§3.2).
   *
   * Published by the company's own domain and each alias: `resource` is exactly
   * `https://{domain}` and its one authorization server is the company's issuer.
   */
  domainResourceMetadata(domain?: string): Record<string, unknown> {
    const config = this.config;
    if (domain !== undefined && domain !== config.domain && !config.aliases.includes(domain)) {
      throw new RangeError(`${domain} is not one of this company's domains`);
    }
    return {
      resource: `https://${domain ?? config.domain}`,
      authorization_servers: [config.base],
      scopes_supported: [...config.offeredScopes],
      bearer_methods_supported: ["header"],
    };
  }

  oauthMetadata(): Record<string, unknown> {
    const config = this.config;
    const grants: string[] = [REFRESH_TOKEN_GRANT];
    // `https://{domain}` for each domain whose poppy.json names the issuer, then the MCP
    // server: exact strings (§3.2, RFC 9728 §4).
    const resources = [config.domain, ...config.aliases].map((domain) => `https://${domain}`);
    const metadata: Record<string, unknown> = {
      issuer: config.base,
      token_endpoint: config.tokenEndpoint,
      revocation_endpoint: config.revocationEndpoint,
      grant_types_supported: grants,
      // Every client authenticates with an assertion (§4.1): UCP's identity linking needs it
      // said (UCP extension 4).
      token_endpoint_auth_methods_supported: ["private_key_jwt"],
      // With `offline_access` when refresh tokens need it (§4.4): here only, never in a
      // resource's metadata.
      scopes_supported: [...config.offeredScopes, ...(config.offlineAccess ? [OFFLINE_ACCESS_SCOPE] : [])],
      protected_resources: resources,
    };
    if (this.#mcp() !== undefined) resources.push(config.mcpUrl);
    if (config.conversationResource) resources.push(config.conversationsEndpoint);
    resources.push(...config.resourceServers);
    if (config.direct) {
      grants.push(AUTHORIZATION_CODE_GRANT);
      metadata.authorization_endpoint = config.authorizationEndpoint;
      metadata.code_challenge_methods_supported = ["S256"];
    }
    if (config.pushedAuthorizationRequests !== "off") {
      // RFC 9126 §5 (§3.2, §4.2): where to push, and whether Direct Sign-In needs it.
      metadata.pushed_authorization_request_endpoint = config.pushedAuthorizationRequestEndpoint;
      if (config.pushedAuthorizationRequests === "required") metadata.require_pushed_authorization_requests = true;
    }
    if (config.device) {
      grants.push(DEVICE_CODE_GRANT);
      metadata.device_authorization_endpoint = config.deviceEndpoint;
    }
    if (config.mediatedFields.length) grants.push(MEDIATED_GRANT);
    if (config.dpopBinding !== "off") metadata.dpop_signing_alg_values_supported = [DPOP_ALGORITHM];
    // The issuer reads client ID metadata documents (§4.1): said for other clients, such as
    // MCP clients, as the CIMD draft's §8 defines (guides).
    metadata.client_id_metadata_document_supported = true;
    if (config.publicClients) {
      // Public clients authenticate with nothing but PKCE; every answer of the authorization
      // endpoint names the issuer (RFC 9207), said for them.
      metadata.token_endpoint_auth_methods_supported = ["private_key_jwt", "none"];
      metadata.authorization_response_iss_parameter_supported = true;
    }
    if (config.clientRegistration) metadata.registration_endpoint = config.registrationEndpoint;
    return metadata;
  }

  // OAuth ---------------------------------------------------------------------------

  /**
   * Verify the client assertion, the agent's keys, and the company's policy.
   *
   * The assertion's `aud` is the issuer, exactly, whichever endpoint it is sent to
   * (§4.1); its `jti` is refused again until it expires.
   */
  async #client(form: Readonly<Record<string, string>>): Promise<string> {
    const clientId = form.client_id ?? "";
    if (form.client_assertion_type !== JWT_CLIENT_ASSERTION || !clientId) {
      throw new Refused(401, "invalid_client");
    }
    if (!(await this.#allowed(clientId))) throw new Refused(401, "invalid_client");
    const resolver = firstContribution(this.reactor, ClientResolvers, "client resolver");
    let resolved: readonly [ClientMetadata, JsonWebKeySet];
    try {
      resolved = await resolver.resolve(clientId, keyId(form.client_assertion ?? ""));
    } catch {
      throw new Refused(401, "invalid_client");
    }
    const [metadata, keys] = resolved;
    await verifyAssertion(form.client_assertion ?? "", {
      keys,
      issuer: clientId,
      audience: this.config.base,
      subject: clientId,
      replayCache: this.#replay(),
      now: this.#now(),
    });
    const exchange = exchanges.getStore();
    if (exchange !== undefined) exchange.clientId = clientId;
    await this.#rememberClient(clientId, metadata);
    return clientId;
  }

  /** What a personal agent declares, kept whichever request verified it first. */
  /** A personal agent whose identity was verified, kept whichever request did it. */
  async #rememberClient(clientId: string, _metadata: ClientMetadata): Promise<void> {
    const known = await this.#read<KnownClient>(RecordKinds.client, clientId);
    if (known === undefined) {
      await this.store.put(RecordKinds.client, clientId, json({ seen: true } satisfies KnownClient));
      // Its identity verified for the first time.
      this.#report("pap.company.identity.check", "ok", {});
    }
  }

  /**
   * The company's policy on this agent, asked before anything is fetched for it: a
   * blocked `client_id` is never resolved (no metadata or keys fetched from its domain),
   * and a blocked agent's tokens stop working at once.
   *
   * A policy with `allowsOperator` may also accept a `client_id` it doesn't allow itself
   * because a verified operator speaks for it (§5.3): the operator of this request's signature,
   * or `acceptedBy`, the one an earlier signed request of the same sign-in or join was accepted
   * by, for a request the User's browser sends. The client assertion or Session JWT is verified
   * all the same.
   */
  async #allowed(clientId: string, acceptedBy?: string): Promise<boolean> {
    const policy = firstContribution(this.reactor, ClientPolicies, "policy");
    if (await policy.allows(clientId)) return true;
    if (policy.allowsOperator === undefined) return false;
    const operator = acceptedBy ?? (await this.#acceptingOperator(clientId));
    return operator !== undefined && (await policy.allowsOperator(clientId, operator));
  }

  /**
   * The operator whose verified signature on this request the policy accepts `clientId` by
   * (§5.3; guides, *Accepting personal agents your bot defenses verify*), or `undefined`: no
   * such policy, no signature, one that fails, or an operator the policy doesn't link to this
   * `client_id`. Decided once for a request.
   *
   * A request with the Session header covers it; one to an OAuth endpoint covers its content
   * digest, checked against the body. The policy is asked before a directory is read, so only
   * an operator the company knows makes it fetch one.
   */
  async #acceptingOperator(clientId: string): Promise<string | undefined> {
    const exchange = exchanges.getStore();
    if (exchange === undefined) return undefined;
    if (exchange.acceptedBy.has(clientId)) return exchange.acceptedBy.get(clientId);
    const request = exchange.request;
    const policy = firstContribution(this.reactor, ClientPolicies, "policy");
    let operator: string | undefined;
    if (policy.allowsOperator !== undefined && request.headers["signature-input"]) {
      const directory = firstContribution(this.reactor, OperatorDirectories, "operator directory");
      const verdict = await verifyOperatorSignature({
        method: request.method,
        url: request.url,
        headers: request.headers,
        keys: (url, keyid) => directory.keys(url, keyid),
        now: this.#now(),
        windowSeconds: this.config.operatorSignatureWindowSeconds,
        content: request.headers[SESSION_HEADER] ? undefined : bodyBytes(request.body),
        trusts: async (agent) => (await policy.allowsOperator?.(clientId, agent)) === true,
      });
      if (verdict.outcome === "verified") operator = verdict.operator;
    }
    exchange.acceptedBy.set(clientId, operator);
    return operator;
  }

  /** Whether the agent listed this version of Operations when it last authenticated. */
  /** Whether the request declares this version of Operations (Operations 2). */
  #supportsOperations(session: CallerSession): boolean {
    return this.#supportsExtension(session, OPERATIONS_EXTENSION, OPERATIONS_VERSION);
  }

  /**
   * Whether this agent may sign in with this grant (§3.2, §4.1).
   *
   * No agent may when the company turned sign-in off (`signInDisabled`); otherwise the client
   * policy decides, by `allowsSignIn` when it has one. A refused agent gets
   * `unauthorized_client` from the grant's endpoint, and is served signed out.
   */
  async #signInAllowed(clientId: string, grantType: string): Promise<boolean> {
    if (this.config.signInDisabled) return false;
    const policy = firstContribution(this.reactor, ClientPolicies, "policy");
    return policy.allowsSignIn === undefined ? true : policy.allowsSignIn(clientId, grantType);
  }

  /**
   * The scopes of `scopes` this company grants personal agents (§4.7): fewer than asked when
   * `agentScopes` leaves some out, as RFC 6749 §3.3 allows; the response's `scope` says
   * which. None of them is `invalid_scope`.
   */
  /**
   * The account scopes a request asks for (§4.4, §4.7): `asked` without `offline_access` at a
   * company whose refresh tokens need it, since that scope asks for a refresh token and is
   * granted as none. Elsewhere it is a scope like any other, which the company doesn't offer.
   */
  #accountScopesAsked(asked: readonly string[]): string[] {
    if (!this.config.offlineAccess) return [...asked];
    return asked.filter((scope) => scope !== OFFLINE_ACCESS_SCOPE);
  }

  #grantedToAgents(scopes: readonly string[]): string[] {
    const allowed = this.config.agentScopes;
    const granted = scopes.filter((scope) => allowed === undefined || allowed.includes(scope));
    if (!granted.length) throw new Refused(400, "invalid_scope");
    return granted;
  }

  /**
   * Whether the request declares `name` at `version` in `Poppy-Extensions` (§3.3, §3.4, §8.4):
   * extension content goes only where the declaration says.
   */
  #supportsExtension(session: CallerSession, name: string, version: string): boolean {
    return session.extensions[name] === version;
  }

  /**
   * The token endpoint (§4): every grant carries a client assertion, and nothing else.
   *
   * The refresh grant issues an access token, for a `resource` this company serves when one
   * is named (RFC 8707); the code and device grants sign in. No Session is named: any of the
   * User's Sessions uses the access token (§5.4).
   */
  async #token(request: CompanyRequest): Promise<CompanyResponse> {
    const form = pairs(text(request.body));
    const grant = form.grant_type;
    if (this.#unauthenticated(form)) return this.#publicToken(request, form);
    // No tokens to protect: every refresh is `invalid_grant`, the client assertion unverified (§3.2).
    if (grant === REFRESH_TOKEN_GRANT && (await this.#neverIssued())) throw new Refused(400, "invalid_grant");
    const clientId = await this.#client(form);
    const resource = this.#resource(form);
    if (resource !== undefined && !(await this.#resourceAllowed(clientId, resource))) {
      // A service the company leaves out, for every agent or this one (§4.5).
      throw new Refused(400, "invalid_target");
    }
    // Before any grant is used: a proof refused spends no code.
    const jkt = await this.#tokenBinding(request, resource);
    if (grant === REFRESH_TOKEN_GRANT) return this.#refreshGrant(form, clientId, jkt, resource, false);
    if (grant === AUTHORIZATION_CODE_GRANT && this.config.direct) return this.#codeGrant(form, clientId, jkt);
    if (grant === DEVICE_CODE_GRANT && this.config.device) return this.#deviceGrant(form, clientId, jkt);
    if (grant === MEDIATED_GRANT && this.config.mediatedFields.length) {
      // The request itself uses the extension: no client metadata entry is asked for, and
      // `extension_required` can't refuse it (§3.3).
      return this.#mediatedGrant(form, clientId, jkt);
    }
    throw new Refused(400, "unsupported_grant_type");
  }

  /**
   * Whether a token or revocation request is a public client's: the company takes them, and the
   * request carries no client assertion at all. One that carries any is a personal agent's, and
   * is verified as one.
   */
  #unauthenticated(form: Readonly<Record<string, string>>): boolean {
    return (
      this.config.publicClients &&
      !Object.hasOwn(form, "client_assertion") &&
      !Object.hasOwn(form, "client_assertion_type")
    );
  }

  /**
   * The token endpoint for a public client: the code and refresh grants, for the one service its
   * sign-in names, never bound, never the default token.
   *
   * In order: the host's rate limit, the client (the policy, then that it is a public client
   * still: its registration, or its document read again), the grant type, the `resource`, and
   * only then the grant itself. A request refused by one of those spends nothing. Once the code
   * is taken it is spent, whatever is wrong with the rest of the request: a code is used once
   * (RFC 6749 §4.1.2).
   */
  async #publicToken(request: CompanyRequest, form: Readonly<Record<string, string>>): Promise<CompanyResponse> {
    await this.#publicAdmitted(request);
    this.#noClientSecret(request, form);
    const clientId = form.client_id ?? "";
    const client = await this.#publicClient(clientId);
    const grant = form.grant_type;
    if (grant === DEVICE_CODE_GRANT || grant === MEDIATED_GRANT) {
      // A personal agent's sign-ins: never a public client's.
      throw new Refused(400, "unauthorized_client");
    }
    if (grant !== AUTHORIZATION_CODE_GRANT && grant !== REFRESH_TOKEN_GRANT) {
      throw new Refused(400, "unsupported_grant_type");
    }
    const resource = Object.hasOwn(form, "resource") ? form.resource : undefined;
    if (
      resource === undefined ||
      !this.#publicResources().includes(resource) ||
      !(await this.#resourceAllowed(clientId, resource))
    ) {
      // Named in every request, and one of the services a public client gets tokens for: never
      // the default token, which is the protocol's.
      throw new Refused(400, "invalid_target");
    }
    if (grant === REFRESH_TOKEN_GRANT) return this.#refreshGrant(form, clientId, undefined, resource, true);
    return this.#publicCodeGrant(form, clientId, client, resource);
  }

  /**
   * The host's rate limit on requests that carry no client assertion, or HTTP 429.
   *
   * Asked with `public:{address}` where it is asked a `client_id`, before the client is looked
   * at: such a request names any `client_id` it likes, and each may make the company read a
   * document from the network. Counted by address, so the names a caller invents cost the
   * limiter nothing. None contributed: no limit.
   */
  async #publicAdmitted(request: CompanyRequest): Promise<void> {
    const limit = optionalContribution(this.reactor, CompanyRateLimits, "rate limit");
    if (limit === undefined) return;
    const wait = await limit.admit(`public:${request.clientAddress || "unknown"}`, undefined);
    if (wait !== undefined) throw new RateLimitedRefusal(Math.max(1, Math.trunc(wait)));
  }

  /**
   * Refuse a request without an assertion that carries a client secret, in its form
   * (`client_secret_post`) or as HTTP Basic (`client_secret_basic`).
   *
   * No client here has a secret, and none is ever checked: a request that sends one is refused,
   * never served as if the secret had been right. A client that registered asking for a secret
   * was told `none`, and uses what it was told. HTTP Basic is refused whatever its password, an
   * empty one too: some libraries send a public client's `client_id` that way, and it goes in
   * the form here.
   *
   * The 401 carries no `WWW-Authenticate` (RFC 6749 §5.2 asks for one naming the scheme the
   * client used): naming `Basic` would say Basic works, which it never does.
   */
  #noClientSecret(request: CompanyRequest, form: Readonly<Record<string, string>>): void {
    const scheme = (request.headers.authorization ?? "").split(" ")[0]?.toLowerCase();
    if (Object.hasOwn(form, "client_secret") || scheme === "basic") {
      throw new Refused(401, "invalid_client", { error_description: NO_CLIENT_SECRET });
    }
  }

  /**
   * The company's policy on this public client, asked before anything is fetched or read for
   * it: `allowsPublic`, when the policy has it, so a company that lists the personal agents it
   * serves can still take public clients, or none; `allows` otherwise, one answer for both
   * classes.
   */
  async #publicAllowed(clientId: string): Promise<boolean> {
    const policy = firstContribution(this.reactor, ClientPolicies, "policy");
    return policy.allowsPublic === undefined ? policy.allows(clientId) : policy.allowsPublic(clientId);
  }

  /**
   * The services a public client gets tokens for: `resourceServers`, and the MCP server when the
   * company has one. Never the default token's, nor the conversation endpoint.
   */
  #publicResources(): readonly string[] {
    return [...(this.#mcp() === undefined ? [] : [this.config.mcpUrl]), ...this.config.resourceServers];
  }

  /**
   * Whether a public client's token or sign-in is within what the company gives public clients
   * now: it still takes them, for that service, with those scopes.
   */
  #publicTokenWithin(resource: string | undefined, scopes: readonly string[]): boolean {
    return (
      this.config.publicClients &&
      resource !== undefined &&
      this.#publicResources().includes(resource) &&
      scopes.every((scope) => this.config.publicScopes.includes(scope))
    );
  }

  /**
   * The public client a token or revocation request names, or `invalid_client`.
   *
   * The company's policy is asked first, so a blocked `client_id` is never fetched; then a
   * registered client is read from its record and a URL from its document, again at each
   * request: a client whose registration is gone, or whose document became a personal agent's,
   * gets nothing more.
   */
  async #publicClient(clientId: string): Promise<AuthorizingClient> {
    if (!clientId || !(await this.#publicAllowed(clientId))) throw new Refused(401, "invalid_client");
    const client = clientId.startsWith("https://")
      ? await this.#verifiedPublicClient(clientId)
      : await this.#registeredClient(clientId);
    if (client === undefined) throw new Refused(401, "invalid_client");
    const exchange = exchanges.getStore();
    if (exchange !== undefined) exchange.clientId = clientId;
    return client;
  }

  /**
   * A public client verified by its domain: its client ID metadata document, read by the
   * resolver; `undefined` when there is none, or it is not a public client's.
   */
  async #verifiedPublicClient(clientId: string): Promise<AuthorizingClient | undefined> {
    const resolver = firstContribution(this.reactor, ClientResolvers, "client resolver");
    if (!this.config.publicClients || typeof resolver.resolvePublic !== "function") return undefined;
    let metadata: PublicClientMetadata;
    try {
      // Checked again here: a host's own resolver may hand back anything.
      metadata = parsePublicClientMetadata(await resolver.resolvePublic(clientId));
    } catch {
      return undefined;
    }
    if (metadata.client_id !== clientId) return undefined;
    return {
      name: metadata.client_name,
      redirectUris: usableRedirectUris(metadata),
      public: true,
      verified: true,
    };
  }

  /** A public client that registered itself, by the `client_id` it was given. */
  async #registeredClient(clientId: string): Promise<AuthorizingClient | undefined> {
    if (!this.config.clientRegistration || !REGISTERED_CLIENT_ID.test(clientId)) return undefined;
    const record = await this.#read<RegisteredClient>(RecordKinds.publicClient, clientId);
    if (record === undefined) return undefined;
    return { name: record.clientName, redirectUris: record.redirectUris, public: true, verified: false };
  }

  /**
   * Whether the client policy lets this public client sign in (`allowsSignIn`). `signInDisabled`
   * is about personal agents, and is not asked here.
   */
  async #publicSignInAllowed(clientId: string): Promise<boolean> {
    const policy = firstContribution(this.reactor, ClientPolicies, "policy");
    return policy.allowsSignIn === undefined ? true : policy.allowsSignIn(clientId, AUTHORIZATION_CODE_GRANT);
  }

  /**
   * A public client's code for its tokens: PKCE is its only proof, so the verifier is checked as
   * RFC 7636 writes it, and the code is the one issued to this client, for this redirect and
   * this service.
   *
   * The code is taken first, and so spent, whatever the request then gets wrong: another client,
   * redirect, service or verifier gets `invalid_grant` or `invalid_target`, and the code gives
   * nothing to anyone after it.
   */
  async #publicCodeGrant(
    form: Readonly<Record<string, string>>,
    clientId: string,
    client: AuthorizingClient,
    resource: string,
  ): Promise<CompanyResponse> {
    const taken = await this.store.take(RecordKinds.code, digest(form.code ?? ""));
    const issued = taken as unknown as IssuedCode | undefined;
    if (
      issued === undefined ||
      this.#passed(issued.expiresAt) ||
      issued.public === undefined ||
      issued.clientId !== clientId ||
      issued.redirectUri !== form.redirect_uri
    ) {
      // Expired, reused, a personal agent's, another client's, or another redirect.
      throw new Refused(400, "invalid_grant");
    }
    if (issued.public.resource !== resource) throw new Refused(400, "invalid_target");
    const verifier = form.code_verifier ?? "";
    if (!CODE_VERIFIER.test(verifier)) throw new Refused(400, "invalid_grant");
    const challenge = createHash("sha256").update(verifier).digest("base64url");
    if (!sameText(challenge, issued.codeChallenge)) throw new Refused(400, "invalid_grant");
    if (!this.#offers(issued.scopes) || issued.scopes.some((scope) => !this.config.publicScopes.includes(scope))) {
      throw new Refused(400, "invalid_scope");
    }
    if (!(await this.#publicSignInAllowed(clientId))) throw new Refused(400, "unauthorized_client");
    if (!client.verified) await this.#keepRegistration(clientId);
    return this.#signIn(clientId, issued.accountId, issued.scopes, issued.requested, undefined, resource, issued.public);
  }

  /** A registered client that signs in is kept `clientRegistrationLifetimeSeconds` more. */
  async #keepRegistration(clientId: string): Promise<void> {
    const entry = await this.store.get(RecordKinds.publicClient, clientId);
    if (entry === undefined) return;
    await this.store.replace(
      RecordKinds.publicClient,
      clientId,
      entry.version,
      entry.value,
      expiry(this.#later(this.config.clientRegistrationLifetimeSeconds)),
    );
  }

  /**
   * The thumbprint the tokens of this request are bound to, or `undefined` for Bearer.
   *
   * `required` asks a proof of every token but one requested for the MCP server, whose baseline
   * is Bearer, so ordinary MCP clients stay supported (§7): such a token works at that server
   * alone.
   */
  async #tokenBinding(request: CompanyRequest, resource: string | undefined): Promise<string | undefined> {
    if (this.config.dpopBinding === "off") return undefined;
    if (request.headers.dpop) return this.#dpopProof(request, { status: 400 });
    if (this.config.dpopBinding === "required" && resource === undefined) {
      throw new Refused(400, "invalid_dpop_proof");
    }
    return undefined;
  }

  /**
   * Check the request's proof (RFC 9449 §4.3): its key's thumbprint.
   *
   * `status` is the endpoint's: 400 at the token endpoint, as OAuth errors are, and 401 at a
   * resource. `boundTo` is the key an access token needs. With `dpopNonces`, a proof with no
   * nonce the company gave is `use_dpop_nonce`, with one in `DPoP-Nonce`.
   */
  async #dpopProof(
    request: CompanyRequest,
    options: { readonly status: number; readonly accessToken?: string; readonly boundTo?: string },
  ): Promise<string> {
    const { status, accessToken, boundTo } = options;
    const proof = request.headers.dpop;
    if (!proof) throw new Refused(status, "invalid_dpop_proof");
    let verified: VerifiedDpopProof;
    try {
      verified = await verifyDpopProof(proof, {
        method: request.method,
        url: request.url,
        replayCache: this.#replay(),
        now: this.#now(),
        windowSeconds: this.config.dpopProofWindowSeconds,
        ...(accessToken === undefined ? {} : { accessToken }),
      });
    } catch (error) {
      if (error instanceof ProofError) throw new Refused(status, "invalid_dpop_proof");
      throw error;
    }
    if (boundTo !== undefined && !sameText(verified.thumbprint, boundTo)) {
      throw new Refused(status, "invalid_dpop_proof");
    }
    if (this.config.dpopNonces && !(await this.#dpopNonceGiven(verified.nonce))) {
      throw new Refused(status, "use_dpop_nonce", {}, { [DPOP_NONCE_HEADER]: await this.#giveDpopNonce() });
    }
    return verified.thumbprint;
  }

  async #giveDpopNonce(): Promise<string> {
    const nonce = this.#id("nonce");
    await this.store.put(RecordKinds.dpopNonce, nonce, {} satisfies IssuedNonce, {
      expiresAt: this.#later(this.config.dpopNonceLifetimeSeconds),
    });
    return nonce;
  }

  async #dpopNonceGiven(nonce: string | undefined): Promise<boolean> {
    return nonce !== undefined && (await this.store.get(RecordKinds.dpopNonce, nonce)) !== undefined;
  }

  /**
   * Whether the client policy offers this agent a token for this service (§4.5):
   * `allowsResource`, when the policy has it; every service otherwise.
   */
  async #resourceAllowed(clientId: string, resource: string): Promise<boolean> {
    const policy = firstContribution(this.reactor, ClientPolicies, "policy");
    return policy.allowsResource === undefined ? true : policy.allowsResource(clientId, resource);
  }

  /**
   * The `resource` a token is issued for (RFC 8707, §4.5): one this company serves.
   *
   * `https://{domain}` (or an alias's) is the default token's, `undefined`; the MCP server's
   * `url` gets a token for it alone; anything else is `invalid_target`. A sign-in names no
   * resource and covers every one, those added after it too: each token request, the one that
   * completes the sign-in or a refresh, names one.
   */
  #resource(form: Readonly<Record<string, string>>): string | undefined {
    const resource = form.resource;
    if (resource === undefined) return undefined;
    if ([this.config.domain, ...this.config.aliases].some((domain) => resource === `https://${domain}`)) {
      return undefined;
    }
    if (this.#mcp() !== undefined && resource === this.config.mcpUrl) return resource;
    if (this.config.conversationResource && resource === this.config.conversationsEndpoint) return resource;
    if (this.config.resourceServers.includes(resource)) return resource;
    throw new Refused(400, "invalid_target");
  }

  /** The scopes that read the account: the company's scopes that change nothing. */
  #accountScopes(): readonly string[] {
    const read = this.config.scopes.filter((scope) => !this.config.writeScopes.includes(scope));
    return read.length ? read : this.config.scopes;
  }

  /**
   * An access token from a refresh token, which is rotated (§4.4).
   *
   * Narrower scopes only; `resource` for one service. Exactly one refresh claims the
   * presented token, which stops working the moment it is claimed. `isPublic` says the request
   * is a public client's: it refreshes only a public client's sign-in, for the service that
   * sign-in names, and a token used twice ends the sign-in whole, whatever
   * `refreshReuseRevokes` says for personal agents.
   */
  async #refreshGrant(
    form: Readonly<Record<string, string>>,
    clientId: string,
    jkt: string | undefined,
    resource: string | undefined,
    isPublic: boolean,
  ): Promise<CompanyResponse> {
    const presented = digest(form.refresh_token ?? "");
    const entry = await this.store.get(RecordKinds.refreshToken, presented);
    const grant = entry?.value as unknown as AccountGrant | undefined;
    if (grant !== undefined && (grant.public !== undefined) !== isPublic) {
      // A sign-in is refreshed by the class of client it is of: a personal agent's never
      // without its assertion, a public client's never as a personal agent.
      throw new Refused(400, "invalid_grant");
    }
    if (grant?.revoked === true && (isPublic || this.config.refreshReuseRevokes)) {
      // A rotated-away token used again: whoever holds the other copy loses it too.
      await this.#signOut([grant.family]);
    }
    if (
      entry === undefined ||
      grant === undefined ||
      grant.revoked ||
      this.#passed(grant.expiresAt) ||
      grant.clientId !== clientId
    ) {
      throw new Refused(400, "invalid_grant");
    }
    if (await this.#signInEnded(grant)) throw new Refused(400, "invalid_grant");
    if (grant.public !== undefined) {
      // A public client's sign-in is for one service, for as long as it lasts.
      if (grant.public.resource !== resource) throw new Refused(400, "invalid_target");
      if (!this.#publicTokenWithin(grant.public.resource, grant.scopes)) throw new Refused(400, "invalid_scope");
    }
    if (grant.dpopJkt !== undefined && (jkt === undefined || !sameText(jkt, grant.dpopJkt))) {
      // Bound to the key it was issued with (§4.4): a copied refresh token is useless with any
      // other, and nothing is issued for it.
      throw new Refused(400, "invalid_grant");
    }
    const requested = words(form.scope);
    // Fewer scopes, named with `offline_access` where refresh tokens need it (§4.4).
    const narrowed = this.#accountScopesAsked(requested);
    if (narrowed.length && narrowed.some((scope) => !grant.scopes.includes(scope))) {
      throw new Refused(400, "invalid_scope");
    }
    if (!this.#offers(narrowed.length ? narrowed : grant.scopes)) {
      // A scope the company no longer offers (a rollback, a narrower version): asked
      // within what it offers now, the same refresh token still serves.
      throw new Refused(400, "invalid_scope");
    }
    const claimed = await this.store.replace(
      RecordKinds.refreshToken,
      presented,
      entry.version,
      json({ ...grant, revoked: true } satisfies AccountGrant),
      expiry(entry.expiresAt),
    );
    if (!claimed) throw new Refused(400, "invalid_grant");
    const rotated = this.#id("rt");
    await this.store.put(
      RecordKinds.refreshToken,
      digest(rotated),
      json({ ...grant, revoked: false } satisfies AccountGrant),
      expiry(grant.expiresAt),
    );
    const joined = await this.#joinFamily(grant.family, {
      refreshToken: digest(rotated),
      ...(isPublic ? { usedAt: this.#now().toISOString() } : {}),
    });
    if (!joined) {
      // The sign-in was revoked meanwhile: its new token is too.
      await this.#revokeGrants([digest(rotated)]);
      throw new Refused(400, "invalid_grant");
    }
    const response = await this.#issue({
      clientId,
      accountId: grant.accountId,
      scopes: narrowed.length ? narrowed : grant.scopes,
      family: grant.family,
      ...(resource === undefined ? {} : { resource }),
      refreshToken: rotated,
      // A refresh naming no scope gets them in the response: the agent can't know.
      requested,
      jkt,
      isPublic,
    });
    const family = await this.#read<AccountFamily>(RecordKinds.accountFamily, grant.family);
    if (family === undefined || family.revoked) {
      // Revoked while this token was issued: it ends with its sign-in (§5.5).
      await this.#signOut([grant.family]);
      throw new Refused(400, "invalid_grant");
    }
    return response;
  }

  async #device(request: CompanyRequest): Promise<CompanyResponse> {
    const form = pairs(text(request.body));
    const clientId = await this.#client(form);
    if (!(await this.#signInAllowed(clientId, DEVICE_CODE_GRANT))) throw new Refused(400, "unauthorized_client");
    const asked = words(form.scope);
    const account = this.#accountScopesAsked(asked);
    if (!account.length || account.some((scope) => !this.config.offeredScopes.includes(scope))) {
      // None, an unknown one, or `offline_access` alone (§4.7).
      throw new Refused(400, "invalid_scope");
    }
    const scopes = this.#grantedToAgents(account);
    const deviceCode = this.#id("dev");
    const lifetime = 600;
    const expiresAt = this.#later(lifetime);
    const kept = expiry(new Date(expiresAt.getTime() + KEPT_EXPIRED_MS));
    let userCode: string;
    for (;;) {
      const raw = this.#id("u").slice(2, 10).toUpperCase().replaceAll("-", "X").replaceAll("_", "Y");
      userCode = `${raw.slice(0, 4)}-${raw.slice(4)}`;
      const pointer: UserCode = { device: digest(deviceCode) };
      if (await this.store.create(RecordKinds.userCode, userCode, json(pointer), kept)) break;
    }
    const pending: PendingDevice = {
      clientId,
      scopes,
      requested: asked,
      userCode,
      expiresAt: expiresAt.toISOString(),
      interval: this.config.deviceInterval,
      granted: [],
      denied: false,
    };
    await this.store.put(RecordKinds.device, digest(deviceCode), json(pending), kept);
    return {
      status: 200,
      body: {
        device_code: deviceCode,
        user_code: userCode,
        ...(this.config.devicePage === undefined
          ? {
              verification_uri: `${this.config.base}/device`,
              verification_uri_complete: `${this.config.base}/device?user_code=${userCode}`,
            }
          : {
              verification_uri: this.config.devicePage,
              verification_uri_complete: `${this.config.devicePage}${
                new URL(this.config.devicePage).search ? "&" : "?"
              }${new URLSearchParams({ code: userCode })}`,
            }),
        expires_in: lifetime,
        interval: this.config.deviceInterval,
      },
      headers: { ...NO_STORE },
    };
  }

  /**
   * The user signed in on the company's page and approved: what they granted.
   *
   * `scopes` may be fewer than requested (partial consent); omitted, all.
   * Approving twice, or an unknown code, rejects.
   */
  async approveDevice(
    userCode: string,
    options: { readonly accountId: string; readonly scopes?: readonly string[] },
  ): Promise<readonly string[]> {
    const pointer = await this.#read<UserCode>(RecordKinds.userCode, userCode);
    const changed =
      pointer === undefined
        ? undefined
        : await this.#change<PendingDevice>(RecordKinds.device, pointer.device, (pending) => {
            if (pending.userCode !== userCode || pending.accountId !== undefined) {
              throw new Error("unknown or already approved user code");
            }
            const granted = (options.scopes?.length ? options.scopes : pending.scopes).filter(
              (s) => pending.scopes.includes(s),
            );
            return { ...pending, accountId: options.accountId, granted };
          });
    if (changed === undefined) throw new Error("unknown or already approved user code");
    return changed[1].granted;
  }

  /**
   * A pending Device Sign-In request, for the company's verification page to show; not
   * consumed.
   *
   * Who asks (the agent's `client_name` and its `client_id` domain), with the `heading` and
   * `caution` the page starts with (§10.8), and for what. Rejects for an unknown, expired,
   * approved or denied code. The page is shown for every Device Sign-In and lists every scope,
   * those the account granted before too (§4.3, §10.8): with `accountId`, each says whether it
   * did (`granted_before`).
   */
  async deviceRequest(
    userCode: string,
    options: { readonly accountId?: string } = {},
  ): Promise<{
    readonly client_name: string;
    readonly client_domain: string;
    readonly heading: string;
    readonly caution: string;
    readonly scopes: readonly ConsentScope[];
    readonly expires_at: string;
  }> {
    const pointer = await this.#read<UserCode>(RecordKinds.userCode, userCode);
    const pending =
      pointer === undefined ? undefined : await this.#read<PendingDevice>(RecordKinds.device, pointer.device);
    if (pending === undefined || pending.accountId !== undefined || pending.denied || this.#passed(pending.expiresAt)) {
      throw new Error("unknown, used, or expired user code");
    }
    const resolver = firstContribution(this.reactor, ClientResolvers, "client resolver");
    const [metadata] = await resolver.resolve(pending.clientId);
    return {
      client_name: metadata.client_name,
      client_domain: new URL(pending.clientId).hostname,
      heading: connectHeading(metadata.client_name, this.config.name),
      caution: connectCaution(metadata.client_name),
      scopes: this.#consentScopes(
        pending.scopes,
        options.accountId === undefined ? undefined : await this.#grantedBefore(pending.clientId, options.accountId),
      ),
      expires_at: isoZ(new Date(pending.expiresAt)),
    };
  }

  async denyDevice(userCode: string): Promise<void> {
    const pointer = await this.#read<UserCode>(RecordKinds.userCode, userCode);
    const changed =
      pointer === undefined
        ? undefined
        : await this.#change<PendingDevice>(RecordKinds.device, pointer.device, (pending) => ({
            ...pending,
            denied: true,
          }));
    if (changed === undefined) throw new Error("unknown user code");
  }

  async #deviceGrant(
    form: Readonly<Record<string, string>>,
    clientId: string,
    jkt: string | undefined,
  ): Promise<CompanyResponse> {
    const key = digest(form.device_code ?? "");
    let polled = false;
    for (let attempt = 0; attempt < CAS_ATTEMPTS && !polled; attempt += 1) {
      const entry = await this.store.get(RecordKinds.device, key);
      const pending = entry?.value as unknown as PendingDevice | undefined;
      const now = this.#now();
      if (entry === undefined || pending === undefined || pending.clientId !== clientId) {
        throw new Refused(400, "invalid_grant");
      }
      if (this.#passed(pending.expiresAt)) {
        await this.#forgetDevice(key, pending);
        throw new Refused(400, "expired_token");
      }
      if (pending.denied) {
        await this.#forgetDevice(key, pending);
        throw new Refused(400, "access_denied");
      }
      let next: PendingDevice;
      let refusal: string;
      if (
        pending.lastPoll !== undefined &&
        now.getTime() - new Date(pending.lastPoll).getTime() < pending.interval * 1000
      ) {
        next = { ...pending, interval: pending.interval + 5, lastPoll: now.toISOString() };
        refusal = "slow_down";
      } else if (pending.accountId === undefined) {
        next = { ...pending, lastPoll: now.toISOString() };
        refusal = "authorization_pending";
      } else {
        polled = true;
        break;
      }
      if (
        await this.store.replace(
          RecordKinds.device,
          key,
          entry.version,
          json(next),
          expiry(entry.expiresAt),
        )
      ) {
        throw new Refused(400, refusal);
      }
    }
    if (!polled) throw new Refused(503, "temporarily_unavailable");
    // Consumed once: of concurrent polls, only the one that takes it signs in.
    const approved = (await this.store.take(RecordKinds.device, key)) as unknown as
      | PendingDevice
      | undefined;
    if (approved === undefined || approved.accountId === undefined) {
      throw new Refused(400, "invalid_grant");
    }
    await this.store.delete(RecordKinds.userCode, approved.userCode);
    return this.#signIn(clientId, approved.accountId, approved.granted, approved.requested ?? approved.scopes, jkt, this.#resource(form));
  }

  async #forgetDevice(key: string, pending: PendingDevice): Promise<void> {
    await this.store.delete(RecordKinds.device, key);
    await this.store.delete(RecordKinds.userCode, pending.userCode);
  }

  // Public clients: registration, and the owner's list -----------------------------------

  /**
   * `POST /oauth/register` (RFC 7591): a public client registers itself.
   *
   * Rate-limited by address before anything is read. Every client registered is a public
   * client, whatever it asked for: `token_endpoint_auth_method` left out, `none`,
   * `client_secret_post` or `client_secret_basic` is answered `none`, with no secret (RFC 7591
   * §3.2.1). One that names a key or a secret of its own, or another method, is refused. Its
   * redirect URIs are loopback or HTTPS (`publicRedirectUri`). It gets a `client_id`; what it
   * said of itself is kept, never verified, and shown as such.
   */
  async #register(request: CompanyRequest): Promise<CompanyResponse> {
    await this.#registrationAdmitted(request.clientAddress);
    try {
      return await this.#registered(request);
    } catch (error) {
      if (error instanceof Refused) throw error;
      // Whatever a body nobody signed made go wrong (nesting too deep to read, a member of a
      // type no check foresaw) is the caller's mistake to them, never a 500; and a bug of ours
      // to us, so it is logged whole.
      console.error("A client registration was refused for a reason no check names", error);
      throw new Refused(400, "invalid_client_metadata", {
        error_description: "the registration could not be read",
      });
    }
  }

  /** The registration itself, once the address was admitted (`#register`). */
  async #registered(request: CompanyRequest): Promise<CompanyResponse> {
    const invalid = (description: string, error = "invalid_client_metadata"): Refused =>
      new Refused(400, error, { error_description: description });
    const raw = request.body ?? "";
    const size = typeof raw === "string" ? Buffer.byteLength(raw) : raw.byteLength;
    if (size > REGISTRATION_MAX_BYTES) throw invalid("the registration is too large");
    let parsed: unknown;
    try {
      parsed = parseJsonStrict(text(request.body));
    } catch {
      throw invalid("the registration is a JSON object");
    }
    if (!isObject(parsed)) throw invalid("the registration is a JSON object");
    const body = parsed;
    // A key or a secret of its own is no public client's: a personal agent can't pass itself
    // off as one. Any method that only says how a secret would be sent is registered as public
    // all the same, and told so; any other is refused.
    const method = Object.hasOwn(body, "token_endpoint_auth_method") ? body.token_endpoint_auth_method : "none";
    if (
      ["jwks", "jwks_uri", "client_secret"].some((member) => Object.hasOwn(body, member)) ||
      typeof method !== "string" ||
      !REGISTERED_AS_PUBLIC.has(method)
    ) {
      throw invalid(REGISTER_AS_PUBLIC);
    }
    const grants = Object.hasOwn(body, "grant_types") ? body.grant_types : [AUTHORIZATION_CODE_GRANT];
    if (
      !Array.isArray(grants) ||
      !grants.every((grant) => typeof grant === "string") ||
      !grants.includes(AUTHORIZATION_CODE_GRANT) ||
      grants.some((grant) => grant !== AUTHORIZATION_CODE_GRANT && grant !== REFRESH_TOKEN_GRANT)
    ) {
      throw invalid("grant_types are authorization_code and refresh_token");
    }
    if (Object.hasOwn(body, "scope") && typeof body.scope !== "string") throw invalid("scope is text");
    const responses = Object.hasOwn(body, "response_types") ? body.response_types : ["code"];
    if (!Array.isArray(responses) || responses.length !== 1 || responses[0] !== "code") {
      throw invalid("response_types is code");
    }
    const redirects = body.redirect_uris;
    if (
      !Array.isArray(redirects) ||
      redirects.length === 0 ||
      redirects.length > REGISTRATION_MAX_REDIRECTS ||
      !redirects.every((uri) => typeof uri === "string") ||
      new Set(redirects).size !== redirects.length
    ) {
      throw invalid("redirect_uris names 1 to 10 redirect URIs", "invalid_redirect_uri");
    }
    try {
      for (const uri of redirects) publicRedirectUri(uri);
    } catch (error) {
      throw invalid((error as Error).message, "invalid_redirect_uri");
    }
    let name: string;
    try {
      name = publicClientName(Object.hasOwn(body, "client_name") ? body.client_name : "MCP client");
    } catch (error) {
      throw invalid((error as Error).message);
    }
    const now = this.#now();
    const clientId = this.#id("mcpc");
    const record: RegisteredClient = {
      clientId,
      clientName: name,
      redirectUris: redirects as string[],
      registeredAt: now.toISOString(),
    };
    await this.store.put(
      RecordKinds.publicClient,
      clientId,
      json(record),
      // Kept briefly until its first sign-in, which keeps it for long (`#keepRegistration`):
      // registering alone costs the company an hour's record.
      expiry(this.#later(REGISTRATION_UNUSED_SECONDS)),
    );
    return {
      status: 201,
      body: {
        client_id: clientId,
        client_id_issued_at: Math.floor(now.getTime() / 1000),
        client_name: name,
        redirect_uris: [...redirects],
        token_endpoint_auth_method: "none",
        grant_types: [AUTHORIZATION_CODE_GRANT, REFRESH_TOKEN_GRANT],
        response_types: ["code"],
      },
      headers: { ...NO_STORE },
    };
  }

  /**
   * Whether this address may register one more client now, or HTTP 429.
   *
   * The host's `pap.company.rateLimit` is asked first, with `registration:{address}` where it
   * is asked a `client_id` and no account; then the company's own count,
   * `clientRegistrationsPerHour` for each address. A host that names no address has one count
   * for everyone, so registration stays bounded.
   */
  async #registrationAdmitted(address: string | undefined): Promise<void> {
    const key = address || "unknown";
    const limit = optionalContribution(this.reactor, CompanyRateLimits, "rate limit");
    if (limit !== undefined) {
      const wait = await limit.admit(`registration:${key}`, undefined);
      if (wait !== undefined) throw new RateLimitedRefusal(Math.max(1, Math.trunc(wait)));
    }
    const now = this.#now().getTime();
    for (let attempt = 0; attempt < CAS_ATTEMPTS; attempt += 1) {
      const first: RegistrationCount = { count: 1 };
      const until = new Date(now + REGISTRATION_WINDOW_SECONDS * 1000);
      if (await this.store.create(RecordKinds.registrationCount, key, json(first), expiry(until))) return;
      const entry = await this.store.get(RecordKinds.registrationCount, key);
      if (entry === undefined) continue;
      const count = (entry.value as unknown as RegistrationCount).count;
      if (count >= this.config.clientRegistrationsPerHour) {
        const ends = entry.expiresAt === undefined ? until.getTime() : new Date(entry.expiresAt).getTime();
        throw new RateLimitedRefusal(Math.max(1, Math.ceil((ends - now) / 1000)));
      }
      const next: RegistrationCount = { count: count + 1 };
      if (
        await this.store.replace(RecordKinds.registrationCount, key, entry.version, json(next), expiry(entry.expiresAt))
      ) {
        return;
      }
    }
    throw new Refused(503, "temporarily_unavailable");
  }

  /**
   * The sign-ins of public clients that have not ended, for the company's owner.
   *
   * One for each time a person allowed a public client (an MCP client): which client, verified
   * by its domain or not, where the browser went back, for which service and account, with
   * which scopes, since when, when it last got tokens, and until when. Each is ended whole by
   * `revokePublicClientSignIn`.
   *
   * Read from every sign-in the company keeps, a personal agent's among them (`store.records`):
   * a company with very many reads them all each time.
   */
  async publicClientSignIns(): Promise<readonly PublicClientSignIn[]> {
    const signIns: PublicClientSignIn[] = [];
    for (const record of await this.store.records(RecordKinds.accountFamily)) {
      const family = record.value as unknown as AccountFamily;
      const first = family.tokens[0];
      if (family.public === undefined || family.revoked || first === undefined) continue;
      // A sign-in is kept by its first refresh token's digest, which keeps its terms.
      const grant = await this.#read<AccountGrant>(RecordKinds.refreshToken, first);
      if (grant === undefined || this.#passed(grant.expiresAt)) continue;
      signIns.push({
        signInId: first,
        clientId: family.clientId,
        clientName: family.public.name,
        verified: family.public.verified,
        redirectHost: family.public.redirectHost,
        resource: family.public.resource,
        accountId: family.accountId,
        scopes: grant.scopes,
        ...(grant.signedInAt === undefined ? {} : { signedInAt: grant.signedInAt }),
        ...(family.lastUsedAt === undefined ? {} : { lastUsedAt: family.lastUsedAt }),
        expiresAt: grant.expiresAt,
      });
    }
    return signIns;
  }

  /**
   * The company's owner, or the person, ends one public client's sign-in: its refresh and
   * access tokens stop working at once. `false` when there is no such sign-in of a public
   * client, or it had ended.
   */
  async revokePublicClientSignIn(signInId: string): Promise<boolean> {
    const family = await this.#read<AccountFamily>(RecordKinds.accountFamily, signInId);
    if (family === undefined || family.public === undefined || family.revoked) return false;
    await this.#signOut([signInId]);
    return true;
  }

  /**
   * Whether sign-in is off (`auth.disabled`) and no refresh token was ever issued (§3.2).
   *
   * Such a company has no tokens to protect: it answers every refresh with `invalid_grant` and
   * every revocation with success, without verifying the client assertion. A sign-in it holds,
   * live or revoked, means one was issued.
   */
  async #neverIssued(): Promise<boolean> {
    return this.config.signInDisabled && (await this.store.records(RecordKinds.accountFamily)).length === 0;
  }

  /**
   * Refuse a delegated key that already signed for another User ID (§5.2).
   *
   * A Personal Agent uses each delegated key for one User ID only; while a delegation for the key
   * lasts, a Session JWT it signs for a different one is `invalid_session`, which limits a leaked
   * delegated key to one User (§10.7).
   */
  async #oneUserPerKey(verified: VerifiedSessionJwt): Promise<void> {
    const key = composite(verified.clientId, verified.delegation.thumbprint);
    const use: DelegatedKeyUse = { sub: verified.sub };
    const kept = { expiresAt: new Date(verified.delegation.expiresAt * 1000) };
    if (await this.store.create(RecordKinds.delegatedKey, key, json(use), kept)) return;
    const known = await this.#read<DelegatedKeyUse>(RecordKinds.delegatedKey, key);
    if (known === undefined) {
      // Expired in between: this User ID is the first again.
      await this.store.put(RecordKinds.delegatedKey, key, json(use), kept);
    } else if (known.sub !== verified.sub) {
      throw new SessionError("invalid_session", "Delegated key of another User ID", { statusCode: 400 });
    }
  }

  async #revoke(request: CompanyRequest): Promise<CompanyResponse> {
    const form = pairs(text(request.body));
    let clientId: string;
    const isPublic = this.#unauthenticated(form);
    if (isPublic) {
      // A public client revokes its own sign-in with the refresh token it holds.
      await this.#publicAdmitted(request);
      this.#noClientSecret(request, form);
      clientId = form.client_id ?? "";
      await this.#publicClient(clientId);
    } else {
      if (await this.#neverIssued()) return { status: 200, body: {}, headers: { ...NO_STORE } };
      clientId = await this.#client(form);
    }
    const grant = await this.#read<AccountGrant>(RecordKinds.refreshToken, digest(form.token ?? ""));
    if (grant !== undefined && grant.clientId === clientId && (grant.public !== undefined) === isPublic) {
      // The token and every one rotated from the same sign-in, and the access tokens
      // they gave (RFC 7009 §2.1): the Sessions continue signed out (§5.5).
      await this.#signOut([grant.family]);
    }
    return { status: 200, body: {}, headers: { ...NO_STORE } };
  }

  /**
   * The user disconnects an agent in account settings: its tokens go (§5.5).
   *
   * Resolves to how many refresh tokens were revoked (upstream guides, account settings).
   */
  /**
   * Revoke every refresh token issued to `clientId`, whatever the account (guides, *Token
   * lifetimes*): for an agent whose signing key may have leaked, since its refresh tokens are tied
   * to the `client_id`, not to a DPoP key (RFC 9449 §5).
   *
   * Returns how many refresh tokens were revoked; the Sessions continue signed out.
   */
  async revokeClient(clientId: string): Promise<number> {
    const families = (await this.store.records(RecordKinds.accountFamily)).map(
      (record) => record.value as unknown as AccountFamily,
    );
    // A sign-in is kept by its first refresh token's digest, its `tokens[0]`.
    return this.#signOut(
      families
        .filter((family) => family.clientId === clientId && family.tokens.length > 0 && !family.revoked)
        .map((family) => family.tokens[0] as string),
    );
  }

  async disconnect(clientId: string, accountId: string): Promise<number> {
    const agent = await this.#read<AccountAgent>(
      RecordKinds.accountAgent,
      composite(clientId, accountId),
    );
    return agent === undefined ? 0 : this.#signOut(agent.families);
  }

  /**
   * Revoke whole sign-ins: their refresh and access tokens stop working.
   *
   * Resolves to how many refresh tokens this revoked (the others already were).
   */
  async #signOut(families: readonly string[]): Promise<number> {
    let revoked = 0;
    for (const familyId of families) {
      const changed = await this.#change<AccountFamily>(
        RecordKinds.accountFamily,
        familyId,
        (family) => (family.revoked ? family : { ...family, revoked: true }),
      );
      if (changed === undefined) continue;
      const family = changed[1];
      if (!changed[0].revoked) {
        // A whole sign-in ended: by its agent, a password reset, or its host.
        this.#report("pap.company.sign_out", "ok", { "pap.session.signed_in": false });
      }
      revoked += await this.#revokeGrants(family.tokens);
      for (const token of family.accessTokens) await this.store.delete(RecordKinds.accessToken, token);
    }
    return revoked;
  }

  async #revokeGrants(tokens: readonly string[]): Promise<number> {
    let revoked = 0;
    for (const token of tokens) {
      const changed = await this.#change<AccountGrant>(RecordKinds.refreshToken, token, (grant) =>
        grant.revoked ? grant : { ...grant, revoked: true },
      );
      if (changed !== undefined && !changed[0].revoked) revoked += 1;
    }
    return revoked;
  }

  /**
   * Add a refresh or an access token to a sign-in; `false` once it is revoked. `usedAt` notes
   * when a public client's sign-in last got tokens.
   */
  async #joinFamily(
    familyId: string,
    added: { readonly refreshToken?: string; readonly accessToken?: string; readonly usedAt?: string },
  ): Promise<boolean> {
    const changed = await this.#change<AccountFamily>(
      RecordKinds.accountFamily,
      familyId,
      (family) =>
        family.revoked
          ? family
          : {
              ...family,
              tokens: withItem(family.tokens, added.refreshToken),
              accessTokens: withItem(family.accessTokens, added.accessToken),
              ...(added.usedAt === undefined ? {} : { lastUsedAt: added.usedAt }),
            },
    );
    return changed !== undefined && !changed[1].revoked;
  }

  /**
   * A sign-in: a new refresh token, and an access token (§4.7).
   *
   * `scopes` are the ones the user approved of those `requested`; the response leaves
   * `scope` out when they are the same (RFC 6749 §5.1). Plain OAuth: no Session is named or
   * signed in here (§5.4).
   */
  async #signIn(
    clientId: string,
    accountId: string,
    scopes: readonly string[],
    requested: readonly string[],
    jkt: string | undefined,
    resource: string | undefined,
    publicClient?: PublicClient,
  ): Promise<CompanyResponse> {
    if (!scopes.length) {
      // A sign-in grants at least one scope: approving none is a decline (§4.7).
      throw new Refused(400, "access_denied");
    }
    const refreshToken = this.#id("rt");
    const family = digest(refreshToken);
    const expiresAt = this.#later(
      publicClient === undefined
        ? this.config.refreshTokenLifetimeSeconds
        : this.config.publicClientRefreshLifetimeSeconds,
    );
    const grant: AccountGrant = {
      accountId,
      clientId,
      scopes,
      expiresAt: expiresAt.toISOString(),
      revoked: false,
      family,
      signedInAt: this.#now().toISOString(),
      // Bound to the key of the request that issued it, and every token rotated from it (§4.4).
      ...(this.config.bindRefreshTokens && jkt !== undefined ? { dpopJkt: jkt } : {}),
      ...(publicClient === undefined ? {} : { public: publicClient }),
    };
    await this.store.put(RecordKinds.refreshToken, family, json(grant), expiry(expiresAt));
    const signIn: AccountFamily = {
      clientId,
      accountId,
      tokens: [family],
      accessTokens: [],
      revoked: false,
      ...(publicClient === undefined ? {} : { public: publicClient, lastUsedAt: this.#now().toISOString() }),
    };
    await this.store.put(RecordKinds.accountFamily, family, json(signIn), expiry(expiresAt));
    await this.#rememberFamily(clientId, accountId, family);
    return this.#issue({
      clientId,
      accountId,
      scopes,
      family,
      ...(resource === undefined ? {} : { resource }),
      // Where refresh tokens need `offline_access`, only a sign-in that asked for it gets one
      // (§4.4): the others get an access token alone.
      ...(!this.config.offlineAccess || requested.includes(OFFLINE_ACCESS_SCOPE) ? { refreshToken } : {}),
      requested,
      jkt,
      isPublic: publicClient !== undefined,
    });
  }

  async #rememberFamily(clientId: string, accountId: string, family: string): Promise<void> {
    const key = composite(clientId, accountId);
    for (let attempt = 0; attempt < CAS_ATTEMPTS; attempt += 1) {
      const first: AccountAgent = { families: [family] };
      if (await this.store.create(RecordKinds.accountAgent, key, json(first))) return;
      const changed = await this.#change<AccountAgent>(RecordKinds.accountAgent, key, (agent) => ({
        families: withItem(agent.families, family),
      }));
      if (changed !== undefined) return;
    }
    throw new Refused(503, "temporarily_unavailable");
  }

  /**
   * A token response (§4.7): an access token, and the refresh token if any.
   *
   * Bearer, or `DPoP` bound to the key `jkt` names. A refresh token is bound to that key only
   * with `bindRefreshTokens` (§4.4), recorded with its grant. `scope` follows RFC 6749: left out
   * when it grants exactly the scopes requested.
   */
  /**
   * Whether the service at `resource` takes DPoP tokens: the MCP server when its protected
   * resource metadata lists ES256 (§7), any other service of this company.
   */
  #takesDpop(resource: string): boolean {
    if (this.#mcp() !== undefined && resource === this.config.mcpUrl) {
      const listed = this.protectedResourceMetadata().dpop_signing_alg_values_supported;
      return Array.isArray(listed) && listed.includes(DPOP_ALGORITHM);
    }
    // A service of its own verifies no proof here: it gets Bearer tokens (§7).
    if (this.config.resourceServers.includes(resource)) return false;
    return true;
  }

  async #issue(options: {
    readonly clientId: string;
    readonly accountId: string;
    readonly scopes: readonly string[];
    readonly family: string;
    readonly resource?: string;
    readonly refreshToken?: string;
    readonly requested: readonly string[];
    readonly jkt: string | undefined;
    readonly isPublic?: boolean;
  }): Promise<CompanyResponse> {
    const { clientId, accountId, scopes, family, resource, refreshToken, requested } = options;
    if (options.isPublic === true && (resource === undefined || options.jkt !== undefined)) {
      // Never the default token, never bound: a public client has no Session to use the first
      // in, and no key the company knows for the second.
      throw new Refused(400, "invalid_target");
    }
    // A server that takes only Bearer gets a Bearer token, even after a proof that a bound
    // refresh token needed (§4.4, §4.5).
    const jkt = resource !== undefined && !this.#takesDpop(resource) ? undefined : options.jkt;
    const accessToken = this.#id("at");
    const key = digest(accessToken);
    let expiresAt = this.#later(this.config.accessTokenLifetimeSeconds);
    if (options.isPublic === true) {
      // Never past its sign-in: once that has ended its owner can no longer list or revoke it,
      // so no token of it works any more.
      const signedIn = await this.#read<AccountGrant>(RecordKinds.refreshToken, family);
      if (signedIn === undefined || this.#passed(signedIn.expiresAt)) throw new Refused(400, "invalid_grant");
      const ends = new Date(signedIn.expiresAt);
      if (ends.getTime() < expiresAt.getTime()) expiresAt = ends;
    }
    const issued: IssuedAccessToken = {
      clientId,
      accountId,
      scopes,
      expiresAt: expiresAt.toISOString(),
      family,
      ...(resource === undefined ? {} : { resource }),
      ...(jkt === undefined ? {} : { dpopJkt: jkt }),
      ...(options.isPublic === true ? { public: true as const } : {}),
    };
    await this.store.put(RecordKinds.accessToken, key, json(issued), expiry(expiresAt));
    if (!(await this.#joinFamily(family, { accessToken: key }))) {
      await this.store.delete(RecordKinds.accessToken, key);
      throw new Refused(400, "invalid_grant");
    }
    const body: Record<string, unknown> = {
      access_token: accessToken,
      token_type: jkt === undefined ? "Bearer" : "DPoP",
      expires_in: Math.max(1, Math.trunc((expiresAt.getTime() - this.#now().getTime()) / 1000)),
    };
    const asked = new Set(requested);
    // Asked for and given: the refresh token below. It is no account scope, and is kept with
    // no grant or access token (§4.4).
    const given =
      this.config.offlineAccess && refreshToken !== undefined && asked.has(OFFLINE_ACCESS_SCOPE)
        ? [...scopes, OFFLINE_ACCESS_SCOPE]
        : [...scopes];
    const granted = new Set(given);
    if (granted.size !== asked.size || [...granted].some((scope) => !asked.has(scope))) {
      body.scope = given.join(" ");
    }
    if (refreshToken !== undefined) body.refresh_token = refreshToken;
    return { status: 200, body, headers: { ...NO_STORE } };
  }

  /** The access token's record while it works: issued here, unexpired, sign-in not ended. */
  async #accessToken(token: string): Promise<IssuedAccessToken | undefined> {
    const issued = await this.#read<IssuedAccessToken>(RecordKinds.accessToken, digest(token));
    if (issued === undefined || this.#passed(issued.expiresAt)) return undefined;
    const grant = await this.#read<AccountGrant>(RecordKinds.refreshToken, issued.family);
    // A public client's token is held to its sign-in, which its owner lists and revokes: one
    // whose sign-in is gone, over or ended works no more.
    if (issued.public === true) {
      const family = await this.#read<AccountFamily>(RecordKinds.accountFamily, issued.family);
      if (grant === undefined || this.#passed(grant.expiresAt) || family === undefined || family.revoked) {
        return undefined;
      }
    }
    if (grant === undefined) {
      // Its sign-in's records are gone (expired, deleted): nothing to hold it to.
      if ((await this.#signedOutBefore(issued.accountId)) !== undefined) return undefined;
    } else if (await this.#signInEnded(grant)) {
      return undefined;
    }
    return issued;
  }

  /**
   * The record of an access token presented at one of `resourceServers`, or `undefined`.
   *
   * For the service at `resource` to verify what it is sent (§4.5, §7): the token was issued
   * here **for that service**, is unexpired, its sign-in has not ended, every scope it holds is
   * still offered, and the client policy still allows its agent, and this service for it. A token for another resource, the default token among them, is
   * `undefined`: the service answers `invalid_token` with its `resource_metadata`
   * (`resourceMetadataUrl`). The record says whose it is (`accountId`), which agent holds it
   * (`clientId`) and its `scopes`, which the service enforces. With `publicClients`, the
   * record's `public` says the token is a public client's (an MCP client's), never a personal
   * agent's: the service gives it no Session and takes no operation approval from it.
   *
   * `operator` is the `Signature-Agent` URL of the operator signature the service verified on
   * the request that carried the token, when it did (§5.3): a policy with `allowsOperator`
   * accepts by it an agent it doesn't allow by `client_id`.
   */
  async accessTokenFor(
    token: string,
    resource: string,
    options: { readonly operator?: string } = {},
  ): Promise<IssuedAccessToken | undefined> {
    if (!this.config.resourceServers.includes(resource)) {
      throw new RangeError(`${resource} is not one of this company's resourceServers`);
    }
    const issued = await this.#accessToken(token);
    if (issued === undefined || issued.resource !== resource || !this.#offers(issued.scopes)) return undefined;
    // A public client's (`public` on the record): only while the company takes public clients,
    // for a service and scopes it gives them.
    if (issued.public === true && !this.#publicTokenWithin(issued.resource, issued.scopes)) return undefined;
    // The client policy, asked now and not only when the token was issued: a blocked agent's
    // tokens stop working at once, and so does one for a service the policy has since left out
    // for this agent (§4.5).
    const allowed =
      issued.public === true
        ? await this.#publicAllowed(issued.clientId)
        : await this.#allowed(issued.clientId, options.operator);
    if (!allowed || !(await this.#resourceAllowed(issued.clientId, resource))) return undefined;
    return issued;
  }

  async #signedOutBefore(accountId: string): Promise<Date | undefined> {
    const accounts = optionalContribution(this.reactor, CompanyAccounts, "accounts");
    return accounts?.signedOutBefore === undefined ? undefined : accounts.signedOutBefore(accountId);
  }

  /**
   * Whether the account's sign-ins ended after this one: then it ends, whole — a password
   * reset, an account locked: its refresh tokens are revoked and its access tokens stop
   * working (`#signOut`).
   */
  async #signInEnded(grant: AccountGrant): Promise<boolean> {
    const before = await this.#signedOutBefore(grant.accountId);
    if (before === undefined) return false;
    if (grant.signedInAt !== undefined && new Date(grant.signedInAt) >= before) return false;
    await this.#signOut([grant.family]);
    return true;
  }

  // Direct Sign-In (§4.5) -------------------------------------------------------------

  /**
   * `POST /oauth/par` (RFC 9126, §4.2): an authorization request's parameters, pushed with the
   * agent's client assertion, and a DPoP proof when it sends them (RFC 9449 §10.1). Checked as the
   * authorization endpoint would check them; answered with a one-use `request_uri` that lasts
   * `pushedRequestLifetimeSeconds`.
   */
  async #pushedRequest(request: CompanyRequest): Promise<CompanyResponse> {
    const form = pairs(text(request.body));
    // A pushed request can't name another (RFC 9126 §2.1).
    if ("request_uri" in form) throw new Refused(400, "invalid_request");
    const clientId = await this.#client(form);
    const jkt =
      request.headers.dpop && this.config.dpopBinding !== "off"
        ? await this.#dpopProof(request, { status: 400 })
        : undefined;
    const resolver = firstContribution(this.reactor, ClientResolvers, "client");
    const [metadata] = await resolver.resolve(clientId);
    const redirectUri = form.redirect_uri ?? "";
    if (!metadata.redirect_uris.some((entry) => redirectUriMatches(entry, redirectUri))) {
      throw new Refused(400, "invalid_request");
    }
    const scopes = this.#accountScopesAsked(words(form.scope));
    if (form.response_type !== "code") throw new Refused(400, "unsupported_response_type");
    if (form.code_challenge_method !== "S256" || !form.code_challenge) throw new Refused(400, "invalid_request");
    if (!scopes.length || scopes.some((scope) => !this.config.offeredScopes.includes(scope))) {
      throw new Refused(400, "invalid_scope");
    }
    if (!(await this.#signInAllowed(clientId, AUTHORIZATION_CODE_GRANT))) {
      throw new Refused(400, "unauthorized_client");
    }
    const parameters = Object.fromEntries(
      Object.entries(form).filter(([name]) => name !== "client_assertion" && name !== "client_assertion_type"),
    );
    const requestUri = `urn:ietf:params:oauth:request_uri:${this.#id("par")}`;
    const expiresAt = this.#later(this.config.pushedRequestLifetimeSeconds);
    const acceptedBy = await this.#acceptingOperator(clientId);
    const pushed: PushedAuthorization = {
      clientId,
      parameters,
      expiresAt: expiresAt.toISOString(),
      ...(jkt === undefined ? {} : { dpopJkt: jkt }),
      // Decided here, before the sign-in page: the browser's request to the authorization
      // endpoint carries no operator signature (§5.3, guides).
      ...(acceptedBy === undefined ? {} : { acceptedBy }),
    };
    await this.store.put(RecordKinds.pushedRequest, requestUri, json(pushed), expiry(expiresAt));
    return {
      status: 201,
      body: { request_uri: requestUri, expires_in: Math.floor(this.config.pushedRequestLifetimeSeconds) },
      headers: { ...NO_STORE },
    };
  }

  /**
   * The authorization request a `request_uri` names, taken once, the DPoP key that pushed it
   * (RFC 9126 §4), and the operator the push was accepted by (§5.3); `undefined` for an unknown,
   * used or expired one, or one another agent pushed. Every other query parameter but
   * `client_id` is ignored.
   */
  async #pushedParameters(
    query: Readonly<Record<string, string>>,
  ): Promise<readonly [Record<string, string>, string | undefined, string | undefined] | undefined> {
    const pushed = (await this.store.take(RecordKinds.pushedRequest, query.request_uri ?? "")) as unknown as
      | PushedAuthorization
      | undefined;
    if (pushed === undefined || this.#passed(pushed.expiresAt) || pushed.clientId !== query.client_id) {
      return undefined;
    }
    return [{ ...pushed.parameters }, pushed.dpopJkt, pushed.acceptedBy];
  }

  /**
   * The company's own sign-in and consent page for a personal agent's request.
   *
   * With `pushedAuthorizationRequests`, a `request_uri` the agent pushed stands for the request
   * (RFC 9126 §4); `required` takes nothing else. The page lists every scope the sign-in would
   * grant and is shown for every request, `prompt=consent` or not, even when the account granted
   * every scope before (§4.2, §10.8).
   */
  async #authorize(request: CompanyRequest): Promise<CompanyResponse> {
    let query = pairs(new URL(request.url).search);
    let pushedBy: string | undefined;
    let acceptedBy: string | undefined;
    if ("request_uri" in query && this.config.pushedAuthorizationRequests !== "off") {
      const pushed = await this.#pushedParameters(query);
      if (pushed === undefined) return page(400, "This sign-in request is not valid or has expired.");
      [query, pushedBy, acceptedBy] = pushed;
    } else if (this.config.pushedAuthorizationRequests === "required") {
      // Only a pushed request (RFC 9126 §5): nothing the browser carried is trusted.
      return page(400, "This sign-in request is not valid.");
    }
    const clientId = query.client_id ?? "";
    const redirectUri = query.redirect_uri ?? "";
    if (!clientId) return page(400, "This sign-in request is not valid.");
    const client = await this.#authorizingClient(clientId, acceptedBy);
    if (client === undefined) return page(400, "This agent could not be verified.");
    // An unknown client or redirect is never redirected to: that would be an open redirector.
    // Exactly, but a loopback redirect URI matches with any port (§4.5, RFC 8252 §7.3).
    const matches = client.public ? publicRedirectUriMatches : redirectUriMatches;
    if (!client.redirectUris.some((entry) => matches(entry, redirectUri))) {
      return page(400, "This sign-in request is not valid.");
    }
    const state = query.state ?? "";
    const refuse = (error: string): CompanyResponse => {
      // Anyone registers a client with any HTTPS redirect: answering it an error with no one's
      // consent would make this endpoint an open redirector (RFC 9700 §4.11.2). The person
      // sees a page instead.
      if (!client.verified) return page(400, "This sign-in request is not valid.");
      return this.#redirect(redirectUri, { error, state });
    };
    const asked = words(query.scope);
    // The account scopes: `offline_access`, where refresh tokens need it, asks for a refresh
    // token and is on no consent page (§4.4).
    const scopes = this.#accountScopesAsked(asked);
    if (query.response_type !== "code") return refuse("unsupported_response_type");
    const codeChallenge = query.code_challenge;
    if (query.code_challenge_method !== "S256" || !codeChallenge) return refuse("invalid_request");
    const offered = client.public ? this.config.publicScopes : this.config.offeredScopes;
    if (!scopes.length || scopes.some((scope) => !offered.includes(scope))) return refuse("invalid_scope");
    let granted: readonly string[] = scopes;
    let publicClient: PublicClient | undefined;
    if (client.public) {
      if (pushedBy !== undefined || !CODE_CHALLENGE.test(codeChallenge)) return refuse("invalid_request");
      const resource = Object.hasOwn(query, "resource") ? query.resource : undefined;
      if (
        resource === undefined ||
        !this.#publicResources().includes(resource) ||
        !(await this.#resourceAllowed(clientId, resource))
      ) {
        // The one service the sign-in is for, named here and at the token endpoint (RFC 8707):
        // never the default token.
        return refuse("invalid_target");
      }
      if (!(await this.#publicSignInAllowed(clientId))) return refuse("unauthorized_client");
      publicClient = {
        name: client.name,
        verified: client.verified,
        resource,
        redirectHost: redirectHost(redirectUri),
      };
    } else {
      if (!(await this.#signInAllowed(clientId, AUTHORIZATION_CODE_GRANT))) {
        // Refused sign-in, or this type of it: served signed out (§4.1).
        return refuse("unauthorized_client");
      }
      try {
        granted = this.#grantedToAgents(scopes);
      } catch {
        return refuse("invalid_scope");
      }
    }
    const requestId = this.#id("authz");
    const expiresAt = this.#later(10 * 60);
    // The company's own page binds the request to this browser: its consent cookie
    // (kept if it has one) and a form token only that cookie yields.
    const hosted = this.config.consentPage;
    const browser = cookie(request, CONSENT_COOKIE) ?? this.#id("consent");
    const pending: PendingAuthorization = {
      clientId,
      redirectUri,
      scopes: granted,
      requested: asked,
      state,
      codeChallenge,
      expiresAt: expiresAt.toISOString(),
      clientName: client.name,
      ...(hosted === undefined ? { browserBinding: digest(browser) } : {}),
      ...(query.prompt === undefined ? {} : { prompt: query.prompt }),
      ...(pushedBy === undefined ? {} : { dpopJkt: pushedBy }),
      ...(publicClient === undefined ? {} : { public: publicClient }),
    };
    await this.store.put(RecordKinds.authorization, requestId, json(pending), expiry(expiresAt));
    if (hosted !== undefined) {
      // A hosted consent page reads the request back (`authorizationRequest`).
      return {
        status: 303,
        headers: {
          Location: hosted.replaceAll("{request_id}", encodeURIComponent(requestId)),
          ...NO_STORE,
        },
      };
    }
    const agent = escapeHtml(client.name);
    const agentDomain = escapeHtml(clientDomain(clientId));
    const described = scopes
      .map((scope) => `<li>${escapeHtml(this.config.describe(scope))}</li>`)
      .join("");
    const company = escapeHtml(this.config.name);
    if (publicClient !== undefined) {
      // A public client: whether its name is verified, and where the browser goes back to, said
      // before the person decides.
      const who = publicClient.verified
        ? `<p><strong>${agent}</strong> (${agentDomain}) asks to:</p>`
        : `<p><strong>Unverified app.</strong> It calls itself <strong>${agent}</strong>, ` +
          "and nothing confirms that. It asks to:</p>";
      return page(
        200,
        `<h1>${agent} wants to connect to your ${company} account</h1>` +
          `<p>Only continue if you asked ${agent} to do this just now.</p>` +
          `${who}<ul>${described}</ul>` +
          "<p>If you allow, your browser goes back to " +
          `<strong>${escapeHtml(publicClient.redirectHost)}</strong>.</p>` +
          `<form method="post" action="${this.config.authorizationEndpoint}" data-request-id="${requestId}">` +
          `<input type="hidden" name="request_id" value="${requestId}">` +
          `<input type="hidden" name="csrf" value="${bound(browser, `consent:${requestId}`)}">` +
          '<button name="decision" value="allow">Allow</button>' +
          '<button name="decision" value="deny">Deny</button></form>',
        `${CONSENT_COOKIE}=${browser}; Path=/; Secure; HttpOnly; SameSite=Strict`,
      );
    }
    // The heading names the agent and says it wants to connect, never "Sign in with", and the
    // page says to go on only if the person just asked it to (§10.8; guides, consent pages):
    // anyone can start a sign-in and send someone else the link.
    return page(
      200,
      `<h1>${agent} wants to connect to your ${company} account</h1>` +
        `<p>Only continue if you asked ${agent} to do this just now.</p>` +
        `<p><strong>${agent}</strong> (${agentDomain}) asks to:</p><ul>${described}</ul>` +
        `<form method="post" action="${this.config.authorizationEndpoint}" data-request-id="${requestId}">` +
        `<input type="hidden" name="request_id" value="${requestId}">` +
        `<input type="hidden" name="csrf" value="${bound(browser, `consent:${requestId}`)}">` +
        '<button name="decision" value="allow">Allow</button>' +
        '<button name="decision" value="deny">Deny</button></form>',
      `${CONSENT_COOKIE}=${browser}; Path=/; Secure; HttpOnly; SameSite=Strict`,
    );
  }

  /**
   * Who asks at the authorization endpoint, by its `client_id`; `undefined` when it can't be
   * verified.
   *
   * A URL is a client ID metadata document: a personal agent's when it names its keys, and
   * otherwise, with `publicClients`, a public client's when it says it authenticates with
   * nothing. No document is both, so which class a client is of is its own domain's to say, and
   * never the request's. Anything else is the `client_id` of a client that registered itself.
   */
  async #authorizingClient(clientId: string, acceptedBy?: string): Promise<AuthorizingClient | undefined> {
    if (!clientId.startsWith("https://")) {
      if (!this.config.clientRegistration || !(await this.#publicAllowed(clientId))) return undefined;
      return this.#registeredClient(clientId);
    }
    // The policy before anything is fetched: as a personal agent, then as a public client. A
    // `client_id` neither allows is never resolved.
    if (await this.#allowed(clientId, acceptedBy)) {
      const resolver = firstContribution(this.reactor, ClientResolvers, "client");
      try {
        const [metadata] = await resolver.resolve(clientId);
        return { name: metadata.client_name, redirectUris: metadata.redirect_uris, public: false, verified: true };
      } catch {
        // No personal agent's document there: a public client's, perhaps.
      }
    }
    if (!this.config.publicClients || !(await this.#publicAllowed(clientId))) return undefined;
    return this.#verifiedPublicClient(clientId);
  }

  /**
   * The decision the company's own consent form posted, once it is shown to be the user's.
   *
   * The company's web layer, which knows who is signed in, calls this on the form's POST
   * and then `approveAuthorization` or `denyAuthorization`. Rejects unless the POST comes
   * from this site (`Sec-Fetch-Site`, `Origin`), carries the consent cookie the request
   * was bound to when its page was shown, and the form token only that cookie yields:
   * another site's page cannot make the browser decide, and a form replayed from another
   * browser does not match (Guides, consent pages).
   */
  async consentDecision(request: CompanyRequest): Promise<ConsentDecision> {
    const refused = new Error("this decision did not come from the page that asked");
    if (request.method.toUpperCase() !== "POST" || !fromThisSite(request, this.config.base)) throw refused;
    const form = pairs(text(request.body));
    const requestId = form.request_id ?? "";
    const browser = cookie(request, CONSENT_COOKIE);
    const pending = requestId
      ? await this.#read<PendingAuthorization>(RecordKinds.authorization, requestId)
      : undefined;
    if (
      browser === undefined ||
      pending?.browserBinding === undefined ||
      !sameText(digest(browser), pending.browserBinding) ||
      !sameText(form.csrf ?? "", bound(browser, `consent:${requestId}`)) ||
      (form.decision !== "allow" && form.decision !== "deny")
    ) {
      throw refused;
    }
    return { requestId, allow: form.decision === "allow" };
  }

  /**
   * A pending Direct Sign-In request, for a consent page to show; not consumed.
   *
   * Who asks (`client_name`, the `client_id` domain), for what (each scope with its
   * `scopeDescriptions` words), until when, and the request's `prompt`; never `state`, PKCE, or
   * the redirect URI. Rejects for an unknown, used, or expired request.
   *
   * `client_class` says who asks: a `personal_agent`, or with `publicClients` a `public_client`
   * (an MCP client). `verified` is false for a public client that registered itself: its
   * `client_name` is only what it said, and the page says so. `redirect_host` is where the
   * person's browser goes back to, which the page shows prominently for a public client, with
   * the `resource` the sign-in is for.
   *
   * The page lists every scope in `scopes`, the ones the account granted this agent before too,
   * and is shown even when it granted them all (§4.2, §10.8): every User of an agent shares its
   * `client_id`. With `accountId`, the person signed in on the page, each scope says whether that
   * account granted it to this `client_id` before (`granted_before`), which the page MAY mark.
   */
  async authorizationRequest(
    requestId: string,
    options: { readonly accountId?: string } = {},
  ): Promise<{
    readonly request_id: string;
    readonly client_class: "personal_agent" | "public_client";
    readonly verified: boolean;
    readonly redirect_host: string;
    readonly resource?: string;
    readonly client_name: string;
    readonly client_domain: string;
    readonly heading: string;
    readonly caution: string;
    readonly scopes: readonly ConsentScope[];
    readonly prompt: string | null;
    readonly expires_at: string;
  }> {
    const pending = await this.#read<PendingAuthorization>(RecordKinds.authorization, requestId);
    if (pending === undefined || this.#passed(pending.expiresAt)) {
      throw new Error("unknown, used, or expired sign-in request");
    }
    const before =
      options.accountId === undefined ? undefined : await this.#grantedBefore(pending.clientId, options.accountId);
    const publicClient = pending.public;
    return {
      request_id: requestId,
      client_class: publicClient === undefined ? "personal_agent" : "public_client",
      verified: publicClient === undefined || publicClient.verified,
      redirect_host: redirectHost(pending.redirectUri),
      ...(publicClient === undefined ? {} : { resource: publicClient.resource }),
      client_name: pending.clientName ?? "",
      client_domain: clientDomain(pending.clientId),
      // What the page starts with and says before the person goes on (§10.8).
      heading: connectHeading(pending.clientName ?? "", this.config.name),
      caution: connectCaution(pending.clientName ?? ""),
      scopes: this.#consentScopes(pending.scopes, before),
      prompt: pending.prompt ?? null,
      expires_at: isoZ(new Date(pending.expiresAt)),
    };
  }

  /**
   * Every scope a sign-in would grant, for its consent page (§10.8), each marked
   * `granted_before` when the account's earlier grants are known.
   */
  #consentScopes(scopes: readonly string[], before: ReadonlySet<string> | undefined): ConsentScope[] {
    return scopes.map((scope) => ({
      scope,
      description: this.config.describe(scope),
      ...(before === undefined ? {} : { granted_before: before.has(scope) }),
    }));
  }

  /** The scopes the account's live sign-ins granted this `client_id` (§10.8). */
  async #grantedBefore(clientId: string, accountId: string): Promise<ReadonlySet<string>> {
    const agent = await this.#read<AccountAgent>(RecordKinds.accountAgent, composite(clientId, accountId));
    const granted = new Set<string>();
    for (const familyId of agent?.families ?? []) {
      const family = await this.#read<AccountFamily>(RecordKinds.accountFamily, familyId);
      if (family === undefined || family.revoked) continue;
      for (const token of family.tokens) {
        const grant = await this.#read<AccountGrant>(RecordKinds.refreshToken, token);
        if (grant !== undefined && !grant.revoked && !this.#passed(grant.expiresAt)) {
          for (const scope of grant.scopes) granted.add(scope);
        }
      }
    }
    return granted;
  }

  /**
   * The user, signed in on the company's page, allowed: where their browser goes next.
   *
   * `scopes` may be fewer than requested (partial consent); omitted, all.
   */
  async approveAuthorization(
    requestId: string,
    options: { readonly accountId: string; readonly scopes?: readonly string[] },
  ): Promise<string> {
    const pending = await this.#pendingAuthorization(requestId);
    const granted = (options.scopes?.length ? options.scopes : pending.scopes).filter((s) =>
      pending.scopes.includes(s),
    );
    const code = this.#id("code");
    const expiresAt = this.#later(60);
    const issued: IssuedCode = {
      clientId: pending.clientId,
      redirectUri: pending.redirectUri,
      codeChallenge: pending.codeChallenge,
      requested: pending.requested ?? pending.scopes,
      accountId: options.accountId,
      scopes: granted,
      expiresAt: expiresAt.toISOString(),
      ...(pending.dpopJkt === undefined ? {} : { dpopJkt: pending.dpopJkt }),
      ...(pending.public === undefined ? {} : { public: pending.public }),
    };
    await this.store.put(RecordKinds.code, digest(code), json(issued), expiry(expiresAt));
    return this.#redirectUrl(pending.redirectUri, { code, state: pending.state });
  }

  /** The user refused: the agent learns only `access_denied`. */
  async denyAuthorization(requestId: string): Promise<string> {
    const pending = await this.#pendingAuthorization(requestId);
    return this.#redirectUrl(pending.redirectUri, {
      error: "access_denied",
      state: pending.state,
    });
  }

  /** The request, taken: of two decisions on it, only the first counts. */
  async #pendingAuthorization(requestId: string): Promise<PendingAuthorization> {
    const pending = (await this.store.take(RecordKinds.authorization, requestId)) as unknown as
      | PendingAuthorization
      | undefined;
    if (pending === undefined || this.#passed(pending.expiresAt)) {
      throw new Error("unknown, used, or expired sign-in request");
    }
    return pending;
  }

  async #codeGrant(
    form: Readonly<Record<string, string>>,
    clientId: string,
    jkt: string | undefined,
  ): Promise<CompanyResponse> {
    const issued = (await this.store.take(RecordKinds.code, digest(form.code ?? ""))) as unknown as
      | IssuedCode
      | undefined;
    if (
      issued === undefined ||
      this.#passed(issued.expiresAt) ||
      issued.public !== undefined ||
      issued.clientId !== clientId ||
      issued.redirectUri !== form.redirect_uri
    ) {
      // Expired, reused, a public client's, another agent's, or for another redirect (§4.2).
      throw new Refused(400, "invalid_grant");
    }
    const verifier = createHash("sha256")
      .update(form.code_verifier ?? "")
      .digest("base64url");
    if (!sameText(verifier, issued.codeChallenge)) throw new Refused(400, "invalid_grant");
    if (issued.dpopJkt !== undefined && (jkt === undefined || !sameText(jkt, issued.dpopJkt))) {
      // Pushed with a DPoP proof, the code is bound to its key (RFC 9449 §10.1).
      throw new Refused(400, "invalid_grant");
    }
    return this.#signIn(clientId, issued.accountId, issued.scopes, issued.requested, jkt, this.#resource(form));
  }

  #redirectUrl(redirectUri: string, values: Readonly<Record<string, string>>): string {
    const url = new URL(redirectUri);
    url.hash = "";
    for (const [name, value] of Object.entries(values)) {
      if (value) url.searchParams.append(name, value);
    }
    url.searchParams.append("iss", this.config.base);
    return url.toString();
  }

  #redirect(redirectUri: string, values: Readonly<Record<string, string>>): CompanyResponse {
    return {
      status: 303,
      headers: { Location: this.#redirectUrl(redirectUri, values), ...NO_STORE },
    };
  }

  // OpenAPI API (§6, Operations 4, 6) -----------------------------------------------------

  #api(): CompanyApi | undefined {
    return optionalContribution(this.reactor, CompanyApis, "API");
  }

  async #apiCall(
    request: CompanyRequest,
    api: CompanyApi,
    method: string,
    path: string,
  ): Promise<CompanyResponse> {
    const [, session] = await this.#caller(request);
    const source = text(request.body);
    const body = source ? parseJsonStrict(source) : undefined;
    const key = request.headers["idempotency-key"];
    if (key === undefined || !WRITE_METHODS.has(method)) {
      return await this.#apiAnswer(request, api, method, path, session, body);
    }
    // A write with an Idempotency-Key (guides, *Retries*): remembered for the agent, the User
    // and any account, not the Session, so a retry in a new Session matches; kept
    // `idempotencyLifetimeSeconds`, a repeat answered with the original response.
    if (!IDEMPOTENCY_KEY.test(key)) throw new Refused(400, "invalid_request");
    const record = composite(session.clientId, session.pairwiseUserId, session.accountId ?? "", key);
    const requestDigest = composite(method, path, new URL(request.url).search, canonical(body ?? null));
    const earlier = await this.#holdIdempotencyKey(record, requestDigest);
    if (earlier !== undefined) return earlier;
    let response: CompanyResponse;
    try {
      response = await this.#apiAnswer(request, api, method, path, session, body);
    } catch (error) {
      await this.store.delete(RecordKinds.idempotency, record);
      throw error;
    }
    if (response.status >= 200 && response.status < 300) {
      const answered: IdempotencyRecord = {
        digest: requestDigest,
        status: response.status,
        ...(response.body === undefined ? {} : { body: response.body }),
      };
      await this.store.put(
        RecordKinds.idempotency,
        record,
        json(answered),
        expiry(this.#later(this.config.idempotencyLifetimeSeconds)),
      );
    } else {
      // A refusal is not remembered: the retry, once signed in or granted, is new.
      await this.store.delete(RecordKinds.idempotency, record);
    }
    return response;
  }

  /**
   * Hold the key for this request: `undefined` when held, else the answer to a repeat.
   *
   * A repeat with another request is `409 idempotency_key_conflict`; a repeat while the
   * first is under way waits (`503`, `Retry-After`).
   */
  async #holdIdempotencyKey(record: string, requestDigest: string): Promise<CompanyResponse | undefined> {
    const held: IdempotencyRecord = { digest: requestDigest };
    for (let attempt = 0; attempt < CAS_ATTEMPTS; attempt += 1) {
      if (
        await this.store.create(
          RecordKinds.idempotency,
          record,
          json(held),
          expiry(this.#later(IDEMPOTENCY_HELD_SECONDS)),
        )
      ) {
        return undefined;
      }
      const known = await this.#read<IdempotencyRecord>(RecordKinds.idempotency, record);
      if (known === undefined) continue;
      if (known.digest !== requestDigest) throw new Refused(409, "idempotency_key_conflict");
      if (known.status === undefined) {
        throw new Refused(503, "temporarily_unavailable", {}, { "Retry-After": "1" });
      }
      return { status: known.status, body: known.body, headers: {} };
    }
    throw new Refused(503, "temporarily_unavailable");
  }

  async #apiAnswer(
    request: CompanyRequest,
    api: CompanyApi,
    method: string,
    path: string,
    session: CallerSession,
    body: unknown,
  ): Promise<CompanyResponse> {
    const negotiated = this.#supportsOperations(session);
    const approval = negotiated
      ? parseApprovalHeader(request.headers[APPROVAL_HEADER.toLowerCase()])
      : undefined;
    const target = await this.#approvalTarget(session, approval);
    const settled = target === undefined ? undefined : settledDecision(target);
    if (settled !== undefined) return apiDecision(settled);
    const result = await api.handle({
      method,
      path: path.slice("/api".length),
      query: pairs(new URL(request.url).search),
      body,
      ...(session.accountId === undefined ? {} : { accountId: session.accountId }),
      scopes: session.scopes,
      clientId: session.clientId,
      carriesApproval: approval !== undefined,
    });
    if (result.operation === undefined) {
      const answer = isObject(result.body) ? result.body : {};
      if (result.status === 403 && answer.error === "insufficient_scope") {
        // In the challenge, and signed out with no error code (§7).
        throw needsAccount(session.accountId, String(answer.scope ?? "").split(" "));
      }
      return { status: result.status ?? 200, body: result.body, headers: {} };
    }
    if (!negotiated) {
      // In a JSON body at an API too: not an access token error, so never in a
      // `WWW-Authenticate` challenge (§3.3, §7).
      throw new Refused(403, "extension_required", { extension: OPERATIONS_EXTENSION });
    }
    // What the request means, not its bytes: the query's pairs in order, the body's JSON whatever
    // its members' order; other headers are free (Operations 6).
    const query = [...new URL(request.url).searchParams.entries()].sort(([a, x], [b, y]) =>
      a < b ? -1 : a > b ? 1 : x < y ? -1 : x > y ? 1 : 0,
    );
    const requested = fingerprint("api", method, path, query, body ?? null);
    const asked = this.#asked(session, result.operation, requested);
    return apiDecision(await this.#decide(session, asked, approval, target));
  }

  // MCP (§4.5, §7, Operations 4, 6) -------------------------------------------------------

  #mcp(): CompanyMcp | undefined {
    return optionalContribution(this.reactor, CompanyMcps, "MCP server");
  }

  /**
   * A token refusal at the MCP server: its challenges, with `resource_metadata`.
   *
   * RFC 9728 §5.1: so a client with stale metadata learns where to read it (§4.5, §7). A
   * signed-out call for the account gets the challenge with `scope` and no error code.
   */
  #mcpRefusal(
    status: number,
    error: string,
    scope?: string,
    headers: Readonly<Record<string, string>> = {},
  ): CompanyResponse {
    const extra: Record<string, unknown> = {};
    if (this.config.oauth) extra.resource_metadata = this.config.mcpResourceMetadata;
    if (scope !== undefined) extra.scope = scope;
    return {
      status,
      ...(error ? { body: scope === undefined ? { error } : { error, scope } } : {}),
      headers: {
        "WWW-Authenticate": challenges(this.config.mcpTokenSchemes, error, extra),
        ...NO_STORE,
        ...headers,
      },
    };
  }

  /**
   * The caller at the MCP server: the Session header, and a token issued for it (§7).
   *
   * The reference MCP server accepts the Session header, so signed-out calls carry it
   * alone; a token issued for another resource is `invalid_token` with `resource_metadata`.
   */
  async #mcpCaller(request: CompanyRequest): Promise<CallerSession | CompanyResponse> {
    // An invented token is `invalid_token`, and a request with neither token nor Session
    // header gets the challenge: where a client finds how to sign in (§7). Only a token this
    // company issued, without the header, is `invalid_session` (§5.3).
    if (this.config.oauth && !request.headers[SESSION_HEADER]) {
      const presented = (request.headers.authorization ?? "").split(" ")[1];
      if (!presented) return this.#mcpRefusal(401, SIGNED_OUT);
      if ((await this.#accessToken(presented)) === undefined) return this.#mcpRefusal(401, "invalid_token");
    }
    let session: CallerSession;
    try {
      [, session] = await this.#caller(request, this.config.mcpUrl);
    } catch (error) {
      // An operator signature's refusal is no token error: no challenge names it.
      if (error instanceof Refused && !(error instanceof RateLimitedRefusal) && error.error !== OPERATOR_SIGNATURE_REFUSED) {
        return this.#mcpRefusal(error.status, error.error, undefined, error.headers);
      }
      throw error;
    }
    if (session.accountId !== undefined) this.#reportSession(true, "mcp");
    return session;
  }

  /**
   * Whether this company offers every one of these scopes now. An access token holding a
   * scope it no longer offers (rolled back to a version without it, or narrowed) is
   * refused as `invalid_token`, so the personal agent gets a new one within what is
   * offered; a refresh token refreshed for such a scope is `invalid_scope`, and serves
   * again when asked within what is offered.
   */
  #offers(scopes: readonly string[]): boolean {
    return scopes.every((scope) => this.config.offeredScopes.includes(scope));
  }

  async #mcpRoute(request: CompanyRequest, mcp: CompanyMcp): Promise<CompanyResponse> {
    const publicCaller = await this.#publicMcpCaller(request);
    if (publicCaller !== undefined && "status" in publicCaller) return publicCaller;
    let session: CallerSession | undefined;
    if (publicCaller === undefined) {
      const caller = await this.#mcpCaller(request);
      // An expired or other-resource token.
      if (!("sessionKey" in caller)) return caller;
      session = caller;
    }
    if (request.method.toUpperCase() !== "POST") {
      return { status: 405, body: { error: "method_not_allowed" }, headers: { Allow: "POST" } };
    }
    let message: unknown;
    try {
      message = parseJsonStrict(text(request.body));
    } catch {
      return rpcError(null, -32700, "Parse error");
    }
    if (!isObject(message) || message.jsonrpc !== "2.0") {
      return rpcError(null, -32600, "Invalid Request");
    }
    const requestId = message.id;
    if (requestId === undefined || requestId === null) {
      return { status: 202, headers: {} }; // a notification, such as notifications/initialized
    }
    const params = isObject(message.params) ? message.params : {};
    let result: unknown;
    if (message.method === "initialize") {
      result = {
        protocolVersion: "2025-06-18",
        capabilities: { tools: {} },
        serverInfo: { name: this.config.name, version: "1" },
      };
    } else if (message.method === "ping") {
      result = {};
    } else if (message.method === "tools/list") {
      result = { tools: mcp.tools() };
    } else if (message.method === "tools/call") {
      const outcome =
        publicCaller !== undefined
          ? await this.#publicMcpTool(publicCaller, mcp, params)
          : await this.#mcpTool(session as CallerSession, mcp, params);
      if ("refused" in outcome) return outcome.refused;
      result = outcome.result;
    } else {
      return rpcError(requestId, -32601, "Method not found");
    }
    return { status: 200, body: { jsonrpc: "2.0", id: requestId, result }, headers: {} };
  }

  /**
   * A public client at the MCP server: its token alone, and no Session (§7).
   *
   * `undefined` for any other request, which is a personal agent's and is checked as one: one
   * with a Session header, whatever token it carries, and one whose token is not a public
   * client's. A public client's token works here only when it was issued for this server,
   * within what the company gives public clients now, and the client policy still allows its
   * client and this service for it.
   */
  async #publicMcpCaller(request: CompanyRequest): Promise<IssuedAccessToken | CompanyResponse | undefined> {
    if (!(this.config.publicClients && this.config.oauth)) return undefined;
    if (request.headers[SESSION_HEADER]) return undefined;
    const [scheme, presented] = (request.headers.authorization ?? "").split(" ");
    if ((scheme ?? "").toLowerCase() !== "bearer" || !presented) return undefined;
    if ((request.headers.authorization ?? "").split(" ").length !== 2) return undefined;
    const issued = await this.#accessToken(presented);
    if (issued?.public !== true) return undefined;
    if (
      issued.resource !== this.config.mcpUrl ||
      !this.#offers(issued.scopes) ||
      !this.#publicTokenWithin(issued.resource, issued.scopes) ||
      !(await this.#publicAllowed(issued.clientId)) ||
      !(await this.#resourceAllowed(issued.clientId, this.config.mcpUrl))
    ) {
      return this.#mcpRefusal(401, "invalid_token");
    }
    const exchange = exchanges.getStore();
    if (exchange !== undefined) exchange.clientId = issued.clientId;
    const limit = optionalContribution(this.reactor, CompanyRateLimits, "rate limit");
    if (limit !== undefined) {
      const wait = await limit.admit(issued.clientId, issued.accountId);
      if (wait !== undefined) throw new RateLimitedRefusal(Math.max(1, Math.trunc(wait)));
    }
    return issued;
  }

  /**
   * A tool called by a public client: with its account and scopes, and no Session.
   *
   * An action that needs the person's approval is not done and returns no operation: operations
   * are approved by a personal agent in its Session (Operations 6), and a public client has
   * neither.
   */
  async #publicMcpTool(
    issued: IssuedAccessToken,
    mcp: CompanyMcp,
    params: Readonly<Record<string, unknown>>,
  ): Promise<{ readonly result: Record<string, unknown> } | { readonly refused: CompanyResponse }> {
    const name = params.name;
    const args = params.arguments ?? {};
    if (typeof name !== "string" || !isObject(args)) {
      return { refused: rpcError(null, -32602, "Invalid params") };
    }
    const answer = await mcp.call(name, args, {
      method: "TOOL",
      path: name,
      query: {},
      body: args,
      accountId: issued.accountId,
      scopes: issued.scopes,
      clientId: issued.clientId,
      carriesApproval: false,
    });
    if (answer.refusal !== undefined) {
      const [status, error, scope] = answer.refusal;
      return { refused: this.#mcpRefusal(status, error, scope) };
    }
    if (answer.operation !== undefined) {
      return { result: { content: [{ type: "text", text: PUBLIC_NEEDS_APPROVAL }], isError: true } };
    }
    const result: Record<string, unknown> = {
      content: [{ type: "text", text: answer.text ?? JSON.stringify(answer.structured ?? {}) }],
    };
    if (answer.structured !== undefined) result.structuredContent = answer.structured;
    if (answer.isError === true) result.isError = true;
    return { result };
  }

  async #mcpTool(
    session: CallerSession,
    mcp: CompanyMcp,
    params: Readonly<Record<string, unknown>>,
  ): Promise<{ readonly result: Record<string, unknown> } | { readonly refused: CompanyResponse }> {
    const name = params.name;
    const args = params.arguments ?? {};
    if (typeof name !== "string" || !isObject(args)) {
      return { refused: rpcError(null, -32602, "Invalid params") };
    }
    const negotiated = this.#supportsOperations(session);
    const approval = negotiated ? approvalFromMeta(params._meta) : undefined;
    let target: StoredOperation | undefined;
    try {
      target = await this.#approvalTarget(session, approval);
    } catch (error) {
      if (error instanceof Refused) {
        return { refused: this.#mcpRefusal(error.status, error.error, String(error.extra.scope)) };
      }
      throw error;
    }
    const settled = target === undefined ? undefined : settledDecision(target);
    if (settled !== undefined) return mcpDecision(settled);
    const answer = await mcp.call(name, args, {
      method: "TOOL",
      path: name,
      query: {},
      body: args,
      ...(session.accountId === undefined ? {} : { accountId: session.accountId }),
      scopes: session.scopes,
      clientId: session.clientId,
      carriesApproval: approval !== undefined,
    });
    if (answer.refusal !== undefined) {
      const [status, error, scope] = answer.refusal;
      if (error === "insufficient_scope" && session.accountId === undefined) {
        // Signed out: the challenge with `scope`, no error code (§7).
        return { refused: this.#mcpRefusal(401, SIGNED_OUT, scope) };
      }
      return { refused: this.#mcpRefusal(status, error, scope) };
    }
    if (answer.operation !== undefined) {
      if (!negotiated) {
        // A tool can't be refused with `extension_required`, which refuses the personal
        // agent entirely: an ordinary tool error (Operations 2).
        return {
          result: {
            content: [
              {
                type: "text",
                text: "This tool needs the Operations extension, which your agent doesn't list.",
              },
            ],
            isError: true,
          },
        };
      }
      const asked = this.#asked(session, answer.operation, fingerprint("mcp", name, args));
      return mcpDecision(await this.#decide(session, asked, approval, target));
    }
    const result: Record<string, unknown> = {
      content: [{ type: "text", text: answer.text ?? JSON.stringify(answer.structured ?? {}) }],
    };
    if (answer.structured !== undefined) result.structuredContent = answer.structured;
    if (answer.isError) result.isError = true;
    return { result };
  }

  // Resource requests ---------------------------------------------------------------

  /**
   * Verify the request's Session header, and its access token if any (§5.3, §7).
   *
   * `resource` is the service the request is for: `undefined` for the company's own
   * endpoints, which take the default token, or the MCP server's `url`. Resolves to the
   * access token's digest (or `""`) and the caller's Session. A token bound with DPoP needs the
   * `DPoP` scheme and a proof by its key; an unbound one is sent as `Bearer` (§4.5, RFC 9449
   * §7.1), each after the Session header's checks.
   */
  async #caller(request: CompanyRequest, resource?: string): Promise<[string, CallerSession]> {
    const authorization = request.headers.authorization ?? "";
    const space = authorization.indexOf(" ");
    const scheme = space < 0 ? authorization : authorization.slice(0, space);
    const token = space < 0 ? "" : authorization.slice(space + 1);
    const kind = scheme.toLowerCase();
    const accepted = kind === "bearer" || (kind === "dpop" && this.config.dpopBinding !== "off");
    const presented = accepted && token ? token : undefined;
    if (authorization && presented === undefined) throw new Refused(401, "invalid_token");
    const header = request.headers[SESSION_HEADER];
    if (!header) {
      // A copied access token is useless without the agent's key (§5.3); and every
      // request names its Session (§5.2).
      throw new SessionError("invalid_session", "No Session header", { statusCode: 400 });
    }
    const clientId = unverifiedSessionIssuer(header);
    if (!(await this.#allowed(clientId))) {
      // A refused personal agent: `invalid_session` at a resource (§4.1).
      throw new SessionError("invalid_session", "Refused agent", { statusCode: 400 });
    }
    const resolver = firstContribution(this.reactor, ClientResolvers, "client resolver");
    let metadata: ClientMetadata | undefined;
    const resolve: ResolveClient = async (agent, kid) => {
      const resolved = await resolver.resolve(agent, kid === undefined ? {} : { kid });
      metadata = resolved[0];
      return resolved;
    };
    const verified = await verifySessionJwt(header, {
      issuer: this.config.identifier,
      method: request.method,
      url: request.url,
      resolve,
      replayCache: this.#replay(),
      now: this.#now(),
      ...(presented === undefined ? {} : { accessToken: presented }),
      delegations: this.delegations,
      windowSeconds: this.config.sessionJwtWindowSeconds,
    });
    await this.#oneUserPerKey(verified);
    const exchange = exchanges.getStore();
    if (exchange !== undefined) exchange.clientId = verified.clientId;
    // A request can be the agent's first: a Session needs no OAuth endpoint (§4). Only now is
    // its identity verified, so a forged JWT is never reported as a check, or remembered.
    if (metadata !== undefined) await this.#rememberClient(verified.clientId, metadata);
    // With the Session header, the version the request is in (§3.4): missing, or none the
    // company serves, is `version_unsupported`; never handled under another version.
    const version = request.headers[VERSION_HEADER];
    if (version === undefined || !this.config.servesVersion(version)) {
      throw new Refused(400, "version_unsupported");
    }
    if (exchange !== undefined) exchange.protocolVersion = version;
    await this.#operatorSignature(request);
    let issued: IssuedAccessToken | undefined;
    if (presented !== undefined) {
      issued = await this.#accessToken(presented);
      if (issued?.public === true) {
        // A public client's token is for its one service, used without a Session: the
        // protocol's endpoints take it from no one, whatever header comes with it.
        throw new Refused(401, "invalid_token");
      }
      if (issued !== undefined && issued.clientId !== verified.clientId) {
        // Issued to another agent than the Session JWT's (§5.3).
        throw new SessionError("invalid_session", "Token of another agent", { statusCode: 400 });
      }
      if (issued === undefined || !this.#offers(issued.scopes)) throw new Refused(401, "invalid_token");
      if (issued.resource !== resource) {
        // Not issued for this service: where to read which one it is (§4.5, §7).
        throw new Refused(401, "invalid_token", {
          resource_metadata: this.#resourceMetadataUrl(resource),
        });
      }
      if ((issued.dpopJkt !== undefined) !== (kind === "dpop")) throw new Refused(401, "invalid_token");
      if (issued.dpopJkt !== undefined) {
        await this.#dpopProof(request, { status: 401, accessToken: presented, boundTo: issued.dpopJkt });
      }
    }
    const sessionKey = await this.#session(verified);
    const session: CallerSession = {
      sessionKey,
      clientId: verified.clientId,
      sid: verified.sid,
      pairwiseUserId: verified.sub,
      ...(verified.agentId === undefined ? {} : { agentId: verified.agentId }),
      ...(issued === undefined ? {} : { accountId: issued.accountId, family: issued.family }),
      scopes: issued === undefined ? [] : issued.scopes,
      ...(resource === undefined ? {} : { resource }),
      protocolVersion: version,
      // What the request declares (§3.4); a header that fails to parse declares none.
      extensions: parseExtensionsHeader(request.headers[EXTENSIONS_HEADER]),
    };
    const wait = await this.#admitted(session);
    if (wait !== undefined) throw new RateLimitedRefusal(wait);
    return [presented === undefined ? "" : digest(presented), session];
  }

  /** The protected resource metadata URL of the service a request was for (RFC 9728). */
  /**
   * Check the request's operator signature, after its Session JWT (§5.3).
   *
   * The Session JWT is verified first, whatever a signature says, and so only a verified client
   * makes the company read a directory. A refusal is the Company's decision, 403 with
   * `Accept-Signature` (Web Bot Auth §5.3), and never `invalid_session`: without a good signature
   * the Session JWT is as valid as it was.
   */
  async #operatorSignature(request: CompanyRequest): Promise<void> {
    if (this.config.operatorSignatures === "off") return;
    const directory = firstContribution(this.reactor, OperatorDirectories, "operator directory");
    const verdict = await verifyOperatorSignature({
      method: request.method,
      url: request.url,
      headers: request.headers,
      keys: (url, keyid) => directory.keys(url, keyid),
      now: this.#now(),
      windowSeconds: this.config.operatorSignatureWindowSeconds,
    });
    const refused =
      verdict.outcome === "invalid" ||
      (verdict.outcome !== "verified" && this.config.operatorSignatures === "required");
    if (refused) {
      throw new Refused(403, OPERATOR_SIGNATURE_REFUSED, {}, { "Accept-Signature": acceptSignature(request.headers) });
    }
  }

  #resourceMetadataUrl(resource: string | undefined): string {
    if (resource === this.config.mcpUrl) return this.config.mcpResourceMetadata;
    if (resource === this.config.conversationsEndpoint) return this.config.conversationResourceMetadata;
    if (resource !== undefined && this.config.resourceServers.includes(resource)) return resourceMetadataUrl(resource);
    return `${this.config.base}/.well-known/oauth-protected-resource`;
  }

  /**
   * The `resource` conversation requests need a token for: the endpoint itself when it is a
   * service of its own (`conversationResource`, §4.5), else the default token's.
   */
  #conversationResource(): string | undefined {
    return this.config.conversationResource ? this.config.conversationsEndpoint : undefined;
  }

  /**
   * The Session by `client_id`, `sid` and User ID: started when the combination is unknown,
   * continued when known (§5.3).
   *
   * A known `sid` with another User ID is another Session, started signed out; the Agent ID is
   * the one the Session started with and is not checked again. One that has ended, and is
   * still remembered, is `session_ended` (§5.5), so the agent starts a new Session and sends
   * the request again.
   */
  async #session(verified: VerifiedSessionJwt): Promise<string> {
    const key = sessionRecordKey(verified.clientId, verified.sid, verified.sub);
    for (let attempt = 0; attempt < CAS_ATTEMPTS; attempt += 1) {
      const known = await this.#read<StoredSession>(RecordKinds.session, key);
      if (known === undefined) {
        await this.#newUserIdAdmitted(verified.clientId, verified.sub);
        const endsAt = this.#later(this.config.sessionLifetimeSeconds);
        const started: StoredSession = {
          clientId: verified.clientId,
          sid: verified.sid,
          pairwiseUserId: verified.sub,
          ...(verified.agentId === undefined ? {} : { agentId: verified.agentId }),
          endsAt: endsAt.toISOString(),
          ended: false,
        };
        const remembered = new Date(endsAt.getTime() + this.config.endedSessionMemorySeconds * 1000);
        if (await this.store.create(RecordKinds.session, key, json(started), expiry(remembered))) {
          this.#reportSession(false);
          return key;
        }
        continue;
      }
      if (known.ended || this.#passed(known.endsAt)) {
        throw new SessionError("session_ended", "The Session has ended", { statusCode: 400 });
      }
      return key;
    }
    throw new Refused(503, "temporarily_unavailable");
  }

  /**
   * Count a User ID this `client_id` hasn't sent before against `newUserIdsPerClient`, or HTTP
   * 429 once the window's count is reached (§5.1, §5.6; guides, *Rate limits*).
   *
   * Called when a Session starts, after its Session JWT verified, so no one can use up another
   * agent's count by naming it. A replaced User ID can't be told from a new User, and nothing
   * here links a User ID to an account or to another one.
   */
  async #newUserIdAdmitted(clientId: string, pairwiseUserId: string): Promise<void> {
    const limit = this.config.newUserIdsPerClient;
    if (limit === undefined) return;
    const now = this.#now().getTime();
    const known = composite(clientId, pairwiseUserId);
    if ((await this.store.get(RecordKinds.userId, known)) !== undefined) return;
    const window = this.config.newUserIdWindowSeconds * 1000;
    for (let attempt = 0; attempt < CAS_ATTEMPTS; attempt += 1) {
      const entry = await this.store.get(RecordKinds.newUserIdCount, clientId);
      let counted: boolean;
      if (entry === undefined) {
        const first: NewUserIdCount = { count: 1 };
        counted = await this.store.create(
          RecordKinds.newUserIdCount,
          clientId,
          json(first),
          expiry(new Date(now + window)),
        );
      } else {
        const count = (entry.value as unknown as NewUserIdCount).count;
        if (count >= limit) {
          const ends = entry.expiresAt === undefined ? now + window : new Date(entry.expiresAt).getTime();
          throw new RateLimitedRefusal(Math.max(1, Math.ceil((ends - now) / 1000)));
        }
        const next: NewUserIdCount = { count: count + 1 };
        counted = await this.store.replace(
          RecordKinds.newUserIdCount,
          clientId,
          entry.version,
          json(next),
          expiry(entry.expiresAt),
        );
      }
      if (counted) {
        const seen: KnownUserId = {};
        await this.store.put(
          RecordKinds.userId,
          known,
          json(seen),
          expiry(new Date(now + this.config.userIdMemorySeconds * 1000)),
        );
        return;
      }
    }
    throw new Refused(503, "temporarily_unavailable");
  }

  /**
   * The company ends a Session, found by `client_id`, `sid` and User ID as §5.3 finds it:
   * requests naming it get `session_ended` (§5.5).
   *
   * Remembered for `endedSessionMemorySeconds`. Resolves to whether a Session was ended.
   */
  async endSession(clientId: string, sid: string, pairwiseUserId: string): Promise<boolean> {
    const changed = await this.#change<StoredSession>(
      RecordKinds.session,
      sessionRecordKey(clientId, sid, pairwiseUserId),
      (stored) => (stored.ended ? stored : { ...stored, ended: true }),
    );
    return changed !== undefined && !changed[0].ended;
  }

  /** The host's rate limit on this agent and its signed-in account: seconds to wait, or undefined. */
  async #admitted(session: CallerSession): Promise<number | undefined> {
    const limit = optionalContribution(this.reactor, CompanyRateLimits, "rate limit");
    if (limit === undefined) return undefined;
    const wait = await limit.admit(session.clientId, session.accountId);
    return wait === undefined ? undefined : Math.max(1, Math.trunc(wait));
  }

  // Mediated Sign-In attempt limits (a company MUST rate-limit attempts) -----------------

  /**
   * What a credential attempt counts against: the account, and the `client_id`. The account
   * is named by the declared fields that are not secret (an email, a username), normalized;
   * its password is never part of a key.
   */
  #attemptKeys(clientId: string, credentials: Readonly<Record<string, unknown>>): string[] {
    const keys = [`${CLIENT_ATTEMPTS}${composite(clientId)}`];
    const named = this.config.mediatedFields
      .filter(([, , secret]) => !secret)
      .map(([name]) => String(credentials[name] ?? "").trim().toLowerCase());
    if (named.some(Boolean)) keys.unshift(composite("account", ...named));
    return keys;
  }

  #codeKey(accountId: string): string {
    return composite("code", accountId);
  }

  /** Seconds until every key may try again, or `undefined` when none is locked out. */
  async #lockedFor(keys: readonly string[]): Promise<number | undefined> {
    const now = this.#now().getTime();
    let wait: number | undefined;
    for (const key of keys) {
      const attempts = await this.#read<SignInAttempts>(RecordKinds.signInAttempts, key);
      if (attempts?.lockedUntil === undefined) continue;
      const left = Date.parse(attempts.lockedUntil) - now;
      if (left > 0) wait = Math.max(wait ?? 0, left);
    }
    return wait === undefined ? undefined : Math.max(1, Math.ceil(wait / 1000));
  }

  /** Count one failure against each key; at the limit, lock it out, doubling each time. */
  async #attemptFailed(keys: readonly string[]): Promise<void> {
    const config = this.config;
    for (const key of keys) {
      let written = false;
      for (let attempt = 0; attempt < CAS_ATTEMPTS && !written; attempt += 1) {
        const now = this.#now().getTime();
        const entry = await this.store.get(RecordKinds.signInAttempts, key);
        const before: SignInAttempts = (entry?.value as unknown as SignInAttempts | undefined) ?? {
          failures: 0,
        };
        const failures = before.failures + 1;
        let lockedUntil = before.lockedUntil;
        const limit = key.startsWith(CLIENT_ATTEMPTS)
          ? config.maxClientSignInFailures
          : config.maxSignInFailures;
        if (failures >= limit) {
          const over = Math.min(failures - limit, 7);
          const seconds = Math.min(config.signInLockoutSeconds * 2 ** over, 24 * 60 * 60);
          lockedUntil = new Date(now + seconds * 1000).toISOString();
        }
        const after: SignInAttempts = lockedUntil === undefined ? { failures } : { failures, lockedUntil };
        // Forgotten once the key has failed nothing for a lockout's length.
        const until = Math.max(now, lockedUntil === undefined ? now : Date.parse(lockedUntil));
        const kept = { expiresAt: new Date(until + config.signInLockoutSeconds * 1000) };
        written =
          entry === undefined
            ? await this.store.create(RecordKinds.signInAttempts, key, json(after), kept)
            : await this.store.replace(RecordKinds.signInAttempts, key, entry.version, json(after), kept);
      }
      if (!written) throw new Refused(503, "temporarily_unavailable");
    }
  }

  async #attemptsCleared(keys: readonly string[]): Promise<void> {
    for (const key of keys) await this.store.delete(RecordKinds.signInAttempts, key);
  }

  /** The grant's first request: credentials and `scope` (Mediated Sign-In 3). */
  async #mediatedGrant(
    form: Readonly<Record<string, string>>,
    clientId: string,
    jkt: string | undefined,
  ): Promise<CompanyResponse> {
    if (Object.hasOwn(form, "sign_in_id") || Object.hasOwn(form, "one_time_code")) {
      return this.#mediatedCode(form, clientId, jkt);
    }
    const config = this.config;
    if (!(await this.#signInAllowed(clientId, MEDIATED_GRANT))) throw new Refused(400, "unauthorized_client");
    const asked = words(form.scope);
    const account = this.#accountScopesAsked(asked);
    if (!account.length || account.some((scope) => !config.mediatedGrantScopes.includes(scope))) {
      // Missing or unknown scopes are refused (§4.7).
      throw new Refused(400, "invalid_scope");
    }
    const granted = this.#grantedToAgents(account);
    const credentials: Record<string, string> = {};
    for (const [name] of config.mediatedFields) {
      const value = form[name];
      if (value === undefined) throw new Refused(400, "invalid_request");
      credentials[name] = value;
    }
    const keys = this.#attemptKeys(clientId, credentials);
    const locked = await this.#lockedFor(keys);
    if (locked !== undefined) {
      // Locked out: the credentials are not even checked.
      for (const name of Object.keys(credentials)) delete credentials[name];
      throw new RateLimitedRefusal(locked);
    }
    const accounts = firstContribution(this.reactor, CompanyAccounts, "accounts");
    const secrets: Record<string, SecretValue> = {};
    for (const [name, value] of Object.entries(credentials)) {
      secrets[name] = new SecretValue(value);
      delete credentials[name];
    }
    let authenticated: Authenticated | undefined;
    try {
      authenticated = await accounts.authenticate(secrets, { clientId });
    } catch (error) {
      if (error instanceof SignInRefused) throw new Refused(400, "access_denied");
      throw error;
    } finally {
      for (const name of Object.keys(secrets)) delete secrets[name];
    }
    if (authenticated === undefined) {
      await this.#attemptFailed(keys);
      // The same answer for an unknown account and a wrong password.
      throw new Refused(400, "invalid_grant");
    }
    const { accountId, codeReference, sentTo } = authenticated;
    if (codeReference === undefined) {
      await this.#attemptsCleared(keys);
      return this.#signIn(clientId, accountId, granted, asked, jkt, this.#resource(form));
    }
    const codeLocked = await this.#lockedFor([this.#codeKey(accountId)]);
    // Too many wrong codes for this account: no new code until the lockout ends.
    if (codeLocked !== undefined) throw new RateLimitedRefusal(codeLocked);
    const signInId = this.#id("sgn");
    const expiresAt = this.#later(MEDIATED_CODE_LIFETIME_SECONDS);
    const pending: PendingMediated = {
      clientId,
      accountId,
      scopes: granted,
      requested: asked,
      codeReference,
      expiresAt: expiresAt.toISOString(),
      sentTo: sentTo ?? "your device",
      attemptKeys: keys,
      attempts: 0,
      status: "code_required",
    };
    await this.store.put(
      RecordKinds.mediated,
      signInId,
      json(pending),
      expiry(new Date(expiresAt.getTime() + KEPT_EXPIRED_MS)),
    );
    return this.#codeRequired(signInId, pending);
  }

  /** A code is on its way: send it with `sign_in_id` (Mediated Sign-In 4). */
  #codeRequired(signInId: string, pending: PendingMediated): CompanyResponse {
    const left = Math.ceil((Date.parse(pending.expiresAt) - this.#now().getTime()) / 1000);
    return jsonError(400, "code_required", {
      sign_in_id: signInId,
      sent_to: pending.sentTo,
      expires_in: Math.max(1, left),
    });
  }

  /** The grant's continuation: `sign_in_id` and the code, nothing else (Mediated 4). */
  async #mediatedCode(
    form: Readonly<Record<string, string>>,
    clientId: string,
    jkt: string | undefined,
  ): Promise<CompanyResponse> {
    const signInId = form.sign_in_id;
    const code = form.one_time_code;
    if (
      signInId === undefined ||
      code === undefined ||
      Object.hasOwn(form, "scope") ||
      this.config.mediatedFields.some(([name]) => Object.hasOwn(form, name))
    ) {
      throw new Refused(400, "invalid_request");
    }
    const pending = await this.#read<PendingMediated>(RecordKinds.mediated, signInId);
    if (pending === undefined || pending.clientId !== clientId) {
      // Unknown, or another client's: the same error for both.
      throw new Refused(400, "invalid_grant");
    }
    if (pending.status !== "code_required") {
      // Once failed or expired, it stays so: the same error again.
      throw new Refused(400, MEDIATED_ENDED[pending.status]);
    }
    if (this.#passed(pending.expiresAt)) return this.#mediatedEnded(signInId, "expired");
    const codeKey = this.#codeKey(pending.accountId);
    if ((await this.#lockedFor([codeKey])) !== undefined) {
      // The account's code budget is spent, whichever sign-in spent it.
      return this.#mediatedEnded(signInId, "failed");
    }
    const accounts = firstContribution(this.reactor, CompanyAccounts, "accounts");
    if (!(await accounts.checkCode(pending.codeReference, new SecretValue(code)))) {
      // Every wrong code counts, however many replicas check them at once: against this
      // sign-in, and against the account across every sign-in started for it.
      await this.#attemptFailed([codeKey]);
      const counted = await this.#change<PendingMediated>(
        RecordKinds.mediated,
        signInId,
        (current) => ({ ...current, attempts: current.attempts + 1 }),
      );
      if (
        counted === undefined ||
        counted[1].attempts >= this.config.maxCodeAttempts ||
        (await this.#lockedFor([codeKey])) !== undefined
      ) {
        return this.#mediatedEnded(signInId, "failed");
      }
      return this.#codeRequired(signInId, pending);
    }
    // One use: of two right codes sent at once, only the one that takes it signs in.
    const completed = (await this.store.take(RecordKinds.mediated, signInId)) as unknown as
      | PendingMediated
      | undefined;
    if (completed === undefined || completed.status !== "code_required") {
      throw new Refused(400, "invalid_grant");
    }
    await this.#attemptsCleared([...completed.attemptKeys, codeKey]);
    return this.#signIn(clientId, completed.accountId, completed.scopes, completed.requested ?? completed.scopes, jkt, this.#resource(form));
  }

  /** The sign-in ends as `status`, kept so a later code gets the same error. */
  async #mediatedEnded(signInId: string, status: "failed" | "expired"): Promise<never> {
    const changed = await this.#change<PendingMediated>(RecordKinds.mediated, signInId, (current) =>
      current.status !== "code_required" ? current : { ...current, status },
    );
    const ended = changed === undefined ? status : changed[1].status;
    throw new Refused(400, MEDIATED_ENDED[ended === "code_required" ? status : ended]);
  }

  // Conversations -------------------------------------------------------------------

  async #conversation(conversationId: string): Promise<StoredConversation> {
    const conversation = await this.#read<StoredConversation>(
      RecordKinds.conversation,
      conversationId,
    );
    if (conversation === undefined) throw new Refused(404, "conversation_not_found");
    return conversation;
  }

  async #owned(conversationId: string, session: CallerSession): Promise<StoredConversation> {
    const conversation = await this.#read<StoredConversation>(
      RecordKinds.conversation,
      conversationId,
    );
    if (
      conversation === undefined ||
      !sameOwner(conversation.owner, [session.clientId, session.pairwiseUserId])
    ) {
      throw new Refused(404, "conversation_not_found");
    }
    if (conversation.accountId !== undefined && session.accountId !== conversation.accountId) {
      // Once it used the account, it belongs to that account (§8.2, §8.11).
      if (session.accountId === undefined) throw needsAccount(undefined, this.#accountScopes());
      throw new Refused(404, "conversation_not_found");
    }
    if (this.#inactiveDirect(conversation)) {
      // An open Direct Conversation left alone too long: the company closes it (§8.10).
      await this.#close(conversationId);
      return this.#conversation(conversationId);
    }
    return conversation;
  }

  /**
   * Whether this open Direct Conversation has had no event for longer than the company
   * allows (`directConversationInactivitySeconds`, §8.10).
   */
  #inactiveDirect(conversation: StoredConversation): boolean {
    const limit = this.config.directConversationInactivitySeconds;
    if (limit === undefined || conversation.parentId === undefined || conversation.closed) return false;
    const last = conversation.events.at(-1)?.payload.created_at;
    if (typeof last !== "string") return false;
    const at = Date.parse(last);
    return !Number.isNaN(at) && this.#now().getTime() >= at + limit * 1000;
  }

  #event(payload: Readonly<Record<string, unknown>>): StoredEvent {
    const id = this.#id("evt");
    return { id, payload: { id, created_at: isoZ(this.#now()), ...payload } };
  }

  /**
   * A `state` event (§8.7): `handoff`, `responder` and `closed` as they now are, after any of
   * them changed. `working` is never an event.
   */
  #state(conversation: StoredConversation): StoredEvent {
    const { handoff, responder, closed } = conversation;
    return this.#event({ type: "state", handoff, responder, closed });
  }

  /**
   * `current` with `fields` changed and, when `handoff`, `responder` or `closed` changed, the
   * `state` event that says so (§8.7).
   */
  #changed(
    current: StoredConversation,
    fields: Partial<Pick<StoredConversation, "working" | "handoff" | "responder" | "closed" | "events">>,
  ): StoredConversation {
    const changed = { ...current, ...fields };
    if (
      changed.handoff === current.handoff &&
      changed.responder === current.responder &&
      changed.closed === current.closed
    ) {
      return changed;
    }
    return { ...changed, events: [...changed.events, this.#state(changed)] };
  }

  /** The four state fields of a response (§8.7). */
  #stateFields(conversation: StoredConversation): Record<string, unknown> {
    const { working, handoff, responder, closed } = conversation;
    return { working, handoff, responder, closed };
  }

  /** A message or handoff goes only to an open conversation with no Direct one open. */
  #open(conversation: StoredConversation): void {
    if (conversation.closed) throw new Refused(409, "conversation_closed");
    if (conversation.directChild !== undefined) {
      throw new Refused(409, "direct_conversation_open", {
        conversation_id: conversation.directChild,
      });
    }
  }

  async #startConversation(request: CompanyRequest): Promise<CompanyResponse> {
    const [, session] = await this.#caller(request, this.#conversationResource());
    waitOf(request);
    const body = jsonObject(request.body);
    // Every POST has a request `id` (§8.3): a retry with the same ID, path and body gets the
    // original answer; a reuse with another is `request_id_conflict`.
    const requestId = requestIdOf(body);
    const requestKey = requestDigest(new URL(request.url).pathname, body);
    const owner = [session.clientId, session.pairwiseUserId] as const;
    const replay = await this.#replayed(owner, requestId, requestKey);
    if (replay !== undefined) {
      // A retried start answers only a caller that may read the conversation now.
      return this.#answer(request, await this.#owned(replay, session), 201);
    }
    const parentId = body.parent_conversation_id;
    const eventId = body.user_requested_event_id;
    if (eventId !== undefined && eventId !== null) {
      // Accepting the company's invitation (§8.10): the parent and the event it names,
      // with or without a first message of the agent's; the company speaks first.
      if (parentId === undefined || parentId === null || typeof eventId !== "string") {
        throw new Refused(400, "invalid_request");
      }
      const first = body.message === undefined || body.message === null ? undefined : incoming(body.message, requestId);
      return this.#acceptUserRequest(request, session, String(parentId), eventId, first, requestId, requestKey);
    }
    if (body.message === undefined || body.message === null) {
      // A request without `message` is valid only when accepting an invitation.
      throw new Refused(400, "invalid_request");
    }
    const message = incoming(body.message, requestId);
    let parent: StoredConversation | undefined;
    if (parentId !== undefined && parentId !== null) {
      parent = await this.#directParent(String(parentId), session);
    }
    const conversationId = this.#id("cnv");
    const conversation: StoredConversation = {
      conversationId,
      owner,
      working: false,
      handoff: "none",
      responder: "agent",
      closed: false,
      protocolVersion: session.protocolVersion,
      extensions: { ...session.extensions },
      ...(parent === undefined ? {} : { parentId: parent.conversationId }),
      events: [],
      forgotten: [],
    };
    const claimed = await this.#claim(owner, requestId, requestKey, conversationId);
    if (claimed !== undefined) {
      return this.#answer(request, await this.#owned(claimed, session), 201);
    }
    await this.store.put(RecordKinds.conversation, conversationId, json(conversation));
    if (parent !== undefined) {
      await this.#openDirect(parent.conversationId, conversationId, owner, requestId);
    }
    return this.#answer(request, await this.#receive(conversationId, session, message), 201);
  }

  /**
   * The conversation a Direct Conversation opens under, if it can (§8.10).
   *
   * Each parent problem has its own error: `conversation_not_found` for an unknown parent or
   * one with another owner, `conversation_closed` for a closed one, `invalid_request` for one
   * that is a Direct Conversation itself, and `direct_conversation_open` for one that already
   * has an open Direct Conversation.
   */
  async #directParent(parentId: string, session: CallerSession): Promise<StoredConversation> {
    const parent = await this.#owned(parentId, session);
    if (parent.closed) throw new Refused(409, "conversation_closed");
    if (parent.parentId !== undefined) throw new Refused(400, "invalid_request");
    this.#open(parent);
    return parent;
  }

  /**
   * The agent accepts a `user_requested` event: a Direct Conversation the company speaks
   * first in (§8.10).
   *
   * The parent's ownership is checked first, then the acceptance already made for this
   * parent and event, whose Direct Conversation is returned again, after its own ownership
   * check, even once it closed, with no message added. A new acceptance needs the event to
   * be a `user_requested` event of the parent (`invalid_request`), and follows the parent
   * rules; the company then records its first message, and `first`, when the agent sent
   * one, after it.
   */
  async #acceptUserRequest(
    request: CompanyRequest,
    session: CallerSession,
    parentId: string,
    eventId: string,
    first: Message | undefined,
    requestId: string,
    requestKey: string,
  ): Promise<CompanyResponse> {
    const owner = [session.clientId, session.pairwiseUserId] as const;
    let parent = await this.#owned(parentId, session);
    const key = composite(parentId, eventId);
    const accepted = await this.#read<Acceptance>(RecordKinds.acceptance, key);
    if (accepted !== undefined) {
      return this.#answer(request, await this.#owned(accepted.conversationId, session), 201);
    }
    if (!parent.events.some((event) => event.id === eventId && event.payload.type === "user_requested")) {
      throw new Refused(400, "invalid_request");
    }
    parent = await this.#directParent(parentId, session);
    const conversationId = this.#id("cnv");
    const conversation: StoredConversation = {
      conversationId,
      owner,
      working: false,
      handoff: "none",
      responder: "agent",
      closed: false,
      protocolVersion: session.protocolVersion,
      extensions: { ...session.extensions },
      parentId: parent.conversationId,
      events: [],
      forgotten: [],
    };
    const record: Acceptance = { conversationId };
    if (!(await this.store.create(RecordKinds.acceptance, key, json(record)))) {
      const raced = await this.#read<Acceptance>(RecordKinds.acceptance, key);
      if (raced === undefined) throw new Refused(503, "temporarily_unavailable");
      return this.#answer(request, await this.#owned(raced.conversationId, session), 201);
    }
    await this.store.put(RecordKinds.conversation, conversationId, json(conversation));
    try {
      await this.#openDirect(parent.conversationId, conversationId, owner, undefined);
    } catch (error) {
      await this.store.delete(RecordKinds.acceptance, key);
      throw error;
    }
    await this.#claim(owner, requestId, requestKey, conversationId);
    let opened = await this.#companyFirst(conversationId, session);
    if (first !== undefined) opened = await this.#receive(conversationId, session, first);
    return this.#answer(request, opened, 201);
  }

  /**
   * The company's first message in a Direct Conversation it was invited to (§8.10): the
   * company agent's reply to an opening turn, with no message from the agent.
   */
  async #companyFirst(conversationId: string, session: CallerSession): Promise<StoredConversation> {
    const negotiated = this.#supportsOperations(session);
    const agent = firstContribution(this.reactor, CompanyAgents, "company agent");
    const replies = await agent.respond({
      conversationId,
      author: "agent",
      ...(session.accountId === undefined ? {} : { accountId: session.accountId }),
      scopes: session.scopes,
      clientId: session.clientId,
      isDirect: true,
      supportsOperations: negotiated,
      opening: true,
      context: {},
    });
    const events: StoredEvent[] = [];
    for (const reply of replies) {
      const event = await this.#reply(conversationId, session, reply);
      if (event !== undefined) events.push(event);
    }
    const changed = await this.#change<StoredConversation>(RecordKinds.conversation, conversationId, (current) => ({
      ...current,
      events: [...current.events, ...events],
    }));
    if (changed === undefined) throw new Refused(404, "conversation_not_found");
    return changed[1];
  }

  /** One write marks the parent's Direct Conversation; if it cannot, none was started. */
  async #openDirect(
    parentId: string,
    conversationId: string,
    owner: readonly [string, string],
    requestId: string | undefined,
  ): Promise<void> {
    const opened = this.#event({ type: "direct_opened", conversation_id: conversationId });
    try {
      const changed = await this.#change<StoredConversation>(
        RecordKinds.conversation,
        parentId,
        (current) => {
          this.#open(current);
          return { ...current, directChild: conversationId, events: [...current.events, opened] };
        },
      );
      if (changed === undefined) throw new Refused(404, "conversation_not_found");
    } catch (error) {
      await this.store.delete(RecordKinds.conversation, conversationId);
      if (requestId !== undefined) await this.store.delete(RecordKinds.requestId, this.#requestKey(owner, requestId));
      throw error;
    }
  }

  async #conversationRoute(
    request: CompanyRequest,
    method: string,
    path: string,
  ): Promise<CompanyResponse> {
    const parts = path.split("/");
    const conversationId = parts[3] ?? "";
    const action = parts.slice(4).join("/");
    const [, session] = await this.#caller(request, this.#conversationResource());
    if (!IDENTIFIER.test(conversationId)) {
      // An ID with characters not allowed is malformed, not unknown (§7.2, §7.13).
      throw new Refused(400, "invalid_request");
    }
    waitOf(request);
    const conversation = await this.#owned(conversationId, session);
    if (method === "GET" && action === "events") {
      if ((request.headers.accept ?? "").includes("text/event-stream")) {
        // Last-Event-ID wins over `cursor`: an SSE client adds it to the URL the stream
        // was first opened with (§7.6).
        const cursor = request.headers["last-event-id"] || queryOf(request).cursor;
        return this.#stream(conversation, cursor);
      }
      return this.#pageResponse(request, conversation, 200);
    }
    if (method !== "POST") throw new Refused(405, "method_not_allowed");
    if (!["messages", "handoff", "handoff/cancel", "close"].includes(action)) throw new Refused(404, "not_found");
    if (
      !this.config.conversationCarryOver &&
      ((conversation.protocolVersion ?? this.config.preferredVersion) !== session.protocolVersion ||
        canonical(conversation.extensions ?? {}) !== canonical(session.extensions))
    ) {
      // Not carried over to other versions: the version it started in says where to finish
      // it; reads stay allowed (§8.2).
      throw new Refused(409, "version_mismatch", {
        protocol_version: conversation.protocolVersion ?? this.config.preferredVersion,
      });
    }
    // Every POST has a request `id` (§8.3): a retry gets the original answer and is not acted
    // on again; a reuse with another path or body is `request_id_conflict`.
    const body = jsonObject(request.body);
    const requestId = requestIdOf(body);
    const requestKey = requestDigest(new URL(request.url).pathname, body);
    const owner = [session.clientId, session.pairwiseUserId] as const;
    let replayed = await this.#replayed(owner, requestId, requestKey);
    if (replayed === undefined) replayed = await this.#claim(owner, requestId, requestKey, conversationId);
    if (replayed !== undefined) return this.#answer(request, await this.#conversation(conversationId), 202);
    if (action === "close") {
      // Accepted (202) and acted on at once: closed, with its state event (§8.12); a close of
      // a closed conversation changes nothing.
      await this.#close(conversationId);
      return this.#answer(request, await this.#conversation(conversationId), 202);
    }
    this.#open(conversation);
    if (action === "handoff/cancel") {
      const changed = await this.#change<StoredConversation>(
        RecordKinds.conversation,
        conversationId,
        (current) => {
          this.#open(current);
          // The company stops looking when it still is; a cancel when `handoff` isn't
          // pending changes nothing (§8.9).
          return current.handoff === "pending" ? this.#changed(current, { handoff: "none" }) : current;
        },
      );
      if (changed === undefined) throw new Refused(404, "conversation_not_found");
      return this.#answer(request, changed[1], 202);
    }
    if (action === "handoff") {
      const changed = await this.#change<StoredConversation>(
        RecordKinds.conversation,
        conversationId,
        (current) => {
          this.#open(current);
          if (current.handoff === "pending" || current.responder === "human") {
            // Already asked for, or with a person: 202, nothing changes (§8.9).
            return current;
          }
          // Looking for a person: `handoff` pending; one of the company's people joins at
          // once when there are any, else none is available and the company agent says why
          // in a message (§8.9).
          const pending = this.#changed(current, { handoff: "pending" });
          if (this.config.humansAvailable) {
            return this.#changed(pending, { handoff: "none", responder: "human" });
          }
          const sorry = this.#event({
            type: "message",
            message: {
              id: this.#id("msg"),
              author: { type: "agent" },
              role: "company",
              as_of_request: requestId,
              text: "No one is available right now; I'll keep helping here.",
            },
          });
          return this.#changed({ ...pending, events: [...pending.events, sorry] }, { handoff: "none" });
        },
      );
      if (changed === undefined) throw new Refused(404, "conversation_not_found");
      return this.#answer(request, changed[1], 202);
    }
    // Received, or not: `#receive` releases the request ID when it refuses the message.
    await this.#receive(conversationId, session, incoming(body.message, requestId));
    return this.#answer(request, await this.#conversation(conversationId), 202);
  }

  #requestKey(owner: readonly [string, string], requestId: string): string {
    return composite(owner[0], owner[1], requestId);
  }

  /**
   * A retried request returns its conversation; a reused ID with another path or body is
   * `request_id_conflict` (§8.3).
   */
  async #replayed(owner: readonly [string, string], requestId: string, requestKey: string): Promise<string | undefined> {
    const known = await this.#read<RequestReceipt>(RecordKinds.requestId, this.#requestKey(owner, requestId));
    if (known === undefined) return undefined;
    if (known.digest !== requestKey) throw new Refused(409, "request_id_conflict");
    return known.conversationId;
  }

  /** Record the request ID, once: `undefined` when this call did, else the earlier conversation. */
  async #claim(
    owner: readonly [string, string],
    requestId: string,
    requestKey: string,
    conversationId: string,
  ): Promise<string | undefined> {
    const receipt: RequestReceipt = { conversationId, digest: requestKey };
    for (let attempt = 0; attempt < CAS_ATTEMPTS; attempt += 1) {
      if (await this.store.create(RecordKinds.requestId, this.#requestKey(owner, requestId), json(receipt))) {
        return undefined;
      }
      const replay = await this.#replayed(owner, requestId, requestKey);
      if (replay !== undefined) return replay;
    }
    throw new Refused(503, "temporarily_unavailable");
  }

  async #receive(
    conversationId: string,
    session: CallerSession,
    message: Message,
  ): Promise<StoredConversation> {
    // A one-time code in the approval's `satisfies` is never recorded (Operations 8.3).
    const incoming = withoutSatisfies(plain(message));
    const received = this.#event({ type: "message", message: { ...incoming, role: "user" } });
    const negotiated = this.#supportsOperations(session);
    let target: StoredOperation | undefined;
    let changed: readonly [StoredConversation, StoredConversation] | undefined;
    try {
      target = negotiated ? await this.#approvalTarget(session, messageApproval(message)) : undefined;
      changed = await this.#change<StoredConversation>(
        RecordKinds.conversation,
        conversationId,
        (current) => {
          this.#open(current);
          const accountId = session.accountId ?? current.accountId;
          const account = accountId === undefined ? {} : { accountId };
          if (current.responder === "human") {
            return { ...current, ...account, events: [...current.events, received] };
          }
          // Accepted, not yet acted on: `working` is true from this moment, and is no
          // event (§8.3, §8.7).
          return { ...current, ...account, working: true, events: [...current.events, received] };
        },
      );
      if (changed === undefined) throw new Refused(404, "conversation_not_found");
    } catch (error) {
      // Not received: the same request may be sent again.
      const owner = [session.clientId, session.pairwiseUserId] as const;
      if (message.id !== undefined) await this.store.delete(RecordKinds.requestId, this.#requestKey(owner, message.id));
      throw error;
    }
    if (changed === undefined) throw new Refused(404, "conversation_not_found");
    const conversation = changed[1];
    const events: StoredEvent[] = [];
    if (target !== undefined) {
      // Only `approval` approves: its message's text is no question for the agent.
      const event = await this.#conversationApproval(conversationId, session, target, message);
      if (event !== undefined) events.push(event);
    } else if (conversation.responder === "human") {
      return conversation;
    } else if (message.text !== undefined || message.data !== undefined || messageApproval(message) === undefined) {
      const agent = firstContribution(this.reactor, CompanyAgents, "company agent");
      const replies = await agent.respond({
        conversationId,
        ...(message.text === undefined ? {} : { text: message.text }),
        ...(message.data === undefined ? {} : { data: message.data }),
        author: message.author.type,
        ...(session.accountId === undefined ? {} : { accountId: session.accountId }),
        scopes: session.scopes,
        clientId: session.clientId,
        isDirect: conversation.parentId !== undefined,
        supportsOperations: negotiated,
        context: sharedContext(conversation),
      });
      for (const reply of replies) {
        const event = await this.#reply(conversationId, session, reply, message.id);
        if (event !== undefined) events.push(event);
      }
    }
    const answered = await this.#change<StoredConversation>(
      RecordKinds.conversation,
      conversationId,
      // Acted on and replied: no work in progress (§8.7).
      (current) => ({ ...current, working: false, events: [...current.events, ...events] }),
    );
    return answered === undefined ? conversation : answered[1];
  }

  /**
   * A message's approval: the action performed, and how it went, in a later message.
   *
   * A new message with the approval of an operation already performed, or being performed,
   * adds nothing (Operations 7).
   */
  async #conversationApproval(
    conversationId: string,
    session: CallerSession,
    target: StoredOperation,
    message: Message,
  ): Promise<StoredEvent | undefined> {
    if (settledDecision(target) !== undefined) return undefined;
    const approval = messageApproval(message) as Approval;
    const latest = latestRevision(target);
    const named = target.revisions.find((item) => item.revision === approval.revision) ?? latest;
    const asked: Asked = {
      action: target.action,
      key: target.key,
      summary: latest.summary,
      terms: latest.terms,
      scopes: target.scopes,
      request: fingerprint("conversation", conversationId),
      digest: named.asked,
    };
    const decision = await this.#decide(session, asked, approval, target);
    const reply: Record<string, unknown> = {
      id: this.#id("msg"),
      author: { type: "agent" },
      ...(message.id === undefined ? {} : { as_of_request: message.id }),
      role: "company",
    };
    if (decision.operation !== undefined) {
      reply.text = "That approval doesn't cover these terms. Here they are to approve.";
      reply.extensions = operationsContent({ operation: decision.operation });
    } else if (decision.declined !== undefined) {
      // Said in a later message, the members without `error` (Operations 6).
      reply.text = decision.declined.reason ?? "I can't act on that approval.";
      reply.extensions = operationsContent({ declined: decision.declined });
    } else if (decision.outcome === undefined) {
      reply.text = "This is still being done. I'll say how it went here.";
    } else {
      reply.text = decision.outcome.summary;
      if (decision.outcome.data !== undefined) reply.data = decision.outcome.data;
    }
    return this.#event({ type: "message", message: reply });
  }

  /**
   * A company agent's reply as an event; `asOfRequest` names the request it took into account
   * (§8.4), none for a message sent before taking any into account.
   */
  async #reply(
    conversationId: string,
    session: CallerSession,
    reply: Reply,
    asOfRequest?: string,
  ): Promise<StoredEvent | undefined> {
    if (reply.authorization !== undefined) {
      const [error, scope] = reply.authorization;
      return this.#event({ type: "authorization", error, scope });
    }
    if (reply.userRequested !== undefined) {
      return this.#event({ type: "user_requested", reason: reply.userRequested });
    }
    const message: Record<string, unknown> = {
      id: this.#id("msg"),
      author: { type: "agent", ...(reply.persona ?? {}) },
      role: "company",
      ...(asOfRequest === undefined ? {} : { as_of_request: asOfRequest }),
    };
    if (reply.text !== undefined) message.text = reply.text;
    if (reply.data !== undefined) message.data = reply.data;
    // Extension content goes only to an agent that lists the extension, at the same version
    // (§8.4); the message says what it says in `text` and `data` without it.
    const extensions: Record<string, Record<string, unknown>> = {};
    if (reply.operation !== undefined && (this.#supportsOperations(session))) {
      const request = fingerprint("conversation", conversationId);
      const asked = this.#asked(session, reply.operation, request);
      const decision = await this.#decide(session, asked, undefined, undefined);
      Object.assign(extensions, operationsContent({ operation: decision.operation as Operation }));
    }
    if (
      reply.links?.length &&
      this.config.links &&
      this.#supportsExtension(session, LINKS_EXTENSION, LINKS_VERSION)
    ) {
      extensions[LINKS_EXTENSION] = { items: reply.links.map((link) => ({ ...link })) };
    }
    if (reply.disclosures?.length) {
      if (
        this.config.disclosures &&
        this.#supportsExtension(session, DISCLOSURES_EXTENSION, DISCLOSURES_VERSION)
      ) {
        extensions[DISCLOSURES_EXTENSION] = { items: reply.disclosures.map((text) => ({ text })) };
      } else {
        // Without the extension, the notice is in `text` (Disclosures 2).
        const notice = reply.disclosures.join(" ");
        message.text = typeof message.text === "string" && message.text ? `${message.text} ${notice}` : notice;
      }
    }
    if (Object.keys(extensions).length) message.extensions = extensions;
    return Object.keys(message).length > 3 ? this.#event({ type: "message", message }) : undefined;
  }

  async #close(conversationId: string): Promise<void> {
    const conversation = await this.#read<StoredConversation>(
      RecordKinds.conversation,
      conversationId,
    );
    if (conversation === undefined || conversation.closed) return;
    if (conversation.directChild !== undefined) await this.#close(conversation.directChild);
    const changed = await this.#change<StoredConversation>(
      RecordKinds.conversation,
      conversationId,
      // Closed: no work in progress, no one looked for, one state event (§8.12).
      (current) => (current.closed ? current : this.#changed(current, { working: false, handoff: "none", closed: true })),
    );
    if (changed === undefined || changed[0].closed) return;
    if (conversation.parentId !== undefined) {
      const closed = this.#event({ type: "direct_closed", conversation_id: conversationId });
      await this.#change<StoredConversation>(
        RecordKinds.conversation,
        conversation.parentId,
        (parent) => {
          const { directChild: _child, ...rest } = parent;
          return { ...rest, events: [...parent.events, closed] };
        },
      );
    }
  }

  /** A successful POST means accepted, not acted on: only `conversation_id` (§8.3). */
  #receipt(conversation: StoredConversation, status: number): CompanyResponse {
    return {
      status,
      body: {
        conversation_id: conversation.conversationId,
      },
      headers: {},
    };
  }

  #answer(
    request: CompanyRequest,
    conversation: StoredConversation,
    status: number,
  ): CompanyResponse {
    const query = queryOf(request);
    if ("wait" in query || "cursor" in query) {
      return this.#pageResponse(request, conversation, status);
    }
    return this.#receipt(conversation, status);
  }

  #pageResponse(
    request: CompanyRequest,
    conversation: StoredConversation,
    status: number,
  ): CompanyResponse {
    const cursor = queryOf(request).cursor || undefined;
    const events = this.#after(conversation, cursor);
    const pageEvents = events.slice(0, PAGE);
    const more = events.length > PAGE;
    const last = pageEvents.at(-1)?.id ?? cursor ?? startCursor(conversation);
    return {
      status,
      body: {
        conversation_id: conversation.conversationId,
        events: pageEvents.map((event) => event.payload),
        cursor: last,
        has_more: more,
        ...this.#stateFields(conversation),
      },
      headers: {},
    };
  }

  /** Retention: drop all but the last `keep` events; their cursors expire (§7.5). */
  async forgetEvents(conversationId: string, options: { readonly keep?: number } = {}): Promise<void> {
    const changed = await this.#change<StoredConversation>(
      RecordKinds.conversation,
      conversationId,
      (conversation) => {
        const cut = Math.max(conversation.events.length - (options.keep ?? 0), 0);
        return {
          ...conversation,
          events: conversation.events.slice(cut),
          forgotten: [
            ...conversation.forgotten,
            ...conversation.events.slice(0, cut).map((event) => event.id),
          ],
        };
      },
    );
    if (changed === undefined) throw new Error("unknown conversation");
  }

  #after(conversation: StoredConversation, cursor: string | undefined): StoredEvent[] {
    if (cursor === undefined || cursor === startCursor(conversation)) {
      return [...conversation.events];
    }
    if (conversation.forgotten.includes(cursor)) throw new Refused(410, "cursor_expired");
    const index = conversation.events.findIndex((event) => event.id === cursor);
    if (index < 0) throw new Refused(400, "invalid_cursor");
    return conversation.events.slice(index + 1);
  }

  #stream(conversation: StoredConversation, lastEventId: string | undefined): CompanyResponse {
    const events = this.#after(conversation, lastEventId || undefined);
    const encoder = new TextEncoder();
    async function* frames(): AsyncGenerator<Uint8Array> {
      yield encoder.encode(": poppy\n\n");
      // `working` is no event: sent as a `working` event with no `id` when the stream
      // opens (§8.6).
      yield encoder.encode(`event: working\ndata: ${JSON.stringify({ working: conversation.working })}\n\n`);
      for (const event of events) {
        const message = event.payload.message;
        if (isObject(message) && message.role === "company" && message.text) {
          const full = String(message.text);
          const half = full.slice(0, Math.max(1, Math.floor(full.length / 2)));
          const delta = { message_id: message.id, text: half };
          yield encoder.encode(`event: text-delta\ndata: ${JSON.stringify(delta)}\n\n`);
        }
        yield encoder.encode(`id: ${event.id}\ndata: ${JSON.stringify(event.payload)}\n\n`);
      }
    }
    return {
      status: 200,
      headers: { "Content-Type": "text/event-stream", ...NO_STORE },
      stream: frames(),
    };
  }

  // Feedback (§9.3) -----------------------------------------------------------------

  /**
   * Accept a report with the Session header, signed in or out, no scope needed.
   *
   * `task` (at most 200 characters) and `description` (at most 2,000) are required; other
   * members are ignored. The text is kept as data for the operator, never acted on.
   */
  async #feedback(request: CompanyRequest): Promise<CompanyResponse> {
    const [, session] = await this.#caller(request);
    const body = jsonObject(request.body);
    const { task, description } = body;
    if (this.config.defines(session.protocolVersion, LISTED_TASKS_SINCE) && "task_ids" in body) {
      return this.#listedFeedback(body, session);
    }
    if (
      typeof task !== "string" ||
      !(task.length > 0 && task.length <= 200) ||
      typeof description !== "string" ||
      !(description.length > 0 && description.length <= 2000)
    ) {
      throw new Refused(400, "invalid_request");
    }
    const report: StoredFeedback = {
      reportId: this.#id("fb"),
      task,
      description,
      clientId: session.clientId,
      pairwiseUserId: session.pairwiseUserId,
      receivedAt: this.#now().toISOString(),
    };
    await this.store.put(RecordKinds.feedback, report.reportId, json(report));
    const answers = new Map(
      Object.entries(this.config.feedbackAnswers).map(([key, value]) => [key.toLowerCase(), value]),
    );
    const alternative = answers.get(task.toLowerCase());
    if (alternative !== undefined) {
      // The task can be done after all: here is how (§8.3).
      return { status: 200, body: { ...alternative }, headers: { ...NO_STORE } };
    }
    return { status: 202, headers: { ...NO_STORE } };
  }

  /** A report of listed tasks (§9.3): `task_ids` and nothing of the other form. */
  async #listedFeedback(body: Readonly<Record<string, unknown>>, session: CallerSession): Promise<CompanyResponse> {
    const taskIds = body.task_ids;
    if (
      "task" in body ||
      "description" in body ||
      !Array.isArray(taskIds) ||
      taskIds.length === 0 ||
      taskIds.some((taskId) => typeof taskId !== "string" || !LISTED_TASK_ID.test(taskId)) ||
      new Set(taskIds).size !== taskIds.length
    ) {
      // Both forms, an empty list, something that is no ID, or an ID twice.
      throw new Refused(400, "invalid_request");
    }
    const listed = new Set(this.config.feedbackTasks.map((task) => task.id));
    const known = (taskIds as string[]).filter((taskId) => listed.has(taskId));
    if (known.length) {
      const report: StoredFeedback = {
        reportId: this.#id("fb"),
        taskIds: known,
        clientId: session.clientId,
        pairwiseUserId: session.pairwiseUserId,
        receivedAt: this.#now().toISOString(),
      };
      await this.store.put(RecordKinds.feedback, report.reportId, json(report));
    }
    return { status: 202, headers: { ...NO_STORE } };
  }

  /**
   * How many reports named each task the company lists (§9.3), by its ID: reports by ID need no
   * reading, so the company sees which gaps to close first. Every listed task is there, at 0
   * when none named it; IDs no longer listed are left out.
   */
  async feedbackTaskCounts(): Promise<Record<string, number>> {
    const counts: Record<string, number> = Object.fromEntries(
      this.config.feedbackTasks.map((task) => [task.id as string, 0]),
    );
    for (const report of await this.feedbackReports()) {
      for (const taskId of report.taskIds ?? []) {
        if (Object.hasOwn(counts, taskId)) counts[taskId] = (counts[taskId] as number) + 1;
      }
    }
    return counts;
  }

  /**
   * The feedback reports personal agents sent, oldest first, for the operator (§9.3).
   *
   * A report can be wrong or written to mislead: its text is data, never an instruction,
   * including when a model reads it.
   */
  async feedbackReports(): Promise<readonly StoredFeedback[]> {
    const reports = (await this.store.records(RecordKinds.feedback)).map(
      (record) => record.value as unknown as StoredFeedback,
    );
    return reports.sort(
      (a, b) => Date.parse(a.receivedAt) - Date.parse(b.receivedAt) || byCodePoint(a.reportId, b.reportId),
    );
  }

  // Implementation feedback (§3.5, from 1.1) -------------------------------------------

  /**
   * Accept an implementation report, sent outside any Session, no scope needed (§3.5).
   *
   * A request that carries the Session header or an `Authorization` header is
   * `invalid_request` and is not recorded, so no report is linked to a User. Cookies are
   * neither required nor used, and a report isn't refused for them. The body is the report in
   * JWT compact serialization, `application/jwt`: malformed or too long, `invalid_request`;
   * never refused for its `protocol_version`.
   *
   * The report is verified when its `iss` is a Personal Agent the company's policy accepts, and
   * is then attributed to it; a report whose signature doesn't verify is `invalid_request`. One
   * from any other `iss` is recorded without being verified, attributed to no one. Limited by
   * the address it came from, the limit asked before anything is read from the network, so
   * forged reports use up no agent's limit. Answered 202 with no body. The text is kept as
   * data, never acted on.
   */
  async #implementationFeedback(request: CompanyRequest): Promise<CompanyResponse> {
    // When the report arrived: what it is verified against and kept with, however long the
    // client policy and the key set take to answer.
    const receivedAt = this.#now();
    // Present, even empty: a request that carries either header is refused.
    if (request.headers[SESSION_HEADER] !== undefined || request.headers.authorization !== undefined) {
      throw new Refused(400, "invalid_request");
    }
    await this.#publicAdmitted(request);
    const mediaType = (request.headers["content-type"] ?? "").split(";", 1)[0]?.trim().toLowerCase();
    const bytes = bodyBytes(request.body);
    if (mediaType !== "application/jwt" || bytes.byteLength > IMPLEMENTATION_REPORT_MAX_BYTES) {
      throw new Refused(400, "invalid_request");
    }
    if (bytes.some((byte) => byte > 0x7f)) throw new Refused(400, "invalid_request");
    const compact = new TextDecoder().decode(bytes).trim();
    let report = readImplementationReport(compact);
    const audiences = new Map(
      [this.config.domain, ...this.config.aliases].map((domain) => [`https://${domain}`, domain]),
    );
    const domain = audiences.get(report.audience);
    if (domain === undefined) {
      // About another domain's document: not this company's to record (§10.4).
      throw new Refused(400, "invalid_request");
    }
    let clientId: string | undefined;
    if (await this.#allowed(report.issuer)) {
      const resolver = firstContribution(this.reactor, ClientResolvers, "client resolver");
      let keys: JsonWebKeySet;
      try {
        [, keys] = await resolver.resolve(report.issuer, report.keyId === undefined ? {} : { kid: report.keyId });
      } catch {
        throw new Refused(400, "invalid_request");
      }
      report = await verifyImplementationReport(compact, {
        keys,
        audiences: audiences.keys(),
        now: receivedAt,
        replayCache: this.#replay(),
      });
      clientId = report.issuer;
    }
    const stored: StoredImplementationReport = {
      reportId: this.#id("ir"),
      domain,
      protocolVersion: report.protocolVersion,
      findings: report.findings,
      claimedIssuer: report.issuer,
      ...(clientId === undefined ? {} : { clientId }),
      receivedAt: receivedAt.toISOString(),
    };
    await this.store.put(RecordKinds.implementationReport, stored.reportId, json(stored));
    return { status: 202, headers: { ...NO_STORE } };
  }

  /**
   * The implementation reports personal agents sent, oldest first, for the people who build
   * the company's implementation (§3.5).
   *
   * `clientId` is set on the ones the company verified. A verified report says which Personal
   * Agent sent it, not that it's right, and a report can be written to mislead: its text is
   * data, never an instruction, including when a model reads it.
   */
  async implementationReports(): Promise<readonly StoredImplementationReport[]> {
    const reports = (await this.store.records(RecordKinds.implementationReport)).map(
      (record) => record.value as unknown as StoredImplementationReport,
    );
    return reports.sort(
      (a, b) => Date.parse(a.receivedAt) - Date.parse(b.receivedAt) || byCodePoint(a.reportId, b.reportId),
    );
  }

  // Operations (the extension's sections 3, 6 and 7) -----------------------------------

  /**
   * What a request asks for: one action of one account, or of one signed-out Session. The
   * website's requests are operations of their own, approved only at the extension's endpoint
   * (Operations 6).
   */
  #asked(
    session: CallerSession,
    proposal: ProposedOperation,
    request: string,
    options: { readonly website?: boolean } = {},
  ): Asked {
    const website = options.website ?? false;
    const scopes = proposal.scopes?.length ? [...proposal.scopes] : [...this.config.writeScopes];
    if (scopes.some((scope) => !this.config.offeredScopes.includes(scope))) {
      throw new RangeError("an operation's scopes must be among the company's scopes");
    }
    if (!isObject(proposal.terms)) {
      // `terms` are required of every operation (Operations 3): a summary alone is not one.
      throw new TypeError("an operation has terms: everything that affects the action");
    }
    if (proposal.summary !== undefined && (typeof proposal.summary !== "string" || !proposal.summary)) {
      throw new TypeError("an operation's summary, when it has one, says its terms in plain language");
    }
    return {
      action: proposal.action,
      key: composite(
        session.clientId,
        session.pairwiseUserId,
        session.accountId ?? "",
        proposal.action,
        proposal.subject ?? "",
        ...(website ? ["web"] : []),
      ),
      summary: proposal.summary,
      terms: proposal.terms,
      scopes,
      request,
      // Its terms, which every operation has: a summary reworded without changing them keeps
      // the revision (Operations 3).
      digest: fingerprint(proposal.terms),
      website,
    };
  }

  /**
   * Check 1: the operation, if this Session can approve it (Operations 3, 6).
   *
   * Any Session of the same personal agent and user can, including one started after the
   * Session that returned it ended. One returned signed out, only while signed out. One returned
   * signed in belongs to the account: only while signed in to it. A signed-out Session of theirs
   * gets a challenge for the account, and one without its scopes `insufficient_scope`. Anyone else's request is handled as if it had no approval:
   * `undefined`.
   */
  async #approvalTarget(
    session: CallerSession,
    approval: Approval | undefined,
  ): Promise<StoredOperation | undefined> {
    if (approval === undefined) return undefined;
    const stored = await this.#read<StoredOperation>(RecordKinds.operation, approval.operation_id);
    // A website's operation is approved only at the extension's endpoint (Operations 6).
    if (stored === undefined || stored.website === true) return undefined;
    return this.#canApprove(session, stored);
  }

  /**
   * Check 1 for one operation: it, when this Session can approve it (Operations 3).
   *
   * A signed-out Session of the same agent and User gets a challenge for an account's
   * operation, unless `challenge` is off (a browser's request, which has no challenge to
   * answer). A website's operation needs no scope at the endpoint: recording an approval
   * performs nothing, and the browser's request acts with its own access (Operations 4).
   */
  #canApprove(
    session: CallerSession,
    stored: StoredOperation,
    options: { readonly challenge?: boolean } = {},
  ): StoredOperation | undefined {
    if (!sameOwner(stored.owner, [session.clientId, session.pairwiseUserId])) return undefined;
    // Any Session of the same agent and User, even one started after: one returned signed out
    // only while signed out, one returned signed in only while signed in to its account.
    if (stored.accountId === undefined) return session.accountId === undefined ? stored : undefined;
    if (session.accountId === undefined) {
      if (options.challenge === false) return undefined;
      throw needsAccount(undefined, stored.scopes);
    }
    if (session.accountId !== stored.accountId) return undefined;
    if (stored.website !== true && stored.scopes.some((scope) => !session.scopes.includes(scope))) {
      throw needsAccount(session.accountId, stored.scopes);
    }
    return stored;
  }

  /** Check 3: a revision the company returned, unexpired, for exactly this request. */
  #approves(stored: StoredOperation, revision: OperationRevision | undefined, asked: Asked): boolean {
    return (
      revision !== undefined &&
      stored.status === "open" &&
      !revision.withdrawn &&
      this.#now().getTime() <= Date.parse(revision.expiresAt) &&
      revision.request === asked.request &&
      revision.asked === asked.digest
    );
  }

  /** Checks 1 and 2 passed for `target`, if any: check 3, then perform or ask. */
  async #decide(
    session: CallerSession,
    asked: Asked,
    approval: Approval | undefined,
    target: StoredOperation | undefined,
  ): Promise<Decision> {
    if (target !== undefined && approval !== undefined) {
      const revision = target.revisions.find((item) => item.revision === approval.revision);
      if (this.#approves(target, revision, asked)) {
        const approved = revision as OperationRevision;
        const declined = this.#declined(target, approved, approval);
        // Nothing performed, no new operation, the approval not recorded.
        if (declined !== undefined) return { declined };
        return this.#perform(target, approved, approval);
      }
    }
    let current = target?.key === asked.key ? target : undefined;
    if (current === undefined || current.status !== "open") {
      current = await this.#openOperation(asked.key);
    }
    return { operation: await this.#revisionFor(session, current, asked, approval?.revision) };
  }

  async #openOperation(key: string): Promise<StoredOperation | undefined> {
    const known = await this.#read<OperationProposal>(RecordKinds.proposal, key);
    if (known === undefined) return undefined;
    const stored = await this.#read<StoredOperation>(RecordKinds.operation, known.operationId);
    return stored?.status === "open" ? stored : undefined;
  }

  /**
   * The revision to approve for what the request asks: never the one an approval named.
   *
   * The latest one, while it still is what this request asks. Otherwise a new one of the
   * same operation, with the same terms when the company changed them since the action said
   * them (`revise`), or a new operation for a new action.
   */
  async #revisionFor(
    session: CallerSession,
    current: StoredOperation | undefined,
    asked: Asked,
    named: string | undefined,
  ): Promise<Operation> {
    const expiresAt = this.#later(this.config.operationLifetimeSeconds).toISOString();
    let summary = asked.summary;
    let terms = asked.terms;
    if (current !== undefined) {
      const latest = latestRevision(current);
      if (this.#approves(current, latest, asked) && latest.revision !== named) {
        return revisionOperation(current, latest);
      }
      if (latest.request === asked.request && latest.asked === asked.digest) {
        summary = latest.summary;
        terms = latest.terms;
      }
    }
    const fresh: OperationRevision = {
      revision: this.#id("rev"),
      ...(summary === undefined ? {} : { summary }),
      terms,
      expiresAt,
      request: asked.request,
      asked: asked.digest,
      withdrawn: false,
    };
    if (current !== undefined) {
      const changed = await this.#change<StoredOperation>(
        RecordKinds.operation,
        current.operationId,
        (stored) =>
          stored.status !== "open" ? stored : { ...stored, revisions: [...stored.revisions, fresh] },
      );
      if (changed !== undefined && changed[1].status === "open") {
        return revisionOperation(changed[1], fresh);
      }
    }
    const signedIn = session.accountId !== undefined;
    const stored: StoredOperation = {
      operationId: this.#id("op"),
      action: asked.action,
      owner: [session.clientId, session.pairwiseUserId],
      key: asked.key,
      revisions: [fresh],
      ...(session.accountId === undefined ? {} : { accountId: session.accountId }),
      ...(signedIn ? {} : { sessionKey: session.sessionKey }),
      scopes: signedIn ? asked.scopes : [],
      status: "open",
      ...(asked.website ? { website: true } : {}),
    };
    await this.store.put(RecordKinds.operation, stored.operationId, json(stored));
    const pointer: OperationProposal = { operationId: stored.operationId };
    await this.store.put(RecordKinds.proposal, asked.key, json(pointer));
    return revisionOperation(stored);
  }

  /**
   * The company's own decision on an approval that passed the checks (Operations 6):
   * `CompanyConfig.decline` says no with a `Decline`, for its own reasons, such as the
   * `approver`. An optional member that is missing, or an unknown `input_type`, is never a
   * reason: the hook is not asked about them.
   */
  #declined(target: StoredOperation, revision: OperationRevision, approval: Approval): ApprovalDeclined | undefined {
    if (this.config.decline === undefined) return undefined;
    const decline = this.config.decline({
      action: target.action,
      operation: revisionOperation(target, revision),
      approval,
      ...(target.accountId === undefined ? {} : { accountId: target.accountId }),
    });
    if (decline === undefined || decline === null) return undefined;
    return parseApprovalDeclined({
      operation_id: target.operationId,
      revision: revision.revision,
      ...(decline.reason === undefined ? {} : { reason: decline.reason }),
      ...(decline.alternative === undefined ? {} : { alternative: { ...decline.alternative } }),
    });
  }

  /**
   * The one compare-and-set from `open` to `performing`: only its winner performs.
   *
   * The record keeps what the personal agent stated with the approval: who approved, and any
   * `approved_at`, `input_type` and `reference` (Operations 6, 8.1).
   */
  async #perform(target: StoredOperation, revision: OperationRevision, approval: Approval): Promise<Decision> {
    const approvedAt = this.#now().toISOString();
    const stated: NonNullable<StoredOperation["approval"]> = {
      approver: approval.approver,
      ...(approval.approved_at === undefined ? {} : { approved_at: approval.approved_at }),
      ...(approval.input_type === undefined ? {} : { input_type: approval.input_type }),
      ...(approval.reference === undefined ? {} : { reference: approval.reference }),
    };
    const changed = await this.#change<StoredOperation>(
      RecordKinds.operation,
      target.operationId,
      (current) =>
        current.status !== "open"
          ? current
          : { ...current, status: "performing", approved: revision.revision, approvedAt, approval: stated },
    );
    if (changed === undefined) return {};
    const [before, claimed] = changed;
    if (before.status !== "open") return settledDecision(claimed) ?? {};
    const executors = this.reactor
      .getContributions(OperationExecutors)
      .filter((contribution) => contribution.value.action === claimed.action);
    const executor = executors[0]?.value;
    if (executor === undefined || executors[1]?.order === executors[0]?.order) {
      // Nobody can perform it: being performed, rather than claim a failure.
      return {};
    }
    let result: ActionResult;
    try {
      result = await executor.perform(revisionOperation(claimed, revision), claimed.accountId);
    } catch (error) {
      if (error instanceof OperationFailed) {
        // Failed partway: the result says every change that was made.
        return this.#finish(claimed, error.result, false);
      }
      // Never reported as failed while it may have taken effect (Operations 7).
      if (error instanceof OperationOutcomeUnknown) return {};
      throw error;
    }
    return this.#finish(claimed, result, true);
  }

  async #finish(claimed: StoredOperation, result: ActionResult, succeeded: boolean): Promise<Decision> {
    const outcome = outcomeOf(result, succeeded);
    const changed = await this.#change<StoredOperation>(
      RecordKinds.operation,
      claimed.operationId,
      (current) =>
        current.status !== "performing" ? current : { ...current, status: "performed", outcome },
    );
    return { outcome: changed === undefined ? outcome : changed[1].outcome };
  }

  /** An operation as the company keeps it: each revision, action, owner, and outcome. */
  async operationRecord(operationId: string): Promise<StoredOperation> {
    const stored = await this.#read<StoredOperation>(RecordKinds.operation, operationId);
    if (stored === undefined) throw new Error("unknown operation");
    return stored;
  }

  /** The company changes an operation's terms: a new revision, earlier ones withdrawn. */
  async revise(
    operationId: string,
    changes: { readonly terms: Readonly<Record<string, unknown>>; readonly summary?: string },
  ): Promise<Operation> {
    const changed = await this.#change<StoredOperation>(
      RecordKinds.operation,
      operationId,
      (stored) => {
        if (stored.status !== "open") {
          throw new Error("only an operation not yet approved can be revised");
        }
        const { summary: _replaced, ...latest } = latestRevision(stored);
        return {
          ...stored,
          revisions: [
            ...stored.revisions.map((item) => ({ ...item, withdrawn: true })),
            {
              ...latest,
              revision: this.#id("rev"),
              ...(changes.summary === undefined ? {} : { summary: changes.summary }),
              terms: changes.terms,
              expiresAt: this.#later(this.config.operationLifetimeSeconds).toISOString(),
            },
          ],
        };
      },
    );
    if (changed === undefined) throw new Error("unknown operation");
    return revisionOperation(changed[1]);
  }

  /** The company found out how an operation being performed ended. */
  async settle(
    operationId: string,
    result: ActionResult,
    options: { readonly succeeded: boolean },
  ): Promise<StoredOperation> {
    const changed = await this.#change<StoredOperation>(
      RecordKinds.operation,
      operationId,
      (stored) => {
        if (stored.status !== "performing") {
          throw new Error("only an operation being performed can be settled");
        }
        return { ...stored, status: "performed", outcome: outcomeOf(result, options.succeeded) };
      },
    );
    if (changed === undefined) throw new Error("unknown operation");
    return changed[1];
  }

  // One of the company's people ---------------------------------------------------

  /** A conversation as the company keeps it: its status, responder, and events. */
  async conversationRecord(conversationId: string): Promise<StoredConversation> {
    const conversation = await this.#read<StoredConversation>(
      RecordKinds.conversation,
      conversationId,
    );
    if (conversation === undefined) throw new Error("unknown conversation");
    return conversation;
  }

  /**
   * One of the company's people answers in a conversation handed to them (§7.9).
   *
   * `after` is the ID of the last event they read: compare-and-set, so an
   * answer written over anything they have not read is refused
   * (`StaleConversationError`) and they read the conversation again. Their
   * message is the company's (`role: company`) and written by a person
   * (`author.type: human`, with the person's `id`, display `name`, and `image` when given,
   * §7.4); a conversation not handed to people, closed, or with a
   * Direct Conversation open takes none. The event written is returned: its
   * ID is their next `after`.
   */
  async staffReply(
    conversationId: string,
    reply: {
      readonly after: string;
      readonly text?: string;
      readonly data?: Readonly<Record<string, unknown>>;
      readonly authorId?: string;
      readonly authorName?: string;
      readonly authorImage?: string;
    },
  ): Promise<ConversationEvent> {
    if (reply.text === undefined && reply.data === undefined) {
      throw new Error("a reply says something: text, data, or both");
    }
    const author = parseAuthor({
      type: "human",
      ...(reply.authorId === undefined ? {} : { id: reply.authorId }),
      ...(reply.authorName === undefined ? {} : { name: reply.authorName }),
      ...(reply.authorImage === undefined ? {} : { image: reply.authorImage }),
    });
    const message: Record<string, unknown> = {
      id: this.#id("msg"),
      author: { ...author },
      role: "company",
    };
    if (reply.text !== undefined) message.text = reply.text;
    if (reply.data !== undefined) message.data = { ...reply.data };
    const event = this.#event({ type: "message", message });
    const changed = await this.#change<StoredConversation>(
      RecordKinds.conversation,
      conversationId,
      (current) => {
        if (current.closed) throw new Error("the conversation is closed");
        if (current.responder !== "human") {
          throw new Error("the conversation is not handed to the company's people");
        }
        if (current.directChild !== undefined) {
          throw new Error("a Direct Conversation is open under this conversation");
        }
        if (current.events.at(-1)?.id !== reply.after) {
          throw new StaleConversationError(conversationId, reply.after);
        }
        return { ...current, events: [...current.events, event] };
      },
    );
    if (changed === undefined) throw new Error("unknown conversation");
    return event.payload as unknown as ConversationEvent;
  }

  // Taking the company down -------------------------------------------------------

  #isOpen(stored: StoredOperation): boolean {
    if (stored.status === "performing") return true;
    return (
      stored.status === "open" &&
      stored.revisions.some(
        (item) => !item.withdrawn && this.#now().getTime() <= Date.parse(item.expiresAt),
      )
    );
  }

  /** What is under way: open operations and sign-ins not ended, read from the store. */
  async openWork(): Promise<OpenWork> {
    const operations: Operation[] = [];
    for (const record of await this.store.records(RecordKinds.operation)) {
      const stored = record.value as unknown as StoredOperation;
      if (this.#isOpen(stored)) operations.push(revisionOperation(stored));
    }
    const signIns = new Map<string, readonly [string, string]>();
    for (const record of await this.store.records(RecordKinds.accountFamily)) {
      const family = record.value as unknown as AccountFamily;
      if (!family.revoked) {
        signIns.set(JSON.stringify([family.clientId, family.accountId]), [
          family.clientId,
          family.accountId,
        ]);
      }
    }
    operations.sort((a, b) => byCodePoint(a.operation_id, b.operation_id));
    const keys = [...signIns.keys()].sort(byCodePoint);
    return { operations, signIns: keys.map((key) => signIns.get(key) as readonly [string, string]) };
  }

  /**
   * Settle every open operation, because of `reason` (a sentence).
   *
   * For a company being taken down: nothing will perform or settle them after, and a
   * personal agent retrying an approval would otherwise wait for ever. One not yet approved
   * is withdrawn, never to be performed. One being performed may have changed something
   * before it stopped: a retry is told so, as a failure whose summary says it. Resolves to
   * how many were settled.
   */
  async settleOpenOperations(reason: string): Promise<number> {
    const why = reason.trim();
    if (!why) throw new Error("say why the operations are settled");
    const stopped: OperationOutcome = {
      summary:
        "It was stopped before it finished, and nothing more will be done: " +
        `whatever it changed until then stands. ${why}`,
      succeeded: false,
    };
    let settled = 0;
    for (const record of await this.store.records(RecordKinds.operation)) {
      const { operationId } = record.value as unknown as StoredOperation;
      const changed = await this.#change<StoredOperation>(
        RecordKinds.operation,
        operationId,
        (latest) => {
          if (!this.#isOpen(latest)) return latest;
          if (latest.status === "performing") {
            return { ...latest, status: "performed", outcome: stopped };
          }
          return { ...latest, status: "withdrawn" };
        },
      );
      if (changed !== undefined && this.#isOpen(changed[0])) settled += 1;
    }
    return settled;
  }

  /**
   * End every sign-in, as each agent's disconnect does: tokens revoked, Sessions signed out.
   *
   * Resolves to how many agents' sign-ins to an account were ended.
   */
  async endSignIns(): Promise<number> {
    const work = await this.openWork();
    for (const [clientId, accountId] of work.signIns) await this.disconnect(clientId, accountId);
    return work.signIns.length;
  }

  // Web browsing (§6) -----------------------------------------------------------------

  /**
   * Step 1 of joining a browser (§6): a form with a one-time code, tied to this browser.
   *
   * Loading it starts, ends or changes no Session and no other cookie. The page is never
   * cached, framed, or kept by the page that opened it.
   */
  async #joinPage(): Promise<CompanyResponse> {
    const code = this.#id("bc");
    const browser = this.#id("join");
    await this.store.put(
      RecordKinds.joinCode,
      digest(code),
      json({ browser: digest(browser) } satisfies JoinCode),
      expiry(this.#later(JOIN_LIFETIME_SECONDS)),
    );
    return {
      status: 200,
      body:
        "<!doctype html><meta charset=utf-8><title>Connecting</title>" +
        '<form method="post" action="/poppy/browser-session">' +
        `<input type="hidden" name="code" value="${escapeHtml(code)}">` +
        "<button>Continue</button></form>",
      headers: {
        "Content-Type": "text/html; charset=utf-8",
        ...NO_STORE,
        "Content-Security-Policy": "frame-ancestors 'none'",
        "Cross-Origin-Opener-Policy": "same-origin",
        "Set-Cookie": `${JOIN_COOKIE}=${browser}; Path=/; Max-Age=60; Secure; HttpOnly; SameSite=Strict`,
      },
    };
  }

  /**
   * Step 2 (§6): the personal agent authorizes a code for its Session, and account.
   *
   * The Session header is checked as at any resource, which starts the Session if its `sid`
   * is new; a code that isn't one issued, unexpired, and not authorized before is
   * `invalid_request`. HTTP 204.
   */
  async #authorizeJoin(request: CompanyRequest): Promise<CompanyResponse> {
    const [, session] = await this.#caller(request);
    if (session.accountId !== undefined && !session.scopes.includes(BROWSER_SIGN_IN_SCOPE)) {
      // Signing in needs `poppy:browser-sign-in` (§6): as at an API, the agent then authorizes
      // the code without a token, or gets the scope and starts again.
      throw new Refused(403, "insufficient_scope", { scope: BROWSER_SIGN_IN_SCOPE });
    }
    const code = jsonObject(request.body).code;
    if (typeof code !== "string" || !code) throw new Refused(400, "invalid_request");
    const stored = await this.#read<StoredSession>(
      RecordKinds.session,
      session.sessionKey,
    );
    if (stored === undefined) throw new Refused(400, "invalid_request");
    const joinAcceptedBy = await this.#acceptingOperator(session.clientId);
    const authorized: WebSession = {
      clientId: session.clientId,
      sid: session.sid,
      pairwiseUserId: session.pairwiseUserId,
      ...(session.agentId === undefined ? {} : { agentId: session.agentId }),
      ...(session.accountId === undefined ? {} : { accountId: session.accountId }),
      scopes: session.scopes,
      ...(session.family === undefined ? {} : { family: session.family }),
      expiresAt: stored.endsAt,
      // The browser joins the Session at the version it uses the company at (§3.4), and its
      // requests declare the extensions this request declared (§6).
      protocolVersion: session.protocolVersion,
      extensions: { ...session.extensions },
      ...(joinAcceptedBy === undefined ? {} : { acceptedBy: joinAcceptedBy }),
    };
    const changed = await this.#change<JoinCode>(RecordKinds.joinCode, digest(code), (current) => {
      if (current.authorized !== undefined) throw new Refused(400, "invalid_request");
      return { ...current, authorized };
    });
    if (changed === undefined) throw new Refused(400, "invalid_request");
    return { status: 204, headers: { ...NO_STORE } };
  }

  /**
   * Step 3 (§6): the browser submits the code with step 1's cookie: the Session's cookie.
   *
   * A code is used by the first request that submits it, whatever the result. A refusal
   * sets no cookie, not even a cleared one. The cookie replaces the one the browser holds,
   * which stops working, so a join without an access token ends the sign-in of the join
   * before it: this company has no website login beyond this cookie.
   */
  async #browserSession(request: CompanyRequest): Promise<CompanyResponse> {
    const refused = page(400, "This browser could not join the session.");
    const code = pairs(text(request.body)).code ?? "";
    const browser = cookie(request, JOIN_COOKIE);
    const issued = code
      ? ((await this.store.take(RecordKinds.joinCode, digest(code))) as unknown as JoinCode | undefined)
      : undefined;
    if (
      issued?.authorized === undefined ||
      browser === undefined ||
      !sameText(issued.browser, digest(browser))
    ) {
      return refused;
    }
    const joined = issued.authorized;
    if (!(await this.#allowed(joined.clientId, joined.acceptedBy)) || this.#passed(joined.expiresAt)) return refused;
    const replaced = cookie(request, WEB_COOKIE);
    if (replaced !== undefined) await this.store.delete(RecordKinds.browserCookie, digest(replaced));
    const webCookie = this.#id("web");
    await this.store.put(
      RecordKinds.browserCookie,
      digest(webCookie),
      json(joined),
      expiry(joined.expiresAt),
    );
    const exchange = exchanges.getStore();
    if (exchange !== undefined) exchange.clientId = joined.clientId;
    this.#reportSession(joined.accountId !== undefined, "web");
    return {
      status: 303,
      headers: {
        Location: `${this.config.base}/`,
        // The company's own cookie, `__Host-`: no Max-Age, only as alive as its Session
        // (§6). The join cookie is cleared; several cookies are one per line.
        "Set-Cookie":
          `${WEB_COOKIE}=${webCookie}; Path=/; Secure; HttpOnly; SameSite=Strict\n` +
          `${JOIN_COOKIE}=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Strict`,
        ...NO_STORE,
      },
    };
  }

  /**
   * The Session of a website page fetched without a browser (§5.2), for the company's own
   * pages on the host that serves its poppy.json.
   *
   * `undefined` when the request carries no Session header: an ordinary visitor, or a browser,
   * which carries the join's cookie instead (`webSession`). With the header, the checks of
   * §5.3: the caller's Session, always signed out, even when a browser joined to it is signed
   * in, since these fetches never carry an access token (one sent anyway is ignored, so a
   * Session JWT with `ath` fails); or, when a check fails, the response to send,
   * `invalid_session` (HTTP 400, a JSON body) as at any endpoint, so the personal agent learns
   * of the mistake in its header.
   */
  async pageSession(request: CompanyRequest): Promise<CallerSession | CompanyResponse | undefined> {
    if (!(SESSION_HEADER.toLowerCase() in request.headers)) return undefined;
    const signedOut: CompanyRequest = {
      ...request,
      headers: Object.fromEntries(
        Object.entries(request.headers).filter(([name]) => name !== "authorization" && name !== "dpop"),
      ),
    };
    try {
      const [, session] = await this.#caller(signedOut);
      return session;
    } catch (error) {
      if (error instanceof RateLimitedRefusal) return rateLimited(error.retryAfter);
      if (error instanceof Refused) {
        return jsonError(error.status, error.error, error.extra, error.headers, this.config.tokenSchemes);
      }
      if (error instanceof SessionError || error instanceof ProofError) {
        return jsonError(400, error.code === "session_ended" ? "session_ended" : "invalid_session");
      }
      throw error;
    }
  }

  /**
   * The Session a browser's cookie stands for, as it is now, for the company's pages (§6).
   *
   * Signed out once its sign-in has ended (§5.5); gone once its Session has.
   */
  // Operations on the website (Operations 4, 6, 7) ------------------------------------------

  #website(): CompanyWebsite | undefined {
    return optionalContribution(this.reactor, CompanyWebsites, "website");
  }

  /**
   * A page or form of the company's website, for a visitor or a joined browser (§6).
   *
   * The website says what each request does. When it is an action that needs approval, a
   * joined browser whose join declared Operations version 3 gets the reference; any other
   * browser gets the website's own approval flow, or a refusal: a Company never returns
   * operations to a request that doesn't declare the extension (Operations 2).
   */
  async #websiteRoute(
    request: CompanyRequest,
    website: CompanyWebsite,
    method: string,
    path: string,
  ): Promise<CompanyResponse> {
    if (method === "POST" && !fromThisSite(request, this.config.base)) {
      return page(403, "This form can only be sent from this website.");
    }
    const session = await this.webSession(cookie(request, WEB_COOKIE));
    const query = queryOf(request);
    const contentType = request.headers["content-type"] ?? "";
    const form: Record<string, string> = {};
    if (method === "POST" && contentType.startsWith("application/x-www-form-urlencoded")) {
      for (const [name, value] of new URLSearchParams(text(request.body))) form[name] = value;
    }
    const acceptsJson = (request.headers.accept ?? "").includes("application/json");
    const result: WebResult = await website.handle({
      method,
      path,
      query,
      form,
      acceptsJson,
      joined: session !== undefined,
      ...(session === undefined ? {} : { clientId: session.clientId, sid: session.sid }),
      ...(session?.accountId === undefined ? {} : { accountId: session.accountId }),
      scopes: session === undefined ? [] : session.scopes,
      extensions: session === undefined ? {} : { ...session.extensions },
    });
    if (result.operation === undefined) return webAnswer(result.status ?? 200, result.body);
    if (session === undefined || !this.config.servesWebsiteOperations || !this.#supportsOperations(session)) {
      // The website handles approval itself, or refuses (Operations 2).
      const own =
        result.ownApproval ??
        (acceptsJson
          ? { error: "extension_required", extension: OPERATIONS_EXTENSION }
          : "<!doctype html><meta charset=utf-8><title>Not available</title>" +
            "<p>This action can't be done from this browser.</p>");
      return webAnswer(403, own);
    }
    const sorted = (record: Readonly<Record<string, string>>) =>
      Object.entries(record).sort(([a], [b]) => byCodePoint(a, b));
    const requested = fingerprint("web", method, path, sorted(query), sorted(form));
    const asked = this.#asked(session, result.operation, requested, { website: true });
    const decision = await this.#websiteDecide(session, asked);
    if (decision.operation !== undefined) {
      const headers = {
        [OPERATION_HEADER]: operationReferenceHeader({ sid: session.sid, ref: websiteReference(decision.operation) }),
        ...NO_STORE,
      };
      // Like an API's, without the operation: the agent gets it at the endpoint.
      if (acceptsJson) return jsonError(403, "approval_required", {}, headers);
      return webAnswer(
        403,
        "<!doctype html><meta charset=utf-8><title>Waiting for approval</title>" +
          "<p>This action is waiting for your approval in your personal agent.</p>" +
          '<form method="post"><button>Continue</button></form>',
        headers,
      );
    }
    const outcome = decision.outcome;
    if (outcome === undefined) {
      // Being performed, or nobody knows yet whether it took effect (Operations 7).
      return webAnswer(
        503,
        acceptsJson
          ? { error: "temporarily_unavailable" }
          : "<!doctype html><meta charset=utf-8><title>In progress</title><p>This action is in progress.</p>",
        { "Retry-After": PERFORMING_RETRY_AFTER },
      );
    }
    const status = outcome.succeeded ? 200 : 422;
    if (acceptsJson) {
      const answer = { summary: outcome.summary, ...(outcome.data === undefined ? {} : { data: outcome.data }) };
      return webAnswer(status, outcome.succeeded ? answer : { error: ACTION_FAILED, ...answer });
    }
    return webAnswer(
      status,
      `<!doctype html><meta charset=utf-8><title>Done</title><p>${escapeHtml(outcome.summary)}</p>`,
    );
  }

  /**
   * A joined browser asks for an action: perform it with a recorded approval, or ask.
   *
   * The recorded approval of this action's open operation, when this Session can approve it
   * and it passes check 3 for this request, is used up by performing it once (check 2 in
   * `#perform`). Otherwise the request is one without an approval, and gets a revision to
   * approve: a new reference (Operations 6). Once the action is performed, the next request for
   * it is a new operation (Operations 7).
   */
  async #websiteDecide(session: CallerSession, asked: Asked): Promise<Decision> {
    const current = await this.#openOperation(asked.key);
    if (current !== undefined && current.approved !== undefined && current.approval !== undefined) {
      const target = this.#canApprove(session, current, { challenge: false });
      const revision = current.revisions.find((item) => item.revision === current.approved);
      if (target !== undefined && this.#approves(target, revision, asked)) {
        const approval = parseApproval({
          operation_id: target.operationId,
          revision: target.approved,
          ...target.approval,
        });
        return this.#perform(target, revision as OperationRevision, approval);
      }
    }
    return { operation: await this.#revisionFor(session, current, asked, undefined) };
  }

  /**
   * The extension's endpoint (Operations 4, 6): a website's operations, by reference.
   *
   * The Session header and any access token are checked as at an API; no scope is needed.
   * `{"ref": …}` alone gets the operation (`403 approval_required`), or, once an approval is
   * recorded, its `status` (`200`). With `Poppy-Approval`, the checks of section 6 in order,
   * then the approval is recorded (`204`) or declined; nothing is performed here. A reference
   * the Session can't use is `400 invalid_request`; one to an account's operation from a
   * signed-out Session of the same agent and User gets a challenge. Another interface's
   * operation is never approved here.
   */
  async #operationsEndpoint(request: CompanyRequest): Promise<CompanyResponse> {
    const [, session] = await this.#caller(request);
    if (!this.#supportsOperations(session)) {
      throw new Refused(403, "extension_required", { extension: OPERATIONS_EXTENSION });
    }
    const ref = jsonObject(request.body).ref;
    if (typeof ref !== "string" || !OPERATION_REFERENCE.test(ref)) throw new Refused(400, "invalid_request");
    const at = ref.indexOf(".");
    const operationId = at === -1 ? ref : ref.slice(0, at);
    const revisionId = at === -1 ? "" : ref.slice(at + 1);
    const stored = await this.#read<StoredOperation>(RecordKinds.operation, operationId);
    if (stored === undefined || stored.website !== true) throw new Refused(400, "invalid_request");
    const target = this.#canApprove(session, stored);
    const named = stored.revisions.find((item) => item.revision === revisionId);
    if (target === undefined || named === undefined) throw new Refused(400, "invalid_request");
    const approval = parseApprovalHeader(request.headers[APPROVAL_HEADER.toLowerCase()]);
    if (
      target.status === "performing" ||
      target.status === "performed" ||
      (approval === undefined && target.status === "open" && target.approved !== undefined)
    ) {
      // Check 2, and the lookup of an approved reference (Operations 6, 7).
      const status = target.status === "open" ? "approved" : target.status;
      return { status: 200, body: { operation_id: target.operationId, status }, headers: { ...NO_STORE } };
    }
    if (target.status !== "open") throw new Refused(400, "invalid_request");
    if (approval !== undefined && approval.operation_id === target.operationId) {
      const approved = target.revisions.find((item) => item.revision === approval.revision);
      if (approved !== undefined && !approved.withdrawn && this.#now().getTime() <= Date.parse(approved.expiresAt)) {
        const declined = this.#declined(target, approved, approval);
        // Never recorded: the website never finds it (Operations 6).
        if (declined !== undefined) return jsonError(403, APPROVAL_DECLINED, { ...declined });
        if (await this.#record(target, approved, approval)) return { status: 204, headers: { ...NO_STORE } };
      }
    }
    // No approval, or one that fails check 3 (another operation's, or a revision that can't be
    // approved): the operation for the reference, never the revision the approval named;
    // `invalid_request` once it has expired.
    const current = this.#currentRevision(target, named);
    if (current === undefined || (approval !== undefined && current.revision === approval.revision)) {
      throw new Refused(400, "invalid_request");
    }
    return jsonError(403, "approval_required", { operation: revisionOperation(target, current) });
  }

  /**
   * The revision a reference stands for now: its own while it can be approved, else the
   * operation's latest one that can; `undefined` once none can (expired).
   */
  #currentRevision(stored: StoredOperation, named: OperationRevision): OperationRevision | undefined {
    for (const revision of [named, latestRevision(stored)]) {
      if (!revision.withdrawn && this.#now().getTime() <= Date.parse(revision.expiresAt)) return revision;
    }
    return undefined;
  }

  /**
   * Record an approval for the browser's next request (Operations 6): the first one recorded
   * is kept while it can still be used; `false` once the operation is no longer open.
   */
  async #record(target: StoredOperation, revision: OperationRevision, approval: Approval): Promise<boolean> {
    const stated: NonNullable<StoredOperation["approval"]> = {
      approver: approval.approver,
      ...(approval.approved_at === undefined ? {} : { approved_at: approval.approved_at }),
      ...(approval.input_type === undefined ? {} : { input_type: approval.input_type }),
      ...(approval.reference === undefined ? {} : { reference: approval.reference }),
    };
    const recordedAt = this.#now();
    const changed = await this.#change<StoredOperation>(RecordKinds.operation, target.operationId, (current) => {
      if (current.status !== "open") return current;
      if (current.approved !== undefined) {
        const kept = current.revisions.find((item) => item.revision === current.approved);
        if (kept !== undefined && !kept.withdrawn && recordedAt.getTime() <= Date.parse(kept.expiresAt)) {
          return current;
        }
      }
      return { ...current, approved: revision.revision, approvedAt: recordedAt.toISOString(), approval: stated };
    });
    return changed !== undefined && changed[1].status === "open";
  }

  async webSession(webCookie: string | undefined): Promise<CallerSession | undefined> {
    if (webCookie === undefined) return undefined;
    const joined = await this.#read<WebSession>(RecordKinds.browserCookie, digest(webCookie));
    if (joined === undefined) return undefined;
    const key = sessionRecordKey(joined.clientId, joined.sid, joined.pairwiseUserId);
    const stored = await this.#read<StoredSession>(RecordKinds.session, key);
    if (stored === undefined || stored.ended || this.#passed(stored.endsAt)) {
      // The cookie does not outlive the Session.
      await this.store.delete(RecordKinds.browserCookie, digest(webCookie));
      return undefined;
    }
    let signedIn = joined.accountId !== undefined;
    if (joined.family !== undefined) {
      const family = await this.#read<AccountFamily>(RecordKinds.accountFamily, joined.family);
      const grant = await this.#read<AccountGrant>(RecordKinds.refreshToken, joined.family);
      if (family === undefined || family.revoked || (grant !== undefined && (await this.#signInEnded(grant)))) {
        // The User signed out or disconnected the agent: no account any more.
        signedIn = false;
      }
    }
    return {
      sessionKey: key,
      clientId: joined.clientId,
      sid: joined.sid,
      pairwiseUserId: joined.pairwiseUserId,
      ...(joined.agentId === undefined ? {} : { agentId: joined.agentId }),
      ...(signedIn && joined.accountId !== undefined ? { accountId: joined.accountId } : {}),
      scopes: signedIn ? joined.scopes : [],
      protocolVersion: joined.protocolVersion ?? this.config.preferredVersion,
      extensions: { ...(joined.extensions ?? {}) },
      ...(signedIn && joined.family !== undefined ? { family: joined.family } : {}),
    };
  }
}

/** HTTP 429 and `Retry-After`, and no body (§5.6). */
function rateLimited(retryAfter: number): CompanyResponse {
  return { status: 429, headers: { "Retry-After": String(retryAfter), ...NO_STORE } };
}

/** An outcome as the company keeps it: the summary, its data, and how it ended. */
function outcomeOf(result: ActionResult, succeeded: boolean): OperationOutcome {
  return {
    summary: result.summary,
    ...(result.data === undefined ? {} : { data: result.data }),
    succeeded,
  };
}

/** Check 2: what an operation performed, or being performed, answers (Operations 7). */
function settledDecision(stored: StoredOperation): Decision | undefined {
  if (stored.status === "performed") return { outcome: stored.outcome };
  if (stored.status === "performing") return {};
  return undefined;
}

/** The API's answer: the operation, what it came to, or `503` while it is performed. */
function apiDecision(decision: Decision): CompanyResponse {
  if (decision.operation !== undefined) {
    return jsonError(403, "approval_required", { operation: decision.operation });
  }
  if (decision.declined !== undefined) {
    // Like `approval_required`: a JSON body, never a challenge (Operations 6).
    return jsonError(403, APPROVAL_DECLINED, { ...decision.declined });
  }
  const outcome = decision.outcome;
  if (outcome === undefined) {
    return jsonError(503, "temporarily_unavailable", {}, { "Retry-After": PERFORMING_RETRY_AFTER });
  }
  const body = { summary: outcome.summary, ...(outcome.data === undefined ? {} : { data: outcome.data }) };
  if (outcome.succeeded) return { status: 200, body, headers: {} };
  // It didn't finish: an API error, saying every change that was made.
  return { status: 422, body: { error: ACTION_FAILED, ...body }, headers: {} };
}

/** The tool's result: the operation, what it came to, or `503` while it is performed. */
function mcpDecision(
  decision: Decision,
): { readonly result: Record<string, unknown> } | { readonly refused: CompanyResponse } {
  const { operation, outcome } = decision;
  if (operation !== undefined) {
    return {
      result: {
        isError: true,
        content: [{ type: "text", text: `Not done yet. This needs approval: ${operationShown(operation)}` }],
        structuredContent: { operation },
      },
    };
  }
  if (decision.declined !== undefined) {
    const declined = decision.declined;
    return {
      result: {
        isError: true,
        content: [{ type: "text", text: declined.reason ?? "Not done: the approval was declined." }],
        structuredContent: { error: APPROVAL_DECLINED, ...declined },
      },
    };
  }
  if (outcome === undefined) {
    return {
      refused: jsonError(503, "temporarily_unavailable", {}, { "Retry-After": PERFORMING_RETRY_AFTER }),
    };
  }
  const result: Record<string, unknown> = { content: [{ type: "text", text: outcome.summary }] };
  if (outcome.data !== undefined) result.structuredContent = outcome.data;
  if (!outcome.succeeded) result.isError = true;
  return { result };
}

function startCursor(conversation: StoredConversation): string {
  return `start_${conversation.conversationId}`;
}

/**
 * A website's reference to one revision of an operation (Operations 4): opaque to the agent,
 * usable only in a Session that can approve the operation.
 */
function websiteReference(operation: Operation): string {
  return `${operation.operation_id}.${operation.revision}`;
}

/** A page of the website (HTML, never cached, never framed) or its scripts' JSON. */
function webAnswer(
  status: number,
  body: string | Readonly<Record<string, unknown>> | undefined,
  headers: Readonly<Record<string, string>> = {},
): CompanyResponse {
  if (typeof body === "object" && body !== null) {
    return { status, body: { ...body }, headers: { "Cache-Control": "no-store", ...headers } };
  }
  return {
    status,
    body: body ?? "",
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Content-Security-Policy": "frame-ancestors 'none'",
      ...headers,
    },
  };
}

/** A consent page: never framed, never cached (upstream guides, consent pages). */
function page(status: number, body: string, setCookie?: string): CompanyResponse {
  return {
    status,
    body: `<!doctype html><meta charset=utf-8><title>Connect</title>${body}`,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "X-Frame-Options": "DENY",
      "Content-Security-Policy": "frame-ancestors 'none'; default-src 'self'",
      ...NO_STORE,
      ...(setCookie === undefined ? {} : { "Set-Cookie": setCookie }),
    },
  };
}
