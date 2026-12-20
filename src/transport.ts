/*
 * Copyright (c) 2025-2026 Datalayer, Inc.
 *
 * BSD 3-Clause License
 */

/**
 * The Session header on every request to a Company's APIs and endpoints (§5.2, §5.6).
 *
 * Each request carries a fresh Session JWT (`Poppy-Session`) from the host's
 * `pap.sessionSigner`, and, signed in, the account's access token in `Authorization`, with the
 * scheme its `tokenType` names. A `DPoP` token goes with a fresh proof from `pap.dpopProver` on
 * every request and retry, and a `use_dpop_nonce` challenge is retried once; the latest nonce
 * is kept per origin for later requests (§4.5). A `session_ended` answer starts a new
 * Session once, and the request is sent again in it; a second one is returned to the caller,
 * who stops (§5.5, §7).
 */

import type { ReactorPlatformView } from "@datalayer/reactor";

import { TransportError } from "./errors.js";
import { extensionSessionClaims, formatExtensionsHeader } from "./extensions.js";
import { parseJsonStrict } from "./json.js";
import { budgetKey, parseRetryAfter, RetryPolicy } from "./limits.js";
import { SIGNATURE_AGENT_HEADER, SIGNATURE_HEADER, SIGNATURE_INPUT_HEADER } from "./operator-signatures.js";
import {
  Clocks,
  DpopProvers,
  OperatorSigners,
  RandomSources,
  RateLimitBudgets,
  RetryPolicies,
  SessionSigners,
  firstContribution,
  optionalContribution,
} from "./reactor.js";
import { dpopNonceAsked, refuseRedirect } from "./refusals.js";
import { SecretValue } from "./secret.js";
import { DPOP_HEADER, DPOP_NONCE_HEADER, type AccessToken, type PapSession } from "./sessions.js";

/** The header that carries the Session JWT (§5.2). */
export const SESSION_HEADER = "Poppy-Session";
/** The protocol version the request is in (§3.4), on every request with the Session header. */
export const VERSION_HEADER = "Poppy-Version";
/** The extensions the Session uses, one version each (§3.4), when it uses any. */
export const EXTENSIONS_HEADER = "Poppy-Extensions";
/** Refusals that ask the caller to come back later (Guides, retries and rate limits). */
const later = new Set([429, 503]);
/** Methods retried on their own: they change nothing at the company. */
const safeMethods = new Set(["GET", "HEAD", "OPTIONS"]);
/** Headers the host owns: a caller never sets them. */
const hostOwned = new Set([
  "authorization",
  "dpop",
  "poppy-session",
  SIGNATURE_HEADER.toLowerCase(),
  SIGNATURE_INPUT_HEADER.toLowerCase(),
  SIGNATURE_AGENT_HEADER.toLowerCase(),
]);

function httpsUrl(value: string): URL {
  let url: URL;
  try {
    url = new URL(value);
  } catch (cause) {
    throw new TransportError("invalid_url", "PAP resource URL must use HTTPS", {
      cause,
    });
  }
  if (url.protocol !== "https:" || url.username || url.password) {
    throw new TransportError("invalid_url", "PAP resource URL must use HTTPS");
  }
  return url;
}

/**
 * Whether the company answered `session_ended` (§5.5): HTTP 400 and its JSON body.
 *
 * The Session has ended, or the company refused an account change in it (§5.4): the
 * personal agent starts a new Session and sends the request again, once. The other Session
 * error, `invalid_session` (§5.3), is never retried: a new Session would fail the same way.
 */
export async function sessionEnded(response: Response): Promise<boolean> {
  return (await sessionError(response)) === "session_ended";
}

/**
 * Whether the company answered `version_unsupported` (§3.4): HTTP 400 and its JSON body.
 *
 * `Poppy-Version` was missing, or names a version the company doesn't serve. The personal
 * agent fetches `poppy.json` again (`discoverCompany(domain, { fresh: true })`) and chooses
 * again: a new Session at another version, and the request again once, or, when it chooses
 * the same version or none, no more of this request. The transport never retries it: the
 * choice is discovery's.
 */
export async function versionUnsupported(response: Response): Promise<boolean> {
  return (await sessionError(response)) === "version_unsupported";
}

/**
 * The Session error a company answered with, `invalid_session` (§5.3), `session_ended`
 * (§5.5) or `version_unsupported` (§3.4): HTTP 400 and a JSON body naming it in `error`, or in
 * `code` from a UCP endpoint (UCP extension 9). Undefined for any other response.
 */
export async function sessionError(
  response: Response,
): Promise<"invalid_session" | "session_ended" | "version_unsupported" | undefined> {
  if (response.status !== 400) return undefined;
  try {
    const payload = parseJsonStrict(await response.clone().text());
    const body = typeof payload === "object" && payload !== null ? (payload as Record<string, unknown>) : {};
    const error = body.error ?? body.code;
    return error === "invalid_session" || error === "session_ended" || error === "version_unsupported"
      ? error
      : undefined;
  } catch {
    return undefined;
  }
}

/**
 * The headers of one request: every credential, fresh (§4.5, §5.2).
 *
 * `Poppy-Session` always; with an access token, `Authorization`; with a `DPoP` token, a `DPoP`
 * proof too, whose `ath` covers the same token as the Session JWT's. `dpopNonce` is the
 * server's latest for this origin. Last, with a `pap.operatorSigner` contributed, the operator
 * signature over them (§5.3).
 */
export async function sessionHeaders(
  reactor: ReactorPlatformView,
  method: string,
  url: string,
  options: {
    readonly session: PapSession;
    readonly token?: AccessToken | undefined;
    readonly dpopNonce?: string | undefined;
    /**
     * Draft 1.1 (§3.3): claims for the Session JWT, checked by `extensionSessionClaims`: only in a
     * Session at 1.1 or later, each named `{extension}/{claim}` for an extension the request
     * declares.
     */
    readonly extensionClaims?: Readonly<Record<string, unknown>> | undefined;
  },
): Promise<Record<string, string>> {
  const { session, token, dpopNonce } = options;
  const extensionClaims = extensionSessionClaims(options.extensionClaims ?? {}, {
    extensions: session.extensions,
    protocolVersion: session.protocolVersion,
  });
  const signer = firstContribution(reactor, SessionSigners, "session signer");
  const jwt = await signer.sign({
    method: method.toUpperCase(),
    url,
    tenantId: session.tenantId,
    issuer: session.issuer,
    clientId: session.clientId,
    sid: session.sid,
    sub: session.sub,
    ...(session.agentId === undefined ? {} : { agentId: session.agentId }),
    ...(token === undefined ? {} : { accessToken: token.accessToken }),
    ...(Object.keys(extensionClaims).length === 0 ? {} : { extensionClaims }),
  });
  // The Session header and, with it, the version the Session uses the Company at (§3.4).
  const headers: Record<string, string> = {
    [SESSION_HEADER]: jwt.reveal(),
    [VERSION_HEADER]: session.protocolVersion,
  };
  const declared = formatExtensionsHeader(session.extensions);
  if (declared !== undefined) headers[EXTENSIONS_HEADER] = declared;
  if (token !== undefined) headers.Authorization = `${token.tokenType} ${token.accessToken.reveal()}`;
  if (token?.tokenType === "DPoP") {
    const proof = await firstContribution(reactor, DpopProvers, "DPoP prover").prove({
      method: method.toUpperCase(),
      url,
      tenantId: session.tenantId,
      issuer: session.issuer,
      sub: session.sub,
      accessToken: token.accessToken,
      ...(dpopNonce === undefined ? {} : { nonce: dpopNonce }),
    });
    headers[DPOP_HEADER] = proof.reveal();
  }
  const operator = optionalContribution(reactor, OperatorSigners, "operator signer");
  if (operator !== undefined) {
    const signed = await operator.sign({
      method: method.toUpperCase(),
      url,
      tenantId: session.tenantId,
      sessionJwt: jwt,
      ...(headers.Authorization === undefined ? {} : { authorization: new SecretValue(headers.Authorization) }),
    });
    headers[SIGNATURE_AGENT_HEADER] = signed.signatureAgent;
    headers[SIGNATURE_INPUT_HEADER] = signed.signatureInput;
    headers[SIGNATURE_HEADER] = signed.signature;
  }
  return headers;
}

export interface SessionFetchClientOptions {
  readonly reactor: ReactorPlatformView;
  readonly fetch?: typeof globalThis.fetch;
}

export interface SessionFetchRequestOptions {
  readonly session: PapSession;
  /** Signed in with it, signed out without. */
  readonly token?: AccessToken | undefined;
  readonly headers?: Readonly<Record<string, string>>;
  /** Replayable request body. Streaming bodies are intentionally unsupported. */
  readonly body?: string;
  readonly signal?: AbortSignal;
  /** Draft 1.1 (§3.3): claims for each attempt's Session JWT, as `sessionHeaders` checks them. */
  readonly extensionClaims?: Readonly<Record<string, unknown>>;
}

/** Send requests with the Session header; a redirect is refused, never followed (§3). */
export class SessionFetchClient {
  /** The latest `DPoP-Nonce` each origin gave a request with a `DPoP` token (§4.5). */
  readonly dpopNonces = new Map<string, string>();
  readonly #reactor: ReactorPlatformView;
  readonly #fetch: typeof globalThis.fetch;

  constructor(options: SessionFetchClientOptions) {
    const fetcher = options.fetch ?? globalThis.fetch;
    if (!fetcher)
      throw new TransportError(
        "fetch_unavailable",
        "A fetch implementation is required",
      );
    this.#reactor = options.reactor;
    this.#fetch = fetcher;
  }

  /**
   * Send a request in `session`, within the company's shared budget.
   *
   * Signed in with `token`, signed out without. Every attempt draws on `pap.rateLimitBudget`
   * for the company's origin and carries a fresh Session JWT. A 429 or 503 shares its
   * `Retry-After` with every task through the budget; a safe method (GET, HEAD, OPTIONS) is
   * then retried by `pap.retryPolicy` — never sooner than `Retry-After`, with exponential
   * backoff and jitter otherwise. A write, or a pause longer than the policy allows, returns
   * the refusal to the caller. `session_ended` starts a new Session once
   * (`session.restart()`) and sends the request again in it, and a `use_dpop_nonce` challenge
   * sends it again once with the nonce. `invalid_session` is returned to the caller as it is
   * (§5.3): no new Session is started.
   */
  async request(
    method: string,
    url: string,
    options: SessionFetchRequestOptions,
  ): Promise<Response> {
    const policy =
      optionalContribution(this.#reactor, RetryPolicies, "retry policy") ??
      new RetryPolicy({ maxAttempts: 1 });
    const budget = optionalContribution(this.#reactor, RateLimitBudgets, "rate-limit budget");
    const key = budgetKey(httpsUrl(url));
    let attempts = 0;
    let restarted = false;
    let nonceRetried = false;
    while (true) {
      await budget?.acquire(key);
      const response = await this.#requestOnce(method, url, options);
      attempts += 1;
      if (!restarted && (await sessionEnded(response))) {
        // The Session has ended: a new one, once (§5.5, §7).
        restarted = true;
        await response.body?.cancel().catch(() => undefined);
        options.session.restart((length) => this.#randomBytes(length));
        continue;
      }
      if (!nonceRetried && options.token?.tokenType === "DPoP" && dpopNonceAsked(response) !== undefined) {
        nonceRetried = true;
        await response.body?.cancel().catch(() => undefined);
        continue;
      }
      if (!later.has(response.status)) return response;
      const retryAfter = parseRetryAfter(response.headers.get("retry-after"), this.#now());
      const delay = safeMethods.has(method.toUpperCase())
        ? policy.delay(attempts, retryAfter, this.#jitter())
        : undefined;
      const pause = delay ?? retryAfter;
      if (budget !== undefined && pause !== undefined) await budget.defer(key, pause);
      if (delay === undefined) return response;
      // Drop the refused body before trying again.
      await response.body?.cancel().catch(() => undefined);
      if (budget === undefined) await new Promise((resolve) => setTimeout(resolve, delay * 1000));
    }
  }

  /** The host's Reactor, for the clients built on this transport. */
  get reactor(): ReactorPlatformView {
    return this.#reactor;
  }

  /** The fetch this transport sends with, for the clients built on it. */
  get fetch(): typeof globalThis.fetch {
    return this.#fetch;
  }

  /** The transport's clock: `pap.clock`, else the system's. */
  now(): Date {
    return this.#now();
  }

  #now(): Date {
    return (optionalContribution(this.#reactor, Clocks, "clock") ?? { now: () => new Date() }).now();
  }

  #randomBytes(length: number): Uint8Array {
    return firstContribution(this.#reactor, RandomSources, "random").bytes(length);
  }

  #jitter(): number {
    const source = optionalContribution(this.#reactor, RandomSources, "random source");
    if (source === undefined) return 0.5;
    const bytes = source.bytes(4);
    if (bytes.byteLength < 4) return 0.5;
    return new DataView(bytes.buffer, bytes.byteOffset, 4).getUint32(0) / 2 ** 32;
  }

  /** One request with a fresh Session JWT; no redirect followed. */
  async #requestOnce(
    method: string,
    url: string,
    options: SessionFetchRequestOptions,
  ): Promise<Response> {
    const supplied = { ...(options.headers ?? {}) };
    if (Object.keys(supplied).some((name) => hostOwned.has(name.toLowerCase()))) {
      throw new TransportError(
        "protected_header",
        "Authorization, DPoP, Poppy-Session and signature headers are host-owned",
      );
    }
    const target = httpsUrl(url);
    const origin = budgetKey(target);
    const dpopNonce = options.token === undefined ? undefined : this.dpopNonces.get(origin);
    const signed = await sessionHeaders(this.#reactor, method, target.toString(), { ...options, dpopNonce });
    let response: Response;
    try {
      response = await this.#fetch(target, {
        method: method.toUpperCase(),
        headers: { ...supplied, ...signed },
        ...(options.body === undefined ? {} : { body: options.body }),
        credentials: "omit",
        redirect: "manual",
        ...(options.signal === undefined ? {} : { signal: options.signal }),
      });
    } catch (cause) {
      throw new TransportError("request_failed", "PAP resource request failed", { cause });
    }
    // A redirect would carry the token and a Session JWT to another URL: refused (§3).
    await refuseRedirect(response);
    const given = response.headers.get(DPOP_NONCE_HEADER);
    if (given && options.token?.tokenType === "DPoP") this.dpopNonces.set(origin, given);
    return response;
  }
}
