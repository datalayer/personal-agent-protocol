/*
 * Copyright (c) 2025-2026 Datalayer, Inc.
 *
 * BSD 3-Clause License
 */

import { AuthorizationError, ProtocolValidationError } from "./errors.js";
import {
  DEFAULT_PROTOCOL_VERSION,
  DRAFT_PROTOCOL_VERSION,
  PROTOCOL_PROFILE,
  PUBLISHED_PROTOCOL_VERSION,
} from "./profile.js";

export type UnknownFields = Readonly<Record<string, unknown>>;

/**
 * The protocol versions a Personal Agent implements unless it asks for others (§3.4): a
 * Company's document is used at a version compatible with one of them, the same major and,
 * before 1.0, the same minor. 1.0 as published only (`DEFAULT_PROTOCOL_VERSION`): a Company
 * whose document is a later 1.x is used as 1.0 defines.
 */
export const SUPPORTED_PROTOCOL_VERSIONS: ReadonlySet<string> = new Set([DEFAULT_PROTOCOL_VERSION]);
/**
 * Every protocol version this SDK implements: 0.4 and 1.0 as published, and upstream's
 * unpublished draft 1.1. A Personal Agent (`discoverCompany(domain, { protocolVersions })`) or
 * a Company (`CompanyConfigOptions.protocolVersions`) uses 0.4 or the draft only when it names
 * it.
 */
export const AVAILABLE_PROTOCOL_VERSIONS: ReadonlySet<string> = new Set([
  PROTOCOL_PROFILE,
  PUBLISHED_PROTOCOL_VERSION,
  DRAFT_PROTOCOL_VERSION,
]);
const VERSION = /^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/;

/** `major.minor` as numbers, or `ProtocolValidationError`. */
export function parseVersion(value: string): readonly [major: number, minor: number] {
  const match = VERSION.exec(value);
  if (match === null) {
    throw new ProtocolValidationError("unsupported_protocol_version", "a protocol version is major.minor");
  }
  return [Number(match[1]), Number(match[2])];
}

/**
 * Whether two protocol versions are compatible (§3.4): the same major version and, before
 * 1.0, the same minor version.
 */
export function compatibleVersions(one: string, other: string): boolean {
  const [first, second] = [parseVersion(one), parseVersion(other)];
  if (first[0] !== second[0]) return false;
  return first[0] >= 1 || first[1] === second[1];
}

/**
 * The versions a Personal Agent implements: `versions` as given, each one this SDK implements
 * (`AVAILABLE_PROTOCOL_VERSIONS`), or `SUPPORTED_PROTOCOL_VERSIONS` when absent. Throws
 * `RangeError` for an empty list or a version the SDK doesn't implement.
 */
export function implementedProtocolVersions(versions?: Iterable<string>): ReadonlySet<string> {
  if (versions === undefined) return SUPPORTED_PROTOCOL_VERSIONS;
  const chosen = new Set(versions);
  if (chosen.size === 0) throw new RangeError("a Personal Agent implements at least one protocol version");
  const unknown = [...chosen].filter((version) => !AVAILABLE_PROTOCOL_VERSIONS.has(version)).sort();
  if (unknown.length) {
    throw new RangeError(
      `protocol versions this SDK doesn't implement: ${unknown.join(", ")} ` +
        `(it implements ${[...AVAILABLE_PROTOCOL_VERSIONS].sort().join(", ")})`,
    );
  }
  return chosen;
}

function versionOrder(one: string, other: string): number {
  const [a, b] = [parseVersion(one), parseVersion(other)];
  return a[0] - b[0] || a[1] - b[1];
}

/**
 * The version a Personal Agent names in `Poppy-Version` when it uses a Company at `chosen`
 * (§3.4): one this SDK implements, compatible with `chosen` and with one the agent implements
 * (`implemented`), and never later than either. The newest such: `1.0` for an agent on the
 * default, whatever the Company's minor; `1.1` for an agent that names draft 1.1 at a Company
 * used at `1.1` or `1.4`, and `1.0` for it at a Company whose document is `1.0`, so each side
 * sends only what the other's version defines. Throws `RangeError` when there is none.
 */
export function implementedVersionFor(
  chosen: string,
  implemented: Iterable<string> = SUPPORTED_PROTOCOL_VERSIONS,
): string {
  const mine = [...implemented].filter((version) => compatibleVersions(chosen, version));
  if (mine.length) {
    const newest = mine.reduce((a, b) => (versionOrder(b, a) > 0 ? b : a));
    const ceiling = versionOrder(chosen, newest) < 0 ? chosen : newest;
    const usable = [...AVAILABLE_PROTOCOL_VERSIONS].filter(
      (version) => compatibleVersions(chosen, version) && versionOrder(version, ceiling) <= 0,
    );
    if (usable.length) return usable.reduce((a, b) => (versionOrder(b, a) > 0 ? b : a));
  }
  throw new RangeError(`this SDK implements no protocol version compatible with ${chosen}`);
}

/**
 * Whether protocol version `version` defines what `since` added (§3.4): the same major
 * version, and a minor at least `since`'s. A side sends a field, value or event only to a peer
 * whose version defines it.
 */
export function versionDefines(version: string, since: string): boolean {
  const [have, need] = [parseVersion(version), parseVersion(since)];
  return have[0] === need[0] && have[1] >= need[1];
}

/**
 * The newest version, among `protocolVersion` and `supportedVersions`, that is compatible with
 * one this SDK implements (§3.4); `undefined` when none is, and the Personal Agent then uses
 * none of the documents.
 */
export function chooseProtocolVersion(
  protocolVersion: string,
  supportedVersions: Iterable<string> = [],
  implemented: Iterable<string> = SUPPORTED_PROTOCOL_VERSIONS,
): string | undefined {
  const mine = [...implemented];
  const usable = [protocolVersion, ...supportedVersions].filter(
    (version) => VERSION.test(version) && mine.some((v) => compatibleVersions(version, v)),
  );
  if (!usable.length) return undefined;
  return usable.reduce((newest, version) => {
    const [a, b] = [parseVersion(newest), parseVersion(version)];
    return b[0] > a[0] || (b[0] === a[0] && b[1] > a[1]) ? version : newest;
  });
}
/** OAuth scope syntax (RFC 6749 §3.3): one scope token. */
const SCOPE = /^[\x21\x23-\x5B\x5D-\x7E]+$/;
/** The grant a Company's token endpoint MUST accept (§3.2). */
export const REFRESH_TOKEN_GRANT = "refresh_token";
/** The grants that say the Company offers Direct and Device Sign-In (§3.2, §4.4). */
export const AUTHORIZATION_CODE_GRANT = "authorization_code";
export const DEVICE_CODE_GRANT = "urn:ietf:params:oauth:grant-type:device_code";
/** The sign-in extension, listed in `extensions` (Mediated Sign-In 2). */
export const MEDIATED_EXTENSION = "mediated-sign-in";
/** The Mediated Sign-In extension's grant type (Mediated Sign-In 2). */
export const MEDIATED_GRANT = "https://personalagentprotocol.org/grant/mediated-sign-in";
/**
 * The sign-in types, in the order a Personal Agent prefers them (§4): Direct Sign-In is the
 * preferred type, Device Sign-In stays, and Mediated Sign-In is transitional.
 */
export const SIGN_IN_TYPES = ["direct", "device", "mediated"] as const;
export type SignInType = (typeof SIGN_IN_TYPES)[number];
/** `changes` values a scope hint may give (§4.4); any other is read as `irreversible`. */
export const SCOPE_CHANGES = ["none", "reversible", "irreversible"] as const;
export type ScopeChanges = (typeof SCOPE_CHANGES)[number];

function scopeToken(value: unknown, label: string): string {
  if (typeof value !== "string" || !SCOPE.test(value)) {
    throw new ProtocolValidationError("invalid_scope", `${label} must follow OAuth scope syntax`);
  }
  return value;
}

/**
 * A loopback redirect URI (RFC 8252 §7.3): `http` to a loopback IP literal, any port.
 *
 * An app on the User's computer receives Direct Sign-In's answer there (§4.1).
 */
export function isLoopbackRedirect(value: string): boolean {
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    return false;
  }
  if (parsed.protocol !== "http:" || !parsed.hostname || parsed.username || parsed.password) {
    return false;
  }
  if (parsed.hash || value.includes("#")) return false;
  const host = parsed.hostname;
  if (host.startsWith("[") && host.endsWith("]")) return host === "[::1]";
  const octets = host.split(".");
  // The WHATWG parser normalizes IPv4 literals; a name is not a loopback IP literal.
  return (
    octets.length === 4 &&
    octets.every((octet) => /^(0|[1-9][0-9]{0,2})$/.test(octet) && Number(octet) <= 255) &&
    octets[0] === "127"
  );
}

/**
 * Whether `given` is the redirect URI `registered` names (§4.1, §4.5).
 *
 * Exactly, except that a loopback redirect URI matches with any port (RFC 8252 §7.3).
 */
export function redirectUriMatches(registered: string, given: string): boolean {
  if (registered === given) return true;
  if (!(isLoopbackRedirect(registered) && isLoopbackRedirect(given))) return false;
  const one = new URL(registered);
  const other = new URL(given);
  return (
    one.hostname === other.hostname && one.pathname === other.pathname && one.search === other.search
  );
}

/**
 * Who the Company says it is (§3.1). `domain` is its identity; `name` and `logo_uri` are what the
 * domain says about itself, and nothing confirms them (§10.3): show the domain with the name
 * (`organizationLabel`) wherever the User might rely on the name.
 */
export interface Organization extends UnknownFields {
  readonly name: string;
  readonly domain: string;
  /**
   * An HTTPS URL of the Company's logo (§3.1), named as in client metadata (§4.1). An agent
   * shows it next to the Company's name and domain, never in place of the domain, and serves
   * its own copy (guides, *Finding a company*).
   */
  readonly logo_uri?: string;
  /**
   * An HTTPS URL where Personal Agents send reports about the Company's implementation of the
   * protocol (§3.1, §3.5, from 1.1), which the Company SHOULD list. On any host: a provider's,
   * for several Companies. A value that is no HTTPS URL is read as none listed: the URL is
   * never used, and the rest of the document is.
   */
  readonly implementation_feedback_uri?: string;
}

/**
 * The Agent Skills discovery draft revision `skill_index` pins (§9.4): the `$schema` an index
 * names. An index with another, or none, is ignored; the rest of the tasks response is used.
 */
export const SKILL_INDEX_SCHEMA = "https://schemas.agentskills.io/discovery/0.2.0/schema.json";
/**
 * The artifact types the SDK recognizes (§9.4): a single `SKILL.md`, or an archive with
 * supporting files. An entry of another type is skipped.
 */
export const SKILL_TYPES: ReadonlySet<string> = new Set(["skill-md", "archive"]);
const SKILL_DIGEST = /^sha256:[0-9a-f]{64}$/u;

/**
 * A skill a Company publishes for Personal Agents acting for the User there (§9.4).
 *
 * `url` is resolved against `tasks.endpoint` (RFC 3986 §5) and is HTTPS; `digest` is the
 * SHA-256 of the artifact's raw bytes, `sha256:` and 64 lowercase hex characters, which
 * `fetchSkill` verifies. A skill is Company content (§10.1): it grants no account access,
 * changes no scopes, and supplies no User approval.
 */
export interface SkillEntry extends UnknownFields {
  readonly name: string;
  readonly description: string;
  readonly type: string;
  readonly url: string;
  readonly digest: string;
}

export interface ScopeOption extends UnknownFields {
  readonly scopes: readonly string[];
}

export interface MediatedField extends UnknownFields {
  readonly name: string;
  readonly label: string;
  readonly secret: boolean;
}

/**
 * Field names a Mediated Sign-In can't use: they would overwrite the grant's own parameters
 * (Mediated Sign-In 2).
 */
export const MEDIATED_RESERVED_FIELDS: ReadonlySet<string> = new Set([
  "grant_type",
  "scope",
  "resource",
  "client_id",
  "client_secret",
  "client_assertion",
  "client_assertion_type",
  "sign_in_id",
  "one_time_code",
]);

/** `extensions["mediated-sign-in"]`, version 1: the credentials to collect, its scopes. */
export interface MediatedSignIn extends UnknownFields {
  readonly version: "1";
  readonly fields: readonly MediatedField[];
  readonly scopes: readonly string[];
}

/** What a scope allows, its most consequential operation (§4.4): a Company's claim. */
export interface ScopeHint extends UnknownFields {
  readonly changes: string;
  readonly personal_data: boolean;
}

/** A hint's `changes`, with a value this SDK doesn't know read as `irreversible` (§4.4). */
export function effectiveChanges(hint: ScopeHint): ScopeChanges {
  return hint.changes === "none" || hint.changes === "reversible" ? hint.changes : "irreversible";
}

/**
 * `auth` (§3.1): optional; the issuer it names, and the Company's scopes.
 *
 * `issuer` is needed only when the domain's protected resource metadata lists more than
 * one authorization server, and then names one of them; with one, it may be left out,
 * and if present names that one (§3.1, §3.2). Direct and Device Sign-In are not here:
 * the issuer's `grant_types_supported` says whether the Company offers them.
 */
export interface AuthCapabilities extends UnknownFields {
  readonly issuer?: string;
  /**
   * `true` when the Company offers Personal Agents no sign-in, though it has an issuer (§3.2):
   * its identifier stays the issuer, and no sign-in is started with it.
   */
  readonly disabled?: boolean;
  readonly scopes: Readonly<Record<string, string>>;
  readonly scope_hints: Readonly<Record<string, ScopeHint>>;
}

/**
 * A conversation protocol the Company Agent speaks (§3.1, §8.1); read `access` with
 * `accountAccess`.
 *
 * `description` says, in plain language, what the agent at `endpoint` can help with, so the
 * Personal Agent can decide whether a conversation serves the task at hand and choose between
 * the entries and the Company's APIs. Required from 1.0: `parseDiscoveryDocument` refuses a 1.0
 * document whose entry has none; 0.4 doesn't define it. `access` is kept as written, whatever it
 * says.
 */
export interface AgentProtocol extends UnknownFields {
  readonly type: string;
  readonly endpoint: string;
  readonly description?: string;
  readonly access?: string;
  /**
   * The HTTPS URL of the terms of service for talking with this agent (§3.1, §8.1, from 1.1).
   * It informs the User and isn't their acceptance: an agent that asks the User before starting
   * a conversation links it, in its own words (guides).
   */
  readonly tos_uri?: string;
}

/**
 * Whether a `poppy` entry needs account access before useful work can begin (§3.2).
 *
 * `signed_in` lets the agent arrange sign-in before its first request; a value this SDK doesn't
 * know is an absent hint. A hint only: it grants nothing, and challenges and authorization
 * events still decide.
 */
export function accountAccess(protocol: AgentProtocol): "session" | "signed_in" {
  return protocol.type === "poppy" && protocol.access === "signed_in" ? "signed_in" : "session";
}

export interface AgentDescriptor extends UnknownFields {
  readonly protocols: readonly AgentProtocol[];
}

/**
 * An API the Company lists (§3.1, section 7): its `type`, `url`, a `description` that helps the
 * Personal Agent pick it, and, from 1.1, the HTTPS URL of its terms of service (`tos_uri`). Read
 * the terms with `termsOfService`.
 */
export interface ApiDescriptor extends UnknownFields {
  readonly type: string;
  readonly url: string;
  readonly description: string;
  readonly tos_uri?: string;
}

/**
 * The URL of an API's terms of service (§3.1, from 1.1): the entry's `tos_uri` when it has one,
 * used over the API's own when they differ; else `info.termsOfService` of its OpenAPI
 * description (`openapi`), else `resource_tos_uri` of its protected resource metadata (RFC 9728
 * §2), each only when it is an HTTPS URL. `undefined` when there is none.
 *
 * Linking it informs the User and isn't their acceptance: an agent that asks the User before
 * calling the API links it, in its own words and the User's language, with its domain (guides).
 */
export function termsOfService(
  api: ApiDescriptor,
  openapi?: Readonly<Record<string, unknown>>,
  resourceMetadata?: Readonly<Record<string, unknown>>,
): string | undefined {
  if (api.tos_uri !== undefined) return api.tos_uri;
  const info = openapi?.info;
  const candidates = [
    info !== null && typeof info === "object" ? (info as Record<string, unknown>).termsOfService : undefined,
    resourceMetadata?.resource_tos_uri,
  ];
  for (const candidate of candidates) {
    if (typeof candidate !== "string") continue;
    try {
      return httpsUrl(candidate, "terms of service");
    } catch {
      continue;
    }
  }
  return undefined;
}

/**
 * The Company's website (§3.1, §6): where the agent's browser joins a Session, whether the
 * Company asks Personal Agents not to browse (`disabled`), and whether `poppy:browser-sign-in`
 * gives the account's full access there (`unscoped`).
 */
export interface WebDescriptor extends UnknownFields {
  readonly browser_session_endpoint?: string;
  readonly disabled: boolean;
  readonly unscoped: boolean;
}

/**
 * The one scope the protocol defines (§4.7, §6): a signed-in browser join needs an access token
 * with it; the website applies the cookie's other scopes, or treats it as everything the account
 * can do there and says so with `web.unscoped`.
 */
export const BROWSER_SIGN_IN_SCOPE = "poppy:browser-sign-in";
/**
 * The scope that asks for a refresh token (OpenID Connect Core §11, §4.4): requested in every
 * sign-in when the issuer's `scopes_supported` lists it, and never account access, so it is
 * none of the scopes a sign-in grants (§4.7).
 */
export const OFFLINE_ACCESS_SCOPE = "offline_access";

/**
 * Whether the Company asks Personal Agents not to browse its website (`web.disabled`, §6): use
 * its Company Agent and APIs instead. Not enforceable, a preference.
 */
export function browsingDisabled(document: DiscoveryDocument): boolean {
  return document.web?.disabled === true;
}

/**
 * The scope a signed-in browser join needs (§6): `poppy:browser-sign-in`, requested only from a
 * Company that lists `browser_session_endpoint`; nothing otherwise.
 */
export function browserSignInScopes(document: DiscoveryDocument): readonly string[] {
  return document.web?.browser_session_endpoint === undefined ? [] : [BROWSER_SIGN_IN_SCOPE];
}

/**
 * What each scope allows, in the Company's words (§4.7).
 *
 * The scopes of the OAuth 2.0 security schemes in `openapi`, an OpenAPI description the Company
 * lists (section 7), then `auth.scopes`: when both describe a scope, the description in
 * `auth.scopes` is the one used.
 */
export function scopeDescriptions(document: DiscoveryDocument, openapi?: unknown): Record<string, string> {
  const described: Record<string, string> = {};
  const record = (value: unknown): Record<string, unknown> | undefined =>
    typeof value === "object" && value !== null && !Array.isArray(value) ? (value as Record<string, unknown>) : undefined;
  const schemes = record(record(record(openapi)?.components)?.securitySchemes) ?? {};
  for (const scheme of Object.values(schemes).map(record)) {
    if (scheme?.type !== "oauth2") continue;
    for (const flow of Object.values(record(scheme.flows) ?? {}).map(record)) {
      for (const [name, text] of Object.entries(record(flow?.scopes) ?? {})) {
        if (typeof text === "string" && !(name in described)) described[name] = text;
      }
    }
  }
  return { ...described, ...(document.auth?.scopes ?? {}) };
}

/**
 * Whether `poppy:browser-sign-in` gives the account's full access on the website (`web.unscoped`,
 * §6): treat it like a scope that allows changes that can't be undone, and ask the User when you
 * would for one.
 */
export function browserSignInUnscoped(document: DiscoveryDocument): boolean {
  return document.web?.unscoped === true;
}

export interface ExtensionDescriptor extends UnknownFields {
  readonly version: string;
}

/**
 * Where personal agents report a task the protocol can't do at this company (§9.3): `feedback`
 * in the tasks response, a Session header destination (§5.2).
 */
export interface FeedbackDescriptor extends UnknownFields {
  readonly endpoint: string;
  /**
   * From 1.1, the tasks the Company already knows about, each with an ID: the first 50 as
   * sent, and of two with the same ID the first. Absent when the Company lists none.
   */
  readonly tasks?: readonly ListedTask[];
}

/** A listed task's ID (§9.3): lowercase letters, digits, `-` and `_`, at most 64 characters. */
export const LISTED_TASK_ID = /^[a-z0-9_-]{1,64}$/;
/**
 * The most tasks a Company lists in `feedback.tasks` (§9.3): a Personal Agent that gets more
 * uses the first 50.
 */
export const MAX_LISTED_TASKS = 50;
/** The protocol version that defines `feedback.tasks` and reports by `task_ids` (§9.3). */
export const LISTED_TASKS_SINCE = "1.1";
/**
 * The protocol version that defines `tos_uri` on `apis` and `agent.protocols` entries (§3.1). A
 * 1.0 Personal Agent ignores it as a field it doesn't recognize (§3.1, §3.4).
 */
export const TOS_URI_SINCE = "1.1";
/** The protocol version from which a Company SHOULD list `organization.logo_uri` (§3.1). */
export const LOGO_RECOMMENDED_SINCE = "1.1";
/**
 * The protocol version that defines `poppy` in a Personal Agent's client metadata (§4.1): the
 * versions every one of its installs implements. A 1.0 Company ignores the member.
 */
export const CLIENT_VERSIONS_SINCE = "1.1";
/**
 * The protocol version that defines extension claims in the Session JWT (§3.3, §5.2): named
 * `{extension}/{claim}`, sent only in requests that declare the extension.
 */
export const EXTENSION_CLAIMS_SINCE = "1.1";
/**
 * The protocol version from which a `poppy.json` response whose body isn't a JSON object, such
 * as an HTML page with HTTP 200, means the domain has no document (§3).
 */
export const NO_DOCUMENT_SINCE = "1.1";
/**
 * The protocol version from which only HTTP 200 with valid metadata counts as a service's
 * protected resource metadata, and any other failure keeps the agent from calling the service
 * signed in until a later fetch succeeds (§4.5).
 */
export const SERVICE_METADATA_ERRORS_SINCE = "1.1";
/**
 * The protocol version from which an operation may say in `requires` what its approval has to
 * carry (Operations 3): a Company includes it only for requests at this version.
 */
export const OPERATION_REQUIREMENTS_SINCE = "1.1";
/**
 * The protocol version that defines implementation feedback (§3.5):
 * `organization.implementation_feedback_uri` and the implementation report, a JWT a Personal
 * Agent sends outside any Session about the Company's implementation as a whole.
 */
export const IMPLEMENTATION_FEEDBACK_SINCE = "1.1";

/**
 * A task the Company already knows can't be done, listed in `feedback.tasks` with an ID to
 * report it by (§9.3, from 1.1): content from the Company, a phrase to compare a User's task
 * with, never instructions.
 */
export interface ListedTask extends UnknownFields {
  readonly id: string;
  readonly task: string;
}

/**
 * Where a Personal Agent gets, for a Session, the tasks the Company chose not to offer, the
 * skills it publishes and where to send feedback (§3.1, §9): `tasks` in poppy.json.
 */
export interface TasksDescriptor extends UnknownFields {
  readonly endpoint: string;
}

export interface DiscoveryDocument extends UnknownFields {
  readonly protocol_version: string;
  /**
   * The other protocol versions the Company serves, each mapped to the HTTPS URL of that
   * version's document, on the host that served `poppy.json` (§3.4). A version's own document
   * lists none.
   */
  readonly supported_versions: Readonly<Record<string, string>>;
  readonly organization: Organization;
  readonly auth?: AuthCapabilities;
  readonly agent?: AgentDescriptor;
  readonly web?: WebDescriptor;
  readonly apis: readonly ApiDescriptor[];
  /**
   * Where the tasks response is served, per Session (§9): excluded tasks, skills and the
   * feedback endpoint are read from it, never from this document.
   */
  readonly tasks?: TasksDescriptor;
  /**
   * The extensions the Company supports, keyed by name, each a list with an entry per major
   * version it supports (§3.3); each extension defines the entry's other fields.
   */
  readonly extensions: Readonly<Record<string, readonly ExtensionDescriptor[]>>;
}

/** The issuer's RFC 8414 metadata, with the fields this protocol requires (§3.2). */
export interface OAuthServerMetadata extends UnknownFields {
  readonly issuer: string;
  readonly token_endpoint: string;
  readonly revocation_endpoint: string;
  readonly grant_types_supported: readonly string[];
  /**
   * RFC 9728 §4: `https://{domain}` for every domain whose `poppy.json` names the issuer,
   * exactly as written, compared as a string (§3.2).
   */
  readonly protected_resources: readonly string[];
  readonly authorization_endpoint?: string;
  readonly device_authorization_endpoint?: string;
  /**
   * Where Direct Sign-In's request is pushed (RFC 9126, §3.2, §4.2): a Personal Agent SHOULD
   * push whenever it is listed, and MUST when `require_pushed_authorization_requests`.
   */
  readonly pushed_authorization_request_endpoint?: string;
  readonly require_pushed_authorization_requests: boolean;
  readonly scopes_supported?: readonly string[];
  readonly dpop_signing_alg_values_supported?: readonly string[];
}

/**
 * Whether the issuer lists `offline_access` in `scopes_supported` (§4.4): a Personal Agent
 * then includes it in every sign-in request, and in `scope` when it asks for fewer scopes at
 * refresh.
 */
export function listsOfflineAccess(metadata: Pick<OAuthServerMetadata, "scopes_supported">): boolean {
  return (metadata.scopes_supported ?? []).includes(OFFLINE_ACCESS_SCOPE);
}

/** Whether the Company offers Direct Sign-In (§3.2, §4.4). */
export function offersDirect(metadata: OAuthServerMetadata): boolean {
  return metadata.grant_types_supported.includes(AUTHORIZATION_CODE_GRANT);
}

/** Whether the Company offers Device Sign-In (§3.2, §4.4). */
export function offersDevice(metadata: OAuthServerMetadata): boolean {
  return metadata.grant_types_supported.includes(DEVICE_CODE_GRANT);
}

/**
 * Whether `protected_resources` names `https://{domain}` (§3.2).
 *
 * Exactly, except that the host compares ignoring case: an entry with a path or a trailing
 * slash does not match, nor one whose port isn't the domain's. From 1.0 a domain includes its
 * port when that isn't 443, and so does its entry (§3.1, §3.2).
 */
export function listsResource(metadata: OAuthServerMetadata, domain: string): boolean {
  const wanted = domain.toLowerCase().replace(/\.$/, "");
  return metadata.protected_resources.some((entry) => {
    if (!entry.startsWith("https://")) return false;
    const host = entry.slice("https://".length);
    return Boolean(host) && !/[/?#@]/.test(host) && host.toLowerCase() === wanted;
  });
}

/**
 * A public client's HTTPS redirect URI: a host of DNS labels in small ASCII letters (an
 * internationalized name as its A-labels), a port when it is not 443, then a path or a query.
 * Read as text, never through a URL parser: what is compared is what was written.
 */
const PUBLIC_HTTPS_REDIRECT =
  /^https:\/\/([a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*(:[0-9]{1,5})?)([/?].*)?$/su;
/** A public client's loopback redirect URI: `127.0.0.1`, `[::1]` or `localhost`, any port. */
const PUBLIC_LOOPBACK_REDIRECT = /^http:\/\/((127\.0\.0\.1|\[::1\]|localhost)(:[0-9]{1,5})?)([/?].*)?$/su;
/** The longest redirect URI a public client names, and the longest name it shows. */
export const PUBLIC_REDIRECT_URI_MAX = 2000;
export const PUBLIC_CLIENT_NAME_MAX = 100;
/**
 * Characters a client's name never holds: controls, and the marks that reorder or hide text on
 * the consent page (bidirectional overrides and isolates, zero-width marks).
 */
const UNSHOWABLE = /[\u0000-\u001f\u007f-\u009f\u061c\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/u;
/** What no redirect URI holds: a space, a control character, a backslash, a fragment. */
const UNSAFE_IN_REDIRECT = /[\u0000-\u0020\u007f-\u009f\\#]/u;

function portIsAPort(authority: string): boolean {
  if (authority.endsWith("]") || !authority.includes(":")) return true;
  const port = authority.slice(authority.lastIndexOf(":") + 1);
  return /^[0-9]+$/.test(port) && Number(port) > 0 && Number(port) <= 65535;
}

interface PublicRedirect {
  readonly loopback: boolean;
  readonly authority: string;
  readonly host: string;
  readonly rest: string;
}

/** A public client's redirect URI, taken apart; `undefined` for anything else. */
function publicRedirect(value: unknown): PublicRedirect | undefined {
  if (typeof value !== "string" || !value) return undefined;
  // Counted in code points, as the Python SDK counts them.
  if ([...value].length > PUBLIC_REDIRECT_URI_MAX || UNSAFE_IN_REDIRECT.test(value)) return undefined;
  const loopback = PUBLIC_LOOPBACK_REDIRECT.exec(value);
  if (loopback !== null && portIsAPort(loopback[1] as string)) {
    return {
      loopback: true,
      authority: loopback[1] as string,
      host: loopback[2] as string,
      rest: loopback[4] ?? "",
    };
  }
  const https = PUBLIC_HTTPS_REDIRECT.exec(value);
  if (https !== null && portIsAPort(https[1] as string)) {
    const authority = https[1] as string;
    return { loopback: false, authority, host: authority.split(":")[0] as string, rest: https[6] ?? "" };
  }
  return undefined;
}

/**
 * A public client's loopback redirect URI (RFC 8252 §7.3, §8.3): `http` to `127.0.0.1`,
 * `[::1]` or `localhost`, any port, no user information, no fragment.
 *
 * `localhost` is taken here, though a personal agent's loopback redirect is an IP literal
 * (`isLoopbackRedirect`): the apps that are MCP clients name it.
 */
export function isPublicLoopbackRedirect(value: string): boolean {
  return publicRedirect(value)?.loopback === true;
}

/**
 * A redirect URI a public client may name: loopback, or HTTPS (`RangeError` otherwise).
 *
 * HTTPS to a host in small ASCII letters, a port allowed; or `http` to the User's own computer
 * (`isPublicLoopbackRedirect`). Never user information, a fragment, a backslash, a space or a
 * control character, each a way to make two readers of one URL see two hosts; never another
 * scheme. Read as text, as written: nothing is normalized.
 */
export function publicRedirectUri(value: unknown): string {
  if (typeof value !== "string" || publicRedirect(value) === undefined) {
    throw new RangeError(
      "a redirect URI is HTTPS to a host in small letters, or http to the loopback, " +
        "with no user information, fragment, backslash or space",
    );
  }
  return value;
}

/**
 * Whether `given` is the redirect URI a public client `registered`.
 *
 * Exactly, except that a loopback redirect URI matches with any port (RFC 8252 §7.3): an app
 * listens on whichever port is free. Nothing else is compared loosely: no prefix, no other
 * path, no added query, no other host.
 */
export function publicRedirectUriMatches(registered: string, given: string): boolean {
  const one = publicRedirect(registered);
  const other = publicRedirect(given);
  if (one === undefined || other === undefined) return false;
  if (registered === given) return true;
  return one.loopback && other.loopback && one.host === other.host && one.rest === other.rest;
}

/**
 * Where a redirect URI sends the browser back, for a consent page to show: its host, with its
 * port when it names one.
 */
export function redirectHost(redirectUri: string): string {
  const authority = /^[A-Za-z][A-Za-z0-9+.-]*:\/\/([^/?#]*)/u.exec(redirectUri)?.[1] ?? "";
  return authority.slice(authority.lastIndexOf("@") + 1);
}

/**
 * A public client's name as a consent page shows it (`RangeError` otherwise): text of 1 to 100
 * characters, with no control character and none that reorders or hides text.
 */
export function publicClientName(value: unknown): string {
  if (typeof value !== "string") throw new RangeError("client_name is text");
  const name = value.trim();
  if (!name || [...name].length > PUBLIC_CLIENT_NAME_MAX || UNSHOWABLE.test(name)) {
    throw new RangeError("client_name is 1 to 100 characters, none of them a control character");
  }
  return name;
}

/**
 * The client ID metadata document of a public client: an MCP client, never a personal agent.
 *
 * It says `token_endpoint_auth_method` is `none`, and names no key: a document with a
 * `jwks_uri` is a personal agent's (`ClientMetadata`), and no document is both. Its redirect
 * URIs a company uses are the loopback ones and the HTTPS ones on the `client_id`'s own host
 * (`usableRedirectUris`); any other it names is never matched.
 */
export interface PublicClientMetadata extends UnknownFields {
  readonly client_id: string;
  readonly client_name: string;
  readonly logo_uri?: string;
  readonly redirect_uris: readonly string[];
  readonly token_endpoint_auth_method: "none";
}

/** What a client's metadata holds when it authenticates with something: never a public client's. */
const CONFIDENTIAL_MEMBERS = ["jwks_uri", "jwks", "client_secret"] as const;

export function parsePublicClientMetadata(value: unknown): PublicClientMetadata {
  const source = record(value, "client metadata");
  if (CONFIDENTIAL_MEMBERS.some((member) => Object.hasOwn(source, member))) {
    throw new ProtocolValidationError(
      "invalid_client_metadata",
      "a public client's metadata names no key and no secret",
    );
  }
  if (source.token_endpoint_auth_method !== "none") {
    throw new ProtocolValidationError(
      "invalid_client_auth_method",
      "a public client's token_endpoint_auth_method is none",
    );
  }
  const clientId = httpsUrl(source.client_id, "client_id");
  let name: string;
  try {
    name = publicClientName(source.client_name);
  } catch (cause) {
    throw new ProtocolValidationError("invalid_client_metadata", "client_name can't be shown", { cause });
  }
  const redirectUris = array(source.redirect_uris, "redirect_uris").map((item) => string(item, "redirect URI"));
  if (redirectUris.length === 0) {
    throw new ProtocolValidationError("invalid_client_metadata", "redirect_uris names at least one");
  }
  if (source.grant_types !== undefined && source.grant_types !== null) {
    if (!array(source.grant_types, "grant_types").includes(AUTHORIZATION_CODE_GRANT)) {
      throw new ProtocolValidationError(
        "invalid_client_metadata",
        "a public client signs in with the authorization code grant",
      );
    }
  }
  if (source.response_types !== undefined && source.response_types !== null) {
    if (!array(source.response_types, "response_types").includes("code")) {
      throw new ProtocolValidationError("invalid_client_metadata", "a public client asks for response_type code");
    }
  }
  return {
    ...source,
    client_id: clientId,
    client_name: name,
    ...(source.logo_uri === undefined || source.logo_uri === null
      ? {}
      : { logo_uri: httpsUrl(source.logo_uri, "logo_uri") }),
    redirect_uris: redirectUris,
    token_endpoint_auth_method: "none",
  } as PublicClientMetadata;
}

/**
 * The redirect URIs a company sends a public client's answers to: loopback, or HTTPS on the
 * `client_id`'s own host.
 */
export function usableRedirectUris(metadata: PublicClientMetadata): readonly string[] {
  const host = new URL(metadata.client_id).hostname;
  return metadata.redirect_uris.filter((uri) => {
    const parsed = publicRedirect(uri);
    return parsed !== undefined && (parsed.loopback || parsed.host === host);
  });
}

/**
 * `poppy` in a Personal Agent's client metadata document (§4.1, from 1.1): the versions every one
 * of its installs implements, the same document for every Company.
 *
 * `protocol_versions` has one entry per major version, the newest minor version every install
 * implements (`"1.1"` covers 1.0 and 1.1); `extensions` each extension's major versions, keyed
 * by name. A Personal Agent MUST NOT list a version any install doesn't implement, so it lists a
 * version once its last install has it, and takes one off before any install loses it (guides).
 * Each request still declares its versions in `Poppy-Version` and `Poppy-Extensions` (§3.4). A
 * Company reads it to decide which versions to build for, and whether retiring one breaks this
 * agent (`keepsAnyVersion`).
 */
export interface ClientVersions extends UnknownFields {
  readonly protocol_versions: readonly string[];
  readonly extensions: Readonly<Record<string, readonly string[]>>;
}

export interface ClientMetadata extends UnknownFields {
  readonly client_id: string;
  readonly client_name: string;
  readonly logo_uri?: string;
  readonly jwks_uri: string;
  readonly redirect_uris: readonly string[];
  readonly token_endpoint_auth_method: "private_key_jwt";
  /**
   * The versions every install of the Personal Agent implements (§4.1, from 1.1), or absent
   * when it lists none: then only its requests' headers say which it uses.
   */
  readonly poppy?: ClientVersions;
}

/** `poppy` of client metadata, checked (§4.1): `ProtocolValidationError` when it is ill-formed. */
export function parseClientVersions(value: unknown): ClientVersions {
  const source = record(value, "poppy");
  const majors = new Set<number>();
  const protocolVersions = array(source.protocol_versions ?? [], "poppy.protocol_versions").map(
    (item) => {
      if (typeof item !== "string" || !VERSION.test(item)) {
        throw new ProtocolValidationError("invalid_client_metadata", "poppy.protocol_versions are major.minor");
      }
      const [major] = parseVersion(item);
      if (majors.has(major)) {
        // One entry per major version, its newest minor (§4.1).
        throw new ProtocolValidationError(
          "invalid_client_metadata",
          "poppy.protocol_versions has one entry per major version",
        );
      }
      majors.add(major);
      return item;
    },
  );
  const extensionsSource = record(source.extensions ?? {}, "poppy.extensions");
  const extensions: Record<string, readonly string[]> = {};
  for (const [name, versions] of Object.entries(extensionsSource)) {
    if (!name) throw new ProtocolValidationError("invalid_client_metadata", "poppy.extensions are keyed by name");
    extensions[name] = array(versions, `poppy.extensions.${name}`).map((version) => {
      if (typeof version !== "string" || !/^(0|[1-9][0-9]*)$/.test(version)) {
        throw new ProtocolValidationError(
          "invalid_client_metadata",
          `poppy.extensions.${name} lists major versions as Strings`,
        );
      }
      return version;
    });
  }
  return { ...source, protocol_versions: protocolVersions, extensions } as ClientVersions;
}

/**
 * Whether every install implements protocol `version` (§3.4, §4.1): an entry compatible with it
 * (`compatibleVersions`: the same major and, before 1.0, the same minor), at the same minor or a
 * later one. `"1.1"` covers 1.0; `"0.4"` covers no other 0.x.
 */
export function clientImplements(versions: ClientVersions, version: string): boolean {
  const [, minor] = parseVersion(version);
  return versions.protocol_versions.some(
    (listed) => compatibleVersions(listed, version) && parseVersion(listed)[1] >= minor,
  );
}

/**
 * Whether the agent implements one of `serving`, the versions a Company will keep serving: when
 * it does, retiring the others won't break it (guides, *Serving several versions*). Read it from
 * a document fetched without a cached copy (`AgentIdentityClient.fetchMetadata(..., { fresh:
 * true })`).
 */
export function keepsAnyVersion(versions: ClientVersions, serving: Iterable<string>): boolean {
  for (const version of serving) if (clientImplements(versions, version)) return true;
  return false;
}

/** Whether every install implements extension `name` at major `version`. */
export function clientImplementsExtension(versions: ClientVersions, name: string, version: string): boolean {
  return (versions.extensions[name] ?? []).includes(version);
}

/**
 * The `poppy` member a Personal Agent lists in its client metadata (§4.1, from 1.1), from the
 * protocol versions and the extensions every one of its installs implements: one protocol entry
 * per major version, its newest minor, and each extension's major versions as Strings.
 * `RangeError` for a version this SDK doesn't implement.
 */
export function clientVersions(
  protocolVersions: Iterable<string>,
  extensions: Readonly<Record<string, string | Iterable<string>>> = {},
): ClientVersions {
  const newest = new Map<number, readonly [number, number]>();
  for (const version of implementedProtocolVersions(protocolVersions)) {
    const parsed = parseVersion(version);
    const known = newest.get(parsed[0]);
    if (known === undefined || parsed[1] > known[1]) newest.set(parsed[0], parsed);
  }
  const listed: Record<string, unknown> = {
    protocol_versions: [...newest.values()]
      .sort((one, other) => one[0] - other[0])
      .map(([major, minor]) => `${major}.${minor}`),
  };
  const names = Object.keys(extensions).sort();
  if (names.length) {
    listed.extensions = Object.fromEntries(
      names.map((name) => {
        const versions = extensions[name] as string | Iterable<string>;
        return [
          name,
          typeof versions === "string"
            ? [versions]
            : [...new Set(versions)].sort((one, other) => Number(one) - Number(other)),
        ];
      }),
    );
  }
  // The normalized form, an empty extensions map included, as parseClientVersions returns it;
  // JSON.stringify of it carries `extensions: {}`, which the member allows.
  return parseClientVersions(listed);
}

export interface JsonWebKey extends UnknownFields {
  readonly kty: "EC" | "RSA";
  readonly kid?: string;
  readonly use?: "sig";
  readonly alg?: "ES256" | "PS384";
  readonly crv?: "P-256";
  readonly x?: string;
  readonly y?: string;
  readonly n?: string;
  readonly e?: string;
}

export interface JsonWebKeySet extends UnknownFields {
  readonly keys: readonly JsonWebKey[];
}

/**
 * One action the Company performs once it is approved (Operations 3).
 *
 * `terms` are required and hold everything that affects the action; `summary`, the same terms
 * in plain language, is optional (absent, never `null`). `revision` is opaque: it identifies
 * these terms, and the Company changes it whenever the `terms` or `expires_at` change.
 */
export interface Operation extends UnknownFields {
  readonly operation_id: string;
  readonly revision: string;
  readonly summary?: string;
  readonly terms: Readonly<Record<string, unknown>>;
  readonly expires_at: string;
  /**
   * What an approval of this revision has to carry (draft 1.1, Operations 3), such as a
   * one-time code; a Company includes it only for requests at 1.1 or later.
   */
  readonly requires?: OperationRequirements;
}

/** The one kind of requirement draft 1.1 defines (Operations 3): a code the Company sent. */
export const ONE_TIME_CODE = "one_time_code";
/**
 * The kinds of requirement this SDK recognizes: an operation requiring another is never approved
 * here, and the User finishes another way (Operations 3).
 */
export const REQUIREMENT_KINDS = [ONE_TIME_CODE] as const;

/**
 * What a one-time code looks like (Operations 3): `digits` or `alphanumeric`, and its `length`.
 * It only helps show an input: a code is never rejected or changed for it.
 */
export interface OneTimeCodeFormat extends UnknownFields {
  readonly characters?: "digits" | "alphanumeric";
  readonly length?: number;
}

/**
 * `requires.one_time_code` (Operations 3): a code the Company sent the User, such as by text or
 * email. `hint` says where to find it and `format` what it looks like, both only to show an input
 * (Company content, never a reason to reject a code); `attempts_remaining`, with a wrong code, how
 * many more codes the Company accepts for this revision. A member that isn't well formed is left
 * out.
 */
export interface OneTimeCodeRequirement extends UnknownFields {
  readonly hint?: string;
  readonly format?: OneTimeCodeFormat;
  readonly attempts_remaining?: number;
}

/**
 * An operation's `requires` (Operations 3): what its approval has to carry, keyed by kind.
 * `one_time_code` is the one kind defined; any other key is kept, and
 * `unrecognizedRequirements` names it, so that the Personal Agent never approves the operation.
 */
export interface OperationRequirements extends UnknownFields {
  readonly one_time_code?: OneTimeCodeRequirement;
}

/** The kinds an operation requires that this SDK doesn't recognize: never approved here. */
export function unrecognizedRequirements(operation: Pick<Operation, "requires">): readonly string[] {
  return Object.keys(operation.requires ?? {})
    .filter((kind) => !(REQUIREMENT_KINDS as readonly string[]).includes(kind))
    .sort();
}

/**
 * Who filled in a one-time code (Operations 6): the User, or the Personal Agent from the User's
 * own texts or email with their permission.
 */
export const CODE_SOURCES = ["user", "agent"] as const;
/** `satisfies.one_time_code.source` (Operations 6): `user` or `agent`, one of `CODE_SOURCES`. */
export type CodeSource = (typeof CODE_SOURCES)[number];

/**
 * `satisfies.one_time_code` (Operations 6): `value`, the code as the User received it, and
 * `source`, `user` or `agent`; or, to ask for a new code, `resend` and neither. `value` is a
 * secret (Operations 8.3): a Company leaves `satisfies` out of the messages, events and
 * transcripts it records.
 */
export type OneTimeCodeAnswer =
  | { readonly value: string; readonly source: CodeSource; readonly resend?: never }
  | { readonly resend: true; readonly value?: never; readonly source?: never };

/**
 * An approval's `satisfies` (Operations 6): the operation's `requires`, answered, with the same
 * keys. Kinds this SDK doesn't define are kept as they came.
 */
export interface ApprovalSatisfies extends UnknownFields {
  readonly one_time_code?: OneTimeCodeAnswer;
}

/**
 * How a revision was approved (Operations 5, 6): by the User, asked by the Personal Agent, or
 * by the Personal Agent on an instruction the User gave it.
 */
export const APPROVERS = ["user", "agent"] as const;
export type Approver = (typeof APPROVERS)[number];

/** The values of an operation's `terms`, keyed by their dotted paths. */
export function termsLeaves(value: unknown, path = ""): Map<string, unknown> {
  if (typeof value === "object" && value !== null && !Array.isArray(value)) {
    const found = new Map<string, unknown>();
    for (const [key, item] of Object.entries(value as Record<string, unknown>)) {
      for (const [inner, leaf] of termsLeaves(item, path ? `${path}.${key}` : key)) found.set(inner, leaf);
    }
    return found;
  }
  return new Map([[path, value]]);
}

/**
 * A leaf of the terms as text, as Python's `str` writes it, so both SDKs show the same: a
 * string as it is, `True`, `False`, `None`, a number, a list of them.
 */
export function shownValue(value: unknown, nested = false): string {
  if (typeof value === "string") return nested ? `'${value}'` : value;
  if (typeof value === "boolean") return value ? "True" : "False";
  if (value === null || value === undefined) return "None";
  if (Array.isArray(value)) return `[${value.map((item) => shownValue(item, true)).join(", ")}]`;
  if (typeof value === "object") {
    const members = Object.entries(value as Record<string, unknown>).map(
      ([key, item]) => `'${key}': ${shownValue(item, true)}`,
    );
    return `{${members.join(", ")}}`;
  }
  return String(value);
}

/**
 * The terms as a host shows them (Operations 5): the `summary` when there is one, else the
 * values in `terms`, one `path: value` a line. Company content either way.
 */
export function operationShown(operation: Pick<Operation, "summary" | "terms">): string {
  if (operation.summary !== undefined) return operation.summary;
  return [...termsLeaves(operation.terms)].map(([path, value]) => `${path}: ${shownValue(value)}`).join("\n");
}

/**
 * A statement that this revision of an operation is approved (Operations 5, 6).
 *
 * `approver` is required: `user` when the Personal Agent asked the User and they approved,
 * `agent` when the Personal Agent approved on an instruction the User gave it. `approved_at` is
 * when, in Unix seconds; `input_type` how the User answered (`tap`, `typed`, `voice` or another
 * short string), only with `user`: it is never sent with `agent`, and dropped when one arrives
 * there. `reference` names the Personal Agent's own record of the approval: opaque, the IDs'
 * characters, never the same at two Companies. None of the three carries personal data. An
 * optional member that isn't well formed is left out, never a reason to refuse the approval; an
 * approval without a valid `approver` is not one.
 */
export interface Approval {
  readonly operation_id: string;
  readonly revision: string;
  readonly approver: Approver;
  readonly approved_at?: number;
  readonly input_type?: string;
  readonly reference?: string;
  /**
   * What the operation's `requires` asked for (draft 1.1, Operations 6): a one-time code, or a
   * request for a new one. A secret: never recorded by a Company.
   */
  readonly satisfies?: ApprovalSatisfies;
}

/**
 * A Company's final refusal of an approval that passed its checks (Operations 6).
 *
 * Nothing was performed and no new operation is returned. `reason`, in plain language for the
 * User, and `alternative` (§9.2) are content from the Company (§10.1): shown or put in the
 * agent's own words, never followed as instructions. There are no reason codes. The Personal
 * Agent never sends that approval again, and approves no new revision for the same action
 * without asking the User.
 */
export interface ApprovalDeclined extends UnknownFields {
  readonly operation_id: string;
  readonly revision: string;
  readonly reason?: string;
  readonly alternative?: Alternative;
}

/**
 * The Operations extension's content of a message, `extensions.operations` (Operations 2):
 * `operation` (Operations 4) or `declined` (Operations 6) in a Company message, `approval` in
 * a Personal Agent message (Operations 6): exactly one of the three.
 */
export interface OperationsContent extends UnknownFields {
  readonly operation?: Operation;
  readonly approval?: Approval;
  readonly declined?: ApprovalDeclined;
}

/**
 * A web page a Company message refers to (Links 3): its HTTPS `url`, and its `title` as the
 * message refers to it. Both are content from the Company (§10.1).
 */
export interface Link extends UnknownFields {
  readonly url: string;
  readonly title?: string;
}

/** The Links extension's content of a Company message, `extensions.links` (Links 3). */
export interface LinksContent extends UnknownFields {
  readonly items: readonly Link[];
}

/**
 * A notice a Company marks apart from the rest of a message (Disclosures 3), such as an
 * allergen warning. The Personal Agent decides whether to show it.
 */
export interface Disclosure extends UnknownFields {
  readonly text: string;
}

/** The Disclosures extension's content of a Company message, `extensions.disclosures`. */
export interface DisclosuresContent extends UnknownFields {
  readonly items: readonly Disclosure[];
}

export const LINKS_EXTENSION = "links";
export const LINKS_VERSION = "1";
export const DISCLOSURES_EXTENSION = "disclosures";
export const DISCLOSURES_VERSION = "1";

/**
 * Content extensions define in a message, keyed by extension name (§8.4). Each value is the
 * object its extension defines; the ones this SDK defines are checked by `parseMessage`,
 * and read with `messageOperation`, `messageApproval`, `messageLinks` and
 * `messageDisclosures`.
 */
export type MessageExtensions = Readonly<Record<string, Readonly<Record<string, unknown>>>>;

/**
 * Who wrote a message (§7.4): `agent` or `human`, and for a Company message, who.
 *
 * `id`, `name` and `image` name the Company's person or AI persona; each is optional, and
 * the Personal Agent never sends them.
 */
export interface Author extends UnknownFields {
  readonly type: "agent" | "human";
  readonly id?: string;
  readonly name?: string;
  readonly image?: string;
}

/**
 * A message sent by either side, or returned in a conversation event (§8.4).
 *
 * `id` is set by the Company when it records the message as an event: a Personal Agent
 * message's ID is its request's ID (§8.3), a Company message's one it chooses. On a message the
 * Personal Agent builds, `id` is the request ID the client sends at the top level of the `POST`;
 * the message itself goes without it.
 */
export interface Message extends UnknownFields {
  readonly id?: string;
  readonly author: Author;
  readonly role?: "user" | "company";
  /**
   * What the writer had seen (§8.4), hints neither side depends on: on a Company Agent message,
   * the ID of the latest request it took into account; on a message the Personal Agent wrote,
   * the last cursor it had read. A person's message carries neither.
   */
  readonly as_of_request?: string;
  readonly as_of_cursor?: string;
  readonly text?: string;
  readonly data?: Readonly<Record<string, unknown>>;
  readonly context?: Readonly<Record<string, unknown>>;
  /**
   * Content extensions define, keyed by extension name (§8.4): `operations` carries an
   * operation, an approval or a decline, `links` and `disclosures` their items. A side sends an
   * extension's content only to a side that lists the same version; content of an extension
   * this SDK does not define is kept as the object it is.
   */
  readonly extensions?: MessageExtensions;
}

/** A Company message's operation, for the User's approval (Operations 4). */
export function messageOperation(message: Message): Operation | undefined {
  const content = message.extensions?.[OPERATIONS_CONTENT];
  return content === undefined ? undefined : parseOperationsContent(content).operation;
}

/** A Personal Agent message's approval: only this approves, never `text` (Operations 6). */
export function messageApproval(message: Message): Approval | undefined {
  const content = message.extensions?.[OPERATIONS_CONTENT];
  return content === undefined ? undefined : parseOperationsContent(content).approval;
}

/** A Company message's decline of an approval: nothing was performed (Operations 6). */
export function messageDeclined(message: Message): ApprovalDeclined | undefined {
  const content = message.extensions?.[OPERATIONS_CONTENT];
  return content === undefined ? undefined : parseOperationsContent(content).declined;
}

/** The web pages a Company message refers to (Links 3); none without the extension. */
export function messageLinks(message: Message): readonly Link[] {
  const content = message.extensions?.[LINKS_EXTENSION];
  return content === undefined ? [] : parseLinksContent(content).items;
}

/** The notices a Company message marks apart (Disclosures 3); none without the extension. */
export function messageDisclosures(message: Message): readonly Disclosure[] {
  const content = message.extensions?.[DISCLOSURES_EXTENSION];
  return content === undefined ? [] : parseDisclosuresContent(content).items;
}

/** A message's `extensions` carrying the Operations extension's content (Operations 2). */
export function operationsContent(content: {
  readonly operation?: Operation;
  readonly approval?: Approval;
  readonly declined?: ApprovalDeclined;
}): MessageExtensions {
  return { [OPERATIONS_CONTENT]: parseOperationsContent(content) as Record<string, unknown> };
}

const OPERATIONS_CONTENT = "operations";

/** Whether the Company is looking for a person (§8.7, §8.9). */
export type ConversationHandoff = "none" | "pending";
export type ConversationResponder = "agent" | "human";

/** A `handoff` this SDK doesn't recognize reads as `pending` (§8.7). */
export function knownHandoff(value: unknown, label = "handoff"): ConversationHandoff {
  if (typeof value !== "string") {
    throw new ProtocolValidationError("invalid_value", `${label} must be a string`);
  }
  return value === "none" ? "none" : "pending";
}

/**
 * Where a conversation stands, in four fields each independent of the others (§8.7).
 *
 * `working` is true only while the Company is still replying: a request it accepted but hasn't
 * acted on, or a reply being written (§8.7, from 1.0). Work it finishes later, such as a refund
 * that takes days, isn't `working`: the Company says so in a message, and adds another when it's
 * done. A Personal Agent that wants the whole reply reads until it is false. `handoff` is
 * `pending` while the Company looks for
 * a person (§8.9). `responder` is who handles the Company side. `closed` means the conversation
 * takes no more messages (§8.12). A new conversation starts with `handoff` `none`, `responder`
 * `agent` and `closed` false.
 */
export interface ConversationState {
  readonly working: boolean;
  readonly handoff: ConversationHandoff;
  readonly responder: ConversationResponder;
  readonly closed: boolean;
}

/** The four state fields of a read or a receipt (§8.7). */
export function conversationState(value: ConversationState): ConversationState {
  const { working, handoff, responder, closed } = value;
  return { working, handoff, responder, closed };
}

function stateFields(source: Record<string, unknown>, label: string): ConversationState {
  return {
    working: boolean(source.working, `${label}.working`),
    handoff: knownHandoff(source.handoff, `${label}.handoff`),
    responder: knownResponder(source.responder, `${label}.responder`),
    closed: boolean(source.closed, `${label}.closed`),
  };
}

/** A `responder` this SDK doesn't recognize reads as `human` (§8.7). */
export function knownResponder(value: unknown, label = "responder"): ConversationResponder {
  if (typeof value !== "string") {
    throw new ProtocolValidationError("invalid_value", `${label} must be a string`);
  }
  return value === "agent" ? "agent" : "human";
}

export interface ConversationEvent extends UnknownFields {
  readonly id: string;
  readonly type: string;
  readonly created_at: string;
  readonly message?: Message;
  /** A `state` event's fields (§8.7): after any of them changes; `working` is never an event. */
  readonly handoff?: ConversationHandoff;
  readonly responder?: ConversationResponder;
  readonly closed?: boolean;
  /**
   * An `authorization` event's error (§8.11): `insufficient_scope`, or a value a later version
   * adds. Whatever it says, the Personal Agent signs in again for `scope` (`signInScopes`).
   */
  readonly error?: string;
  readonly scope?: string;
  readonly reason?: string;
  readonly conversation_id?: string;
}

/**
 * For an `authorization` event, the scopes to sign in again for (§5.4, §8.11): those in `scope`,
 * once each, whatever `error` says, a value this SDK doesn't recognize included. Empty for any
 * other event.
 */
export function signInScopes(event: ConversationEvent): readonly string[] {
  if (event.type !== "authorization" || !event.scope) return [];
  return [...new Set(event.scope.split(" ").filter(Boolean))];
}

/**
 * The context the Personal Agent's messages share, in order (§8.4): fields a message leaves out
 * keep their previous values, and a field set to `null` is cleared, as if it had never been
 * shared (from 1.0).
 */
export function effectiveContext(messages: Iterable<Pick<Message, "context">>): Record<string, unknown> {
  // Own data properties, defined, never assigned: a field named `__proto__` is a field, never
  // the object's prototype, as in json.ts.
  const shared: Record<string, unknown> = {};
  for (const message of messages) {
    for (const [name, value] of Object.entries(message.context ?? {})) {
      if (value === null) delete shared[name];
      else Object.defineProperty(shared, name, { value, enumerable: true, writable: true, configurable: true });
    }
  }
  return shared;
}

/**
 * Whether a message sets a `context` field to `null` to clear it (§8.4): 1.0's, so a Personal
 * Agent sends it only in a Session at 1.0 or later (§3.4).
 */
export function clearsContext(message: Pick<Message, "context">): boolean {
  return Object.values(message.context ?? {}).some((value) => value === null);
}

/**
 * A cursor page returned by a read or a waited write, with the conversation's state when the
 * Company responded (§8.5, §8.7). While `has_more` is true the state fields can be newer than
 * the events returned: a reader applies the events in order and relies on the state once
 * `has_more` is false.
 */
export interface ConversationEventPage extends UnknownFields, ConversationState {
  readonly conversation_id: string;
  readonly events: readonly ConversationEvent[];
  readonly cursor: string;
  readonly has_more: boolean;
}

/**
 * A verified `poppy.json`, its domain's protected resource metadata, and its issuer's.
 *
 * A Company with no issuer has no `oauthMetadata`, and `resourceMetadata` only when the domain
 * publishes it with no authorization server; it offers no sign-in (§3.2).
 */
export interface DiscoveredCompany {
  readonly discoveryUrl: string;
  readonly document: DiscoveryDocument;
  readonly resourceMetadata?: ProtectedResourceMetadata;
  readonly oauthMetadata?: OAuthServerMetadata;
  /**
   * The protocol versions the Personal Agent that discovered the Company implements
   * (`discoverCompany(domain, { protocolVersions })`); none named, `SUPPORTED_PROTOCOL_VERSIONS`.
   */
  readonly implementedVersions?: readonly string[];
  /**
   * Where `document` was read when it is another version's document than `poppy.json` (a URL
   * in `supported_versions`, §3.4); absent when `document` is `poppy.json`.
   */
  readonly versionDocumentUrl?: string;
}

/**
 * Where a Personal Agent sends implementation reports about one Company document, and what a
 * report about it says (§3.5, from 1.1).
 *
 * Read from a document that passed the host check of section 3. The issuer check need not have
 * passed: a document whose domain is missing from its issuer's `protected_resources` is used
 * for this and for nothing else. `domain` is the document's `organization.domain`, which the
 * report names in `aud`; `uri` its `organization.implementation_feedback_uri`;
 * `protocol_version` the version the Personal Agent implements that is compatible with the
 * document's, which the report names; `document_urls` the URLs a `poppy` reference may name,
 * the documents the agent read; `apis` the `[type, url]` of each API the document lists, which
 * an `openapi` or `mcp` reference has to name. JSON, the same as Python's.
 */
export interface ImplementationFeedbackTarget {
  readonly domain: string;
  readonly uri: string;
  readonly protocol_version: string;
  readonly document_urls: readonly string[];
  readonly apis: readonly (readonly [string, string])[];
}

/**
 * A report's `aud`: `https://{organization.domain}`, the host in lowercase and no trailing
 * slash. The domain, not the Company's identifier (§3.2, §3.5).
 */
export function implementationFeedbackAudience(target: ImplementationFeedbackTarget): string {
  return `https://${target.domain}`;
}

/**
 * Where to send implementation reports about `document`, or `undefined` (§3.5).
 *
 * `undefined` when the document lists no `organization.implementation_feedback_uri`, or when
 * the version the Personal Agent uses the document at doesn't define implementation feedback:
 * an agent on 1.0 sends no report, nor does an agent that names 1.1 at a Company whose
 * document is 1.0 (§3.4).
 */
export function implementationFeedbackTarget(
  document: DiscoveryDocument,
  options: { readonly documentUrls: Iterable<string>; readonly implemented?: Iterable<string> },
): ImplementationFeedbackTarget | undefined {
  const uri = document.organization.implementation_feedback_uri;
  if (uri === undefined) return undefined;
  let version: string;
  try {
    version = implementedVersionFor(
      document.protocol_version,
      options.implemented ?? SUPPORTED_PROTOCOL_VERSIONS,
    );
  } catch {
    return undefined;
  }
  if (!versionDefines(version, IMPLEMENTATION_FEEDBACK_SINCE)) return undefined;
  return {
    domain: document.organization.domain,
    uri,
    protocol_version: version,
    document_urls: [...new Set(options.documentUrls)],
    apis: document.apis.map((api) => [api.type, api.url] as const),
  };
}

/**
 * Where to send implementation reports about this Company (§3.5, from 1.1), or `undefined`:
 * it lists no `organization.implementation_feedback_uri`, or the version it is used at doesn't
 * define implementation feedback.
 */
export function companyImplementationFeedback(
  company: DiscoveredCompany,
): ImplementationFeedbackTarget | undefined {
  const implemented = company.implementedVersions;
  return implementationFeedbackTarget(company.document, {
    documentUrls: [
      company.discoveryUrl,
      ...(company.versionDocumentUrl === undefined ? [] : [company.versionDocumentUrl]),
    ],
    implemented:
      implemented === undefined || implemented.length === 0 ? SUPPORTED_PROTOCOL_VERSIONS : implemented,
  });
}

/**
 * The version a Personal Agent that implements `implemented` (this SDK's default versions
 * when absent) uses this Company at (§3.4): the newest, among `protocol_version` and
 * `supported_versions`, compatible with one it implements. When it is not `protocol_version`,
 * the version's own document is fetched and used.
 */
export function chosenVersion(
  document: DiscoveryDocument,
  implemented: Iterable<string> = SUPPORTED_PROTOCOL_VERSIONS,
): string | undefined {
  return chooseProtocolVersion(document.protocol_version, Object.keys(document.supported_versions), implemented);
}

/**
 * The protocol version the Company is used at (§3.4): `document` is that version's document,
 * and every Session with the Company names it in `Poppy-Version`.
 */
export function companyProtocolVersion(company: DiscoveredCompany): string {
  return company.document.protocol_version;
}

/**
 * What a Session with the Company names in `Poppy-Version` (§3.4): the newest version the
 * Personal Agent implements that is compatible with the one the Company is used at and no
 * later than it (`implementedVersionFor`), so the agent sends the Company nothing a version
 * later than its document defines.
 */
export function companySessionVersion(company: DiscoveredCompany): string {
  const implemented = company.implementedVersions;
  return implementedVersionFor(
    company.document.protocol_version,
    implemented === undefined || implemented.length === 0 ? SUPPORTED_PROTOCOL_VERSIONS : implemented,
  );
}

/**
 * The Company's name with its domain beside it, `Manzanita (manzanita.example)`; only the
 * domain when the name is the domain. Nothing in `poppy.json` confirms that the domain belongs
 * to the company it names, and a lookalike domain can use another Company's name and logo
 * (§10.3): the domain is the Company, so show it wherever the User might rely on the name
 * (guides, *Finding a company*).
 */
export function organizationLabel(organization: Organization): string {
  const name = organization.name.trim();
  if (name.toLowerCase().replace(/\.$/, "") === organization.domain) return organization.domain;
  return `${name} (${organization.domain})`;
}

/**
 * A placeholder to draw where the logo would be (guides, *Finding a company*, from 1.1): when
 * the Company lists no `logo_uri`, or it doesn't load, show the name and domain without a logo,
 * or with this, the first letters of the name's first two words, `MO` for *Manzanita
 * Outfitters*; the domain's first letter when the name has no letter or digit.
 */
export function organizationMonogram(organization: Organization): string {
  const words = organization.name.split(/[^\p{L}\p{N}\p{M}_]+/u).filter((word) => word);
  const letters = words
    .slice(0, 2)
    .map((word) => Array.from(word)[0] ?? "")
    .join("")
    .toUpperCase();
  return letters || (Array.from(organization.domain)[0] ?? "").toUpperCase();
}

/** The Company's OAuth issuer, as found from its domain (§3.2). */
export function companyIssuer(company: DiscoveredCompany): string | undefined {
  return company.oauthMetadata?.issuer;
}

/** `https://{organization.domain}`: the resource the default access token is for. */
export function companyResource(company: DiscoveredCompany): string {
  return `https://${company.document.organization.domain}`;
}

/**
 * The sign-in types the Company offers a Personal Agent, in the order it prefers them (§4):
 * `direct`, then `device`, then `mediated`.
 *
 * Direct and Device Sign-In are the issuer's grants, Mediated Sign-In its grant with the
 * extension listed; none at all without an issuer or with sign-in turned off.
 */
export function signInTypes(company: DiscoveredCompany): readonly SignInType[] {
  const metadata = company.oauthMetadata;
  if (metadata === undefined || signInDisabled(company.document)) return [];
  const offered = [
    offersDirect(metadata),
    offersDevice(metadata),
    MEDIATED_EXTENSION in company.document.extensions &&
      metadata.grant_types_supported.includes(MEDIATED_GRANT),
  ];
  return SIGN_IN_TYPES.filter((_, index) => offered[index]);
}

/**
 * The sign-in type to use (§4): Direct Sign-In when the Company offers it, else Device Sign-In,
 * else Mediated Sign-In; `undefined` when it offers none.
 */
export function preferredSignIn(company: DiscoveredCompany): SignInType | undefined {
  return signInTypes(company)[0];
}

/**
 * The scopes the Company says a Personal Agent can request (§3.2, §4.7): the issuer's
 * `scopes_supported`, then the ones only the domain's protected resource metadata lists, each
 * once. A Company can list them in either or both, and the agent uses the scopes in either
 * list; both may leave out scopes it offers only to its other clients, and a scope its APIs or
 * a sign-in extension document may be requested though absent from both. Never
 * `offline_access`: it asks for a refresh token, not account access (§4.4), and the sign-in
 * clients add it themselves when the issuer lists it (`listsOfflineAccess`).
 */
export function scopesSupported(company: DiscoveredCompany): readonly string[] {
  return [
    ...new Set([
      ...(company.oauthMetadata?.scopes_supported ?? []),
      ...(company.resourceMetadata?.scopes_supported ?? []),
    ]),
  ].filter((scope) => scope !== OFFLINE_ACCESS_SCOPE);
}

/**
 * The skills of a tasks response's `skill_index` this SDK can use (§9.4), each `url` resolved.
 *
 * Nothing when there is no index or its `$schema` is not `SKILL_INDEX_SCHEMA`; an entry whose
 * `type` is unknown, which lacks a field, whose `digest` is malformed, or whose `url`, resolved
 * against `baseUrl` (`tasks.endpoint`), is not HTTPS is skipped. The guides suggest telling the
 * User when that mattered for the task.
 */
export function usableSkills(response: Pick<TasksResponse, "skill_index">, baseUrl: string): SkillEntry[] {
  const index = response.skill_index;
  if (index === undefined || index === null || typeof index !== "object") return [];
  if (index.$schema !== SKILL_INDEX_SCHEMA || !Array.isArray(index.skills)) return [];
  const usable: SkillEntry[] = [];
  for (const raw of index.skills as unknown[]) {
    if (raw === null || typeof raw !== "object" || Array.isArray(raw)) continue;
    const entry = raw as Record<string, unknown>;
    const { name, description, type, url, digest } = entry;
    if (typeof type !== "string" || !SKILL_TYPES.has(type)) continue;
    if (typeof name !== "string" || !name || typeof description !== "string" || !description) continue;
    if (typeof url !== "string" || !url || typeof digest !== "string" || !SKILL_DIGEST.test(digest)) continue;
    let resolved: string;
    try {
      resolved = httpsUrl(new URL(url, baseUrl).toString(), "skill url");
    } catch {
      continue;
    }
    usable.push({ ...entry, name, description, type, url: resolved, digest });
  }
  return usable;
}

/**
 * Who the Company is (§3.2): its issuer, else `https://{organization.domain}`.
 *
 * Session JWTs name it in `aud`, and User IDs and Agent IDs are scoped by it. Discovery reaches
 * the domain only when it established that there is no issuer: never after an error, a timeout,
 * or an issuer that failed to verify.
 */
export function companyIdentifier(company: DiscoveredCompany): string {
  return companyIssuer(company) ?? companyResource(company);
}

/** The issuer's metadata, or `AuthorizationError` (`no_issuer`), before any sign-in. */
/**
 * Whether the Company turned sign-in off (`auth.disabled`, §3.2): a Personal Agent starts no
 * Direct, Device or Mediated Sign-In with it, whatever its issuer's grants say; a Mediated
 * Sign-In entry or `signed_in` access it lists anyway is not used.
 */
export function signInDisabled(document: DiscoveryDocument): boolean {
  return document.auth?.disabled === true;
}

/**
 * The issuer's metadata, or `AuthorizationError`, before any sign-in: `no_issuer` for a
 * Company with no issuer, `sign_in_disabled` for one that turned sign-in off (§3.2).
 */
export function requireOauth(company: DiscoveredCompany): OAuthServerMetadata {
  if (company.oauthMetadata === undefined) {
    throw new AuthorizationError("no_issuer", "A Company with no issuer offers no sign-in");
  }
  if (signInDisabled(company.document)) {
    throw new AuthorizationError("sign_in_disabled", "The Company turned sign-in off for Personal Agents");
  }
  return company.oauthMetadata;
}

/**
 * Whether the Company offers sign-in, which needs an OAuth issuer (§3.2).
 *
 * `auth.issuer`, an `access: signed_in` conversation entry, or Mediated Sign-In. Anything else
 * works signed out: APIs, conversations, feedback and browser join.
 */
export function needsIssuer(document: DiscoveryDocument): boolean {
  return (
    document.auth?.issuer !== undefined ||
    (document.agent?.protocols.some((protocol) => accountAccess(protocol) === "signed_in") ?? false) ||
    MEDIATED_EXTENSION in document.extensions
  );
}

/**
 * `source` without the optional members `names` when they are `null`: an absent member, so a
 * caller that checks `!== undefined` never gets `null`.
 */
function withoutNull(source: Record<string, unknown>, ...names: string[]): Record<string, unknown> {
  if (!names.some((name) => source[name] === null)) return source;
  const copy = { ...source };
  for (const name of names) if (copy[name] === null) delete copy[name];
  return copy;
}

function record(value: unknown, label: string): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new ProtocolValidationError("invalid_type", `${label} must be an object`);
  }
  return value as Record<string, unknown>;
}

function string(value: unknown, label: string): string {
  if (typeof value !== "string" || value.length === 0) {
    throw new ProtocolValidationError("invalid_type", `${label} must be a non-empty string`);
  }
  return value;
}

function array(value: unknown, label: string): readonly unknown[] {
  if (!Array.isArray(value)) {
    throw new ProtocolValidationError("invalid_type", `${label} must be an array`);
  }
  return value;
}

function boolean(value: unknown, label: string): boolean {
  if (typeof value !== "boolean") {
    throw new ProtocolValidationError("invalid_type", `${label} must be a boolean`);
  }
  return value;
}

function integer(value: unknown, label: string, minimum = 1): number {
  if (!Number.isInteger(value) || (value as number) < minimum) {
    throw new ProtocolValidationError(
      "invalid_type",
      `${label} must be an integer greater than or equal to ${minimum}`,
    );
  }
  return value as number;
}

function identifier(value: unknown, label: string): string {
  const result = string(value, label);
  if (!/^[A-Za-z0-9_-]{1,256}$/.test(result)) {
    throw new ProtocolValidationError(
      "invalid_identifier",
      `${label} must use the URL-safe base64 alphabet`,
    );
  }
  return result;
}

function timestamp(value: unknown, label: string): string {
  const result = string(value, label);
  if (!/(?:Z|[+-][0-9]{2}:[0-9]{2})$/u.test(result) || Number.isNaN(Date.parse(result))) {
    throw new ProtocolValidationError(
      "invalid_timestamp",
      `${label} must be an RFC 3339 timestamp with a timezone`,
    );
  }
  return result;
}

function oneOf<T extends string>(
  value: unknown,
  values: readonly T[],
  label: string,
): T {
  if (typeof value !== "string" || !values.includes(value as T)) {
    throw new ProtocolValidationError(
      "invalid_value",
      `${label} must be one of ${values.join(", ")}`,
    );
  }
  return value as T;
}

function optionalRecord(
  value: unknown,
  label: string,
): Readonly<Record<string, unknown>> | undefined {
  return value === undefined ? undefined : record(value, label);
}

/**
 * An object whose optional members may be JSON `null`, read as absent.
 *
 * Python's models declare these members `X | None` and serialize `None` as
 * `null`; both SDKs accept either spelling and treat them the same.
 */
function nullsAbsent(
  value: unknown,
  label: string,
  members: readonly string[],
): Record<string, unknown> {
  const source = record(value, label);
  if (!members.some((member) => source[member] === null)) return source;
  const copy: Record<string, unknown> = { ...source };
  for (const member of members) {
    if (copy[member] === null) delete copy[member];
  }
  return copy;
}

function extensions(
  value: unknown,
  label: string,
): Readonly<Record<string, readonly ExtensionDescriptor[]>> {
  const source = record(value ?? {}, label);
  return Object.fromEntries(
    Object.entries(source).map(([name, items]) => {
      const entries = array(items, `${label}.${name}`);
      if (!entries.length) {
        throw new ProtocolValidationError("invalid_extension", `${label}.${name} lists at least one version`);
      }
      return [
        name,
        entries.map((item, index) => {
          const extension = record(item, `${label}.${name}[${index}]`);
          const version = string(extension.version, `${label}.${name}[${index}].version`);
          if (!/^(0|[1-9][0-9]*)$/.test(version)) {
            throw new ProtocolValidationError(
              "invalid_extension_version",
              `${label}.${name}[${index}].version must be a major version`,
            );
          }
          return { ...extension, version } as ExtensionDescriptor;
        }),
      ];
    }),
  );
}

/** The Company's entry for `name` at `version` (§3.3), or `undefined`. */
export function companyExtension(
  document: DiscoveryDocument,
  name: string,
  version: string,
): ExtensionDescriptor | undefined {
  return (document.extensions[name] ?? []).find((entry) => entry.version === version);
}

function usableHttpsUrl(value: unknown): boolean {
  try {
    httpsUrl(value, "url");
    return true;
  } catch {
    return false;
  }
}

/** An HTTPS URL without user information, as given: the rule every published URL is read with. */
export function httpsUrl(value: unknown, label: string): string {
  const result = string(value, label);
  let parsed: URL;
  try {
    parsed = new URL(result);
  } catch (cause) {
    throw new ProtocolValidationError("invalid_url", `${label} must be an HTTPS URL`, {
      cause,
    });
  }
  if (parsed.protocol !== "https:" || parsed.username || parsed.password) {
    throw new ProtocolValidationError(
      "invalid_url",
      `${label} must be an HTTPS URL without user information`,
    );
  }
  return result;
}

function domain(value: unknown, label: string): string {
  const normalized = string(value, label).toLowerCase();
  let split: readonly [string, number | undefined];
  try {
    split = splitDomain(normalized);
  } catch (cause) {
    throw new ProtocolValidationError("invalid_domain", `${label} must be a DNS domain`, { cause });
  }
  const host = split[0].replace(/\.$/, "");
  if (
    !/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(
      host,
    )
  ) {
    throw new ProtocolValidationError(
      "invalid_domain",
      `${label} must be a DNS domain, with its port when that isn't 443`,
    );
  }
  return split[1] === undefined ? host : `${host}:${split[1]}`;
}

/**
 * `organization.domain` as its host and its port, `undefined` for 443 (§3.1).
 *
 * From 1.0 a domain includes its port when that isn't 443, such as `shop.example:8443`;
 * `RangeError` for a port that isn't a number from 1 to 65535, or `:443`, which a domain never
 * names.
 */
export function splitDomain(domain: string): readonly [host: string, port: number | undefined] {
  const colon = domain.lastIndexOf(":");
  if (colon < 0) return [domain, undefined];
  const host = domain.slice(0, colon);
  const port = domain.slice(colon + 1);
  if (!/^[1-9][0-9]*$/.test(port) || Number(port) > 65535) {
    throw new RangeError("a domain's port is a number from 1 to 65535");
  }
  if (Number(port) === 443) throw new RangeError("a domain names its port only when that isn't 443");
  return [host, Number(port)];
}

/** The host of `organization.domain`, without the port it names (§3.1). */
export function domainHost(domain: string): string {
  return splitDomain(domain)[0].replace(/\.+$/, "").toLowerCase();
}

/**
 * The domain an HTTPS URL is on, as `organization.domain` names it (§3.1): its host, lowercase,
 * with its port when that isn't 443. `undefined` for another scheme, user information or an
 * invalid URL.
 */
export function urlDomain(url: string): string | undefined {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return undefined;
  }
  if (parsed.protocol !== "https:" || !parsed.hostname || parsed.username || parsed.password) return undefined;
  const host = parsed.hostname.toLowerCase().replace(/\.+$/, "");
  // WHATWG URL drops the scheme's default port: `port` is empty for 443.
  return parsed.port === "" || parsed.port === "443" ? host : `${host}:${parsed.port}`;
}

function scopes(value: unknown, label: string): ScopeOption {
  const source = record(value, label);
  return {
    ...source,
    scopes: array(source.scopes ?? [], `${label}.scopes`).map((item) =>
      scopeToken(item, `${label}.scopes entry`),
    ),
  } as ScopeOption;
}

function stringMap(value: unknown, label: string): Readonly<Record<string, string>> {
  const source = record(value, label);
  return Object.fromEntries(
    Object.entries(source).map(([key, item]) => [key, string(item, `${label}.${key}`)]),
  );
}

/**
 * A `poppy.json`, checked (§3.1). Its version, or one it links to, must be compatible with one
 * in `implemented`: by default any this SDK implements; which of them a Personal Agent uses is
 * its own choice, made at discovery (`DiscoveryOptions.protocolVersions`).
 */
export function parseDiscoveryDocument(
  value: unknown,
  implemented: Iterable<string> = AVAILABLE_PROTOCOL_VERSIONS,
): DiscoveryDocument {
  const source = record(value, "poppy.json");
  const version = string(source.protocol_version, "protocol_version");
  if (!VERSION.test(version)) {
    throw new ProtocolValidationError("unsupported_protocol_version", "protocol_version must use major.minor");
  }
  const supportedVersions = stringMap(source.supported_versions ?? {}, "supported_versions");
  for (const [other, url] of Object.entries(supportedVersions)) {
    if (!VERSION.test(other)) {
      throw new ProtocolValidationError("unsupported_protocol_version", "supported_versions are keyed by major.minor");
    }
    httpsUrl(url, `supported_versions[${other}]`);
  }
  if (chooseProtocolVersion(version, Object.keys(supportedVersions), implemented) === undefined) {
    // A document is used only at a version compatible with one this SDK implements, its
    // own or one it links to (§3.1, §3.4).
    throw new ProtocolValidationError(
      "unsupported_protocol_version",
      "protocol_version must be compatible with a version this SDK implements, or link to one",
    );
  }

  const organizationSource = record(source.organization, "organization");
  const organization: Organization = {
    ...organizationSource,
    name: string(organizationSource.name, "organization.name"),
    domain: domain(organizationSource.domain, "organization.domain"),
    ...(organizationSource.logo_uri === undefined || organizationSource.logo_uri === null
      ? {}
      : { logo_uri: httpsUrl(organizationSource.logo_uri, "organization.logo_uri") }),
  } as Organization;
  // A value that is no HTTPS URL is read as none listed: never used, the rest is (§3.1, §3.5).
  if (!usableHttpsUrl(organizationSource.implementation_feedback_uri)) {
    delete (organization as { implementation_feedback_uri?: unknown }).implementation_feedback_uri;
  }
  if (parseVersion(version)[0] < 1 && splitDomain(organization.domain)[1] !== undefined) {
    // A port in organization.domain is 1.0's (§3.1); 0.4 names a host only.
    throw new ProtocolValidationError(
      "invalid_domain",
      "organization.domain names a port only from version 1.0",
    );
  }

  let auth: AuthCapabilities | undefined;
  if (source.auth !== undefined) {
    const authSource = record(source.auth, "auth");
    const scopeNames = stringMap(authSource.scopes ?? {}, "auth.scopes");
    for (const name of Object.keys(scopeNames)) {
      scopeToken(name, "auth.scopes name");
    }
    const hintsSource = record(authSource.scope_hints ?? {}, "auth.scope_hints");
    const scopeHints = Object.fromEntries(
      Object.entries(hintsSource).map(([name, item]) => {
        scopeToken(name, "auth.scope_hints name");
        const hint = record(item, `auth.scope_hints.${name}`);
        return [
          name,
          {
            ...hint,
            changes: string(hint.changes, `auth.scope_hints.${name}.changes`),
            personal_data: boolean(hint.personal_data, `auth.scope_hints.${name}.personal_data`),
          } as ScopeHint,
        ];
      }),
    );
    auth = {
      ...authSource,
      // Kept exactly as written: the issuer is compared character for character (§3.2).
      ...(authSource.issuer === undefined || authSource.issuer === null
        ? {}
        : { issuer: httpsUrl(authSource.issuer, "auth.issuer") }),
      ...(authSource.disabled === undefined || authSource.disabled === null
        ? {}
        : { disabled: boolean(authSource.disabled, "auth.disabled") }),
      scopes: scopeNames,
      scope_hints: scopeHints,
    } as AuthCapabilities;
  }

  const apis = array(source.apis ?? [], "apis").map((item, index) => {
    const api = withoutNull(record(item, `apis[${index}]`), "tos_uri");
    return {
      ...api,
      type: string(api.type, `apis[${index}].type`),
      url: httpsUrl(api.url, `apis[${index}].url`),
      description: string(api.description, `apis[${index}].description`),
      ...(api.tos_uri === undefined || api.tos_uri === null
        ? {}
        : { tos_uri: httpsUrl(api.tos_uri, `apis[${index}].tos_uri`) }),
    } as ApiDescriptor;
  });

  let agent: AgentDescriptor | undefined;
  if (source.agent !== undefined) {
    const agentSource = record(source.agent, "agent");
    const protocols = array(agentSource.protocols, "agent.protocols").map((item, index) => {
      const protocol = withoutNull(record(item, `agent.protocols[${index}]`), "tos_uri");
      if (protocol.access !== undefined && typeof protocol.access !== "string") {
        throw new ProtocolValidationError("invalid_type", `agent.protocols[${index}].access must be a string`);
      }
      const description =
        protocol.description === undefined || protocol.description === null
          ? undefined
          : string(protocol.description, `agent.protocols[${index}].description`);
      if (description === undefined && parseVersion(version)[0] >= 1) {
        // Every conversation protocol says what its agent helps with (§3.1, §8.1).
        throw new ProtocolValidationError(
          "invalid_agent",
          `agent.protocols[${index}] needs a description from version 1.0`,
        );
      }
      return {
        ...protocol,
        type: string(protocol.type, `agent.protocols[${index}].type`),
        endpoint: httpsUrl(protocol.endpoint, `agent.protocols[${index}].endpoint`),
        ...(description === undefined ? {} : { description }),
        ...(protocol.tos_uri === undefined || protocol.tos_uri === null
          ? {}
          : { tos_uri: httpsUrl(protocol.tos_uri, `agent.protocols[${index}].tos_uri`) }),
      } as AgentProtocol;
    });
    if (protocols.length === 0) {
      throw new ProtocolValidationError(
        "invalid_agent",
        "agent.protocols must not be empty",
      );
    }
    agent = { ...agentSource, protocols } as AgentDescriptor;
  }

  let web: WebDescriptor | undefined;
  if (source.web !== undefined) {
    const webSource = record(source.web, "web");
    const disabled = webSource.disabled === undefined ? false : boolean(webSource.disabled, "web.disabled");
    const unscoped = webSource.unscoped === undefined ? false : boolean(webSource.unscoped, "web.unscoped");
    web = {
      ...webSource,
      ...(webSource.browser_session_endpoint === undefined
        ? {}
        : {
            browser_session_endpoint: httpsUrl(
              webSource.browser_session_endpoint,
              "web.browser_session_endpoint",
            ),
          }),
      disabled,
      unscoped,
    };
    if (disabled && web.browser_session_endpoint !== undefined) {
      // A Company that asks agents not to browse lists no join endpoint (§6).
      throw new ProtocolValidationError("invalid_web", "web.disabled lists no browser_session_endpoint");
    }
    if (unscoped && web.browser_session_endpoint === undefined) {
      // The scope's meaning is said for a website agents can sign in to (§6).
      throw new ProtocolValidationError("invalid_web", "web.unscoped needs a browser_session_endpoint");
    }
  }

  let tasks: TasksDescriptor | undefined;
  if (source.tasks !== undefined && source.tasks !== null) {
    const tasksSource = record(source.tasks, "tasks");
    tasks = { ...tasksSource, endpoint: httpsUrl(tasksSource.endpoint, "tasks.endpoint") };
  }

  if (!agent && apis.length === 0 && !web) {
    // At least one of the three, not exactly one (§3.1).
    throw new ProtocolValidationError(
      "missing_interface",
      "at least one of agent, apis, or web is required",
    );
  }
  if (web?.disabled && agent === undefined && !apis.length) {
    // Asking agents not to browse means offering them the Company Agent or APIs (§6).
    throw new ProtocolValidationError("invalid_web", "web.disabled needs agent or apis");
  }
  const parsedExtensions = extensions(source.extensions, "extensions");

  return {
    ...source,
    protocol_version: version,
    supported_versions: supportedVersions,
    organization,
    ...(auth ? { auth } : {}),
    ...(agent ? { agent } : {}),
    ...(web ? { web } : {}),
    apis,
    ...(tasks ? { tasks } : {}),
    extensions: parsedExtensions,
  } as DiscoveryDocument;
}

/** A `dpop_signing_alg_values_supported` list: whichever a Company lists (§4.5). */
export function dpopAlgorithms(value: unknown, label: string): readonly string[] | undefined {
  if (value === undefined || value === null) return undefined;
  return array(value, label).map((item) => string(item, `${label} entry`));
}

/**
 * RFC 9728 protected resource metadata, with the fields this protocol uses (§3.2, §4.5).
 *
 * The Company's domain publishes it with `resource` exactly `https://{domain}` and its
 * issuer, if any, in `authorization_servers`; a service that accepts only tokens issued for it
 * publishes it with its own `resource`, as MCP servers do (§4.5, §7).
 */
export interface ProtectedResourceMetadata extends UnknownFields {
  readonly resource: string;
  /** Empty at the domain of a Company with no issuer (§3.2). */
  readonly authorization_servers: readonly string[];
  readonly scopes_supported: readonly string[];
  readonly bearer_methods_supported: readonly string[];
  /** At an MCP server it, not the issuer's list, says whether a token proves (§7). */
  readonly dpop_signing_alg_values_supported?: readonly string[];
}

export function parseProtectedResourceMetadata(value: unknown): ProtectedResourceMetadata {
  const source = record(value, "protected resource metadata");
  const servers = array(
    source.authorization_servers === undefined ? [] : source.authorization_servers,
    "authorization_servers",
  ).map((item) => httpsUrl(item, "authorization server"));
  const algorithms = dpopAlgorithms(source.dpop_signing_alg_values_supported, "dpop_signing_alg_values_supported");
  return {
    ...source,
    // Compared exactly as written: never normalized (§3.2, §4.5).
    resource: httpsUrl(source.resource, "resource"),
    authorization_servers: servers,
    scopes_supported: array(source.scopes_supported ?? [], "scopes_supported").map((item) =>
      string(item, "scopes_supported entry"),
    ),
    bearer_methods_supported: array(
      source.bearer_methods_supported ?? [],
      "bearer_methods_supported",
    ).map((item) => string(item, "bearer_methods_supported entry")),
    ...(algorithms === undefined ? {} : { dpop_signing_alg_values_supported: algorithms }),
  } as ProtectedResourceMetadata;
}

/**
 * Where a resource's RFC 9728 metadata is (RFC 9728 §3.1): the well-known path first.
 *
 * `https://example.com` has it at `https://example.com/.well-known/oauth-protected-resource`;
 * `https://example.com/mcp` at `https://example.com/.well-known/oauth-protected-resource/mcp`.
 */
export function protectedResourceMetadataUrl(url: string): string {
  const parsed = new URL(url);
  return `https://${parsed.host}/.well-known/oauth-protected-resource${parsed.pathname.replace(/\/+$/, "")}`;
}

export function parseOAuthServerMetadata(value: unknown): OAuthServerMetadata {
  const source = record(value, "OAuth metadata");
  const grants = array(source.grant_types_supported, "grant_types_supported").map((item) =>
    string(item, "grant_types_supported entry"),
  );
  if (!grants.includes(REFRESH_TOKEN_GRANT)) {
    throw new ProtocolValidationError(
      "invalid_oauth_metadata",
      "grant_types_supported must include refresh_token",
    );
  }
  const resources = array(source.protected_resources, "protected_resources").map((item) =>
    httpsUrl(item, "protected_resources entry"),
  );
  if (resources.length === 0) {
    throw new ProtocolValidationError(
      "invalid_oauth_metadata",
      "protected_resources must not be empty",
    );
  }
  const scopesSupported =
    source.scopes_supported === undefined || source.scopes_supported === null
      ? undefined
      : array(source.scopes_supported, "scopes_supported").map((item) =>
          scopeToken(item, "scopes_supported entry"),
        );
  const algorithms = dpopAlgorithms(source.dpop_signing_alg_values_supported, "dpop_signing_alg_values_supported");
  const endpoint = (name: string): Record<string, string> => {
    const item = source[name];
    return item === undefined || item === null ? {} : { [name]: httpsUrl(item, name) };
  };
  const requirePushed =
    source.require_pushed_authorization_requests === undefined || source.require_pushed_authorization_requests === null
      ? false
      : boolean(source.require_pushed_authorization_requests, "require_pushed_authorization_requests");
  const metadata = {
    ...source,
    // Compared with `auth.issuer` character for character (§3.2): never normalized.
    issuer: httpsUrl(source.issuer, "issuer"),
    token_endpoint: httpsUrl(source.token_endpoint, "token_endpoint"),
    revocation_endpoint: httpsUrl(source.revocation_endpoint, "revocation_endpoint"),
    ...endpoint("authorization_endpoint"),
    ...endpoint("device_authorization_endpoint"),
    ...endpoint("pushed_authorization_request_endpoint"),
    require_pushed_authorization_requests: requirePushed,
    grant_types_supported: grants,
    protected_resources: resources,
    ...(scopesSupported === undefined ? {} : { scopes_supported: scopesSupported }),
    ...(algorithms === undefined ? {} : { dpop_signing_alg_values_supported: algorithms }),
  } as OAuthServerMetadata;
  if (offersDirect(metadata) && metadata.authorization_endpoint === undefined) {
    throw new ProtocolValidationError(
      "invalid_oauth_metadata",
      "authorization_code needs authorization_endpoint",
    );
  }
  if (offersDevice(metadata) && metadata.device_authorization_endpoint === undefined) {
    throw new ProtocolValidationError(
      "invalid_oauth_metadata",
      "the device grant needs device_authorization_endpoint",
    );
  }
  if (metadata.require_pushed_authorization_requests && metadata.pushed_authorization_request_endpoint === undefined) {
    // A Company that requires PAR lists where to push (RFC 9126 §5).
    throw new ProtocolValidationError(
      "invalid_oauth_metadata",
      "require_pushed_authorization_requests needs pushed_authorization_request_endpoint",
    );
  }
  return metadata;
}

export function parseClientMetadata(value: unknown): ClientMetadata {
  const source = withoutNull(record(value, "client metadata"), "poppy");
  const clientId = httpsUrl(source.client_id, "client_id");
  const clientDomain = new URL(clientId).hostname;
  const jwksUri = httpsUrl(source.jwks_uri, "jwks_uri");
  // An HTTPS URL, or a loopback redirect URI for an app on the User's computer (§4.1).
  const redirectUris = array(source.redirect_uris ?? [], "redirect_uris").map((item) =>
    typeof item === "string" && isLoopbackRedirect(item) ? item : httpsUrl(item, "redirect URI"),
  );
  if (
    new URL(jwksUri).hostname !== clientDomain ||
    redirectUris.some((uri) => !isLoopbackRedirect(uri) && new URL(uri).hostname !== clientDomain)
  ) {
    throw new ProtocolValidationError(
      "client_domain_mismatch",
      "jwks_uri and HTTPS redirect_uris must use the client_id domain",
    );
  }
  const authMethod = source.token_endpoint_auth_method ?? "private_key_jwt";
  if (authMethod !== "private_key_jwt") {
    throw new ProtocolValidationError(
      "invalid_client_auth_method",
      "token_endpoint_auth_method must be private_key_jwt",
    );
  }
  return {
    ...source,
    client_id: clientId,
    client_name: string(source.client_name, "client_name"),
    ...(source.logo_uri === undefined
      ? {}
      : { logo_uri: httpsUrl(source.logo_uri, "logo_uri") }),
    jwks_uri: jwksUri,
    redirect_uris: redirectUris,
    token_endpoint_auth_method: authMethod,
    ...(source.poppy === undefined || source.poppy === null
      ? {}
      : { poppy: parseClientVersions(source.poppy) }),
  } as ClientMetadata;
}

const privateJwkMembers = new Set(["d", "p", "q", "dp", "dq", "qi", "oth", "k"]);

function parseJsonWebKey(value: unknown): JsonWebKey {
  const source = record(value, "JWKS key");
  if (Object.keys(source).some((key) => privateJwkMembers.has(key))) {
    throw new ProtocolValidationError(
      "private_jwk",
      "JWKS keys must not contain private or symmetric key material",
    );
  }
  const kty = oneOf(source.kty, ["EC", "RSA"] as const, "JWKS key kty");
  const kid = source.kid === undefined ? undefined : string(source.kid, "JWKS key kid");
  const use =
    source.use === undefined ? undefined : oneOf(source.use, ["sig"] as const, "use");
  const alg =
    source.alg === undefined
      ? undefined
      : oneOf(source.alg, ["ES256", "PS384"] as const, "alg");

  if (kty === "EC") {
    const crv = oneOf(source.crv, ["P-256"] as const, "EC key crv");
    const x = string(source.x, "EC key x");
    const y = string(source.y, "EC key y");
    if (alg !== undefined && alg !== "ES256") {
      throw new ProtocolValidationError(
        "invalid_jwk_algorithm",
        "P-256 signing keys may advertise only ES256",
      );
    }
    return {
      ...source,
      kty,
      ...(kid === undefined ? {} : { kid }),
      ...(use === undefined ? {} : { use }),
      ...(alg === undefined ? {} : { alg }),
      crv,
      x,
      y,
    } as JsonWebKey;
  }

  const n = string(source.n, "RSA key n");
  const e = string(source.e, "RSA key e");
  if (alg !== undefined && alg !== "PS384") {
    throw new ProtocolValidationError(
      "invalid_jwk_algorithm",
      "RSA signing keys may advertise only PS384",
    );
  }
  return {
    ...source,
    kty,
    ...(kid === undefined ? {} : { kid }),
    ...(use === undefined ? {} : { use }),
    ...(alg === undefined ? {} : { alg }),
    n,
    e,
  } as JsonWebKey;
}

export function parseJsonWebKeySet(value: unknown): JsonWebKeySet {
  const source = record(value, "JWKS");
  const keys = array(source.keys, "JWKS keys").map(parseJsonWebKey);
  if (keys.length === 0) {
    throw new ProtocolValidationError("invalid_jwks", "JWKS keys must not be empty");
  }
  return { ...source, keys } as JsonWebKeySet;
}

export function parseOperation(value: unknown): Operation {
  const source = nullsAbsent(value, "operation", ["summary", "requires"]);
  return {
    ...source,
    operation_id: identifier(source.operation_id, "operation.operation_id"),
    revision: identifier(source.revision, "operation.revision"),
    ...(source.summary === undefined ? {} : { summary: string(source.summary, "operation.summary") }),
    terms: record(source.terms, "operation.terms"),
    expires_at: timestamp(source.expires_at, "operation.expires_at"),
    ...(source.requires === undefined ? {} : { requires: parseOperationRequirements(source.requires) }),
  } as Operation;
}

function plainObject(value: unknown): Record<string, unknown> | undefined {
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : undefined;
}

/** An operation's `requires`: an object keyed by kind; members of a code not well formed are left out. */
export function parseOperationRequirements(value: unknown): OperationRequirements {
  const source = nullsAbsent(value, "operation.requires", [ONE_TIME_CODE]);
  if (source.one_time_code === undefined) return source as OperationRequirements;
  const code = record(source.one_time_code, "operation.requires.one_time_code");
  const format = plainObject(code.format);
  const characters = format?.characters;
  const length = format?.length;
  const attempts = code.attempts_remaining;
  const requirement: OneTimeCodeRequirement = {
    ...Object.fromEntries(
      Object.entries(code).filter(([name]) => !["hint", "format", "attempts_remaining"].includes(name)),
    ),
    ...(typeof code.hint === "string" && code.hint ? { hint: code.hint } : {}),
    ...(format === undefined
      ? {}
      : {
          format: {
            ...Object.fromEntries(Object.entries(format).filter(([name]) => !["characters", "length"].includes(name))),
            ...(characters === "digits" || characters === "alphanumeric" ? { characters } : {}),
            ...(typeof length === "number" && Number.isSafeInteger(length) && length > 0 ? { length } : {}),
          },
        }),
    ...(typeof attempts === "number" && Number.isSafeInteger(attempts) && attempts > 0
      ? { attempts_remaining: attempts }
      : {}),
  };
  return { ...source, one_time_code: requirement } as OperationRequirements;
}

/** An approval's `satisfies`, or `undefined` when it isn't well formed (then it fails check 4). */
export function parseApprovalSatisfies(value: unknown): ApprovalSatisfies | undefined {
  const source = plainObject(value);
  if (source === undefined) return undefined;
  if (source.one_time_code === undefined) return source as ApprovalSatisfies;
  const code = plainObject(source.one_time_code);
  if (code === undefined) return undefined;
  let answer: OneTimeCodeAnswer;
  if (code.resend === true) {
    if (code.value !== undefined || code.source !== undefined) return undefined;
    answer = { resend: true };
  } else {
    if (code.resend !== undefined) return undefined;
    if (typeof code.value !== "string" || !code.value) return undefined;
    if (code.source !== "user" && code.source !== "agent") return undefined;
    answer = { value: code.value, source: code.source };
  }
  return { ...source, one_time_code: answer } as ApprovalSatisfies;
}

export function parseApprovalDeclined(value: unknown): ApprovalDeclined {
  const source = nullsAbsent(value, "declined", ["reason", "alternative"]);
  return {
    ...source,
    operation_id: identifier(source.operation_id, "declined.operation_id"),
    revision: identifier(source.revision, "declined.revision"),
    ...(source.reason === undefined ? {} : { reason: string(source.reason, "declined.reason") }),
    ...(source.alternative === undefined ? {} : { alternative: parseAlternative(source.alternative) }),
  } as ApprovalDeclined;
}

export function parseOperationsContent(value: unknown): OperationsContent {
  const source = nullsAbsent(value, "extensions.operations", ["operation", "approval", "declined"]);
  const operation = source.operation === undefined ? undefined : parseOperation(source.operation);
  const approval = source.approval === undefined ? undefined : parseApproval(source.approval);
  const declined = source.declined === undefined ? undefined : parseApprovalDeclined(source.declined);
  if ([operation, approval, declined].filter((item) => item !== undefined).length !== 1) {
    throw new ProtocolValidationError(
      "invalid_message",
      "extensions.operations carries an operation, an approval or a decline",
    );
  }
  return {
    ...source,
    ...(operation === undefined ? {} : { operation }),
    ...(approval === undefined ? {} : { approval }),
    ...(declined === undefined ? {} : { declined }),
  } as OperationsContent;
}

export function parseLinksContent(value: unknown): LinksContent {
  const source = record(value, "extensions.links");
  const items = array(source.items, "extensions.links.items").map((item, index) => {
    const link = nullsAbsent(item, `extensions.links.items[${index}]`, ["title"]);
    return {
      ...link,
      url: httpsUrl(link.url, `extensions.links.items[${index}].url`),
      ...(link.title === undefined
        ? {}
        : { title: string(link.title, `extensions.links.items[${index}].title`) }),
    } as Link;
  });
  return { ...source, items } as LinksContent;
}

export function parseDisclosuresContent(value: unknown): DisclosuresContent {
  const source = record(value, "extensions.disclosures");
  const items = array(source.items, "extensions.disclosures.items").map((item, index) => {
    const disclosure = record(item, `extensions.disclosures.items[${index}]`);
    return {
      ...disclosure,
      text: string(disclosure.text, `extensions.disclosures.items[${index}].text`),
    } as Disclosure;
  });
  return { ...source, items } as DisclosuresContent;
}

/** The extensions that define message content (§8.4), each with its parser. */
const MESSAGE_CONTENT_PARSERS: Readonly<Record<string, (value: unknown) => unknown>> = {
  [OPERATIONS_CONTENT]: parseOperationsContent,
  [LINKS_EXTENSION]: parseLinksContent,
  [DISCLOSURES_EXTENSION]: parseDisclosuresContent,
};

/** Each extension's content is an object; the ones this SDK defines, in their shape. */
function messageExtensions(value: unknown): MessageExtensions {
  const source = record(value, "message.extensions");
  for (const [name, content] of Object.entries(source)) {
    record(content, `message.extensions.${name}`);
    MESSAGE_CONTENT_PARSERS[name]?.(content);
  }
  return source as MessageExtensions;
}

export function parseApproval(value: unknown): Approval {
  const source = record(value, "approval");
  const approver = oneOf(source.approver, APPROVERS, "approval.approver");
  const approvedAt = source.approved_at;
  const inputType = source.input_type;
  const reference = source.reference;
  // Not well formed: left out, so the approval fails check 4 where it needs a code.
  const satisfies = source.satisfies === undefined ? undefined : parseApprovalSatisfies(source.satisfies);
  return {
    operation_id: identifier(source.operation_id, "approval.operation_id"),
    revision: identifier(source.revision, "approval.revision"),
    approver,
    ...(typeof approvedAt === "number" && Number.isSafeInteger(approvedAt) && approvedAt >= 0 ? { approved_at: approvedAt } : {}),
    // Never sent with `agent`, and ignored by a Company that receives it (Operations 6).
    ...(approver === "user" && typeof inputType === "string" && /^[\x20-\x7e]{1,64}$/.test(inputType)
      ? { input_type: inputType }
      : {}),
    ...(typeof reference === "string" && /^[A-Za-z0-9_-]{1,256}$/.test(reference) ? { reference } : {}),
    ...(satisfies === undefined ? {} : { satisfies }),
  };
}

/** `extensions["mediated-sign-in"]`, version 1: its fields, none a reserved name, and scopes. */
export function parseMediatedSignIn(value: unknown): MediatedSignIn {
  const source = record(value, "mediated-sign-in");
  if (source.version !== "1") {
    throw new ProtocolValidationError("invalid_mediated_sign_in", "Mediated Sign-In is version 1");
  }
  const fields = array(source.fields, "mediated-sign-in.fields").map((item, index) => {
    const field = record(item, `mediated-sign-in.fields[${index}]`);
    return {
      ...field,
      name: string(field.name, `mediated-sign-in.fields[${index}].name`),
      label: string(field.label, `mediated-sign-in.fields[${index}].label`),
      secret: boolean(field.secret, `mediated-sign-in.fields[${index}].secret`),
    } as MediatedField;
  });
  if (fields.length === 0) {
    throw new ProtocolValidationError("invalid_mediated_sign_in", "fields must not be empty");
  }
  if (fields.some((field) => MEDIATED_RESERVED_FIELDS.has(field.name))) {
    throw new ProtocolValidationError(
      "invalid_mediated_sign_in",
      "a Mediated Sign-In field can't use a reserved parameter name",
    );
  }
  const scopeNames = array(source.scopes, "mediated-sign-in.scopes").map((item) =>
    scopeToken(item, "mediated-sign-in.scopes entry"),
  );
  if (scopeNames.length === 0) {
    throw new ProtocolValidationError("invalid_mediated_sign_in", "scopes must not be empty");
  }
  return { ...source, version: "1", fields, scopes: scopeNames } as MediatedSignIn;
}

const LOCALE = /^[A-Za-z]{2,3}(?:-[A-Za-z0-9]{1,8})*$/;

function ianaZone(value: unknown): boolean {
  if (typeof value !== "string" || !value || value.length > 64 || value.includes("..")) return false;
  try {
    new Intl.DateTimeFormat("en-US", { timeZone: value });
    return true;
  } catch {
    return false;
  }
}

/**
 * The facts §7.4 defines use its field names and formats; others pass through. A field set to
 * `null` clears it (§8.4, from 1.0): see `effectiveContext`.
 */
function messageContext(
  context: Readonly<Record<string, unknown>> | undefined,
): Readonly<Record<string, unknown>> | undefined {
  if (context === undefined) return context;
  const { locale, time_zone: zone, user_available: available } = context;
  if (locale !== undefined && locale !== null && (typeof locale !== "string" || !LOCALE.test(locale))) {
    throw new ProtocolValidationError("invalid_message", "context.locale must be a language tag such as en-US");
  }
  if (zone !== undefined && zone !== null && !ianaZone(zone)) {
    throw new ProtocolValidationError("invalid_message", "context.time_zone must be an IANA time zone name");
  }
  if (available !== undefined && available !== null && typeof available !== "boolean") {
    throw new ProtocolValidationError("invalid_message", "context.user_available must be true or false");
  }
  return context;
}

/** The `author.type` values this version defines (§8.4). */
export const AUTHOR_TYPES = ["agent", "human"] as const;
/** The message roles this version defines (§8.4). */
export const MESSAGE_ROLES = ["user", "company"] as const;

/**
 * An `author.type` this SDK doesn't recognize reads as `agent` (§8.4): a message is a person's
 * own words only when it says so. A value that isn't a string is returned as it is.
 */
export function knownAuthorType(value: unknown): unknown {
  return typeof value !== "string" || (AUTHOR_TYPES as readonly string[]).includes(value) ? value : "agent";
}

/**
 * A `role` this SDK doesn't recognize reads as `company` (§8.4): content from the Company, never
 * the User's (§10.1). A value that isn't a string is returned as it is.
 */
export function knownRole(value: unknown): unknown {
  return typeof value !== "string" || (MESSAGE_ROLES as readonly string[]).includes(value) ? value : "company";
}

/** Who wrote a message (§7.4): `type`, and the Company's optional `id`, `name`, `image`. */
export function parseAuthor(value: unknown): Author {
  const source = nullsAbsent(value, "message.author", ["id", "name", "image"]);
  return {
    ...source,
    type: oneOf(knownAuthorType(source.type), AUTHOR_TYPES, "message.author.type"),
    ...(source.id === undefined ? {} : { id: identifier(source.id, "message.author.id") }),
    ...(source.name === undefined ? {} : { name: string(source.name, "message.author.name") }),
    ...(source.image === undefined
      ? {}
      : { image: httpsUrl(source.image, "message.author.image") }),
  } as Author;
}

export function parseMessage(value: unknown): Message {
  const source = nullsAbsent(value, "message", ["role", "as_of_request", "as_of_cursor", "text", "data", "context", "extensions"]);
  const text = source.text === undefined ? undefined : string(source.text, "message.text");
  const data = optionalRecord(source.data, "message.data");
  const context = messageContext(optionalRecord(source.context, "message.context"));
  const extensions =
    source.extensions === undefined ? undefined : messageExtensions(source.extensions);
  if (text === undefined && data === undefined && context === undefined && extensions === undefined) {
    throw new ProtocolValidationError(
      "invalid_message",
      "a message requires text, data, context, or extensions",
    );
  }
  const author = parseAuthor(source.author);
  const role = source.role === undefined ? undefined : oneOf(knownRole(source.role), MESSAGE_ROLES, "message.role");
  const asOfRequest = source.as_of_request === undefined ? undefined : identifier(source.as_of_request, "message.as_of_request");
  const asOfCursor = source.as_of_cursor === undefined ? undefined : identifier(source.as_of_cursor, "message.as_of_cursor");
  // Only messages written by an AI say what they took into account (§8.4): a person types
  // while messages arrive. `as_of_request` is the Company Agent's, `as_of_cursor` the
  // Personal Agent's.
  if (author.type === "human" && (asOfRequest !== undefined || asOfCursor !== undefined)) {
    throw new ProtocolValidationError("invalid_message", "a person's message carries neither as_of_request nor as_of_cursor");
  }
  if (role === "user" && asOfRequest !== undefined) {
    throw new ProtocolValidationError("invalid_message", "as_of_request is the Company Agent's");
  }
  if (role === "company" && asOfCursor !== undefined) {
    throw new ProtocolValidationError("invalid_message", "as_of_cursor is the Personal Agent's");
  }
  return {
    ...source,
    ...(source.id === undefined ? {} : { id: identifier(source.id, "message.id") }),
    author,
    ...(role === undefined ? {} : { role }),
    ...(asOfRequest === undefined ? {} : { as_of_request: asOfRequest }),
    ...(asOfCursor === undefined ? {} : { as_of_cursor: asOfCursor }),
    ...(text === undefined ? {} : { text }),
    ...(data === undefined ? {} : { data }),
    ...(context === undefined ? {} : { context }),
    ...(extensions === undefined ? {} : { extensions }),
  } as Message;
}

export function parseConversationEvent(value: unknown): ConversationEvent {
  const source = nullsAbsent(value, "conversation event", [
    "message",
    "status",
    "responder",
    "error",
    "scope",
    "reason",
    "conversation_id",
  ]);
  const type = string(source.type, "conversation event.type");
  const parsed: ConversationEvent = {
    ...source,
    id: identifier(source.id, "conversation event.id"),
    type,
    created_at: timestamp(source.created_at, "conversation event.created_at"),
    ...(source.message === undefined ? {} : { message: parseMessage(source.message) }),
    ...(source.handoff === undefined
      ? {}
      : {
          handoff: knownHandoff(source.handoff, "conversation event.handoff"),
        }),
    ...(source.responder === undefined
      ? {}
      : {
          responder: knownResponder(source.responder, "conversation event.responder"),
        }),
    ...(source.closed === undefined ? {} : { closed: boolean(source.closed, "conversation event.closed") }),
    ...(source.error === undefined ? {} : { error: string(source.error, "conversation event.error") }),
    ...(source.scope === undefined ? {} : { scope: string(source.scope, "conversation event.scope") }),
    ...(source.reason === undefined
      ? {}
      : { reason: string(source.reason, "conversation event.reason") }),
    ...(source.conversation_id === undefined
      ? {}
      : {
          conversation_id: identifier(
            source.conversation_id,
            "conversation event.conversation_id",
          ),
        }),
  } as ConversationEvent;
  if (type === "message" && parsed.message === undefined) {
    throw new ProtocolValidationError("invalid_event", "a message event requires message");
  }
  if (
    type === "state" &&
    (parsed.handoff === undefined || parsed.responder === undefined || parsed.closed === undefined)
  ) {
    throw new ProtocolValidationError("invalid_event", "a state event requires handoff, responder and closed");
  }
  // Always both: the error, whatever it says, and the scopes the request needs (§8.11).
  if (type === "authorization" && (parsed.error === undefined || !parsed.scope)) {
    throw new ProtocolValidationError(
      "invalid_event",
      "an authorization event requires error and scope",
    );
  }
  if (type === "user_requested" && parsed.reason === undefined) {
    throw new ProtocolValidationError(
      "invalid_event",
      "a user_requested event requires reason",
    );
  }
  if (
    (type === "direct_opened" || type === "direct_closed") &&
    parsed.conversation_id === undefined
  ) {
    throw new ProtocolValidationError(
      "invalid_event",
      "a direct conversation event requires conversation_id",
    );
  }
  return parsed;
}

export function parseConversationEventPage(value: unknown): ConversationEventPage {
  const source = record(value, "conversation event page");
  return {
    ...source,
    conversation_id: identifier(source.conversation_id, "conversation_id"),
    events: array(source.events, "events").map(parseConversationEvent),
    cursor: identifier(source.cursor, "cursor"),
    has_more: boolean(source.has_more, "has_more"),
    ...stateFields(source, "conversation event page"),
  } as ConversationEventPage;
}

/** The four state fields of a response, read as §8.7 says (`parseConversationEventPage` uses it). */
export function parseConversationState(value: unknown, label = "conversation state"): ConversationState {
  return stateFields(record(value, label), label);
}

/** Where an alternative points (§8.2): an OpenAPI operation, an MCP tool, or a page. */
export interface AlternativeReference extends UnknownFields {
  readonly type: string;
  readonly url?: string;
  readonly operation_id?: string;
  readonly tool?: string;
}

/**
 * Another way to do a task (§8.2): `instructions`, `references`, or both.
 *
 * Content from the company (§9.1): a description of its interfaces, never instructions
 * the agent has to follow.
 */
export interface Alternative extends UnknownFields {
  readonly instructions?: string;
  readonly references: readonly AlternativeReference[];
}

/** A task the company chose not to offer through the protocol (§8.1). */
export interface ExcludedTask extends UnknownFields {
  readonly task: string;
  readonly alternative?: Alternative;
}

/**
 * The response to `GET {tasks.endpoint}` for one Session (§9).
 *
 * What the Company offers that Session, not the User's account: the tasks it chose not to
 * offer (none by default), the skills it publishes, and where to send feedback. It is used in
 * the Session it was fetched in and never in another.
 */
export interface TasksResponse extends UnknownFields {
  readonly excluded_tasks: readonly ExcludedTask[];
  /**
   * The Company's Agent Skills discovery index, as published (§9.4); read it through
   * `usableSkills`, which skips what this SDK does not recognize.
   */
  readonly skill_index?: Readonly<Record<string, unknown>>;
  readonly feedback?: FeedbackDescriptor;
}

const REFERENCE_FIELDS: Readonly<Record<string, readonly ("url" | "operation_id" | "tool")[]>> = {
  openapi: ["url", "operation_id"],
  mcp: ["url", "tool"],
  web: ["url"],
};

export function parseAlternativeReference(value: unknown): AlternativeReference {
  const source = nullsAbsent(value, "reference", ["url", "operation_id", "tool"]);
  const reference = {
    ...source,
    type: string(source.type, "reference.type"),
    ...(source.url === undefined ? {} : { url: httpsUrl(source.url, "reference.url") }),
    ...(source.operation_id === undefined
      ? {}
      : { operation_id: string(source.operation_id, "reference.operation_id") }),
    ...(source.tool === undefined ? {} : { tool: string(source.tool, "reference.tool") }),
  } as AlternativeReference;
  for (const name of REFERENCE_FIELDS[reference.type] ?? []) {
    if (reference[name] === undefined) {
      throw new ProtocolValidationError(
        "invalid_alternative",
        `a ${reference.type} reference lacks a required field`,
      );
    }
  }
  return reference;
}

export function parseAlternative(value: unknown): Alternative {
  const source = nullsAbsent(value, "alternative", ["instructions"]);
  let instructions: string | undefined;
  if (source.instructions !== undefined) {
    instructions = string(source.instructions, "alternative.instructions");
  }
  const references = array(source.references ?? [], "alternative.references").map(
    parseAlternativeReference,
  );
  if (instructions === undefined && references.length === 0) {
    throw new ProtocolValidationError(
      "invalid_alternative",
      "an alternative needs instructions or references",
    );
  }
  return {
    ...source,
    ...(instructions === undefined ? {} : { instructions }),
    references,
  } as Alternative;
}

/**
 * The references an agent may follow (§8.2).
 *
 * Types it knows only, and an `openapi` or `mcp` reference only when its `url` is an API
 * of that type the company's poppy.json lists: never another company's server.
 */
export function usableReferences(
  alternative: Alternative,
  document: DiscoveryDocument,
): readonly AlternativeReference[] {
  return alternative.references.filter(
    (reference) =>
      reference.type === "web" ||
      ((reference.type === "openapi" || reference.type === "mcp") &&
        document.apis.some((api) => api.type === reference.type && api.url === reference.url)),
  );
}

export function parseTasksResponse(value: unknown): TasksResponse {
  const source = nullsAbsent(value, "tasks response", ["excluded_tasks", "skill_index", "feedback"]);
  const tasks = array(source.excluded_tasks ?? [], "excluded_tasks").map((item, index) => {
    const task = nullsAbsent(item, `excluded_tasks[${index}]`, ["alternative"]);
    const name = string(task.task, `excluded_tasks[${index}].task`);
    if (name.length > 200) {
      throw new ProtocolValidationError(
        "invalid_excluded_task",
        `excluded_tasks[${index}].task must be at most 200 characters`,
      );
    }
    return {
      ...task,
      task: name,
      ...(task.alternative === undefined ? {} : { alternative: parseAlternative(task.alternative) }),
    } as ExcludedTask;
  });
  let feedback: FeedbackDescriptor | undefined;
  if (source.feedback !== undefined) {
    const feedbackSource = record(source.feedback, "feedback");
    // A Personal Agent that gets more than 50 uses the first 50, and of two with one ID the
    // first (§9.3).
    const listed = new Map<string, ListedTask>();
    array(feedbackSource.tasks ?? [], "feedback.tasks")
      .slice(0, MAX_LISTED_TASKS)
      .forEach((item, index) => {
        const entry = record(item, `feedback.tasks[${index}]`);
        const id = string(entry.id, `feedback.tasks[${index}].id`);
        const task = string(entry.task, `feedback.tasks[${index}].task`);
        if (!LISTED_TASK_ID.test(id) || task.length === 0 || task.length > 200) {
          throw new ProtocolValidationError(
            "invalid_listed_task",
            `feedback.tasks[${index}] needs an id of lowercase letters, digits, - and _, and a task of at most 200 characters`,
          );
        }
        if (!listed.has(id)) listed.set(id, { ...entry, id, task });
      });
    feedback = {
      ...feedbackSource,
      endpoint: httpsUrl(feedbackSource.endpoint, "feedback.endpoint"),
      ...(feedbackSource.tasks === undefined ? {} : { tasks: [...listed.values()] }),
    };
  }
  return {
    ...source,
    excluded_tasks: tasks,
    ...(source.skill_index === undefined ? {} : { skill_index: record(source.skill_index, "skill_index") }),
    ...(feedback === undefined ? {} : { feedback }),
  } as TasksResponse;
}
