<!--
  ~ Copyright (c) 2023-2024 Datalayer, Inc.
  ~
  ~ BSD 3-Clause License
-->

# Changelog

## 1.1.0a6 (2026-12-26)

A pre-release (PyPI `1.1.0a6`, npm `1.1.0-alpha.6` under the dist-tag `alpha`): `pip install`
and `npm install` without a version keep giving 1.0.4. It takes over the one change upstream's
unpublished draft 1.1 made after `1eef4ec`, through upstream commit `1dccb1c` (23 December
2026), in both SDKs. Upstream's 1.0 is unchanged, and so is the default: 1.0 on the wire, and
the addition off until a caller names 1.1.

- **Implementation feedback (draft 3, 3.1, 3.5, 4.1, 5.2, 9.3, 10.4, 10.7; upstream `1dccb1c`,
  #238).** A Company lists `organization.implementation_feedback_uri`, where Personal Agents
  report problems with its implementation as a whole, such as a scope description that doesn't
  say what the scope allows, or a tool description too thin for an approval prompt. A report is
  sent outside any Session, with no User data, as a `poppy-implementation-report+jwt` signed
  with a key from the agent's `jwks_uri`.
  - *A Personal Agent* reads where to send from `DiscoveredCompany.implementation_feedback`
    (`companyImplementationFeedback`): an `ImplementationFeedbackTarget`, or none when the
    Company lists no URL or the version it is used at isn't 1.1. It writes
    `ImplementationFinding`s (a `summary`, a `description`, up to 10 `ImplementationReference`s:
    `openapi`, `mcp`, `web`, or `poppy`, a document's URL and a JSON Pointer), keeps them in
    `ImplementationReports`, and sends them with `ImplementationFeedbackClient.flush`: each
    problem once and not again to the same Company within 30 days, one report with up to 50
    findings, at most one report a day for each Company. `report` sends one report at once.
    The request carries no Session header, access token or cookies, goes only to a public
    address, and a redirect is refused. `check_implementation_findings`
    (`checkImplementationFindings`) refuses an `openapi` or `mcp` reference to an API the
    Company's `poppy.json` doesn't list, a `poppy` reference to a document the agent didn't
    read, anything that reads as a JWT, and the values the caller names as identifying a User or
    a Session (`withheld`). `implementation_report_claims` (`implementationReportClaims`) builds
    the claims: no `sub`, `aud` the document's `https://{organization.domain}`.
  - *An agent that sends none.* A Personal Agent whose keys sign blindly, or whose `client_id`
    identifies a single User, sends no implementation report:
    `ImplementationFeedbackClient(..., single_user=True)` (`singleUser`) and a `pap.signer` that
    says `signs_blindly` (`signsBlindly`) are refused with `implementation_reports_not_allowed`
    before anything is signed or sent, and `BlindJoseSigner` refuses the purpose itself. Such
    an agent reports problems in feedback reports in a Session.
  - *A document that fails the issuer check.* A `poppy.json` that passes the host check and
    whose domain is missing from its issuer's `protected_resources` is still
    `domain_not_authorized`; the error's `details` now carry where to report it, read with
    `implementation_report_target` (`implementationReportTarget`), and the document is used
    for nothing else.
  - *A Company* turns it on by serving 1.1: `CompanyConfig.implementation_feedback`
    (`implementationFeedback`, on by default) lists the URL in its 1.1 document and takes
    reports at `/poppy/implementation-feedback`. A request with the Session header or an
    `Authorization` header is `invalid_request` and is not recorded; cookies are neither needed
    nor a reason to refuse. A report from an agent the company's policy accepts is verified
    (`verify_implementation_report`, `verifyImplementationReport`: the client metadata document
    at `iss`, the signature in `ES256` or `PS384`, `typ`, `aud` one of the company's domains,
    not expired, a `jti` once) and attributed to it; one from any other `iss` is recorded
    unverified, attributed to no one, with nothing fetched for it
    (`read_implementation_report`, `readImplementationReport`). A report is never refused for
    its `protocol_version`, a finding's unknown fields are kept and references of unknown types
    ignored, and a report is never accepted as a client assertion, a Session JWT or a
    delegation. Answered 202 with no body; limited by address through `pap.company.rateLimit`.
    `CompanyService.implementation_reports()` (`implementationReports()`) gives what was kept,
    as data: a verified report says who sent it, not that it's right.
  - `pap.signer` has a third purpose, `implementation_report`, whose `typ` is
    `IMPLEMENTATION_REPORT_TYPE`: a host that contributes its own signer signs it with a key of
    `jwks_uri`, or refuses it when that key signs blindly.
- `DRAFT_PROTOCOL_REVISION` is `2026-12-23`.
- The conformance suite has one more case, `protocol.implementation-feedback`: 202 for a signed
  report, `invalid_request` for one with no findings, with 51, with the Session header or with
  an access token; skipped with the reason at a company that lists no URL. Nothing to check
  before 1.1.
- In the requirement ledger: `PAP11-3.1-04`, `PAP11-3-02`, `PAP11-3.5-01` to `PAP11-3.5-18`,
  and four guide entries. Partial, with the reason: what in a finding's text is User data or a
  secret beyond what the SDK can recognize (`PAP11-3.5-01`, `-02`), how a host's own resolver
  caches client metadata (`-14`), and who reads the kept reports (`-17`). Not the SDK's: not
  reporting a task the Company lists as excluded (`-08`), the host's choice of findings.
- In Node the report is sent after the URL safety check, without socket pinning, as the other
  fetches are.
- Hardening of implementation feedback, the same in both SDKs:
  - *Sending.* The report never carries the host client's credentials: in Python an
    `httpx.AsyncClient` built with `auth=` no longer adds `Authorization` back when the request
    is sent. Flushes that share an `ImplementationReports` take turns for a Company
    (`ImplementationReports.exclusive`, held from `due` to `sent`), so two at once send one
    report, not the same findings twice. A report's findings take at most
    `IMPLEMENTATION_REPORT_FINDINGS_MAX_BYTES` (352 KiB as JSON with every non-ASCII character
    escaped, counted by `implementation_findings_bytes`, `implementationFindingsBytes`), which
    keeps the signed report under the 512 KiB a Company reads: `due` cuts the batch by size as
    well as by count, `implementation_report_claims` refuses more, and a finding that wouldn't
    fit in a report alone is refused when it is made, so none waits forever.
  - *The same in both languages.* `summary` (200) and `description` (4,000) are counted in
    characters, an emoji one, in TypeScript as in Python; a finding's key is the same for text
    beyond the Basic Multilingual Plane (TypeScript wrote it unescaped before it hashed it); a
    report's `iat` and `exp` are dates from 0001-01-02 to 9999-12-31, anything else
    `invalid_request` (TypeScript took `iat` 1e16 for a time that never expires; Python
    failed on the last seconds of 9999, with no `invalid_request`).
  - *A Company.* An empty Session header or `Authorization` header is refused as a full one.
    The time a report arrived is read once, before the client policy and the key set are
    asked, and is what the report is verified against and kept with. A key set with EC and RSA
    keys carrying neither `alg` nor `kid` verifies reports and client assertions in either
    algorithm: a key of the other type is skipped, as is one that can't be loaded.

## 1.1.0a5 (2026-12-20)

A pre-release (PyPI `1.1.0a5`, npm `1.1.0-alpha.5` under the dist-tag `alpha`): `pip install`
and `npm install` without a version keep giving 1.0.4. It takes over what upstream's
unpublished draft 1.1 added after `d607f4e`, through upstream commit `1eef4ec` (19 December
2026), in both SDKs. Upstream's 1.0 is unchanged, and so is the default: 1.0 on the wire, each
addition off until a caller turns it on.

- **Extension claims in the Session JWT (draft 3.3, 5.2; upstream `69f26fb`, #235).** An agent
  passes `extension_claims` (`extensionClaims`) to `session_headers` and
  `SessionHttpClient.request`. Each claim is named after an extension the Session declares,
  such as `example.com/gift-wrap/order`, never a protocol claim's plain name, and goes only at a
  Session that names 1.1: `extension_session_claims` (`extensionSessionClaims`) refuses
  anything else with `extension_claims_not_defined`, `extension_not_declared` or
  `invalid_extension_claim`. A company ignores claims it doesn't recognize, as it did, and now
  keeps extensions' claims apart: `VerifiedSessionJwt.extension_claims` and `claims_of(name)`
  (`extensionClaims`, `sessionClaimsOf`). `claim_extension` (`claimExtension`) names a claim's
  extension.
- **One-time codes in operations (draft Operations 3, 5, 6, 8.1, 8.3; upstream `f2dc9cf`,
  #131).** An operation's `requires` (`OperationRequirements`, `OneTimeCodeRequirement`,
  `OneTimeCodeFormat`) and an approval's `satisfies` (`ApprovalSatisfies`,
  `OneTimeCodeAnswer`), in the approval body and in `Poppy-Approval` as
  `one_time_code="…";source="user"` or `one_time_code;resend`. A `satisfies` that isn't well
  formed is left out; a malformed `hint` or `format` is too, and never rejects a code. The host
  passes the code it collected to `ask_user` or `approve_as_agent` (`one_time_code=`,
  `oneTimeCode`, a `SecretStr` or `SecretValue`), or asks for a new one (`resend_code=True`,
  `resendCode`); the approval surface is shown the requirement (`ApprovalRequest.one_time_code`).
  An approval is refused before it is shown when the operation requires a kind the SDK doesn't
  know (`unsupported_requirement`), when a code is missing (`one_time_code_required`), when a
  code is given for an operation that requires none (`no_code_required`), and when the code was
  rejected before (`code_rejected`). The same revision back after a code is
  `ApprovalSent("code_rejected")` with the operation and its `attempts_remaining`; the code is
  never sent again, by a new approval or by sending the saved one, and the operation becomes
  the User's to approve (`ask_user`): the agent approves no other code on its own. In the
  `Poppy-Approval` header, a code that also asks for a resend, or a resend that names a source,
  is left out as malformed. A company uses `operation_requirements_allowed(version)`
  (`operationRequirementsAllowed`) to include `requires` only from 1.1,
  `check_one_time_code(approval, sent)` (`checkOneTimeCode`, in constant time) for check 4, and
  `without_satisfies(message)` (`withoutSatisfies`) to keep codes out of what it records; the
  reference companies record messages without `satisfies`. `requires` is read whenever present:
  a 1.0 company never sends it.
- **A `poppy.json` that isn't a JSON object means no document (draft 3; upstream `e71742b`,
  #233).** An agent that names 1.1 reads such a body, an HTML page for one, as
  `no_discovery_document`. A JSON object served with another media type is still
  `invalid_content_type`. `DiscoveryClient.reads_no_document` (`readsNoDocument`).
- **Errors fetching service metadata (draft 4.5; upstream `df08e8f`, #217), breaking within the
  draft.** At a company whose negotiated version is 1.1, metadata whose `resource` is another
  URL is `service_metadata_unavailable`, not absent, and isn't cached, so the agent doesn't call
  the service signed in until a later fetch succeeds. A timeout, another error status or invalid
  metadata was already an error. At 1.0 such metadata stays absent.
- **A delegation `iat` rounded down (draft 5.2; upstream `3af98b2`, #214).**
  `DelegatedSessionSigner(..., delegation_iat_rounding=timedelta(hours=1))`
  (`delegationIatRoundingSeconds: 3600`) sets each delegation's `iat` to the start of the step,
  its `exp` that much earlier. The rounding is at most the lifetime less `rotate_before`, so a
  key is never due for rotation when it is made: with an hour's rounding, a lifetime of at least
  65 minutes; anything else is refused. `rounded_down` (`roundedDown`). A company never had an `iat` window for delegations.
- **Already true, with tests added:** `jwks_uri` and `redirect_uris` on the same host as
  `client_id`, hosts compared lowercased, a subdomain another host (draft 4.1; upstream
  `8970887`, #222); an `iat` further in the future than the window fails as a past one does
  (draft 5.3; #222); the default token issued for `https://{domain}`, and the company's scopes
  without a `resource` (draft 4.5, 4.7; upstream `0827536`, #228); a 429 without a body read as
  `rate_limited` with `Retry-After` (draft 5.6, Mediated 5; upstream `84f9235`, #236).
- **Text only:** MCP servers among the Session header's destinations (draft 5.2; upstream
  `94a6aac`, #218), and retrying an approved operation whose outcome is unknown before it
  expires (guides; upstream `1eef4ec`, #234): `OperationsClient.send` already returns
  `unknown`.
- **Not protocol:** upstream's RFCs tab and the Assertion Sign-In RFC (`d9bcae5`, `676344b`,
  `7d4f6f5`; #223, #224, #225), a proposal the SDKs don't implement; the company kit's messages
  for a host without a dot and an untrusted certificate, which this suite doesn't mirror; the
  design partners, a video, CONTRIBUTING, the kit's local testing notes and the site's security
  fixes. The kit's schemas are unchanged.
- In the requirement ledger: `PAP11-3-01`, `PAP11-3.3-01`, `PAP11-4.1-02`, `PAP11-4.5-01`,
  `PAP11-5.2-01`, `PAP11-5.2-02`, `PAP11-5.3-03`, `OPS11-3-01` to `OPS11-3-03`, `OPS11-6-01`,
  `OPS11-8.1-01`, `OPS11-8.1-02`.
- `DRAFT_PROTOCOL_REVISION` is `2026-12-19`.

## 1.1.0a4 (2026-12-12)

A pre-release (PyPI `1.1.0a4`, npm `1.1.0-alpha.4` under the dist-tag `alpha`). The protocol and
both SDKs are as in 1.1.0a3; one deck is renamed.

- **The case deck "Your Application, a Company" is titled "Your Agent, a Company"**, the name its
  Stage has in Agent Runtimes. Its id, `pap-your-application-a-company`, and its address in the
  documentation are unchanged.

## 1.1.0a3 (2026-12-05)

A pre-release (PyPI `1.1.0a3`, npm `1.1.0-alpha.3` under the dist-tag `alpha`), the same code as
1.1.0a2: published again so Datalayer's applications can pin a fresh pre-release. Still synced
with upstream through `d607f4e`; 1.0 stays the default on the wire.

## 1.1.0a2 (2026-12-04)

A pre-release (PyPI `1.1.0a2`, npm `1.1.0-alpha.2` under the dist-tag `alpha`): `pip install`
and `npm install` without a version keep giving 1.0.4. It takes over what upstream's
unpublished draft 1.1 added after `589743a`, through upstream commit `d607f4e` (4 December
2026), in both SDKs. Upstream's 1.0 is unchanged, and so is the default: 1.0 on the wire, each
addition off until a caller turns it on.

- **The versions every install implements, in the agent's client metadata (draft 4.1;
  upstream `fa7ed4c`, #106).** `poppy` lists one protocol entry per major version, its newest
  minor (`"1.1"` covers 1.0), and each extension's major versions as Strings.
  `client_versions(protocol_versions, extensions)` (`clientVersions`) builds it from what the
  agent implements, and refuses a version this SDK doesn't; the demo kit's `AgentIdentity`
  lists it with `listed_versions`. `ClientMetadata.poppy` (`ClientVersions`) parses and checks
  it (one entry per major version, major versions as Strings); `implements`, `keeps_any` and
  `implements_extension` (`clientImplements`, `keepsAnyVersion`, `clientImplementsExtension`)
  answer a company deciding whether retiring a version breaks an agent, read from a copy
  fetched without the cache: `AgentIdentityClient.fetch_metadata(client_id, fresh=True)`
  (`fetchMetadata(clientId, { fresh: true })`). A 1.0 company ignores the member.
- **Terms of service on `apis` and `agent.protocols` entries (draft 3.1, 7, 8.1; upstream
  `39a3d17`, #110).** `CompanyConfig.tos_uris` (`tosUris`), keyed `agent`, `openapi` or
  `mcp`, each an HTTPS URL, published as `tos_uri` on that entry in every document from 1.0
  (a field a 1.0 agent ignores) and none at 0.4. An agent reads `tos_uri` on both kinds of
  entry (an HTTPS URL, or the document is refused) and `ApiDescriptor.terms_of_service`
  (`termsOfService`): the entry's, used over the API's own when they differ, else its OpenAPI
  `info.termsOfService`, else its `resource_tos_uri`. Linking it informs the User; it is never
  their acceptance.
- **A company logo, recommended (draft 3.1, UCP 11; upstream `c122358`, #129).** A company
  SHOULD list `organization.logo_uri`; `CompanyConfig.logo_uri` (`logoUri`) is now checked as an
  HTTPS URL when the company is configured. Without a logo, or when it doesn't load, an agent
  shows the name and domain, or a placeholder drawn from the name: `Organization.monogram`
  (`organizationMonogram`), the first letters of the name's first two words.
- **The guides' notes (upstream `bab265b`, #213).** In the requirement ledger: the reference
  company answers 404, with no Session check, where it publishes no protected resource
  metadata (tested); it requires no `token_endpoint_auth_signing_alg` and accepts ES256 and
  PS384 assertions without it; Direct Sign-In begins and completes in two calls, so a host
  that can't hold a tool call open returns the authorization URL at once; descriptions of
  `agent.protocols` entries and policy answers are the company's words.
- **The conformance suite, as upstream's company kit fixed its validator (upstream `d607f4e`,
  #216).** A client assertion probe answered `invalid_grant` at a company whose `poppy.json`
  sets `auth.disabled` is skipped as inconclusive, with the reason (§3.2), not failed (#118).
  The probes send an ES256 DPoP proof when the issuer lists ES256, retry once after
  `use_dpop_nonce` with the nonce and a fresh assertion, and report a refused proof as a skip
  with its reason (#86). A Session for another User is already signed with that User's own
  delegated key (#82), and the suite reads no OpenAPI description by size (#100): nothing to
  change for those two. New cases: `protocol.organization-logo`,
  `protocol.terms-of-service`, `protocol.terms-of-service-read`,
  `protocol.terms-of-service-https`, `protocol.client-versions`,
  `protocol.client-versions-one-per-major`, `protocol.client-versions-strings`.
- **Manzanita** lists a logo and the terms of its agent and its API, the API's the same URL as
  its OpenAPI description's `info.termsOfService`.
- Upstream `d8e6ad0` (the videos page) changes no protocol text.
- **API descriptions read as metadata is.** `DiscoveryClient.fetch_api_description(api)`
  (`fetchApiDescription(api, options)`): an `openapi` entry's description, through the URL
  safety policy, redirects within its rules, no credential, at most 10 MiB
  (`max_api_description_bytes`, `maxApiDescriptionBytes`); the conformance suite reads it so,
  a longer one inconclusive (upstream kit #100).
- **Null optional members are absent.** In TypeScript, `tos_uri: null` on an entry and
  `poppy: null` in client metadata are dropped, as Python reads them as `None`, so
  `termsOfService` falls back to the API's own terms.
- `ClientVersions.implements` (`clientImplements`) follows §3.4: before 1.0, minors are
  incompatible, so `"0.4"` says nothing of 0.3. `client_versions` (`clientVersions`) returns
  the normalized member, `extensions` included, empty when none is given.
- `DRAFT_PROTOCOL_REVISION` is `2026-12-04`.

## 1.1.0a1 (2026-11-25)

A pre-release (PyPI `1.1.0a1`, npm `1.1.0-alpha.1` under the dist-tag `alpha`): `pip install`
and `npm install` without a version keep giving 1.0.4. It adds what upstream's unpublished
draft 1.1 adds to Poppy 1.0 (upstream commit `589743a`, 18 November 2026), in both SDKs. The
draft says of itself that it can change until 1.1 is published, and so can this.

Nothing changes on the wire unless a caller turns it on. The default protocol version stays
1.0 as published: a Personal Agent names `Poppy-Version: 1.0` and a Company publishes
`protocol_version` `1.0`. A request that names 1.1 is compatible with 1.0 and is handled as
1.0 defines (spec 3.4).

- **Draft 1.1 as a named version.** `DRAFT_PROTOCOL_VERSION` is `1.1`; a Personal Agent
  (`DiscoveryClient(protocol_versions=("1.1",))`) or a Company
  (`CompanyConfig(protocol_versions=("1.1",))`) uses it only when it names it. Each side
  sends only what the other's version defines: an agent that names 1.1 names 1.0 at a
  Company whose document is 1.0. `PUBLISHED_PROTOCOL_VERSION` is `1.0`, the default.
- **`offline_access` (draft 4.4, 4.7).** Some authorization servers issue a refresh token
  only when a sign-in asks for this scope. Give the sign-in clients the issuer's
  `scopes_supported` (`DirectSignInClient.begin`, `DeviceSignInClient.begin`,
  `RefreshTokenContext`; `offline_access=True` for Mediated Sign-In): when it lists
  `offline_access`, the request includes it, pushed or not, and so does a refresh that asks
  for fewer scopes. It is never one of the scopes granted: a sign-in that grants nothing else
  is a decline. A company whose refresh tokens need it sets `CompanyConfig.offline_access`,
  which lists it in the issuer's metadata only, never in a resource's metadata, a challenge
  or an `authorization` event.
- **Operator signatures at the authorization server (draft 5.3).** With
  `WebBotAuthSigner(..., oauth_endpoints=True)` the agent also signs its requests to the
  pushed authorization request, token, device authorization and revocation endpoints, over
  their `Content-Digest` (RFC 9530), which binds the signature to the client assertion in the
  body. A company accepts the agents a verified operator speaks for with a client policy
  that has `allows_operator`, such as `OperatorVerifiedAgents`, beside its allowlist and
  blocklist; the client assertion is verified all the same. Require Pushed Authorization
  Requests with it, so the company decides before its sign-in page is shown.
- **Replacing a User ID (draft 5.1).** `replace_user_id` replaces one User's ID at one
  Company when the User asks, or once it went unused for 28 days with no refresh token held:
  between tasks, signing out first, discarding the old ID's DPoP and delegated keys and what
  the host holds under it (`UserIdData`), the new ID last. `SqlitePairwiseUserIdStore` gains
  `replace`, `mark_used` and `last_used` (Python); `derive_pairwise_user_id` and
  `DerivedPairwiseUserIds` derive IDs with a keyed hash and replace one with a counter. A
  company limits how many new User IDs a `client_id` sends with
  `CompanyConfig.new_user_ids_per_client`.
- **Listed tasks in feedback (draft 9, 9.3).** Only between two sides that name 1.1: a
  company lists up to 50 tasks it already knows can't be done (`CompanyConfig.feedback_tasks`,
  sent as `feedback.tasks`), the agent reads them (`SessionTasks.listed_tasks`) and reports a
  match by ID (`FeedbackReport.listed(...)`), several in one report; the company answers 202,
  ignores IDs it doesn't list, and counts the others (`feedback_task_counts`). A report with
  both forms or neither is `invalid_request`.
- **The release workflow** publishes a pre-release tag (`vX.Y.ZaN`) to PyPI as a pre-release,
  to npm as `X.Y.Z-alpha.N` under the dist-tag `alpha`, and marks the GitHub release a
  pre-release.

## 1.0.4 (2026-11-24)

The follow-up to 1.0.3, in the Python SDK, from the review of its fix. The TypeScript SDK
does not change.

- **A URL with no host for the SDK is refused.** In `https:///0x7f.1/device`,
  `https:/0x7f.1/device` and `https:0x7f.1/device` the SDK found no host, and the checks that
  accept a URL on its `https://` prefix (a UCP endpoint, the platform profile) let it through,
  while a browser takes `0x7f.1` for the host, 127.0.0.1. `browser_safe` now refuses a URL
  without a host.
- **An IPv6 literal with a dotted quad is accepted again.** 1.0.3's IPv4 rule refused
  `https://[::ffff:93.184.216.34]/`, which both read alike; an IPv6 literal is exempt, only
  when it is a valid IPv6 address: `urlsplit` also takes an IPvFuture host
  (`https://[v1.a:1.2.3.4]/`), which a browser refuses, and so does the SDK.
- **A host with an oversized number is refused, not raised.** A four-part host whose first
  part has thousands of digits reached `int` and raised `ValueError` past Python's limit on
  integer conversion, so an attacker's Session issuer or Signature-Agent could abort a
  validation instead of being refused (`invalid_session`, `unverified`). A part of more than
  three digits is refused first.

## 1.0.3 (2026-11-24)

The follow-up to 1.0.2, in the Python SDK, from the review of its fix. The TypeScript SDK
parses URLs as a browser does (WHATWG `URL`) and does not change.

- **A host a browser reads as another IPv4 address is refused.** A browser reads a host whose
  last label is a number as an IPv4 address, abbreviated, octal or hexadecimal:
  `https://0x7f.1/` and `https://0177.0.0.1/` are 127.0.0.1, and `https://3.1.2/` is
  3.1.0.2, while the SDK read the names as written. Such a host is now accepted only as a
  canonical dotted-quad address (`browser_safe`), and an IP address has no subdomains:
  `3.1.2` is not within `1.2` (`host_within`, used for device sign-in links, a company's
  device page and Browser Control's company hosts).
- **The URLs 1.0.2 missed are checked too:** a company's logo (`PapSignIn.organization_logo`),
  a UCP profile's endpoint (`UcpProfile.endpoint`), the platform profile (`ucp_agent_header`),
  a Signature-Agent (sent and verified), a Session JWT's issuer before it is fetched, and the
  entries of `protected_resources`. 1.0.2 said every accepted HTTPS URL was checked; with
  these it is.

## 1.0.2 (2026-11-24)

A security fix in the Python SDK: a URL the SDK accepts is one a browser reads on the same
host. The TypeScript SDK already read URLs as a browser does (WHATWG `URL`) and does not
change.

- **A device sign-in link a browser opens elsewhere is refused (§4.3).** The SDK read a link
  with `urlsplit` (RFC 3986), a browser with the WHATWG URL parser, and they disagree on some
  characters: in `https://v.example\.m.example/../device` the SDK read the host
  `v.example\.m.example`, a subdomain of a Company at `m.example`, and showed the link, while
  a browser opens `v.example`, taking the backslash for a slash. A Company the User's agent
  works with could have shown another Company's sign-in page as its own.
  `DeviceSignInClient.begin` now refuses it with `invalid_url`, as it refused the same link
  with user information. Reported against 1.0.1, with a reproduction; thank you.
- **Every HTTPS URL the SDK accepts is checked the same way** (`personal_agent_protocol.urls.browser_safe`):
  discovery and metadata URLs, endpoints, issuers, sign-in pages and links, MCP servers,
  pages, signed request targets and loopback redirects. Refused: a backslash, whitespace or a
  control character anywhere (a browser reads a backslash as a slash and drops tabs and
  newlines), and an authority with anything but RFC 3986 ASCII characters (a browser decodes
  a percent-encoded host and maps a non-ASCII one through IDNA). A path or query may still
  hold other characters, which a browser percent-encodes on the same host.

## 1.0.1 (2026-11-21)

The cases describe Poppy 1.0. In both SDKs; no change to the code, the API or the protocol
behaviour.

- **The four case decks** (`@datalayer/personal-agent-protocol/decks`), shown on the docs site
  and on the Datalayer home page, said draft 0.3. Each now says `Personal Agent Protocol · 1.0 · a case` and describes its case at 1.0 as published, with version 3 of the Operations
  extension: every approval says who approved, the person or the personal agent on an
  instruction the person gave it, and a company may decline an agent's approval (Ledgerly
  declines one for a payment, so Ada is asked about every payment); the company's consent page
  is shown at every sign-in and lists every scope; a company describes its agent in a line.
- **The docs and examples** that described draft 0.3: the getting-started page, the coverage
  page (Operations v3), the Two companies and Operations example decks, the Specification menu
  (version 1.0), and the Pydantic AI examples' READMEs.

## 1.0.0 (2026-11-21)

The SDK's version follows Poppy's: 1.0. Poppy, the Personal Agent Protocol, reached 1.0 on
14 November, and since 0.37.0 the SDKs speak it by default, 0.4 still served when asked for.
Nothing else changes: the code, the API and the protocol behaviour are 0.37.5's, in both
SDKs.

## 0.37.5 (2026-11-18)

A client that registers itself is registered as a public client, whatever it asked for. In
both SDKs; it concerns only a company with `client_registration` on.

- **`POST /oauth/register` takes `token_endpoint_auth_method` left out, `none`,
  `client_secret_post` or `client_secret_basic`**, registers a public client each time, and
  says so: the response's `token_endpoint_auth_method` is `none`, with no `client_secret` and
  no `client_secret_expires_at` (RFC 7591 §3.2.1: the server may replace what was requested,
  and the client uses what is returned). 0.37.4 registered only a client that said `none`
  itself, which refused MCP clients whose SDK leaves the method out or defaults to a secret.
- **Unchanged:** a registration that names a `client_secret`, `jwks` or `jwks_uri` of its
  own is refused, so a personal agent can't register as a public client; any other method
  (`private_key_jwt`, an unknown one, one that is no text) is refused; grant types are
  `authorization_code` and `refresh_token`; PKCE `S256` is mandatory; the redirect rules.
  A client ID metadata document still says `none` itself.
- **A request that carries a client secret is refused.** A token or revocation request
  without a client assertion that sends `client_secret`, in its form or as HTTP Basic, is
  `invalid_client` with a description saying the client has none. No secret is issued,
  checked, or ignored: a request is never served as if a secret had been right. It is
  refused before the code or the refresh token is looked at, so it spends nothing.

## 0.37.4 (2026-11-18)

Clients that are no personal agents. In both SDKs; additive API only, off by default, and a
company that turns nothing on behaves exactly as before.

- **`public_clients` (`publicClients`) on `CompanyConfig`** (spec 7: MCP clients sign in with
  MCP's own OAuth flow). A public client, such as an MCP client, authenticates with nothing but
  PKCE (S256) at Direct Sign-In's authorization endpoint. It is either verified by its domain,
  a client ID metadata document that says `token_endpoint_auth_method` is `none` and names no
  key, read by the client resolver's new optional `resolve_public` (`resolvePublic`); or, with
  **`client_registration` (`clientRegistration`)**, registered at `POST /oauth/register`
  (RFC 7591), unverified. A document that names a key is a personal agent's and no document is
  both, so a personal agent can't skip its assertion. Guide: guides/company, *Other clients
  than personal agents*.
- **One service, and nothing of the protocol.** A public client's token is a Bearer token for
  one of `resource_servers` or the company's own MCP server, named as `resource` in every
  request; never the default token. It is refused at every endpoint of the protocol, with or
  without a Session header; at the MCP server it calls tools with no Session, and a tool that
  needs approval returns no operation. `access_token_for` (`accessTokenFor`) returns such a
  token's record with `public` true, and asks the client policy as before. Scopes are
  `public_client_scopes` (`publicClientScopes`), never `poppy:browser-sign-in`.
- **Refresh tokens** of a public client are rotated at every use and one used twice ends the
  sign-in whole, whatever `refresh_reuse_revokes` says; a sign-in lasts
  `public_client_refresh_lifetime` (`publicClientRefreshLifetimeSeconds`, 30 days) from the
  consent, and no access token of it outlives it.
- **Redirect URIs** of a public client are loopback or HTTPS, written without user
  information, fragment, backslash or space, compared as text, exactly but for a loopback
  port (`public_redirect_uri`, `public_redirect_uri_matches`). An unverified client's errors
  are pages, never redirects.
- **For a consent page**: `authorization_request` (`authorizationRequest`) adds `client_class`
  (`personal_agent` or `public_client`), `verified`, `redirect_host`, and `resource` for a
  public client. The company's own page says when a client is unverified and where the
  browser goes back to.
- **Registration is bounded**: the host's rate limit is asked with `registration:{address}`,
  then `client_registrations_per_hour` (10) for each address; a client that never signs in is
  forgotten after an hour. A token or revocation request without an assertion asks the host's
  rate limit with `public:{address}` before its client is looked at. `CompanyRequest` has an
  optional `client_address` (`clientAddress`), which the ASGI and Node adapters fill with the
  peer's.
- **The client policy** may answer for public clients apart, with an optional
  `allows_public(client_id)` (`allowsPublic`); without it, `allows` answers for both classes.
- **For the company's owner**: `public_client_sign_ins` (`publicClientSignIns`) and
  `revoke_public_client_sign_in` (`revokePublicClientSignIn`).
- The issuer's metadata gains `none` in `token_endpoint_auth_methods_supported` and
  `authorization_response_iss_parameter_supported` only with `public_clients`, and
  `registration_endpoint` only with `client_registration`. New record kinds `public_client` and
  `registration_count`; a personal agent's records are written as before.

## 0.37.3 (2026-11-18)

A company's services at URLs of their own. In both SDKs; additive API only, and a company that
names none behaves exactly as before.

- **`resource_servers` (`resourceServers`) on `CompanyConfig`** (spec 3.2, 4.5, 7). The SDK's
  company issued a token for one MCP `resource`, its own `https://{domain}/mcp`, and listed only
  that in `protected_resources`. A company whose MCP server answers on another host than its
  issuer's (`https://mcp.example.com/mcp`) had no way to offer it signed in: a Personal Agent
  that asked for a token with `resource` set to the server's `url`, as section 7 requires, got
  `invalid_target`. Each URL named here is listed in the issuer's `protected_resources` and gets
  Bearer tokens issued for it, at the request that completes a sign-in or at refresh (RFC 8707),
  subject to the client policy's `allows_resource` like every other service. A sign-in that
  named no `resource` covers them, those added after it too (4.5).
- **`CompanyService.access_token_for(token, resource)` (`accessTokenFor`)**: for such a service
  to verify what it is sent. The token's record when it was issued for that service, is
  unexpired, its sign-in has not ended, its scopes are still offered and the client policy
  still allows its agent and this service for it (asked when the token is presented, so a
  blocked agent's token stops working at once); nothing otherwise, the
  default token and a token for another service among them (4.5: a token issued for a
  `resource` is accepted only at that service). The service enforces the record's `scopes`.
- **`resource_metadata_url(resource)` (`resourceMetadataUrl`)**: where a service's protected
  resource metadata is (RFC 9728 §3.1), for the `resource_metadata` of its challenges (7). It
  is the helper discovery reads the metadata at (`protected_resource_metadata_url`,
  `protectedResourceMetadataUrl`), so what a service publishes and what a Personal Agent fetches
  agree, a trailing slash on the `url` included.
- Each resource server is checked when the company is configured, with the rule the issuer's
  metadata is read with (HTTPS, a host, no user information), since each is published in
  `protected_resources` and one entry a Personal Agent refuses would fail discovery for the
  whole company. Narrowed to what names one service: a well-formed host in small ASCII letters
  (an internationalized name as its A-labels, a port allowed), no query, no fragment, named
  once, and not one of the company's own (`https://{domain}`, an alias, its `/mcp`, its
  conversation endpoint); a company with no issuer has none. A service named here gets Bearer
  tokens even from an issuer that binds its own with DPoP (7: a company whose MCP server
  doesn't accept DPoP returns Bearer tokens for it).

## 0.37.2 (2026-11-17)

Fixes from the review of 0.37.1, and what a host needs to push a Direct Sign-In whose redirect
lands in another service. In both SDKs; additive API only.

- **Opening a sign-in link consumes nothing** (spec 4.2). `open_link` (`openLink`) took the
  link's record and put it back; an opening paused between the two while `complete` consumed
  the sign-in restored a link whose callbacks could no longer succeed. It now reads the record
  with the state store's `get`, a new optional method of `AuthorizationStateStore` (a SHOULD:
  `get(reference)` returns the record without consuming it, `None`/`undefined` when unknown or
  expired). `take` stays the callback's alone. A store without `get` is still accepted and read
  by `take` then `put`, which keeps the old race: add `get` to it. The SDKs' own in-memory
  stores have it.
- **A link begun by 0.37.0 still opens after an upgrade.** 0.37.0 kept the callback state's
  reference under the link's key; 0.37.1 rejected such a link and dropped it. The reader now
  follows the reference to the pending sign-in, without consuming it; a store without `get`,
  which takes the record to read it, gets it back with the sign-in's expiry, so the link opens
  again until the sign-in completes.
  *Mixed versions:* a 0.37.0 replica cannot read a link begun by 0.37.1 or later (it takes the
  record and rejects it); when replicas share a state store, finish rolling every replica that
  serves link pages to 0.37.2 before links are begun on the new version, or route link pages to
  upgraded replicas.
- **`DirectSignInStart.state`**: the request's `state`, as a secret (never in `repr`), for a
  host whose redirect URI is served by another service that keys the callback by it. With PAR
  or a `link_page` the URL the browser opens does not carry it.

## 0.37.1 (2026-11-17)

Fixes from the review of 0.37.0, in both SDKs. No API change.

- **A bound refresh token keeps its sign-in at a Bearer-only MCP server** (spec 4.4, 4.5, 7).
  `token_for_mcp` (`tokenForMcp`) replaced the issuer's DPoP algorithms with the server's, so
  for a server that takes only Bearer the refresh went without a proof; a company that binds
  refresh tokens answered `invalid_grant` and the refresh token was deleted. The refresh now
  proves with the refresh token's key whenever the issuer lists ES256, and the reference
  companies give a server whose metadata lists no DPoP algorithm a Bearer token even after a
  proof. The conformance case `dpop.mcp-server-decides-the-proof` checks the token type the
  server takes.
- **`open_link` no longer takes the callback state** (spec 4.2). The link has its own record, a
  copy of the request, so a link reopened while the redirect is being completed can't make
  `complete` fail; `complete` alone consumes the state, and drops the link with it.
- **`effectiveContext`** (TypeScript) defines each field as an own property: a context field
  named `__proto__` is a field, never the object's prototype. Python's dict had no such issue.
- **An empty SSE `event:` name** is the default `message` event, never skipped as unknown
  (spec 8.6).
- **Conformance**: `dpop.pushed-authorization-request` requires an explicit OAuth refusal (an
  error response, or a redirect with `error`) for a request that wasn't pushed; a redirect to a
  login page no longer passes.
- CI: the Examples job tests the released Agent Runtimes again (1.6.83 accepts 0.37):
  `AGENT_RUNTIMES_REF` emptied.
- Python 3.10: the RSA key-size check reads the modulus with an explicit byte order (fixed
  before the 0.37.0 tag; the 3.10 CI job runs the PS384 tests).

## 0.37.0 (2026-11-17)

Version 1.0 **as published** (upstream `8c02b42`, frozen 2026-11-14; reviewed through
`6764732`, whose later commits restructure the site and change no normative text), the
default version, in both SDKs and both reference companies. **Breaking**: see the
[0.36 → 0.37 migration](https://personal-agent-protocol.datalayer.tech/releases/migration/#036--037).
0.4 as published is unchanged: where 1.0 changes a rule, the SDK applies it at 1.0 only.

- **Conversation protocol descriptions** (spec 3.1, 8.1, UCP 5). `AgentProtocol.description`;
  `DiscoveryDocument` (`parseDiscoveryDocument`) refuses a 1.0 document whose
  `agent.protocols` entry has none. `CompanyConfig.agent_description` (`agentDescription`) is
  required and goes in the 1.0 document only.
- **Pushed Authorization Requests** (spec 3.2, 4.2, 4.8; RFC 9126).
  `OAuthServerMetadata.require_pushed_authorization_requests`; `DirectSignInClient.begin`
  pushes when given `pushed_authorization_request_endpoint` (and must when
  `require_pushed_authorization_requests`), with a client assertion and a DPoP proof when
  tokens are bound, and opens the authorization endpoint with `client_id` and `request_uri`
  only; `link_page` and `open_link(link)` push when a link opened later is opened
  (TypeScript `pushedAuthorizationRequestEndpoint`, `requirePushedAuthorizationRequests`,
  `linkPage`, `openLink`). The `pap` CLI and the conformance runner push whenever the issuer
  lists the endpoint. A company offers or requires it with
  `CompanyConfig.pushed_authorization_requests` (`"off"`, the default, `"offered"`,
  `"required"`): `POST /oauth/par`, a one-use `request_uri`, the code bound to the pushing
  DPoP key.
- **Minor versions** (spec 3.4). Nothing 1.0 adds goes into a 0.4 exchange: a 0.4 document
  has no description and no port, and a 0.4 Session sends no `null` context
  (`context_clear_unsupported`).
- **PS384 required** (spec 4.1, 5.2, 10.7). Both reference companies accept `PS384` and
  `ES256` client assertions and delegations, and now refuse RSA keys outside 2048 to 4096
  bits (`RSA_KEY_BITS`).
- **Consent for scopes granted before** (spec 4.2, 4.3, 10.8, 11). Direct Sign-In requests
  carry `prompt=consent` (`PROMPT_CONSENT`) unless `same_device_redirect`
  (`sameDeviceRedirect`). The reference companies show their consent page for every Direct
  and Device Sign-In, list every scope, and with `account_id` mark each scope
  `granted_before` in `authorization_request` and `device_request`, which also give `prompt`.
- **Same DPoP key at refresh** (spec 4.4, 4.5, 4.8, 10.7). The agent keeps one DPoP key per
  User ID across refreshes, as before. `CompanyConfig.bind_refresh_tokens`
  (`bindRefreshTokens`) binds refresh tokens to the issuing request's key, rotated ones too:
  another key is `invalid_grant`.
- **UCP scope requests** (UCP 4, 11). `ucp_scopes(profile, held, needed=, protocol_version=)`
  (`ucpScopes`) requests every scope still needed at 1.0, the missing ones at 0.4; the
  reference companies grant only the scopes a request names.
- **Ports in `organization.domain`** (spec 3.1, 3.2). A 1.0 domain includes its port when that
  isn't 443, also in `protected_resources`; `DiscoveryClient(allow_ports=True)`
  (`allowPorts`) uses such a company, refused otherwise (`port_not_allowed`). `split_domain`,
  `domain_host`, `url_domain` (`splitDomain`, `domainHost`, `urlDomain`); a company serves a
  domain with a port at 1.0 only.
- **Client assertion lifetime** (spec 4.1). Already the rule: the SDK's assertions last 60
  seconds, at most 300, and the reference companies accept up to five minutes.
- **One sign-in for every resource** (spec 4.5, 4.7, 4.8, 7). Already so on both sides (no
  `resource` at sign-in, one per token request). New: a client policy's
  `allows_resource(client_id, resource)` (`allowsResource`) leaves a service out
  (`invalid_target`), and `ServiceTokens` then uses it signed out.
- **Clearing context** (spec 8.4). A `context` field set to `null` clears it:
  `effective_context` (`effectiveContext`), `clears_context`; the company agent's
  `Turn.context` is the shared context.
- **Room to extend conversations** (spec 8.4, 8.6, 8.13). Unknown `role` reads `company`,
  unknown `author.type` reads `agent` (`known_role`, `known_author_type`); the company drops
  `author.id`, `name` and `image` from the agent's messages; unknown SSE event names are
  skipped; an unknown conversation error code is `conversation_request_failed`, the code kept
  in `details["error"]` (`KNOWN_CONVERSATION_ERRORS`, `known_conversation_error`).
- **What `working` means** (spec 8.7). Already so: the reference companies set `working`
  only while replying. The docs say so.
- **Unknown sign-in errors** (spec 8.11). `ConversationEvent.error` is any string, and
  `sign_in_scopes` (`signInScopes`) gives the scopes to sign in again for.
- **Mediated Sign-In retirement date**: `MEDIATED_RETIREMENT_DATE` (`2027-03-17`).
- **Scope descriptions** (spec 4.7, guides): the docs say what a good description says.
- **Open topic**: what happens to an operation in flight at sign-out is open upstream
  (personal-agent-protocol#84); the open-topics page says what the reference companies do.
- **Conformance and records.** New fixture cases and a `pushed-requests` world (PAR required,
  refresh tokens bound), run in all four pairings; the suite runs at 1.0 and at 0.4. The
  vendored JSON Schemas are upstream's at `8c02b42`. The ledger adds the 1.0 statements
  (`PAP10-*`, marked `version: '1.0'`) and marks UCP-4-06 as 0.4's.

## 0.36.1 (2026-11-16)

- **A persisted Session keeps its version** (TypeScript). `PapSession.fromJson()` restores a
  Session persisted without `protocol_version` (by an SDK before 0.36) at `0.4`, as Python's
  `PapSession.from_json()` already did, instead of the new default `1.0` under the same `sid`,
  which changed `Poppy-Version` mid-Session. A Session persisted with its version keeps it;
  a new Session still defaults to `1.0`. Tests in both SDKs.

## 0.36.0 (2026-11-16)

The 1.0 draft (upstream `/docs/spec`, as of `c71f515`, 2026-11-11) becomes the **default** in
both SDKs and both reference companies: they announce and accept `1.0` unless told otherwise,
and 0.4 as published stays available when named. **Breaking by default**: a 0.36 personal
agent no longer uses a company that serves only 0.4, and a 0.36 company refuses a request in
`Poppy-Version: 0.4`, unless each names 0.4. See the
[0.35 → 0.36 migration](https://personal-agent-protocol.datalayer.tech/releases/migration/#035--036).
Upstream published and froze 1.0 on 2026-11-14 (`8c02b42`); its fixes after `c71f515` are not
in this release.

- **The default protocol version is `1.0`** (spec 3.1, 3.4). `DEFAULT_PROTOCOL_VERSION`
  (`1.0`, the draft) is new; `SUPPORTED_PROTOCOL_VERSIONS`, the versions a personal agent
  implements unless it names others, is now `1.0` only; `AVAILABLE_PROTOCOL_VERSIONS` stays
  (`0.4`, `1.0`). `DiscoveryClient(protocol_versions=("1.0", "0.4"))`
  (`discoverCompany(domain, { protocolVersions })`) still uses companies that serve only
  0.4. `CompanyConfig.protocol_versions` (`protocolVersions`) defaults to `("1.0",)`:
  `poppy.json` says `1.0`, and `("1.0", "0.4")` also serves 0.4 at `/poppy/0.4.json`.
  `SessionClient.start` with no company nor version, a `PapSession`, a stored conversation
  and a company's request context default to `1.0`.
- **Conformance.** The suite runs at `1.0` by default (`ConformanceContext`, the TypeScript
  runner) and reports profile `1.0`; every case also passes at `0.4`
  (`protocol_versions=("0.4",)`) in all four language pairings. The shared fixtures'
  documents say `1.0`, and the version-negotiation fixtures use `2.0` and `3.0` for versions
  the agent doesn't implement. The conformance report names the version the pairings run at.

## 0.35.0 (2026-11-12)

The 1.0 draft (upstream `/docs/spec`, as of `c71f515`, 2026-11-11; nothing after it through
`ad20217`), in both SDKs and both reference companies, as an **opt-in** second version:
0.4 as published stays the default, and nothing announces `1.0` unless asked, since a
draft can still change in ways that aren't backward compatible. **No breaking changes**:
see the [0.34 → 0.35 migration](https://personal-agent-protocol.datalayer.tech/releases/migration/#034--035).

- **Protocol version 1.0, opt-in** (spec 3.1, 3.4). `DRAFT_PROTOCOL_VERSION` (`1.0`) and
  `DRAFT_PROTOCOL_REVISION`; `AVAILABLE_PROTOCOL_VERSIONS` (`0.4`, `1.0`) beside
  `SUPPORTED_PROTOCOL_VERSIONS`, still `0.4` only, the default. A personal agent names
  the versions it implements with `DiscoveryClient(protocol_versions=...)`
  (`discoverCompany(domain, { protocolVersions })`; `implemented_protocol_versions`
  refuses one the SDK doesn't implement): discovery chooses the newest version a company
  serves that is compatible with one of them, as spec 3.4 says, and fetches that
  version's document. `SessionClient.start(..., company=)` names the version the company
  was discovered at (`DiscoveredCompany.session_version`, `companySessionVersion`,
  `implemented_version_for`) in `Poppy-Version`, or takes `protocol_version`
  (`protocolVersion`). A company serves the draft with
  `CompanyConfig(protocol_versions=("0.4", "1.0"))` (`protocolVersions`): `poppy.json` at
  0.4, `/poppy/1.0.json` in `supported_versions`, a Session served at either version.
  `DiscoveryDocument` (`parseDiscoveryDocument`) accepts any version the SDK implements;
  `choose_version(implemented)` (`chosenVersion(document, implemented)`) answers for a
  given set.
- **Lookalike domains** (spec 10.3; guides, *Finding a company*). Nothing in `poppy.json`
  confirms that the domain belongs to the company in `organization.name`, so the SDK
  shows the domain with the name wherever it shows a name: `Organization.label`
  (`organizationLabel`) gives `Name (domain)`, the `pap` CLI's protected prompts name the
  domain, and `PapConfirm` and `PapReplies` say to give the domain or the label as
  `company`. The personal agent guide says the name is unconfirmed. No wire change.
- **Conformance.** `ConformanceContext(protocol_versions=...)` (and the TypeScript
  runner's `protocolVersions`) runs the suite at the draft; every case passes at `1.0` in
  all four language pairings, beside the default runs at `0.4`. The fixture
  `protocol.major-version-unsupported` uses `2.0`, since `1.0` is now a version the SDK
  implements. The ledger adds `GUIDE-discovery-lookalike-01`.

## 0.34.0 (2026-11-12)

What 0.33.0 left out of version 0.4 as published (upstream `4803900`; no upstream commit
since `ad20217`), in both SDKs and both reference companies: operations on websites and
the Browser Control extension, version 1. **No breaking changes**: see the
[0.33 → 0.34 migration](https://personal-agent-protocol.datalayer.tech/releases/migration/#033--034).

- **Operations on websites** (Operations 2, 4, 6, 7). `WebsiteOperations` takes a
  website's reference from the `Poppy-Operation` header of a response the agent's own
  browser received, only when its `sid` names a Session the agent joined that browser
  to (`BrowserSessionClient.joined_sessions`, `BrowserSessionStart.sid`); gets the
  operation at the extension's `endpoint` (`operations_endpoint(document)`, only beside
  `web.browser_session_endpoint`); records the approval there (`record`, `204`, through
  `OperationsClient.send`); and looks an approved reference up (`status`:
  `approved`, `performing`, `performed`; `before_approving_again`). A recorded agent
  approval makes the next revision of the action the user's (`user_only`).
  `parse_operation_header`, `operation_reference_header`, `OPERATION_HEADER`.
- **A company's website.** The `pap.company.website` contribution point (`CompanyWebsite`,
  `WebCall`, `WebResult`) serves the company's own pages. With `website_operations` and
  `web`, the `operations` entry lists `endpoint` (`/poppy/operations`); a joined
  browser whose join declared Operations 3 gets `403` with `Poppy-Operation` (a page,
  or `{"error": "approval_required"}` for a script asking for JSON); the endpoint checks
  the Session header and token as an API does, needs no scope, returns the operation,
  records an approval (the first one kept until its revision expires) or declines it,
  and answers a lookup; the browser's next request for exactly that revision performs
  it once. A website's operation is approved only at the endpoint, and no other
  interface's operation there. The join keeps the extensions its step 2 declared.
- **The Browser Control extension, version 1.** `page_marks` (`pageMarks`) reads
  `data-poppy-user-step` with the form-owner rules (section 4); `BrowserControl` refuses
  the model's action on a marked step and every browser action while the User holds
  control, which only the User ends (section 5); `controller_script` and
  `controller_update_script` provide `navigator.poppy.controller` on the hosts of
  `organization.domain` only (section 6); `browser_control_negotiated`. Not declared by
  default: a host whose browser does all this adds `browser-control` to its supported
  extensions. A company lists it with `browser_control`.
- **Reference companies.** Manzanita's website: an exchange page that asks for approval
  in a joined browser, and an in-store pickup page whose form is the User's step.
- **Conformance.** `operations.website-reference`, in all four language pairings. The
  ledger adds the Browser Control rows (`source: browser-control`) and implements
  `OPS-2-02`, `OPS-4-01`, `OPS-6-13`, `OPS-6-14`; `OPS-5-09` is no longer partial.
- **Upstream validator.** Upstream's company validator at `ed47408` passes both reference
  companies but for `conversations.other-user`, which signs for a second User ID with
  the same delegated key: the companies refuse that with `invalid_session`, as spec
  5.2 allows.

## 0.33.0 (2026-11-12)

Version 0.4 as published (upstream `4803900`, 2026-11-10, the 1.0 release candidate,
frozen at `/docs/0.4/spec`) in both SDKs and both reference companies, with no
compatibility with draft 0.4 as of `46beb21`: see the
[0.32 → 0.33 migration](https://personal-agent-protocol.datalayer.tech/releases/migration/#032--033).
Both sides announce and accept `protocol_version` `0.4` only; the 1.0 draft is not
followed yet.

- **Breaking: task coverage per Session** (spec 3.1, 9). `poppy.json` names one
  `tasks.endpoint`; `excluded_tasks`, `skill_index` and `feedback` are no longer read
  from it or published in it. `TasksClient.get(company, session=)` fetches the tasks
  response with the Session header and no access token, keeps it for that Session as
  its caching headers allow and never uses it in another; `SessionTasks` carries the
  excluded tasks, the skills (each `url` resolved against `tasks.endpoint`) and the
  feedback endpoint; with no response the agent carries on as if nothing were listed.
  Removed: `DiscoveryClient.excluded_tasks`, `feedback_endpoint(document)`,
  `DiscoveredCompany.skills`, `DiscoveryDocument.usable_skills`, `ExcludedTasks`,
  `ExcludedTasksDescriptor`. The reference companies serve `GET /poppy/tasks`.
- **Breaking: Operations version 3** (Operations 1 to 8). Version 2 is not supported:
  an agent declares only 3, a company lists only 3, and a request that declares 2 gets
  no operation. Every approval says `approver`, `user` or `agent`, with an optional
  `reference` (`new_approval_reference`); an approval without one is not an approval.
  `OperationsClient.approve_as_agent` approves on an `AgentInstruction` the host holds
  from the user, only when the instruction's own check covers the revision's terms, and
  hands every doubt to the user (`ask_user`); `ask_user` makes a `user` approval.
- **Breaking: operations require terms.** `Operation.terms` is required and `summary`
  optional (`Operation.shown`); a company's `ProposedOperation` takes `terms` first.
- **Breaking: declining an approval.** `approval_declined` (`ApprovalDeclined`,
  `declined_from`): `ApiResponse.declined`, `McpToolResult.declined`,
  `Message.declined`, and `ApprovalSent.status == "declined"`, never sent again. A
  company declines with `CompanyConfig.decline`; Manzanita declines an agent approval
  of a return.
- **Breaking: `extension_required` in a JSON body at APIs** (spec 3.3, 7), no longer in
  a `WWW-Authenticate` challenge; `extension_required(status, payload)` reads no
  challenge.
- **Breaking for a company: Sessions found by `client_id`, `sid` and User ID** (spec
  5.3). A known `sid` with another User ID is another Session, signed out;
  `CompanyService.end_session(client_id, sid, pairwise_user_id)`.
- **Breaking: Device Sign-In links on the issuer's host or `organization.domain`**
  (spec 4.3). `verification_host_allowed(url, issuer=, domain=)`;
  `DeviceSignInClient.begin` no longer takes `protected_resources`.
- **Sign-ins someone else started** (spec 4.2, 10.8). The reference companies' consent
  page starts with a heading that names the agent (`connect_heading`,
  `connect_caution`, also in `authorization_request` and the new `device_request`);
  `DirectSignInClient.begin(cross_device=True)` keeps a request opened on another
  device short-lived, and `complete(callback, completed_by=)` refuses a redirect that
  arrived for another user (`sign_in_started_by_another_user`).
- **The Session header on website pages fetched without a browser** (spec 5.2).
  `PageClient.fetch`: only to `organization.domain`, never with an access token, a new
  Session JWT per redirect on that host; a company checks it with
  `CompanyService.page_session`.
- **Scopes in the protected resource metadata** (spec 3.2, 4.7).
  `DiscoveredCompany.scopes_supported` reads the issuer's list and the domain's; the
  `pap` CLI lists both.
- **Guides.** The issuer publishes `client_id_metadata_document_supported`; a sign-in
  that leaves a scope out is not a reason to sign in again.
- **Displays.** `PapConfirm` version 3: `summary` optional, `approved_by`,
  `instruction`, `declined`.
- **The `pap` CLI and the two-companies demo.** A stored approval's MAC covers every
  field sent with it (`approver`, `approved_at`, `input_type`, `reference`, and the
  message ID), so a statement changed in `state.json` is refused; an approval stored by
  an earlier release is approved again. Ledgerly declines an agent approval of a
  payment, so its relay to Northwind states a user approval only when the user gave one.
- **Not in this release:** operations on websites (`Poppy-Operation`, the extension's
  `endpoint`) and the Browser Control extension. Refresh token lifetimes stay fixed in
  the reference companies, which 0.4 still allows.
- **Ledger and reports:** `protocol/requirements.yaml` at `4803900`, the vendored
  schemas replaced at `ed47408` (`tasks.schema.json` and `approval-declined.schema.json`
  added, `excluded-tasks.schema.json` removed), the coverage pages and the conformance
  report regenerated.

## 0.32.0 (2026-11-07)

Draft 0.4 as of upstream `46beb21` (2026-11-06) in both SDKs and both reference
companies, with no compatibility with 0.3 as published: see the
[0.31 → 0.32 migration](https://personal-agent-protocol.datalayer.tech/releases/migration/#031--032).

- **Breaking on the wire:** every request with the Session header names its
  protocol version in `Poppy-Version` (`version_unsupported` otherwise) and the
  extensions it uses in `Poppy-Extensions`; client metadata lists no extensions;
  every conversation POST carries a request `id`, accepted then acted on
  (`request_id_conflict`, a 202 close, `handoff/cancel`); a conversation's state
  is `working`, `handoff`, `responder` and `closed`, and a stream sends `working`;
  a signed-in browser join needs `poppy:browser-sign-in`.
- **Versions and extensions:** `supported_versions` and the newest compatible
  version's document; `Deprecation` and `Sunset`; extensions as per-version lists;
  conversations across versions (`version_mismatch`, `conversation_carry_over`).
- **Sign-in:** Direct Sign-In preferred (`preferred_sign_in`); a DPoP key per User
  ID (`pairwise_user_id` on sign-ins and refreshes); resource metadata only for the
  URL it was derived from; `auth.scopes` over an OpenAPI description
  (`scope_descriptions`); refresh and revocation unverified while no refresh token
  was issued under `auth.disabled`; a delegated key refused for a second User ID.
- **Website:** `web.unscoped` and `web.disabled` (`web_unscoped`, `web_disabled`).
- **Messages:** `as_of_request` and `as_of_cursor`; `PapReplies` version 5.
- **Operations:** `approved_at` and `input_type`; any Session of the agent and User
  approves; revisions by terms; requests compared by meaning.
- **UCP extension, version 1:** `fetch_ucp_profile` (the profile at the validated
  domain's `/.well-known/ucp`, no redirect), `UcpClient` (UCP's REST binding with
  `UCP-Agent`, the Session header and a Bearer token from PAP's sign-in; UCP's
  challenges as `UcpError`), `session_ended` read from UCP's `code`; the reference
  companies' `ucp` and `ucp_products`, a UCP profile with identity linking, catalog
  search and orders, Manzanita the test shop; the ledger's `UCP-*` entries and the
  `protocol.ucp-profile` conformance case.
- **Guides:** `revoke_client` and `refresh_reuse_revokes` in the reference
  companies; key rotation, refresh token custody, operations without storage, and
  feedback at `feedback.endpoint`.
- **Ledger and reports:** `protocol/requirements.yaml` at `46beb21`, the vendored
  schemas replaced at `46beb21`, the coverage pages and the conformance report
  regenerated.

## 0.31.0 (2026-11-07)

Version 0.3 as published (upstream `2289293`, 2026-11-04) in both SDKs and both
reference companies, with no compatibility with draft 0.3 as of `ec16efa`: see the
[0.30 → 0.31 migration](https://personal-agent-protocol.datalayer.tech/releases/migration/#030--031).

- **Breaking on the wire:** delegations are typed `poppy-delegation+jwt` in the
  `poppy_dlg` header; a Session the Company ended is `session_ended` (400), the
  SDKs starting a new Session once; a message's extension content is in
  `extensions`, Operations' under `extensions.operations`, and a message needs
  `text`, `data`, `context` or `extensions`.
- **Extensions:** Links and Disclosures, version 1, typed in both SDKs, listed and
  sent by the reference companies (`links`, `disclosures`) only to an agent that
  lists the same version; `pap.ui`'s replies display at version 4 carries them.
- **Sign-in:** a Company may grant fewer scopes (`agent_scopes`), only missing or
  unknown ones are `invalid_scope`, and `scopes_to_request` names what a sign-in
  that adds access asks for; `auth.disabled` (`sign_in_disabled`) and
  `unauthorized_client` by client policy (`allows_sign_in`).
- **Conversations:** Company-first Direct Conversations (`accept_user_request`,
  `acceptUserRequest`; an opening `Turn`; `direct_conversation_inactivity`);
  ownership as spec 8.2's table; each parent problem its own error.
- **Checks and destinations:** no delegation `iat` check; the Operations checks
  answer as the first failing one in the listed order; idempotency records scoped
  to the agent, the User and any account; the Session header's destinations said
  in the guides; Agent IDs only for the operator's agents.
- **Discovery:** `organization.logo_uri` (`logo_uri`, `organization_logo` on the
  device sign-in start); `skill_index` at the pinned Agent Skills revision
  (`company.skills`, `fetch_skill`; `CompanyConfig.skills`); at least one of
  `agent`, `apis`, `web`; a conversation endpoint at another provider
  (`conversation_resource`).
- **Guides:** explicit replies, the demo company agents asking which is meant.
- **Ledger and reports:** `protocol/requirements.yaml` at `2289293`, the coverage
  pages and the conformance report regenerated.
- **Not implemented:** the UCP extension, version 1.

## 0.30.0 (2026-10-31)

Operator signatures (spec 5.3, RFC 9421, Web Bot Auth draft 01) in both SDKs and both
reference companies, on the same upstream target, `ec16efa`. Off until a host asks:
see the
[0.29 → 0.30 migration](https://personal-agent-protocol.datalayer.tech/releases/migration/#029--030).

- **Personal agents:** a new contribution point, `pap.operatorSigner`
  (`OPERATOR_SIGNERS`, `OperatorSigners`), with no default: none contributed, and
  requests go as before. `WebBotAuthSigner` signs every request and retry that carries
  the Session header, last, over `@authority`, its `Signature-Agent` member, `@method`,
  `@path`, `@query`, `poppy-session`, and `authorization` when present, with an Ed25519
  `OperatorSigningKey` (`Ed25519OperatorKey`, or a key in a KMS). `operator_directory`
  (`operatorDirectory`) is the JWK Set a host serves at its `Signature-Agent` URL.
  `Signature`, `Signature-Input` and `Signature-Agent` are host-owned headers now.
- **Reference companies:** `CompanyConfig.operator_signatures`
  (`operatorSignatures`), `off` by default, `optional` or `required`, with
  `operator_signature_window`, and a new point, `pap.company.operatorDirectory`,
  whose default reads a `Signature-Agent` URL through the URL safety policy, with no
  redirect. A signature is checked after the Session JWT. An invalid one is refused,
  and with `required` an absent or unverifiable one too: 403,
  `operator_signature_refused`, with `Accept-Signature`, never `invalid_session`.
- **Conformance:** an `operator` suite: a case in the default world, 15 where a
  signature is optional, 8 where one is required, in all four pairings, and two the
  SDKs decide alone, one of them the draft's own vector.
- **Ledger:** `PAP-5.3-12` and `PAP-5.3-13` are implemented.
- **Fixed:** a `client_id` that isn't a URL (`https://[x`) is `invalid_client_id`,
  where Python raised a `ValueError`.

## 0.29.0 (2026-10-30)

DPoP (spec 4.5, RFC 9449) in both SDKs and both reference companies, and the
target moved to upstream `ec16efa` (revision 2026-10-30, the commit's date: the
draft states none): see the
[0.28 → 0.29 migration](https://personal-agent-protocol.datalayer.tech/releases/migration/#028--029).

- **Personal agents:** a new contribution point, `pap.dpopProver` (`DPOP_PROVERS`,
  `DpopProvers`), whose default `JoseDpopProver` keeps one P-256 key per company for
  a tenant in a `DpopKeyCustody`, never a delegated key and never a key from
  `jwks_uri`. A token request sends a proof when the issuer's
  `dpop_signing_alg_values_supported` includes ES256, and only then, and retries
  `use_dpop_nonce` once. `Bearer` and `DPoP` token types are both taken; `DPoP` is
  refused when no proof went. A `DPoP` token goes with a fresh proof on every request
  and retry, streams and MCP included, the latest nonce kept per origin. Refresh
  tokens aren't bound, so a lost key means refreshing.
- **Reference companies:** `CompanyConfig.dpop_binding` (`dpopBinding`): `off` by
  default, `optional` or `required`, with `dpop_nonces`, `dpop_nonce_lifetime` and
  `dpop_proof_window`. Off, nothing changes. On, the metadata lists ES256, a proof
  is checked after the client assertion and before any grant, and a bound token needs
  the `DPoP` scheme and a proof by its key at every API, conversation, feedback, MCP
  and browser `/authorize` request. Challenges name each scheme a resource accepts.
- **Conformance:** a `dpop` suite: 25 cases in a world that binds, with nonces, in
  all four pairings, and three the SDKs decide alone. `pap conformance run --world dpop-binding` runs them against the demo company.
- **Breaking:** `SessionClient.token_request` and `MediatedSignInClient.sign_in`
  take a `tenant_id` (and `token_request` the issuer's `dpop_signing_algs`). The
  `dpop_jkt` field is new in a company store's access-token record, so a durable
  store's older access tokens fail to read until they expire (Python; the TypeScript
  company reads a record without it as a Bearer token). A company store sees a new
  record kind, `dpop_nonce`.

The draft as of `ec16efa`, with no compatibility with the earlier text:

- **Companies with no issuer (spec 3.2):** a 404 at the domain's protected resource
  metadata, or valid metadata with no authorization servers, means no issuer, valid only
  when the Company offers no sign-in. `DiscoveredCompany.identifier`
  (`companyIdentifier`) is then `https://{organization.domain}`: the Session JWT's `aud`,
  and what User IDs and Agent IDs are scoped by. A timeout, another status, invalid
  metadata or an issuer that fails to verify never falls back. `require_oauth`
  (`requireOauth`) refuses a sign-in with `no_issuer`. `needs_issuer` now means the
  Company offers sign-in. Reference companies: `CompanyConfig.oauth=False`, and a
  `no-issuer` conformance world in all four pairings.
- **DPoP at MCP (spec 7):** Bearer is the baseline. A token for an MCP server carries a
  proof only when that server's protected resource metadata lists ES256:
  `token_for_mcp` takes that metadata (`server=`) in place of `url`, and `ServiceTokens`
  reads it. Reference companies, with binding on: the server's metadata lists ES256, its
  challenges name Bearer then DPoP, and `required` gives a Bearer token without a proof
  for an MCP `resource`, at any grant, which works at that server alone.
- **Scopes (spec 3.2, 4.7):** `scopes_supported` and `auth.scopes` are optional, and
  `pap auth` no longer refuses a scope absent from the list for Direct and Device
  Sign-In.
- **`agent.protocols[].access` (spec 3.2):** `AgentProtocol.access` and `account_access`
  (`accountAccess`), `session` or `signed_in`; a hint, never permission.
- **Browser join (spec 6):** only a browser the agent controls, in `BrowserJoin`'s
  contract and the guides. The reference companies have no website login beyond the
  Session's cookie; a join now makes the previous cookie stop working, so one without a
  token ends the earlier sign-in.
- **Checked, with tests:** a refresh that omits `refresh_token` keeps the old one, and
  an `authorization` event with a matching `WWW-Authenticate` on a successful response
  is one need, the accepted message never resubmitted.
- **Docs and ledger only:** the Operations check order is a SHOULD; PS384 a SHOULD for
  Companies, and the reference companies keep accepting it;
  `token_endpoint_auth_signing_alg_values_supported` describes client assertions only.
  Session verification is required only before relying on Session claims; the reference
  companies keep verifying everywhere.
- **Not built:** operator signatures (spec 5.3, Web Bot Auth, RFC 9421), a new SHOULD:
  `open` in the ledger.
- Vendored schemas in `protocol/schemas` and the ledger updated to `ec16efa`.

## 0.28.0 (2026-10-30)

PAP draft 0.3 as rewritten upstream at `3e9bada` (revision 2026-10-28), in both
SDKs and both reference companies, with no compatibility with the `a95b757`
shape of 0.3 that 0.27.0 implements: see the
[0.27 → 0.28 migration](https://personal-agent-protocol.datalayer.tech/releases/migration/#027--028).

- **Discovery:** the issuer comes from the domain's protected resource metadata
  (RFC 9728); `auth` and `auth.issuer` are optional, the latter needed only when
  several authorization servers are listed. `resource` leaves `agent.protocols`
  and `apis`; a service's own metadata says when it needs its own token, and
  `invalid_target` and `invalid_token` with `resource_metadata` say so at the
  company. Unknown API types are skipped; `poppy:` scopes are no longer reserved.
- **Sessions:** a `Poppy-Session` JWT signed per request, naming the Session by a
  random `sid` the agent chooses. The JWT bearer grant, Session assertions,
  renewal, `session_id` and Session Keys are gone. A failed check is
  `invalid_session` (400); the agent starts a new Session once, then stops. A
  company refuses its own access token without the header.
- **Delegated keys:** Session JWTs are signed with short-lived keys vouched for
  by a `pap-delegation+jwt` of at most 24 hours in `pap_dlg`, one key per User
  ID, naming no User or Company (`pap.sessionSigner` replaces
  `pap.dpopProofProvider`).
- **Blind signing:** companies accept `ES256` and `PS384` for client assertions
  and delegations; a signer can sign both blindly (RFC 9474
  RSABSSA-SHA384-PSS-Deterministic), with each `jti` drawn on the device.
- **Plain OAuth tokens:** refresh and access tokens under OAuth's names. The
  reference companies issue Bearer tokens. `dpop_jkt`, Poppy's own DPoP rules,
  `refresh_token_expires_in` and `account_mismatch` are gone. The SDKs do not
  send DPoP proofs yet, though the draft says an agent SHOULD: they refuse a
  `DPoP` token response with `unsupported_token_type`, so they can't sign in at a
  company that requires DPoP. A company's `dpop_signing_alg_values_supported` is
  its own to list, with any algorithms: both SDKs read it and act on nothing in
  it.
- **MCP:** a token is requested with `resource` set to the server's `url`. Token
  Exchange is gone.
- **Sign-out, challenges, rate limits:** sign-out revokes every refresh token
  held for the account; a signed-out account request gets a 401 challenge with
  `scope` and no error code; rate limits are 429 with `Retry-After` and no
  `rate_limited` body.
- **Browser join:** the agent authorizes the form's one-time code at
  `{browser_session_endpoint}/authorize`; the browser submits only the code.
- **Mediated Sign-In** is the `mediated-sign-in` extension, version 1: an OAuth
  extension grant at the token endpoint, with `code_required`. `auth.mediated`
  and its endpoint are gone. An extension recognized from the request needs no
  client-metadata entry.
- **Operations version 2:** a 403 `approval_required` (or MCP `structuredContent`,
  or a message's `operation`) and a retry carrying the approval in
  `Poppy-Approval`, `_meta` or a message's `approval`; at most once, 503 with
  `Retry-After` while performing. No endpoints, `state`, `confirmation`,
  `result`, `approved_by`, cancel, standing permissions,
  `user_approval_required`, `terms_changed` or `operation_not_found`. The agent
  asks the User about every operation. `PapOutcome` is withdrawn and `PapConfirm`
  is at version 2.
- **Operations, for hosts:** `ApiError.body` (`body` in TypeScript) keeps a 422
  `action_failed` body, so a host needs no subclass for the company's words;
  `ApiCall.carries_approval` (`carriesApproval`) says the request came with an
  approval, so a company can tell a retry from a first ask. A company says
  `Retry-After: 5` while it performs, in both SDKs. A 429 is reported in telemetry
  as `rate_limited`, not `refused`.
- **Decks:** the entry `@datalayer/personal-agent-protocol/decks` ships the four
  cases as decks: `PAP_DECKS`, `PAP_DECK_IDS` and `papDeck(id)`, each with its
  `yaml` and the same deck parsed as `spec`. It brings in `yaml` and nothing of
  the SDK, and the docs site shows them under Cases.
- **Schemas:** feedback has no `kind`; an alternative's `instructions` has no
  length cap; an unknown conversation `status` reads as `working` and an unknown
  `responder` as `human`. Upstream's JSON Schemas are vendored and the fixtures
  checked against them.

## 0.27.0 (unreleased)

PAP draft 0.3, as of upstream `a95b757` (reviewed 27 October 2026), in both SDKs
and both reference companies, with no 0.2 compatibility: see the
[0.26 → 0.27 migration](https://personal-agent-protocol.datalayer.tech/releases/migration/#026--027).

- **Session Keys:** a new DPoP key for each Session, whose thumbprint names it;
  `session_id` is gone from every request and response. Authorization codes
  are bound to the key with `dpop_jkt`, device codes to the key of the first
  poll. A company remembers ended Sessions' keys and answers `invalid_grant`;
  the agent discards such a key for good.
- **Token responses:** no `signed_in` (the grant says it), `scope` as RFC 6749
  has it, `refresh_token_expires_in`; a sign-in approving no scope is a decline.
- **`insufficient_scope`** replaces `sign_in_required`, naming the scopes in
  `scope`, at APIs, the `authorization` event (which always has `scope`) and
  Operations.
- **Token Exchange:** a Bearer Session Token for an MCP server without DPoP
  comes only from exchanging a DPoP Session Token; every token request carries
  a proof; the wrong token type is `invalid_target`.
- **Discovery:** `grant_types_supported` (required, with the JWT bearer and
  refresh grants) says whether Direct and Device Sign-In are offered;
  `scopes_supported` and `auth.scopes` are the company's own described scopes,
  `poppy:` names reserved; `auth.scope_hints`; `protected_resources` replaces
  `poppy_domains`; a redirect must end at `/.well-known/poppy.json` with no query.
- **Agent identity:** loopback redirect URIs (RFC 8252 §7.3), matched with any
  port; an optional `agent_id`, kept for a Session's life.
- **Web browsing:** the browser joins a Session through a form with a one-time
  code tied to it by a `__Host-` `SameSite=Strict` cookie, and a DPoP proof over
  the code with the Session Key; the browser assertion is removed, and both
  attacks of §9.6 are refused.
- **Conversations:** `author` (`type`, and for a company's people or personas
  `id`, `name`, `image`) replaces `sender`; `PapReplies` version 3.
- **Tasks a company doesn't offer:** excluded tasks with alternatives, read with
  `DiscoveryClient.excluded_tasks`; feedback answered with 200 and an
  alternative.
- **Device Sign-In:** opening the link never approves by itself (upstream
  `8300b10`).
- **Ledger:** `protocol/requirements.yaml` covers draft 0.3 at `a95b757`;
  coverage pages regenerated; conformance cases for the new rules.

## 0.26.0 (2026-10-22)

Reviewed against upstream `39b35bd` (22 October 2026): since `30c4764`,
upstream changed its website and clarified the examples and guides with no new
wire behavior; every clarification already held in the SDKs.

- **Idempotency-Key on API writes** (Guides, *Retries*): `ApiClient.call` /
  `apiClient.call` send a random UUID (version 4) `Idempotency-Key` on `POST`,
  `PUT`, `PATCH` and `DELETE`, take the caller's key to retry
  (`idempotency_key=` / `idempotencyKey`), and return the key used on
  `ApiResponse` and `ApiError`; `new_idempotency_key()` /
  `newIdempotencyKey()`. A key on a read, or one that is not 1 to 255 visible
  ASCII characters, is refused locally. `pap api openapi` prints the key and
  takes `--idempotency-key`.
- **Reference companies keep idempotency records** per Session for
  `idempotency_lifetime` / `idempotencyLifetimeSeconds` (default a day): a
  repeated key gets the original `2xx` response, a repeated key with another
  request is `409 idempotency_key_conflict` (the SDK's choice; the Guides name
  no code), a repeat while the first is under way is `503` with
  `Retry-After`, a malformed key is `400 invalid_request`. Refusals are not
  kept. A custom company store sees a new record kind, `idempotency`.
- Python `manzanita(..., config=)` replaces the demo company's configuration,
  as the TypeScript `manzanita({ config })` does.
- Shared fixture `protocol/fixtures/idempotency-api-writes.json`; ledger
  `GUIDE-retry-01` implemented, `GUIDE-retry-04` added.
- README: *What is not implemented yet* lists what is actually missing.

## 0.25.0 (2026-10-19)

**PAP draft 0.2** ([migration](docs/docs/releases/migration.mdx)): both SDKs
and both reference companies move from draft 0.1 (2026-10-09) to draft 0.2 as
of 2026-10-18 (commit `30c4764` of
[personal-agent-protocol/personal-agent-protocol](https://github.com/personal-agent-protocol/personal-agent-protocol),
the source of [personalagentprotocol.org](https://personalagentprotocol.org)).
`PROTOCOL_PROFILE` is `0.2`; a personal agent uses only `0.2` documents. Breaking.

- **Discovery**: `organization.domain` is the host that served `poppy.json`
  after redirects, compared ignoring case only (no `www.` stripping); issuers
  are compared exactly; every protocol URL is HTTPS; `feedback.endpoint`;
  OAuth metadata that lists `dpop_signing_alg_values_supported` includes ES256.
- **Assertions**: client and Session assertions name the company's
  `auth.issuer` in `aud`, live at most five minutes; companies refuse any
  other `aud` and a `jti` seen from the same `client_id`
  (`build_client_assertion_claims` / `buildClientAssertionClaims` new;
  `build_session_assertion_claims(issuer=)`).
- **DPoP**: companies check proofs as RFC 9449 §4.3 says (one `DPoP` header,
  `typ`, asymmetric `alg`, public `jwk`, nonce window), may require nonces
  (`dpop_nonce` / `dpopNonce`), answer 400 OAuth errors at the token endpoint
  and 401 challenges elsewhere; personal agents retry a nonce in both shapes
  and use a key pair per User ID.
- **MCP**: `token_for_mcp` / `tokenForMcp` replace `bearer_for_mcp` /
  `bearerForMcp`: a token for the server's URL, DPoP when its protected
  resource metadata supports DPoP (`fetch_mcp_server_metadata`,
  `McpDpopAuth`), Bearer otherwise. The reference company's MCP server takes
  DPoP by default (`mcp_dpop` / `mcpDpop`), a Bearer token only at its exact
  URL, refuses a DPoP token sent as Bearer, and answers 401 with a challenge
  per scheme with `resource_metadata`.
- **Redirects**: no redirect is followed outside discovery
  (`redirect_refused`); no connection to private addresses either side was
  given.
- **Sign-in**: a Device Sign-In link is shown only on the issuer's host or
  its `poppy_domains`, with the company's name and domain
  (`DeviceSignInClient.begin(organization=, poppy_domains=)`,
  `unsafe_verification_uri`); Mediated Sign-In answers every status with 200,
  `invalid_scope`, `account_mismatch`, `sign_in_not_found`, asks with the
  company's issuer, name and domain (`ProtectedInputRequest.issuer`,
  `PapSignIn.organization_name` / `organization_domain`); a Session stays tied
  to the account it was ever signed in to.
- **Conversations**: `role` is set by the company and never sent;
  context-only messages are recorded; `wait` is a whole number of seconds,
  capped, else `invalid_request`; `Last-Event-ID` wins over `cursor`; a
  repeated handoff or close changes nothing; conversations stay open after
  sign-out (`sign_in_required`); `extension_required` and `rate_limited` in
  their JSON or `WWW-Authenticate` shapes.
- **Feedback** (§8): `FeedbackClient.report` with `FeedbackReport`
  (`missing`, `task` ≤ 200, `description` ≤ 2000); the reference companies'
  `POST /poppy/feedback` (202) and `feedback_reports()` / `feedbackReports()`.
- **Operations**: an account's operation is usable only by a Session signed
  in to that account at the time (`sign_in_required` for a signed-out one);
  a tool needing the extension returns a tool error over MCP.
- **Ledger and docs**: `protocol/requirements.yaml` covers draft 0.2, its
  Operations extension and guides (229 entries, with new Feedback and
  Security considerations areas); the coverage pages, conformance report,
  compatibility, migration and API references are regenerated; the docs site
  links the specification's organization and website.

## 0.24.0 (2026-10-14)

- **An MCP server's `429` is `rate_limited`, with its `Retry-After`** (decided 2026-10-14): `McpClient` raises
  `McpError("rate_limited")` with `status_code` 429 and
  `details["retry_after"]` (the header as sent), as the API, conversation and
  Session clients do, where it raised `http_error: MCP request failed`. Never
  retried here: the caller waits at least that long. Its text says when, for
  the model reading it: `rate_limited: the MCP server is rate limited, retry after 30 s` (an HTTP date is said in seconds, through `parse_retry_after` /
  `parseRetryAfter`). Same in TypeScript.

## 0.23.0 (2026-10-13)

- **One of a company's people answers in a conversation** (decided
  2026-10-13; [docs](docs/docs/guides/company.mdx)): `staff_reply(conversation_id, after=, text=, data=)` (`staffReply(conversationId, { after, text, data })`
  in TypeScript) writes their message (`sender: human`, `role: company`) in a
  conversation handed to the company's people, compare-and-set over `after`,
  the last event they read — an answer over anything newer is refused with
  `StaleConversationError` — and returns the event written, whose ID is their
  next `after`; `conversation_record()` (`conversationRecord()`) reads the
  conversation as the company keeps it. A closed conversation, one not handed
  to people, or one with a Direct Conversation open takes none.
- **A sign-in names what the company said it needs**: `PapSignIn` gains
  `needs` (scope tokens, optional), the scope the company's `authorization`
  event named; the card and the model's text say it (*It needs: …*), so a
  person signing in sees what they are asked to allow.

## 0.22.0 (2026-10-13)

- **Other domains of the same company** ([docs](docs/docs/guides/company.mdx)):
  `CompanyConfig.aliases` (`aliases` in TypeScript), each alias publishing the
  company's discovery document under its own name, the issuer's metadata
  listing it in `poppy_domains`, every endpoint staying on the company's
  domain and anything else on an alias answering `404 not_found`;
  `discovery_document(domain)` (`discoveryDocument(domain)`) for one of them.

## 0.21.0 (2026-10-13)

- **A bound Direct Sign-In names its company**: `PapSignIn` gains `company`
  (a domain, optional) and `at` (the company, or the page's own domain): a host
  that hands the person its own one-use link to the company's page — binding
  their browser, and taking the redirect back only from it — names where they
  sign in; the text says the page is the host's.
- **The release gates pass again for 0.20.0's code**: the Python code style
  (lines over 100 characters, `ruff format`), the TypeScript API reference
  regenerated (`PAP_REPLIES_VERSION`'s summary), and the examples workflow
  installs Agent Runtimes with its `ui` extra, which its `sign-in-display`
  example imports (`ag_ui`). No change of behaviour.

## 0.20.0 (2026-10-13)

- **A company's rate limit** ([docs](docs/docs/concepts/contribution-points.mdx)):
  `pap.company.rateLimit` (`COMPANY_RATE_LIMITS`, `CompanyRateLimits`, a
  `RateLimit` with `admit(client_id, account_id)`), in both languages: asked
  once a request's Session is verified — conversations, the API, operations
  and the MCP server — with its personal agent and its signed-in account; a
  number of seconds refuses it as `429 rate_limited` with `Retry-After`,
  nothing done for it. None by default.

## 0.19.0 (2026-10-13)

- **The replies name their conversation** ([docs](docs/docs/guides/conversations.mdx#who-wrote-each-reply-papreplies)):
  `PapReplies` is version 2 of `application/vnd.datalayer.pap.replies+json`,
  with `conversation`, the company's id of the conversation the replies are
  in, in both languages (`PapRepliesData.conversation`), so the page that
  draws them can open a Direct Conversation under it for the person's own
  words. Version 1 is refused: it named none.

## 0.18.0 (2026-10-13)

- **Taking a company down** ([docs](docs/docs/guides/company.mdx#the-store)):
  the company store contract gains a seventh method, `records(kind)` — every
  live record of one kind, values only, so a backend may keep its keys as
  digests — checked by `check_store` / `checkStore`. A store written for an
  earlier release implements it. The company service, in both languages,
  reads what is under way (`open_work` / `openWork`: open operations and the
  agents and accounts still signed in, as `OpenWork`), settles every open
  operation as `cancelled` saying why and, for one in progress, that whatever
  it changed until then stands (`cancel_open_operations` /
  `cancelOpenOperations`), and ends every sign-in as `disconnect` does
  (`end_sign_ins` / `endSignIns`) — what its owner does before its records go.

## 0.17.0 (2026-10-13)

- **Who wrote each reply** ([docs](docs/docs/guides/conversations.mdx#who-wrote-each-reply-papreplies)):
  `PapReplies` (`personal_agent_protocol.ui`; TypeScript `PapRepliesData`,
  `isPapReplies`, `papRepliesDisplay`, `papRepliesText`), a `reactor.ui`
  display of type `application/vnd.datalayer.pap.replies+json`, version 1:
  a company's replies in a conversation, each verbatim with who wrote it there
  (its agent or one of its people), apart from the conversation's `status` and
  `responder`. Declared by the core plugin; both SDKs checked against
  `protocol/fixtures/pap-replies-display.json`.

## 0.16.0 (2026-10-12)

- **A company reports what it did and refused**
  ([docs](docs/docs/guides/telemetry.mdx#what-a-company-reports)): the
  company service in both languages emits to `pap.telemetry` (stage
  `company`) an agent's identity verified for the first time or with new
  metadata, a Session started or renewed, a Session moved to the MCP server or
  a browser (`pap.company.interface.switch`), a sign-in ended
  (`pap.company.sign_out`), and each refused request with
  the protocol's code, the route, the status and whether a proof or assertion
  was a replay (`pap.replayed`). New attributes `pap.client.id`,
  `pap.interface`, `pap.company.route`, `pap.http.status`, `pap.replayed`;
  device-flow progress is not a refusal.

## 0.15.0 (2026-10-12)

- **A password reset ends the sign-ins from before it**
  ([docs](docs/docs/guides/company.mdx)): a company's `AccountDirectory` that
  also answers `signed_out_before(account_id)` (`AccountSignOuts`; TypeScript:
  the optional `signedOutBefore`) is asked on every signed-in request and
  Account Token refresh; a sign-in from before that moment is refused
  (`invalid_token`, `invalid_grant`) and revoked whole — its Account Tokens,
  and the Sessions signed in with them continuing signed out — while a sign-in
  after it works. Account Tokens record when their sign-in happened
  (`signed_in_at`); one without it is taken for earlier.

## 0.14.0 (2026-10-12)

- **Every request to a company on the safe path**
  ([docs](docs/docs/guides/operational-limits.mdx)): `create_resolving_client`
  (`ResolvingTransport`) resolves the host before each request — Sessions,
  sign-ins, conversations, API calls, Operations, MCP — refuses it unless it is
  HTTPS and every address is public (`unsafe_url`, `unsafe_address`), and dials
  only the approved addresses; no redirect followed, no environment proxy;
  `max_response_bytes` bounds every body for callers that read whole bodies.
  Python's counterpart of `createResolvingFetch`.

## 0.13.0 (2026-10-12)

- **`PapOutcome`, what a confirmed operation came to, as a Reactor display**
  ([docs](docs/docs/guides/operations.mdx)): `personal_agent_protocol.ui`
  declares `application/vnd.datalayer.pap.outcome+json` v1 — the company, what
  was confirmed, the revision, the state, the company's final `result.summary`
  verbatim (partial effects included; required once final, none while in
  progress) and who confirmed it; `PapOutcome.of(company, operation)`. The core
  plugin registers it. TypeScript: `PapOutcomeData`, `isPapOutcome`,
  `papOutcomeText`, `papOutcomeDisplay`, checked against
  `protocol/fixtures/pap-outcome-display.json`.
- **A scope no longer offered ends the Sessions holding it**
  ([docs](docs/docs/guides/company.mdx)): both reference companies refuse a
  Session whose scopes the current configuration no longer offers (a rollback,
  a narrower version) as `invalid_token`, and an Account Token refresh for such
  a scope as `invalid_scope`; asked within what is offered, the same token
  serves.

## 0.12.0 (2026-10-12)

- **`PapConfirm`, an operation to confirm as a Reactor display**
  ([docs](docs/docs/guides/operations.mdx)): `personal_agent_protocol.ui`
  declares `application/vnd.datalayer.pap.confirm+json` v1 — the company's
  words and terms, the revision, what it does (a Rules class), the revision it
  replaced, whether only the person may confirm it, and the Session by a
  one-way reference (`PapSessionShown.of`) the model never sees. The core
  plugin registers it beside `PapSignIn`. TypeScript: `PapConfirmData`,
  `isPapConfirm`, `papConfirmText`, `papConfirmDisplay`, checked against the
  example the Python tests write (`protocol/fixtures/pap-confirm-display.json`).

## 0.11.0 (2026-10-12)

The SDKs of 0.10.0, released as the first complete Python and TypeScript
SDKs: no API or wire change since 0.10.0, and no migration.

- **Docs: Open security points** ([docs](docs/docs/security/review.mdx))
  replaces the record of the 0.10.0 review with what is open now: residual
  risks (unbounded known-client records, the account directory's own
  throttling), what a deployment provides (a durable shared company store, key
  custody, the agent's stores, Node network policy), the draft's open
  questions, and interoperability not yet exercised.
- **Docs: a blog**, with the 0.11.0 announcement.

## 0.10.0 (2026-10-12)

- **Security review** ([docs](docs/docs/security/review.mdx)): an independent
  review of both SDKs, each finding confirmed by a probe and fixed in both
  SDKs where the behaviour exists, with a regression test per finding
  (`test_security_review.py`, `security-review.test.mjs`); contract changes in
  the [migration guide](docs/docs/releases/migration.mdx).

  - A sign-in after an MCP Bearer token no longer downgrades the Session: the
    signed-in token is DPoP, for no resource, replacing only DPoP tokens.
  - Mediated Sign-In attempts are limited in the store (by account identifier,
    agent's user, Session; wrong codes per account across sign-ins), then
    `429 rate_limited` with `Retry-After`, the lockout doubling;
    `AccountDirectory.authenticate` takes a `SignInContext`. A missing or
    unknown scope is `invalid_scope`.
  - The default replay cache lives in the company store (`StoreReplayCache`):
    a store shared by replicas is a shared cache. The memory store sweeps
    expired records.
  - A retried conversation start answers through the ownership check.
  - Operations record the scopes confirming them requires; `operations`
    without `write_scopes` is a configuration error.
  - TypeScript SSRF: `isGlobalAddress`, a textual check that refuses every
    non-global literal and local name, and `createResolvingFetch` (resolve,
    vet every address, dial the vetted one) as the Node company's default.
    Python judges NAT64, IPv4-compatible, and 6to4 addresses by the IPv4
    address they carry.
  - Responses are read only up to their limit; a request with a body is never
    re-sent to a redirect; TypeScript metadata deadlines abort the request.
  - The client policy is asked before any `client_id` is resolved and on
    every token use; malformed bodies are `400`, repeated `Authorization` or
    `DPoP` headers refused.
  - `pap operations approve` needs a terminal or an approval surface; stored
    approvals carry a MAC under a key in the token store; the CLI's files
    change under a lock.
  - The web cookie is `__Host-poppy_session`; the demo agents read nothing
    without the read scope; approval summaries quote only identifiers.

- **External interoperability exercise** (pi-poppy, poppy-agent, poppy-demo,
  poppyseed): an operation past `proposed` omits `expires_at` instead of
  `null`; a client assertion's `aud` may be the issuer, the token endpoint, or
  the endpoint called; token-endpoint DPoP refusals carry `WWW-Authenticate`;
  a token in the query is refused everywhere; Mediated credentials may go to
  the issuer's host; assertions live at most 120 s with a 16+ character `jti`
  (DPoP proofs too), and an unfetchable `client_id` is remembered briefly;
  agent replies are framed by `working`/`idle` state events; the conformance
  suite accepts any refusal of a token in the URL, resolves API paths at the
  API's origin, and has a Direct Sign-In driver hook.

- **TypeScript: OpenAPI and MCP at a company, with a resource-bound Bearer:**
  `ApiClient` (`src/apis.ts`) calls a company's OpenAPI API as Python's does
  (a `202` returns its operation, refusals carry their scope, a `429` its
  `retry_after`, bodies bounded); `McpClient` and `McpBearerAuth`
  (`src/mcp.ts`) reach its MCP server with a Bearer token sent only to that
  server's exact URL; `SessionClient.bearerForMcp` and
  `AccountTokenClient.bearerForMcp` acquire it, resource-bound, without DPoP.

- **TypeScript company: browser sessions.** `web.browser_session_endpoint`,
  a one-use browser assertion from a live Session, a `Secure`, `HttpOnly`,
  `SameSite=Lax` session cookie, and operation pages confirmed or cancelled
  through a same-site form bound to a CSRF token — one confirmation path with
  the API, at most once.

- **All four language pairings pass every conformance case:** 91 passed, 0
  failed, 0 skipped in each (the TypeScript agent gained an MCP client and a
  controlled browser).

- **Live-session actions, one implementation on every surface:** the `pap`
  plugin registers seven read-only actions (`pap.company.discover`,
  `pap.sessions.show`, `pap.conversations.events|follow`,
  `pap.operations.show`, `pap.requirements.list|show`) and three that change
  what the user holds (`pap.operations.cancel`, `pap.sessions.end`,
  `pap.auth.disconnect`) in Reactor's command registry (Studio's palette) or a
  REPL's `SlashCommandRegistry`; the new `pap commands list|run <id>` runs them
  too. Each runs the coroutine of the `pap` command of the same name and
  answers its versioned JSON. The three run only when the host contributes the
  new `pap.approvalSurface` (Python hosts) and it answers yes;
  configuration, credential entry, sign-in, messages, API calls and approvals
  stay CLI-only. `pap.company.discover` now discovers through the agent's own
  Reactor.

- **Telemetry, redacted by construction, in both SDKs:** a `pap.telemetry` sink
  receives one `TelemetryEvent` per discovery, Session, sign-in, conversation,
  and operation stage, with attributes from an allowlist; an OpenTelemetry
  adapter (`OpenTelemetrySink`, the `telemetry` extra; `openTelemetrySink` in
  TypeScript) makes them spans. The canary suites now also prove no credential
  reaches a trace or an analytics event.

- **Safety demonstrations:** replay, issuer mix-up, cross-tenant access, stale
  approval, retries, restart, rollback, revocation, and rotation, one
  end-to-end test each in both SDKs (`docs/docs/security/demonstrations.mdx`).

## 0.9.0 (2026-10-11)

- **The exact draft, in code:** `PROTOCOL_PROFILE` (`0.1`) and
  `PROTOCOL_REVISION` (`2026-10-09`, the specification page implemented), with
  `OPERATIONS_VERSION` (`1`), exported by both SDKs; the reference companies'
  discovery documents and the conformance runners read them, and a test in
  each language holds the other SDK, the package descriptions, the README,
  `protocol/UPSTREAM.md`, the requirement ledger, and the docs to the same
  values.
- **Breaking — unused contribution points removed:** `pap.protocolProfile`
  (`PROTOCOL_PROFILES`, `ProtocolProfile(s)`), `pap.extensionHandler`
  (`EXTENSION_HANDLERS`, `ExtensionHandler(s)`), and `pap.keyStore`
  (`KEY_STORES`, `KeyStore(s)`, `KeyReference`): no SDK code read them. See the
  [migration guide](docs/docs/releases/migration.mdx).
- **Aligned Reactor contributions:** `protocol/reactor-points.json` lists every
  point (17 for the personal agent, 9 for the company) with its contract,
  default, and tenant scope; a table-driven test in each SDK checks its
  exports, contracts and defaults against it, and each point's lifecycle
  (contributed, replaced by a lower `order`, removed with its plugin, equal
  orders failing closed), plus the tenant-scoped `pap.pairwiseUserIdStore` and
  `pap.dpopProofProvider`. The alignment fixed:
  - **Breaking:** optional points (cache, clock, random source, retry policy,
    rate-limit budget where optional, `pap.company.api`, `pap.company.mcp`)
    now fail closed on two contributions at the winning order
    (`optional_contribution` / `optionalContribution`), and the
    lowest-order `pap.company.operationExecutor` for an action performs it.
  - The TypeScript company serves `pap.company.mcp` (`CompanyMcps`,
    `CompanyMcp`, `ToolResult`, `ToolResults`): `/mcp` with Bearer Session
    Tokens for its URL, RFC 9728 metadata, and tools that propose operations,
    as in Python; Manzanita's MCP server in both languages. The Python agent
    now passes the four MCP conformance cases and `operations.cross-channel-mcp`
    against the TypeScript company.
  - **Breaking (TypeScript company):** renewing a Session with the Session
    assertion gives a signed-out token, as in Python (§4.2).
  - `pap.standingPermissionStore` is declared by the core plugin in both SDKs.
- **Every public code example runs in CI:** each Python and TypeScript block
  of the README and the docs runs as written against reference companies on
  an in-process network (`test_docs_examples.py`, `docs-examples.test.mjs`),
  the JSON examples are parsed by their wire models, and every tool of every
  Pydantic AI example runs. It found and this release fixes: the caching
  example's `CacheBounds(min_seconds=300)` raised (its default lifetime was
  outside the bounds), the sessions guide started and renewed with the local
  user as the tenant, and a budget example used `build_pap_reactor` without
  importing it. A new `Examples` workflow also builds every Agent Runtimes PAP
  example application with the latest Agent Runtimes release (1.3.111 or
  later) and rejects duplicate application and tool IDs.
- **Release documentation:** [Compatibility](docs/docs/releases/compatibility.mdx)
  (the draft, the SDK versions, the four pairings),
  [Migration](docs/docs/releases/migration.mdx) (every breaking release),
  and [Support](docs/docs/releases/support.mdx) (supported versions, how to
  report, the security contact), with the conformance report under Releases.
- **Signed releases:** PyPI distributions are published with attestations
  and the npm package with provenance, both from the `Release` workflow.

## 0.8.0 (2026-10-11)

- **Consent pages bind the browser (Guides, consent pages):** the built-in
  consent page sets a `__Host-poppy_consent` cookie (`Secure`, `HttpOnly`,
  `SameSite=Strict`), stores its digest with the sign-in request
  (`PendingAuthorization.browser_binding`, `browserBinding`), and puts a CSRF
  token derived from the cookie in its form, which posts to
  `/oauth/authorize`. `CompanyService.consent_decision(request)`
  (`consentDecision`) returns the user's decision only for a same-origin POST
  (`Sec-Fetch-Site`, `Origin`) carrying the bound cookie and its token; a
  cross-site POST, a foreign or opaque origin, a missing cookie or token, and a
  form replayed from another browser are refused. A hosted consent page gets no
  binding. The website's operation page carries a token derived from its
  `poppy_session` cookie and refuses a cross-site POST or another browser's
  form with `403`. Pages keep `frame-ancestors 'none'` and `X-Frame-Options: DENY`.
- **Overlapping JWKS verified at the company:** during a rotation assertions
  signed with either key verify; the retired key is refused once the cached set
  expires; unknown `kid`s refetch at most once a minute (tests in both SDKs;
  the guide says how long to keep a retired key published).
- **Credentials stay out of logs, errors, URLs, and model context:** a canary
  suite in both SDKs runs the demo worlds, every conformance case, and the
  Pydantic AI examples' tools with `CANARY`-minted values and canary
  passwords, and fails if any credential exchanged appears in a log record, a
  raised error, a requested URL, a model-readable body, a message's text, or a
  `PapSignIn` model view; the TypeScript suite also checks the built `lib/` and
  that the browser entry reaches no demo credential. Fixed the leak it found:
  Ledgerly's connect reply put Northwind's device user code in the message
  text (it is now in the message's `data` only).
- **Load tests** (`load` mark, `PAP_LOAD_SIZE`; 512 in CI) for replay caches,
  shared budgets, device polling, and SSE fan-out, with
  [a docs page](docs/docs/protocol/load-tests.mdx). They found and this release
  fixes:
  - `MemoryReplayCache` never forgot an identifier. It now takes a clock
    (the company's), sweeps expired identifiers whenever it doubles, and
    reports its `len()` / `size`. The verifiers now remember an identifier
    exactly as long as they would accept it: a DPoP proof until its `iat`
    leaves the acceptance window (it was `now` plus the window), a client or
    Session assertion until `exp` plus the 30-second skew (it was `exp`) — a
    replay cache that honoured the old expiries could accept a replay inside
    those gaps.
  - `SharedRateLimitBudget` slept while holding its per-company lock, so
    `max_wait` bounded each caller's own sleep but not its time queued. It now
    reserves each caller's turn when it asks (the generic cell rate algorithm):
    concurrent callers never exceed the rate and burst, a turn beyond
    `max_wait` is refused at once with `rate_limited`, and a timer that fires
    early (Node's can) is slept out. TypeScript's default sleep rounds up to
    whole milliseconds.
- **Kits:** `check_replay_cache` / `checkReplayCache` check a
  `pap.company.replayCache` (of many callers marking one identifier at once,
  exactly one wins); `check_store` / `checkStore` take a `concurrency`.

## 0.7.0 (2026-10-11)

- **reactor.ui displays:** `personal_agent_protocol.ui.PapSignIn`
  (`application/vnd.datalayer.pap.sign-in+json`, version 1) is a sign-in
  waiting for the person (`direct`, `device` or `mediated`; an `https` page
  only). The page to open and the device code are for the page alone — a
  device's verification URL may carry the code — so neither is in the
  model's view, and the text names only the company's domain. `from_answer`
  reads a `pap_sign_in` answer and `tool_meta()` is the MCP `_meta` that carries
  the display. The core plugin declares the type through `provide_display_types`.
  Needs `datalayer_reactor` 1.1 (the new `ui` extra); nothing else imports it.

## 0.6.0 (2026-10-11)

- **Breaking — company store:** `pap.company.store` is an async keyed store of
  versioned JSON records: `get`, `put`, `create` (only if absent), `replace`
  (compare-and-set on a version), `take` (read and delete at once), and
  `delete`, each by kind and key with an optional expiry; an expired record
  reads as absent. The dict-of-records `CompanyStore` (Maps in TypeScript) is
  gone, with no compatibility path. The service never mutates a stored record:
  one-use codes, Direct Sign-In decisions, device approval and consumption,
  Account Token rotation (one refresh claims the presented token), revocation
  of a whole sign-in, Mediated attempts, message IDs, conversation events and
  status, and operation confirmation (one compare-and-set to `in_progress`;
  only its winner performs) go through `create`, `take`, or `replace`, so a
  company restarted, replaced, or rolled back over a durable store continues
  every flow. Records are frozen dataclasses with `to_json`/`from_json` in
  Python and JSON-ready objects in TypeScript; `MemoryCompanyStore` keeps JSON
  copies with real versions and judges expiry by the company's `pap.clock`.
- **Breaking — company methods are async:** `approve_device`, `deny_device`,
  `approve_authorization`, `deny_authorization`, `authorization_request`,
  `revise`, `settle`, `forget_events`, and `disconnect` (and their TypeScript
  names) now return coroutines or promises. `operation_record(operation_id)`
  (`operationRecord`) reads an operation as the company keeps it. The
  in-memory `CompanyService.extensions` map is gone: a client's declared
  extensions are a store record.
- **Store conformance kit:** `personal_agent_protocol.company.testing.check_store`
  and `checkStore` (`@datalayer/personal-agent-protocol/server`) check any
  backend: absent and present records, expiry, `take` once under concurrency,
  `create` only if absent, compare-and-set conflicts, values copied rather than
  shared, and a round trip of every record kind. Python and TypeScript tests
  restart a company over one store mid-flow (device approval, Account Token
  rotation, an operation confirmed once, an event cursor resumed).
- The demo companies take a `store` (Manzanita in both languages), and
  `demo.kit.StorePlugin` contributes one.

## 0.5.0 (2026-10-11)

- **Security:** Direct Sign-In moves the Account Token into `pap.tokenStore`
  behind an opaque `account_…` reference, as Device and Mediated Sign-In do: the
  result's token no longer carries `refresh_token`, and the new
  `account_token_reference` (`accountTokenReference` in TypeScript) names it
  (§4.8). Hosts that read `result.token.refresh_token` read the token store.
- **Company:** hosted sign-in pages. `CompanyConfig.device_page` (`devicePage`)
  becomes the Device Sign-In `verification_uri` (`&code=<user_code>` completes
  it); `consent_page` (`consentPage`, with `{request_id}`) makes
  `GET /oauth/authorize` answer `303` to it after every check, never for an
  unverified `redirect_uri`. `authorization_request(request_id)`
  (`authorizationRequest`) reads a pending request back for that page without
  consuming it.
- **TypeScript parity:** `negotiateExtensions`, `extensionNameKind`,
  `extensionDomain`, `extensionRequired`, `knownApis`, `conversationEndpoint`,
  `openapiUrl`; message `context` facts validated as in Python; a 429's
  `Retry-After` is `details.retry_after` on Session, conversation and
  operation errors (Sessions used `retryAfter`); `confirm` answers
  `not_confirmed` for a cancelled or expired operation. The TypeScript specs
  pass every conformance fixture case the SDK decides alone.
- **Fuzzing** (seeded, no new dependency): strict JSON, URL safety and the
  operation state machine in Python; strict JSON and URL safety in TypeScript.
  It found, and this release fixes: Python's strict JSON accepted `NaN`,
  `Infinity` and `-Infinity` (not JSON, and refused by TypeScript), and the URL
  safety policy accepted an empty user-information part (`https://:@host/`).

## 0.4.0 (2026-10-11)

Both sides of PAP draft 0.1 and Operations v1, in Python and TypeScript.

- **Personal agent:** Account Tokens (refresh, serialized rotation, narrowing,
  revocation), Mediated Sign-In with protected input, conversation streaming
  (SSE, `text-delta`, `Last-Event-ID`), handoff, Direct Conversations and
  closing, the Operations v1 client (exact approval, standing permissions,
  recovery), resource-bound MCP Bearer, OpenAPI and MCP clients, operations
  from every channel.
- **Company:** a framework-neutral reference company assembled from Reactor
  points (`pap.company.*`), served over ASGI (Python) and node:http(s)
  (TypeScript): discovery, Sessions, Direct, Device and Mediated Sign-In,
  Account Tokens, conversations, an OpenAPI API and an MCP endpoint, the
  browser session, Operations performed at most once.
- **Demonstrations:** a user with a company (Manzanita), two companies working
  together (Ledgerly at Northwind Bank), served in process or over real TCP
  and TLS (`server` extra).
- **Conformance:** the requirement ledger of every MUST and SHOULD
  (`protocol/requirements.yaml`), 113 fixture cases, a runner with JSON and
  JUnit output (91 of 91 against the reference company over TLS), and the four
  Python/TypeScript pairings.
- **CLI:** `pap sessions`, `auth`, `api`, `conversations`, `operations`,
  `requirements`, `conformance`, with protected input never as an option.
