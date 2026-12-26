# Upstream protocol snapshot

- Protocol: Personal Agent Protocol (Poppy)
- Profile implemented: 0.4 as published
- Upstream page revision: 2026-11-10
- Version 1.0 implemented, the default since SDK 0.36: 1.0 as published, frozen on 2026-11-14 (commit 8c02b42), since SDK 0.37
- Version 1.0 specification: https://personalagentprotocol.org/docs/1.0/spec
- Upstream source: commit 8c02b42 of https://github.com/personal-agent-protocol/personal-agent-protocol for 1.0; commit 4803900 for 0.4 (the frozen text as of ed47408, which only dropped the word "draft" from it)
- Draft 1.1 implemented, in the pre-releases only (1.1.0aN), each addition off until turned on: upstream through commit 1dccb1c (2026-12-23)
- Last reviewed by this repository: 2026-12-26 (through 1dccb1c)
- Specification: https://personalagentprotocol.org/docs/0.4/spec
- Guides: https://personalagentprotocol.org/docs/0.4/guides
- Operations extension: version 3
- Mediated Sign-In extension: version 1
- UCP extension: version 1
- Browser Control extension: version 1
- Mediated Sign-In extension page: https://personalagentprotocol.org/docs/0.4/extensions/mediated-sign-in
- Operations extension page: https://personalagentprotocol.org/docs/0.4/extensions/operations
- Browser Control extension page: https://personalagentprotocol.org/docs/0.4/extensions/browser-control

Version 0.4 was published upstream on 2026-11-10 (commit 4803900, "Publish 0.4
as the 1.0 release candidate"): the specification is frozen at /docs/0.4/spec,
and /docs/spec is now draft 1.0. SDK 0.33 implements 0.4 as published, with no
compatibility with draft 0.4 as of 46beb21, which SDK 0.32 implemented. It
announces and accepts `protocol_version` 0.4 only: draft 1.0 can still change
in ways that are not backward compatible, so a later release follows it once it
is published or changes the wire. What changed between 46beb21 and 4803900,
each in the CHANGELOG and the 0.32 → 0.33 migration page: task coverage per
Session (`tasks.endpoint`, fetched with the Session header and no access token;
`excluded_tasks`, `skill_index` and `feedback` leave `poppy.json`); Operations
version 3 (every approval says `approver`, `user` or `agent`, with an optional
`reference`; `terms` required and `summary` optional; `approval_declined`);
`extension_required` in a JSON body at APIs; Sessions found by `client_id`,
`sid` and User ID; Device Sign-In links only on the issuer's host or
`organization.domain`; sign-ins someone else started (spec 4.2, 10.8, and the
consent page that names the agent); the Session header on website pages
fetched without a browser; scopes in the protected resource metadata; refresh
token lifetimes left to the Company (nothing changes here: the reference
companies keep a fixed lifetime); and where the browser-session endpoint can
be. Not implemented in 0.33, and added in 0.34 (nothing else changes in it):
operations on websites (the `Poppy-Operation` header and the extension's
`endpoint`, Operations 4 and 6) and the Browser Control extension, version 1.
Upstream had no commit after ad20217 when 0.34 was built.

Upstream published and froze 1.0 on 2026-11-14 (8c02b42, "Publish and freeze
1.0"), at /docs/1.0/spec. SDK 0.37 implements 1.0 as published: every change the
upstream changelog lists for 1.0 after c71f515, in both SDKs and both reference
companies, each in the CHANGELOG and the 0.36 → 0.37 migration page. A
conversation protocol's `description`, required; Pushed Authorization Requests
(the agent pushes whenever the issuer lists the endpoint, and a company may offer
or require it); minor versions (each side sends only what the other's version
defines); PS384 required for client assertions and delegations, RSA keys of 2048
to 4096 bits; `prompt=consent`, and the consent page for scopes granted before; the
same DPoP key at refresh (a company may bind refresh tokens to it); UCP sign-ins
that request every scope still needed, the company granting only those; ports in
`organization.domain`, used only when the agent is configured to; client
assertions of at most five minutes; one sign-in for every resource, `invalid_target`
for a service a company leaves out; `context` cleared with `null`; unknown roles,
author types, stream event names and error codes; `working` meaning only that the
company is still replying; unknown `authorization` errors; and the Mediated
Sign-In retirement date, March 17, 2027. The commits after 8c02b42 through
6764732 (85b41ff, 6561853, 6764732) restructure the site and change no normative
text: content/versions/1.0 and kit/company are unchanged. 0.4 as published is
unchanged: where the 1.0 text differs, the SDK applies it at 1.0 only, by the
version the Session or document uses. What happens to an operation in flight at
sign-out is open upstream (issue #84); the docs' open-topics page says what the
reference companies do today.

Draft 1.1 opened upstream on 2026-11-17 (a1deeab) at /docs/spec; 1.0 stays
frozen (its pages' hashes in content/versions/versions.json, which lists 1.1
with no `published` date). The pre-releases implement it as a named version,
1.0 staying the default, and each addition off until a caller turns it on.
1.1.0a1 took it through 589743a (2026-11-18): `offline_access`, operator
signatures at the authorization server, replacing a User ID, and listed tasks
in feedback. 1.1.0a2 takes it through d607f4e (2026-12-04): the versions every
install implements in the agent's client metadata (`poppy`, fa7ed4c), terms of
service on `apis` and `agent.protocols` entries (`tos_uri`, 39a3d17), a
recommended company logo and the placeholder without one (c122358), the guides'
notes of bab265b, and the company kit's validator fixes of d607f4e as they
apply to this repository's conformance suite (kit only: no spec text). d8e6ad0
changes the videos page only. 1.1.0a5 takes it through 1eef4ec (2026-12-19):
extension claims in the Session JWT (#235, 69f26fb), one-time codes in operations
(Operations 3, 5, 6, 8.1 and 8.3; #131, f2dc9cf), a `poppy.json` that isn't a JSON
object meaning no document (#233, e71742b), no signed-in call after a failed
service metadata fetch (#217, df08e8f), and a delegation `iat` the agent may round
down (#214, 3af98b2). Already true in the SDKs, with tests added: the same host for
`jwks_uri` and `redirect_uris` as `client_id` and an `iat` in the future (#222,
8970887), the default token's resource and scopes without `resource` (#228,
0827536), and a 429 without a body (#236, 84f9235). Text only: MCP servers among
the Session header's destinations (#218, 94a6aac) and retrying an approved
operation before it expires (guides; #234, 1eef4ec). Not protocol: the RFCs tab and
the Assertion Sign-In RFC, a proposal the SDKs don't implement (#223, #224, #225),
the kit validator's messages for a host without a dot and an untrusted certificate,
the design partners, a video, CONTRIBUTING, the kit's local testing notes, and the
site's security fixes (12af3b2, 8e721e4). The kit's schemas did not change after
8c02b42. 1.1.0a6 takes it through 1dccb1c (2026-12-23), the one commit after
1eef4ec: implementation feedback (#238; spec 3, 3.1, 3.5, 4.1, 5.2, 9.3, 10.4, 10.7
and both guides). A Company lists `organization.implementation_feedback_uri`; a
Personal Agent sends implementation reports there, outside any Session, with no
User data, signed with a key from its `jwks_uri`; a document that passes the host
check and fails the issuer check is used to report it and for nothing else; an
agent whose keys sign blindly, or whose `client_id` identifies a single User,
sends none. Both SDKs and both reference companies implement it, off until a
caller names 1.1. 1dccb1c changes content/versions/1.1 and the shared changelog
only: the kit and its schemas are unchanged.
When upstream publishes 1.1, a release makes it the default on the stable line.

Draft 1.0 opened upstream on 2026-11-11 (272cab0, "Start the 1.0 draft") at
/docs/spec: 0.4 plus fixes for problems implementers find, which can include
changes that are not backward compatible. Upstream now says to build against
it. As of ad20217 it differs from 0.4 in two ways: documents and `Poppy-Version`
say `1.0` (spec 3.1, 3.4), and spec 10.3 and the guides' *Finding a company*
say that `organization.name` is unconfirmed, a lookalike domain passing every
discovery check, with advice to show the domain with the name (c71f515; no
requirement). SDK 0.35 implemented it as an opt-in second version, and SDK
0.36 makes it the default: both roles announce 1.0 and use 0.4 only when asked
(`protocol_versions` on the discovery client and on the company), and versions
are negotiated by spec 3.4. Upstream published and froze 1.0 on 2026-11-14
(8c02b42), with fixes after c71f515 that SDK 0.36 does not implement yet; a
later release reviews them. The lookalike advice
applies to every version: the SDK shows the domain with the name wherever it
shows a name. Each later fix in the draft is reviewed and released with the
commit it was implemented from.

While 0.4 was a draft, at /docs/spec, this repository followed it as of a named
commit, as it followed draft 0.3 in 0.25 to 0.27, each release naming the
commit. SDK 0.32 implemented it as of 46beb21 (2026-11-06), with no
compatibility with 0.3 as published: Direct
Sign-In preferred; several protocol versions (`supported_versions`,
`Poppy-Version`, `version_unsupported`, `Deprecation` and `Sunset`); extensions
as per-version lists in `poppy.json`, declared per request in
`Poppy-Extensions` and no longer in client metadata; conversations across
versions (`version_mismatch`); the browser join scope `poppy:browser-sign-in`,
`web.unscoped` and `web.disabled`; a conversation's state in four fields
(`working`, `handoff`, `responder`, `closed`) and the `working` stream event;
every conversation request with its own `id`, accepted then acted on, with
`request_id_conflict`, `handoff/cancel` and a 202 close; `as_of_request` and
`as_of_cursor`; sign-in's minor changes (auth.disabled for any Company with an
issuer, refresh and revocation unverified when no refresh token was issued, a
DPoP key per User ID, resource metadata only for the URL it was derived from,
`auth.scopes` over an OpenAPI description, a delegated key refused for a second
User ID); Operations' minor changes (`approved_at` and `input_type`, revisions
by terms, any Session of the agent and User approving, requests compared by
meaning); and the guides' changes. The changes are in the CHANGELOG and the
0.31 → 0.32 migration page.

Version 0.3 was published upstream on 2026-11-04 (commit 2289293, "0.3 is
published and won't change"): the specification is frozen at /docs/0.3/spec.
SDK 0.31 implements 0.3 as published. 3e9bada rewrote 0.3, and the SDKs keep no
compatibility with the a95b757 shape 0.27 implements. The changes, each in the
CHANGELOG and the 0.27 → 0.28 migration page: Sessions are separate from OAuth,
with a `Poppy-Session` JWT per request named by a random `sid`, signed with
short-lived delegated keys vouched for by a delegation (no JWT bearer grant,
Session assertion, renewal, or Session Key); `ES256` and `PS384` for client
assertions and delegations, and blind signing; plain OAuth refresh and access
tokens, with DPoP the Company's choice; the issuer from the domain's protected
resource metadata (RFC 9728), `auth` optional; tokens for one service by
`resource`, and MCP tokens the same way (no Token Exchange); the browser join
by `/authorize`; `invalid_session` for a failed header; a 401 challenge when
signed out; rate limits as 429 with `Retry-After` and no body; Operations
version 2; the Mediated Sign-In extension; feedback without `kind`; `poppy:`
scopes no longer reserved.

The commits to ec16efa (0.29 and 0.30): signed-out Companies with no OAuth
issuer, the Company's identifier their HTTPS domain; Bearer as MCP's baseline,
DPoP there only when the MCP server's own metadata lists it; `scopes_supported`
and `auth.scopes` optional; the `agent.protocols[].access` hint; Session
verification required only before relying on Session claims; a refresh that
omits `refresh_token` keeps the old one; an `authorization` event may carry its
challenge on the successful response; PS384 a SHOULD for Companies; the browser
join for a browser the agent controls, and what it does to a login the browser
has; operator signatures (Web Bot Auth).

The 0.3 review and publication, ec16efa to 2289293 (0.31, the 0.30 → 0.31
migration page): delegations typed `poppy-delegation+jwt` in the `poppy_dlg`
header; `session_ended` for a Session the Company ended, the agent starting a
new one once; extension content in `message.extensions`, Operations' content
under `extensions.operations`, and the Links and Disclosures extensions,
version 1; a Company may grant fewer scopes and rejects only missing or unknown
ones with `invalid_scope`; `auth.disabled` and `unauthorized_client`;
Company-first Direct Conversations by `user_requested_event_id`, conversation
ownership as a table, and the four parent errors; the delegation `iat` check
removed, the Operations check order as listed, Session header destinations from
`poppy.json`, Agent IDs only for the operator's agents; `organization.logo_uri`,
`skill_index` at a pinned Agent Skills revision, at least one of `agent`,
`apis`, `web`, and a conversation endpoint at another provider; the guides on
explicit replies, idempotency scoped to agent, User and account, no RS256, and
Session storage. The UCP extension (version 1, `b2b10da`) is implemented since 0.32: the profile, the connection and identity linking, not UCP's commerce.

A published version does not change; a later upstream version is reviewed and
released as an explicit protocol profile, and generated code must never change
from an unattended documentation fetch. Draft 0.1 stays readable, frozen, at
https://personalagentprotocol.org/docs/0.1/spec; draft 0.2 is frozen at
https://personalagentprotocol.org/docs/0.2/spec, and 0.3 at
https://personalagentprotocol.org/docs/0.3/spec. This repository implements
1.0 and 0.4 as published only and uses no earlier document.

## Vendored JSON Schemas

`protocol/schemas/` holds JSON Schemas copied unchanged from the upstream
company kit (`kit/company/schemas/`) at commit 8c02b42 (1.0 as published), under the upstream
repository's license (Apache License 2.0). The tests check the shared
fixtures and the reference company's documents against them
(`personal_agent_protocol/__tests__/test_schemas.py`). They are replaced
whole when a later upstream commit is adopted, never edited here.
