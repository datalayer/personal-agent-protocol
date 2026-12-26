<!--
  ~ Copyright (c) 2025-2026 Datalayer, Inc.
  ~
  ~ BSD 3-Clause License
-->

[![Datalayer](https://images.datalayer.io/legacy/datalayer-25.svg)](https://datalayer.ai)

# 🤖 🌸 Personal Agent Protocol

Python and TypeScript SDKs for the
[Personal Agent Protocol](https://personalagentprotocol.org): both implement
[version 1.0](https://personalagentprotocol.org/docs/1.0/spec) as published
(2026-11-14), the default, and
[version 0.4](https://personalagentprotocol.org/docs/0.4/spec) (2026-11-10), as
published, used when named in `protocol_versions`, with the Operations extension v3.
Their pre-releases (1.1.0aN) add upstream's draft 1.1, synced to upstream commit
`1eef4ec` (19 December 2026), each addition off until turned on: see
[Where the SDK stands against upstream](#where-the-sdk-stands-against-upstream). See
[Compatibility](https://personal-agent-protocol.datalayer.tech/releases/compatibility/),
[Migration](https://personal-agent-protocol.datalayer.tech/releases/migration/),
the [conformance report](https://personal-agent-protocol.datalayer.tech/protocol/conformance-report/),
and [Support](https://personal-agent-protocol.datalayer.tech/releases/support/).

![Personal Agent Protocol demo](https://images.datalayer.io/products/personal-agent-protocol/pap-demo.gif)

PAP lets a personal agent discover and talk to a company's agent on behalf of
a person. The company remains responsible for its identity, authorization,
data, and actions; the personal agent does not need the person's company
password or a copy of their account data.

## Understand PAP in one minute

A typical interaction has five parts:

1. **Discover** — the personal agent reads the company's public
   `/.well-known/poppy.json` document.
1. **Start a Session** — the personal agent names a new Session itself, signed
   out, and signs a Session JWT for each request.
1. **Converse** — the personal agent can ask questions without disclosing the
   person's company identity.
1. **Sign in when required** — the company opens its own authorization page.
   Credentials remain between the person and the company.
1. **Continue safely** — the same conversation resumes with an access token
   for the scopes the person approved, beside the signed Session header.

```mermaid
sequenceDiagram
    actor Person
    participant PA as Personal agent
    participant Company as Company agent
    participant Auth as Company authorization server

    PA->>Company: Discover /.well-known/poppy.json
    Company-->>PA: Agent, API, and authorization endpoints
    PA->>PA: Start a signed-out Session, no request sent
    PA->>Company: Start a conversation, with a signed Session header
    Company-->>PA: Sign-in required for account data
    PA-->>Person: Open the company's sign-in page
    Person->>Auth: Sign in and approve scopes
    Auth-->>PA: Refresh token and access token
    PA->>Company: Continue the same conversation, with the access token
    Company-->>PA: Account-aware response
```

The SDKs implement these protocol and security mechanics. They do not decide
what an agent should say, which model it should use, or whether a proposed
action is appropriate for a person.

## Install and discover a company

### Python

```bash
python -m pip install personal-agent-protocol
```

```python
import asyncio

from personal_agent_protocol import DiscoveryClient


async def main() -> None:
    async with DiscoveryClient() as client:
        company = await client.discover("example.com")
        print(company.document.organization.name)
        print(company.document.agent.protocols)


asyncio.run(main())
```

### TypeScript

```bash
npm install @datalayer/personal-agent-protocol
```

```typescript
import { discoverCompany } from '@datalayer/personal-agent-protocol';

const company = await discoverCompany('example.com');
console.log(company.document.organization.name);
console.log(company.document.agent.protocols);
```

Discovery is deliberately a small first example. Production Session,
sign-in, and conversation flows also require host-owned signing keys, delegated
key custody, token storage, and browser handoff. Those capabilities are
provided through Reactor rather than hidden global state.

## Reactor is the extension foundation

Both SDKs are built on
[Datalayer Reactor](https://github.com/datalayer/reactor), a typed plugin and
contribution system. An application assembles a PAP host from explicit
contributions for:

- discovery transport and URL-safety policy;
- protocol profiles and extension handlers;
- clocks and cryptographic randomness;
- signing, delegated keys, and Session JWTs;
- pairwise identity, token storage, and caching;
- browser handoff and authorization-state storage;
- CLI commands supplied by PAP or third-party extensions.

This architecture keeps the protocol core portable while allowing a desktop
application, browser application, server, or test harness to provide the
security and platform behavior appropriate to its environment. Missing or
ambiguous security contributions fail closed.

Python accepts a host-assembled Reactor `PluginPlatform`:

```python
from reactor import PluginManifest

from personal_agent_protocol import DiscoveryClient, build_pap_reactor


async def discover_with_host() -> None:
    platform, owned_http = build_pap_reactor(
        plugins=[
            (PluginManifest(name="my-security", version="1"), my_security_plugin)
        ]
    )
    try:
        async with DiscoveryClient(reactor=platform) as client:
            company = await client.discover("example.com")
            print(company.document.organization.name)
    finally:
        platform.stop()
        if owned_http is not None:
            await owned_http.aclose()
```

TypeScript can build a host or receive an existing `ReactorPlatformView`:

```typescript
import {
  buildPapReactor,
  discoverCompany,
} from '@datalayer/personal-agent-protocol';

const reactor = buildPapReactor({}, [mySecurityPlugin]);
const company = await discoverCompany('example.com', { reactor });
```

See the [Reactor repository](https://github.com/datalayer/reactor) for the
plugin model and contribution lifecycle.

## What is implemented

Python and TypeScript share fixtures and cover the same principal protocol
surface:

| Area            | Current support                                                                                                                   |
| --------------- | --------------------------------------------------------------------------------------------------------------------------------- |
| Models          | Forward-compatible discovery, OAuth metadata, client metadata, messages, events, and Operations version 3 models                  |
| Discovery       | `poppy.json`, company-domain and issuer validation, bounded responses, and redirect controls                                      |
| Sessions        | Pairwise user IDs, local Sessions named by a random `sid`, a Session JWT on every request, and redacted tokens                    |
| Cryptography    | ES256/PS384 JOSE, delegated keys and delegations, Session JWT creation and verification, blind signing, and replay checks         |
| Direct Sign-In  | State, S256 PKCE, callback validation, browser handoff, and one-use code exchange orchestration                                   |
| Browser Session | One-time code, the agent's authorization of it with the Session header, controlled form POST, and replay-safe verification        |
| Transport       | Host-owned authorization and Session headers, a fresh Session JWT per attempt, one restart after `invalid_session`, no redirects  |
| Conversations   | Start and continue, random user-global message IDs, ordered long polling, cursor recovery, duplicate suppression, and safe errors |
| Extensibility   | Reactor contribution points for platform, security, protocol, storage, and CLI behavior                                           |
| CLI             | Non-secret profiles, company verification, extension diagnostics, and versioned JSON output                                       |

Python additionally provides a SQLite pairwise-identity reference provider.
The portable TypeScript entry rejects obvious local and private literal
addresses. Its explicit server entry adds `NodeUrlSafetyPolicy` and
`createResolvingFetch` (A/AAAA resolution, every address global, the vetted one
dialled), `JoseSigner`, and the checks a company makes of a Session header:

```typescript
import {
  JoseSigner,
  NodeUrlSafetyPolicy,
} from '@datalayer/personal-agent-protocol/server';
```

Duplicate JSON members are rejected at Python and TypeScript trust boundaries.

### Where the SDK stands against upstream

Upstream ([personal-agent-protocol/personal-agent-protocol](https://github.com/personal-agent-protocol/personal-agent-protocol))
has published 1.0 (2026-11-14) and keeps 1.1 as a draft: its
`content/versions/versions.json` lists 1.1 with no `published` date. This
repository follows it in two lines:

- **The stable line, 1.0.x** (`pip install personal-agent-protocol`, npm
  `latest`): 1.0 as published, the default, and 0.4 as published when named.
- **The pre-releases, 1.1.0aN** (PyPI `1.1.0aN`, npm `1.1.0-alpha.N` under the
  dist-tag `alpha`): the same, plus upstream's draft 1.1, **synced to upstream
  commit `1dccb1c` (2026-12-23)** in 1.1.0a6. 1.0 stays the default on the wire
  (`Poppy-Version: 1.0`, `protocol_version` `1.0`), and every draft addition is
  off until a caller turns it on:

| Draft 1.1 addition                                                          | Turn it on (Python / TypeScript)                                                                                                                                                                         |
| --------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1.1 as the protocol version (3.4)                                           | `protocol_versions=("1.1",)` on `DiscoveryClient` and `CompanyConfig` / `protocolVersions: ["1.1"]`                                                                                                      |
| `offline_access` in sign-ins and narrowed refreshes (4.4)                   | `scopes_supported=` on the sign-in clients, `CompanyConfig.offline_access` / `scopesSupported`, `offlineAccess`                                                                                          |
| Operator signatures at the authorization server (5.3)                       | `WebBotAuthSigner(..., oauth_endpoints=True)`, `OperatorVerifiedAgents` / `oauthEndpoints: true`, `OperatorVerifiedAgents`                                                                               |
| Replacing a User ID, and a limit on new ones per `client_id` (5.1)          | `replace_user_id`, `CompanyConfig.new_user_ids_per_client` / `replaceUserId`, `newUserIdsPerClient`                                                                                                      |
| Listed tasks in feedback (9.3), only between two sides that name 1.1        | `CompanyConfig.feedback_tasks`, `FeedbackReport.listed` / `feedbackTasks`, `listedReport`                                                                                                                |
| The versions every install implements, in the agent's client metadata (4.1) | `client_versions(...)` as `poppy`, read with `fetch_metadata(..., fresh=True)` and `ClientVersions.keeps_any` / `clientVersions`, `keepsAnyVersion`                                                      |
| Terms of service on `apis` and `agent.protocols` entries (3.1)              | `CompanyConfig.tos_uris`, `ApiDescriptor.terms_of_service` / `tosUris`, `termsOfService`                                                                                                                 |
| A recommended company logo, and a placeholder without one (3.1, guides)     | `CompanyConfig.logo_uri`, `Organization.monogram` / `logoUri`, `organizationMonogram`                                                                                                                    |
| Extension claims in the Session JWT (3.3, 5.2), at 1.1 only                 | `session_headers(..., extension_claims=)`, `SessionHttpClient.request(..., extension_claims=)`, `VerifiedSessionJwt.claims_of` / `extensionClaims`, `sessionClaimsOf`                                    |
| One-time codes in operations (Operations 3, 6, 8.1), at 1.1 only            | `ask_user(..., one_time_code=, resend_code=)`, `approve_as_agent(..., one_time_code=)`, `check_one_time_code`, `without_satisfies` / `oneTimeCode`, `resendCode`, `checkOneTimeCode`, `withoutSatisfies` |
| A `poppy.json` that isn't a JSON object means no document (3)               | `protocol_versions=("1.1",)` on `DiscoveryClient` / `protocolVersions: ["1.1"]`: `no_discovery_document`                                                                                                 |
| No signed-in call after a failed service metadata fetch (4.5)               | a Company whose negotiated version is 1.1: `service_metadata_unavailable`                                                                                                                                |
| A delegation `iat` rounded down (5.2)                                       | `DelegatedSessionSigner(..., delegation_iat_rounding=)` / `delegationIatRoundingSeconds`                                                                                                                 |
| Implementation feedback (3.1, 3.5), only between two sides that name 1.1    | `CompanyConfig.implementation_feedback`, `ImplementationFeedbackClient`, `ImplementationReports` / `implementationFeedback`, `ImplementationFeedbackClient`, `ImplementationReports`                     |

The conformance suite also carries upstream's company-kit fixes of `d607f4e`
where they apply to it (the kit's fixes after it, a clearer message for a host
without a dot and a hint for an untrusted certificate, change only the kit's own
messages): an assertion probe answered `invalid_grant` at a company
with `auth.disabled` is inconclusive, and the probes send DPoP proofs, with one
retry on a nonce. Datalayer's own services use the pre-release the same way:
each draft addition is a setting of its own, off unless turned on, and they
still announce 1.0 to every peer. When upstream publishes 1.1, the stable line
takes it, at the version upstream gives it.

## What is not implemented yet

Every flow of versions 1.0 and 0.4 and Operations version 3 is implemented in both SDKs and
both reference companies: discovery, Sessions, Direct, Device and Mediated
Sign-In, refresh tokens, DPoP, OpenAPI and MCP, conversations with SSE, handoff and
close, browser sessions, feedback, and Operations. What remains:

- production backends the host contributes: the SDK ships no KMS/HSM signer
  or durable delegated key custody, no durable token store, and only in-memory
  company stores and replay caches (`check_store` checks a durable one);
- helpers the Guides suggest but the host decides today: choosing among the
  sign-in methods, matching a task's scopes to a held refresh token, and
  revoking the previous refresh token after a wider sign-in;
- rate limits and `RateLimit` headers in the reference companies (a host can
  contribute `pap.company.rateLimit`), and redaction hooks for logs and
  traces;
- in Node, socket pinning for metadata fetches (an egress proxy closes the
  DNS-rebinding interval meanwhile).

Of upstream's draft 1.1, through `1dccb1c`, and its kit, nothing protocol-level
is left out of the SDKs. Already true before 1.1.0a5, with tests added: the same
host for `jwks_uri` and `redirect_uris` as `client_id` (4.1), the default token
for `https://{domain}` and scopes without a `resource` (4.5, 4.7), a delegation
issued hours ago (5.2), an `iat` in the future (5.3), and a 429 without a body
(5.6). Upstream's Assertion Sign-In RFC is a proposal on its RFCs tab, not part
of the draft: the SDKs don't implement it. What stays open, and why:

- the reference companies issue no operation that `requires` a one-time code:
  the SDKs give a company the checks (`operation_requirements_allowed`,
  `check_one_time_code`, `without_satisfies`), and sending the code, attempts
  and resends stay the company's;

- what a company does with an operation already performing at sign-out: upstream
  leaves it unspecified (its issue #84), so the reference companies let it
  finish, and the SDKs follow upstream once it decides;

- what the host owns rather than the SDK: when to ask the user before calling an
  API or starting a conversation (the SDK gives the terms to link), which
  versions each of an agent's installs runs (the SDK lists only what it
  implements), and the format and size of a company's logo (the SDK checks that
  it is an HTTPS URL);

- upstream kit fixes with nothing to change here: a Session for another User is
  already signed with that User's own delegated key, and the suite reads no
  OpenAPI description by size;

- in Datalayer's services, listed tasks in feedback: they go only between two
  sides that name 1.1, and Datalayer announces 1.0 until upstream publishes 1.1.

Each open or partial requirement is listed with its reason in
[Protocol coverage](https://personal-agent-protocol.datalayer.tech/protocol/coverage/).

### Taking over the next upstream changes

1. Compare upstream's `content/versions/versions.json` with what this SDK
   implements: a version with a `published` date is final (its pages' hashes
   freeze it), one without is a draft.
1. Read every upstream commit since the one the pre-release is synced to
   (`git log 1eef4ec..` in upstream, then `git show` each), the spec, the
   guides, the changelog and `kit/company`, and decide for each what it changes
   on the wire, in validation or in the conformance suite.
1. Port each change to both SDKs, behind its own opt-in while 1.1 is a draft,
   with tests in both languages, the requirement ledger
   (`protocol/requirements.yaml`), the shared fixtures, and the conformance
   cases. Name the upstream commits taken over in `CHANGELOG.md`,
   `protocol/UPSTREAM.md` and `DRAFT_PROTOCOL_REVISION`.
1. Release: a draft's changes as the next pre-release (`1.1.0aN`, npm
   `1.1.0-alpha.N`); a published version on the stable line, as upstream numbers
   it. See [RELEASE.md](RELEASE.md).
1. Move Datalayer's consumers (Agent Runtimes, and the services that serve
   companies and personal agents) to the new release, each new addition behind a
   setting of its own until the version that defines it is published.

## Conformance and independent testing

- **The SDKs' own report**: every release runs each positive, negative and
  recovery fixture across the four pairings (a Python or TypeScript personal
  agent against a Python or TypeScript reference company), over real TCP and
  TLS: [Compatibility and conformance report](https://personal-agent-protocol.datalayer.tech/protocol/conformance-report/).
- **An independent study**: in November 2026
  [Kai Karlstrom](https://github.com/kkrlstrm/kirkaldy-conformance-kit) (Kirkaldy, independent testing of agent infrastructure)
  ran the Python SDK 0.35.0, self-hosted and unmodified, through Poppy 1.0's Operations
  extension and sign-out tests, with effects counted by a separate recorder.
  Everything passed: a retry after a lost response returned the original
  response and performed the action once (3 of 3 trials; a deliberately broken
  store was caught performing it twice); after sign-out, refresh was refused
  with `invalid_grant` and an earlier access token was refused with no effect;
  and the agent side passed six rules (declines, revised terms after an agent
  approval, lost responses, `Retry-After`, company text never counting as the
  user's approval, instruction coverage). One finding is about the protocol, not
  the SDK: an operation already performing at sign-out completed and reported
  success, which Poppy leaves unspecified (raised on the Poppy tracker, #84).
  0.36.x and later versions were not tested; a re-run on the current release
  is planned, and its result will be published. The write-up, evidence and
  harness:
  [studies/poppy-1.0](https://github.com/kkrlstrm/kirkaldy-conformance-kit/tree/main/studies/poppy-1.0).
- **The official company kit**: validate a company implementation, on these
  SDKs or any other, with the protocol's
  [kit/company](https://github.com/personal-agent-protocol/personal-agent-protocol/tree/main/kit/company).

See [Independent testing and the official kit](https://personal-agent-protocol.datalayer.tech/protocol/independent-testing/).

## Security boundary

PAP credentials belong to the host, not to an agent model or tool call.

- Access tokens, refresh tokens, Session JWTs, authorization codes, and
  pairwise identifiers must not enter prompts or model-visible tool results.
- Direct Sign-In requires host-provided state storage, browser handoff, and
  signing contributions.
- Session requests fail closed until suitable `pap.signer` and
  `pap.sessionSigner` contributions are installed.
- Every redirect from a protocol endpoint is refused; caller-supplied
  `Authorization`, `DPoP`, and `Poppy-Session` headers are rejected.
- CLI profiles store configuration only—never tokens or private keys.

The guides explain these boundaries at each flow rather than treating them as
application conventions.

## Command line

The Python distribution installs an extensible `pap` command. Its command
groups use Reactor's `datalayer.reactor.cli` entry-point contract.

```bash
pap config set domain example.com --profile work
pap config show --profile work --json
pap company verify --profile work --json
pap extensions list --profile work
```

See the [CLI guide](https://personal-agent-protocol.datalayer.tech/guides/cli/) for
configuration precedence, security boundaries, machine-readable output, and
third-party extensions.

## Examples and first consumer

The [`examples/pydantic-ai`](./examples/pydantic-ai/) directory contains small,
focused Python examples. Each example teaches one feature—discovery, identity,
Sessions, Direct Sign-In, Browser Session, cryptography, conversations, or
Session transport—without giving protocol secrets to the model.

[Datalayer Agent Runtimes](https://github.com/datalayer/agent-runtimes) is the
first consumer of these SDKs. Its Personal Agent Protocol gallery turns the
same features into interactive Reactor/Loop applications, including a guided
person-to-company journey rendered with the runtime's real message UI. The
gallery's local company simulators are deterministic and clearly identified;
the PAP clients, transports, validation, and parsed exchanges are real.

The entry `@datalayer/personal-agent-protocol/decks` ships the four
[cases](https://personal-agent-protocol.datalayer.tech/examples/cases/) as decks:
`PAP_DECKS`, `PAP_DECK_IDS` and `papDeck(id)`, each with its `yaml` and the same
deck parsed as `spec`. It brings in `yaml` and nothing of the SDK.

Each implemented feature should have all three learning layers:

1. a focused SDK example in this repository;
1. a Docusaurus guide with an explanation and Mermaid sequence diagram;
1. an interactive Agent Runtimes example when a UI materially clarifies the
   flow.

## Develop the SDKs

Clone the repository, then install the dependencies for the SDK you are
changing.

### Python

```bash
python -m pip install -e '.[test,lint,typing,examples]'
python -m pytest personal_agent_protocol/__tests__
```

### TypeScript

The TypeScript package is at the repository root. Sources and tests live under
`src/`; published JavaScript and declarations are emitted to `lib/`.

```bash
npm install
npm test
```

The shared fixtures are in `fixtures/`. Documentation is a Docusaurus site in
`docs/`.

## Learn more

- [Documentation](https://personalagentprotocol.org/docs)
- [Overview](https://personalagentprotocol.org/docs/introduction)
- [Specification](https://personalagentprotocol.org/docs/0.4/spec)
- [Implementation guides](https://personalagentprotocol.org/docs/0.4/guides)
- [Extensions](https://personalagentprotocol.org/docs/0.4/extensions)
- [Open topics](https://personalagentprotocol.org/docs/path-to-1#open-topics)
- [Datalayer Reactor](https://github.com/datalayer/reactor)
- [Datalayer Agent Runtimes](https://github.com/datalayer/agent-runtimes)

## License

BSD 3-Clause. See [`LICENSE`](./LICENSE).
