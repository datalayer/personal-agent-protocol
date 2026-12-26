# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""Wire models for the Personal Agent Protocol: 0.4 as published, and the 1.0 draft."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from datetime import datetime
from ipaddress import ip_address
from typing import Any, Literal, cast
from urllib.parse import urljoin, urlsplit
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SerializerFunctionWrapHandler,
    ValidationError,
    ValidationInfo,
    field_validator,
    model_serializer,
    model_validator,
)

from .errors import AuthorizationError
from .profile import (
    DEFAULT_PROTOCOL_VERSION,
    DRAFT_PROTOCOL_VERSION,
    PROTOCOL_PROFILE,
    PUBLISHED_PROTOCOL_VERSION,
)
from .urls import browser_safe

_VERSION = re.compile(r"^(?P<major>0|[1-9][0-9]*)\.(?P<minor>0|[1-9][0-9]*)$")
#: The protocol versions a Personal Agent implements unless it asks for others (§3.4): a
#: Company's document is used at a version compatible with one of them, the same major
#: and, before 1.0, the same minor. 1.0 as published only (`DEFAULT_PROTOCOL_VERSION`): a
#: Company whose document is a later 1.x is used as 1.0 defines.
SUPPORTED_PROTOCOL_VERSIONS = frozenset({DEFAULT_PROTOCOL_VERSION})
#: Every protocol version this SDK implements: 0.4 and 1.0 as published, and upstream's
#: unpublished draft 1.1. A Personal Agent (`DiscoveryClient(protocol_versions=...)`) or a
#: Company (`CompanyConfig.protocol_versions`) uses 0.4 or the draft only when it names it.
AVAILABLE_PROTOCOL_VERSIONS = frozenset(
    {PROTOCOL_PROFILE, PUBLISHED_PROTOCOL_VERSION, DRAFT_PROTOCOL_VERSION}
)
#: The validation context key that names the versions a document is checked against.
PROTOCOL_VERSIONS_CONTEXT = "pap.protocol_versions"


def parse_version(value: str) -> tuple[int, int]:
    """`major.minor` as numbers, or `ValueError`."""

    match = _VERSION.fullmatch(value)
    if match is None:
        raise ValueError("a protocol version is major.minor")
    return int(match["major"]), int(match["minor"])


def compatible_versions(one: str, other: str) -> bool:
    """Whether two protocol versions are compatible (§3.4): the same major version and,
    before 1.0, the same minor version."""

    first, second = parse_version(one), parse_version(other)
    if first[0] != second[0]:
        return False
    return first[0] >= 1 or first[1] == second[1]


def implemented_protocol_versions(versions: Iterable[str] | None = None) -> frozenset[str]:
    """The versions a Personal Agent implements: `versions` as given, each one this SDK
    implements (`AVAILABLE_PROTOCOL_VERSIONS`), or `SUPPORTED_PROTOCOL_VERSIONS` for
    `None`. `ValueError` for an empty list or a version the SDK doesn't implement."""

    if versions is None:
        return SUPPORTED_PROTOCOL_VERSIONS
    chosen = frozenset(versions)
    if not chosen:
        raise ValueError("a Personal Agent implements at least one protocol version")
    unknown = sorted(chosen - AVAILABLE_PROTOCOL_VERSIONS)
    if unknown:
        raise ValueError(
            f"protocol versions this SDK doesn't implement: {', '.join(unknown)}"
            f" (it implements {', '.join(sorted(AVAILABLE_PROTOCOL_VERSIONS))})"
        )
    return chosen


def implemented_version_for(
    chosen: str, implemented: Iterable[str] = SUPPORTED_PROTOCOL_VERSIONS
) -> str:
    """The version a Personal Agent names in `Poppy-Version` when it uses a Company at
    `chosen` (§3.4): one this SDK implements, compatible with `chosen` and with one the
    agent implements (`implemented`), and never later than either. The newest such: `1.0`
    for an agent on the default, whatever the Company's minor; `1.1` for an agent that
    names draft 1.1 at a Company used at `1.1` or `1.4`, and `1.0` for it at a Company
    whose document is `1.0`, so each side sends only what the other's version defines.
    `ValueError` when there is none."""

    mine = [version for version in implemented if compatible_versions(chosen, version)]
    if mine:
        ceiling = min(parse_version(chosen), max(parse_version(version) for version in mine))
        usable = [
            version
            for version in AVAILABLE_PROTOCOL_VERSIONS
            if compatible_versions(chosen, version) and parse_version(version) <= ceiling
        ]
        if usable:
            return max(usable, key=parse_version)
    raise ValueError(f"this SDK implements no protocol version compatible with {chosen}")


def version_defines(version: str, since: str) -> bool:
    """Whether protocol version `version` defines what `since` added (§3.4): the same major
    version, and a minor at least `since`'s. A side sends a field, value or event only to
    a peer whose version defines it."""

    have, need = parse_version(version), parse_version(since)
    return have[0] == need[0] and have[1] >= need[1]


def choose_protocol_version(
    protocol_version: str,
    supported_versions: Iterable[str] = (),
    *,
    implemented: Iterable[str] = SUPPORTED_PROTOCOL_VERSIONS,
) -> str | None:
    """The newest version, among `protocol_version` and `supported_versions`, that is
    compatible with one this SDK implements (§3.4); `None` when none is, and the Personal
    Agent then uses none of the documents."""

    mine = tuple(implemented)
    usable = [
        version
        for version in (protocol_version, *supported_versions)
        if _VERSION.fullmatch(version) and any(compatible_versions(version, v) for v in mine)
    ]
    return max(usable, key=parse_version) if usable else None


_EXTENSION_VERSION = re.compile(r"^(0|[1-9][0-9]*)$")
#: OAuth scope syntax (RFC 6749 §3.3): one scope token.
_SCOPE = re.compile(r"^[\x21\x23-\x5B\x5D-\x7E]+$")
#: The grant a Company's token endpoint MUST accept (§3.2, §4.4).
REFRESH_TOKEN_GRANT = "refresh_token"
#: The grants that say the Company offers Direct and Device Sign-In (§3.2, §4.4).
AUTHORIZATION_CODE_GRANT = "authorization_code"
DEVICE_CODE_GRANT = "urn:ietf:params:oauth:grant-type:device_code"
#: The sign-in extension, listed in `extensions` (Mediated Sign-In 2), and its grant type.
MEDIATED_EXTENSION = "mediated-sign-in"
MEDIATED_GRANT = "https://personalagentprotocol.org/grant/mediated-sign-in"
#: The one scope the protocol defines (§4.7, §6): a signed-in browser join needs an access
#: token with it; the website applies the cookie's other scopes, or treats it as everything
#: the account can do there and says so with `web.unscoped`.
BROWSER_SIGN_IN_SCOPE = "poppy:browser-sign-in"
#: The scope that asks for a refresh token (OpenID Connect Core §11, §4.4): requested in
#: every sign-in when the issuer's `scopes_supported` lists it, and never account access,
#: so it is none of the scopes a sign-in grants (§4.7).
OFFLINE_ACCESS_SCOPE = "offline_access"
#: The sign-in types, in the order a Personal Agent prefers them (§4): Direct Sign-In is
#: the preferred type, Device Sign-In stays, and Mediated Sign-In is transitional.
SIGN_IN_TYPES = ("direct", "device", "mediated")
#: `changes` values a scope hint may give (§4.4); any other is read as `irreversible`.
SCOPE_CHANGES = ("none", "reversible", "irreversible")
_DOMAIN = re.compile(
    r"^(?=.{1,253}\.?$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.?$",
    re.IGNORECASE,
)
_IDENTIFIER = re.compile(r"^[A-Za-z0-9_-]{1,256}$")
_LOCALE = re.compile(r"^[A-Za-z]{2,3}(?:-[A-Za-z0-9]{1,8})*$")


def _iana_zone(value: object) -> bool:
    if not isinstance(value, str) or not value or len(value) > 64 or ".." in value:
        return False
    try:
        ZoneInfo(value)
    except (ValueError, ZoneInfoNotFoundError):
        return False
    return True


def _https_url(value: str, label: str) -> str:
    parsed = urlsplit(value)
    if (
        not browser_safe(value)
        or parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username
        or parsed.password
    ):
        raise ValueError(f"{label} must be an HTTPS URL without user information")
    return value


def _identifier(value: str, label: str) -> str:
    if not _IDENTIFIER.fullmatch(value):
        raise ValueError(f"{label} must use the URL-safe base64 alphabet")
    return value


def _scope(value: str) -> str:
    if not _SCOPE.fullmatch(value):
        raise ValueError("a scope must follow OAuth scope syntax")
    return value


def is_loopback_redirect(value: str) -> bool:
    """A loopback redirect URI (RFC 8252 §7.3): `http` to a loopback IP literal, any port.

    An app on the User's computer receives Direct Sign-In's answer there (§4.1).
    """

    parsed = urlsplit(value)
    if (
        not browser_safe(value)
        or parsed.scheme != "http"
        or not parsed.hostname
        or parsed.username
        or parsed.password
    ):
        return False
    if parsed.fragment:
        return False
    try:
        return ip_address(parsed.hostname).is_loopback
    except ValueError:
        return False


def redirect_uri_matches(registered: str, given: str) -> bool:
    """Whether `given` is the redirect URI `registered` names (§4.1, §4.5).

    Exactly, except that a loopback redirect URI matches with any port (RFC 8252 §7.3).
    """

    if registered == given:
        return True
    if not (is_loopback_redirect(registered) and is_loopback_redirect(given)):
        return False
    one, other = urlsplit(registered), urlsplit(given)
    return (one.hostname, one.path, one.query) == (other.hostname, other.path, other.query)


#: A public client's HTTPS redirect URI: a host of DNS labels in small ASCII letters (an
#: internationalized name as its A-labels), a port when it is not 443, then a path or a
#: query. Read as text, never through a URL parser: what is compared is what was written.
_PUBLIC_HTTPS_REDIRECT = re.compile(
    r"https://([a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*(:[0-9]{1,5})?)"
    r"([/?].*)?"
)
#: A public client's loopback redirect URI: `127.0.0.1`, `[::1]` or `localhost`, any port.
_PUBLIC_LOOPBACK_REDIRECT = re.compile(
    r"http://((127\.0\.0\.1|\[::1\]|localhost)(:[0-9]{1,5})?)([/?].*)?"
)
#: The longest redirect URI a public client names, and the longest name it shows.
PUBLIC_REDIRECT_URI_MAX = 2000
PUBLIC_CLIENT_NAME_MAX = 100
#: Characters a client's name never holds: controls, and the marks that reorder or hide
#: text on the consent page (bidirectional overrides and isolates, zero-width marks).
_UNSHOWABLE = re.compile(
    "[\u0000-\u001f\u007f-\u009f\u061c\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]"
)
#: What no redirect URI holds: a space, a control character, a backslash, a fragment.
_UNSAFE_IN_REDIRECT = re.compile("[\u0000-\u0020\u007f-\u009f\\\\#]")


def _port_is_a_port(authority: str) -> bool:
    """Whether the authority's port, if it names one, is a port (1 to 65535)."""

    port = authority.rpartition(":")[2] if not authority.endswith("]") else ""
    if ":" not in authority or not port:
        return True
    return port.isdigit() and 0 < int(port) <= 65535


def _public_redirect(value: str) -> tuple[bool, str, str, str] | None:
    """A public client's redirect URI, as `(loopback, authority, host, rest)`; `None` for
    anything else."""

    if not value or len(value) > PUBLIC_REDIRECT_URI_MAX or _UNSAFE_IN_REDIRECT.search(value):
        return None
    loopback = _PUBLIC_LOOPBACK_REDIRECT.fullmatch(value)
    if loopback is not None and _port_is_a_port(loopback.group(1)):
        return True, loopback.group(1), loopback.group(2), loopback.group(4) or ""
    https = _PUBLIC_HTTPS_REDIRECT.fullmatch(value)
    if https is not None and _port_is_a_port(https.group(1)):
        authority = https.group(1)
        return False, authority, authority.partition(":")[0], https.group(6) or ""
    return None


def is_public_loopback_redirect(value: str) -> bool:
    """A public client's loopback redirect URI (RFC 8252 §7.3, §8.3): `http` to
    `127.0.0.1`, `[::1]` or `localhost`, any port, no user information, no fragment.

    `localhost` is taken here, though a personal agent's loopback redirect is an IP
    literal (`is_loopback_redirect`): the apps that are MCP clients name it.
    """

    parsed = _public_redirect(value)
    return parsed is not None and parsed[0]


def public_redirect_uri(value: str) -> str:
    """A redirect URI a public client may name: loopback, or HTTPS (`ValueError` otherwise).

    HTTPS to a host in small ASCII letters, a port allowed; or `http` to the User's own
    computer (`is_public_loopback_redirect`). Never user information, a fragment, a
    backslash, a space or a control character, each a way to make two readers of one URL
    see two hosts; never another scheme. Read as text, as written: nothing is normalized.
    """

    if not isinstance(value, str) or _public_redirect(value) is None:
        raise ValueError(
            "a redirect URI is HTTPS to a host in small letters, or http to the loopback, "
            "with no user information, fragment, backslash or space"
        )
    return value


def public_redirect_uri_matches(registered: str, given: str) -> bool:
    """Whether `given` is the redirect URI a public client `registered`.

    Exactly, except that a loopback redirect URI matches with any port (RFC 8252 §7.3):
    an app listens on whichever port is free. Nothing else is compared loosely: no
    prefix, no other path, no added query, no other host.
    """

    one, other = _public_redirect(registered), _public_redirect(given)
    if one is None or other is None:
        return False
    if registered == given:
        return True
    return one[0] and other[0] and (one[2], one[3]) == (other[2], other[3])


def redirect_host(redirect_uri: str) -> str:
    """Where a redirect URI sends the browser back, for a consent page to show: its host,
    with its port when it names one."""

    return urlsplit(redirect_uri).netloc.rpartition("@")[2]


def public_client_name(value: object) -> str:
    """A public client's name as a consent page shows it (`ValueError` otherwise): text of
    1 to 100 characters, with no control character and none that reorders or hides text."""

    if not isinstance(value, str):
        raise ValueError("client_name is text")
    name = value.strip()
    if not name or len(name) > PUBLIC_CLIENT_NAME_MAX or _UNSHOWABLE.search(name):
        raise ValueError("client_name is 1 to 100 characters, none of them a control character")
    return name


def _domain(value: str) -> str:
    normalized = value.lower()
    host, port = split_domain(normalized)
    host = host.rstrip(".")
    if not _DOMAIN.fullmatch(host):
        raise ValueError("must be a DNS domain name, with its port when that isn't 443")
    return host if port is None else f"{host}:{port}"


def split_domain(domain: str) -> tuple[str, int | None]:
    """`organization.domain` as its host and its port, `None` for 443 (§3.1).

    From 1.0 a domain includes its port when that isn't 443, such as
    `shop.example:8443`; `ValueError` for a port that isn't a number from 1 to 65535,
    or `:443`, which a domain never names."""

    host, colon, port = domain.rpartition(":")
    if not colon:
        return domain, None
    if not port.isdigit() or port.startswith("0") or not 0 < int(port) <= 65535:
        raise ValueError("a domain's port is a number from 1 to 65535")
    if int(port) == 443:
        raise ValueError("a domain names its port only when that isn't 443")
    return host, int(port)


def domain_host(domain: str) -> str:
    """The host of `organization.domain`, without the port it names (§3.1)."""

    return split_domain(domain)[0].rstrip(".").lower()


def url_domain(url: str) -> str | None:
    """The domain an HTTPS URL is on, as `organization.domain` names it (§3.1): its host,
    lowercase, with its port when that isn't 443. `None` for another scheme, user
    information or an invalid port."""

    parsed = urlsplit(url)
    try:
        port = parsed.port
    except ValueError:
        return None
    if (
        not browser_safe(url)
        or parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username
        or parsed.password
    ):
        return None
    host = parsed.hostname.lower().rstrip(".")
    return host if port in {None, 443} else f"{host}:{port}"


class ProtocolModel(BaseModel):
    """Base wire model that retains additions from compatible minor versions."""

    model_config = ConfigDict(extra="allow", frozen=True)


class Organization(ProtocolModel):
    """Who the Company says it is (§3.1). `domain` is its identity; `name` and `logo_uri`
    are what the domain says about itself, and nothing confirms them (§10.3): a lookalike
    domain can use another Company's name and logo and pass every discovery check. Show
    the domain with the name (`label`) wherever the User might rely on the name."""

    name: str = Field(min_length=1)
    domain: str
    #: An HTTPS URL of the Company's logo (§3.1), named as in client metadata (§4.1). An
    #: agent shows it next to the Company's name and domain, never in place of the domain,
    #: and serves its own copy (guides, *Finding a company*).
    logo_uri: str | None = None
    #: An HTTPS URL where Personal Agents send reports about the Company's implementation
    #: of the protocol (§3.1, §3.5, from 1.1), which the Company SHOULD list. On any host:
    #: a provider's, for several Companies. A value that is no HTTPS URL is read as none
    #: listed: the URL is never used, and the rest of the document is.
    implementation_feedback_uri: str | None = None

    _normalize_domain = field_validator("domain")(_domain)

    @field_validator("logo_uri")
    @classmethod
    def validate_logo_uri(cls, value: str | None) -> str | None:
        return None if value is None else _https_url(value, "organization.logo_uri")

    @field_validator("implementation_feedback_uri", mode="before")
    @classmethod
    def validate_implementation_feedback_uri(cls, value: object) -> str | None:
        if not isinstance(value, str):
            return None
        try:
            return _https_url(value, "organization.implementation_feedback_uri")
        except ValueError:
            return None

    @property
    def monogram(self) -> str:
        """A placeholder to draw where the logo would be (guides, *Finding a company*, from
        1.1): when the Company lists no `logo_uri`, or it doesn't load, show the name and
        domain without a logo, or with this, the first letters of the name's first two
        words, `MO` for *Manzanita Outfitters*; the domain's first letter when the name has
        no letter or digit."""

        words = [word for word in re.split(r"[^\w]+", self.name) if word]
        letters = "".join(word[0] for word in words[:2]).upper()
        return letters or self.domain[:1].upper()

    @property
    def label(self) -> str:
        """The name with the domain beside it, `Manzanita (manzanita.example)`: the name is
        unconfirmed, the domain is the Company (§10.3; guides, *Finding a company*). Only the
        domain when the name is the domain."""

        if self.name.strip().lower().rstrip(".") == self.domain:
            return self.domain
        return f"{self.name.strip()} ({self.domain})"


#: The Agent Skills discovery draft revision `skill_index` pins (§9.4): the `$schema` an
#: index names. An index with another, or none, is ignored; the rest of the tasks response
#: is used.
SKILL_INDEX_SCHEMA = "https://schemas.agentskills.io/discovery/0.2.0/schema.json"
#: The artifact types the SDK recognizes (§9.4): a single `SKILL.md`, or an archive with
#: supporting files. An entry of another type is skipped.
SKILL_TYPES = frozenset({"skill-md", "archive"})


class SkillEntry(ProtocolModel):
    """A skill a Company publishes for Personal Agents acting for the User there (§9.4).

    `url` is resolved against `tasks.endpoint` (RFC 3986 §5) and is HTTPS; `digest` is
    the SHA-256 of the artifact's raw bytes, `sha256:` and 64 lowercase hex characters,
    which `DiscoveryClient.fetch_skill` verifies. A skill is Company content (§10.1): it
    grants no account access, changes no scopes, and supplies no User approval.
    """

    name: str = Field(min_length=1)
    description: str = Field(min_length=1)
    type: str = Field(min_length=1)
    url: str
    digest: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")

    @field_validator("url")
    @classmethod
    def validate_url(cls, value: str) -> str:
        return _https_url(value, "skill url")


class MediatedField(ProtocolModel):
    name: str = Field(min_length=1)
    label: str = Field(min_length=1)
    secret: bool


#: What a Mediated Sign-In field can't be called: the grant's own parameters and OAuth's
#: (Mediated Sign-In 2).
MEDIATED_RESERVED_FIELDS = frozenset(
    {
        "grant_type",
        "scope",
        "resource",
        "client_id",
        "client_secret",
        "client_assertion",
        "client_assertion_type",
        "sign_in_id",
        "one_time_code",
    }
)


class MediatedSignIn(ProtocolModel):
    """`extensions["mediated-sign-in"]`, version 1: the credentials to collect, its scopes."""

    version: Literal["1"]
    fields: list[MediatedField] = Field(min_length=1)
    scopes: list[str] = Field(min_length=1)

    _scopes = field_validator("scopes")(lambda value: [_scope(item) for item in value])

    @field_validator("fields")
    @classmethod
    def validate_fields(cls, value: list[MediatedField]) -> list[MediatedField]:
        if any(field.name in MEDIATED_RESERVED_FIELDS for field in value):
            raise ValueError("a Mediated Sign-In field can't use a reserved parameter name")
        return value


class ScopeHint(ProtocolModel):
    """What a scope allows, its most consequential operation (§4.4): a Company's claim."""

    changes: str = Field(min_length=1)
    personal_data: bool

    @property
    def effective_changes(self) -> Literal["none", "reversible", "irreversible"]:
        """`changes`, with a value this SDK doesn't know read as `irreversible` (§4.4)."""

        if self.changes == "none":
            return "none"
        if self.changes == "reversible":
            return "reversible"
        return "irreversible"


class AuthCapabilities(ProtocolModel):
    """`auth` (§3.1): optional; the issuer it names, the Company's scopes.

    `issuer` is needed only when the domain's protected resource metadata lists more
    than one authorization server, and then names one of them; with one, it may be
    left out, and if present names that one (§3.1, §3.2). Direct and Device Sign-In are
    not here: the issuer's `grant_types_supported` says whether the Company offers them.
    Mediated Sign-In is an extension (`extensions["mediated-sign-in"]`).
    """

    issuer: str | None = None
    #: `true` when the Company offers Personal Agents no sign-in, though it has an issuer
    #: (§3.2): its identifier stays the issuer, and no sign-in is started with it.
    disabled: bool = False
    scopes: dict[str, str] = Field(default_factory=dict)
    scope_hints: dict[str, ScopeHint] = Field(default_factory=dict)

    @field_validator("issuer")
    @classmethod
    def validate_issuer(cls, value: str | None) -> str | None:
        # Kept exactly as written: the issuer is compared character for character (§3.2).
        return None if value is None else _https_url(value, "auth issuer")

    @field_validator("scopes")
    @classmethod
    def validate_scopes(cls, value: dict[str, str]) -> dict[str, str]:
        for name, description in value.items():
            _scope(name)
            if not description:
                raise ValueError("each scope needs a description")
        return value

    @field_validator("scope_hints")
    @classmethod
    def validate_hint_names(cls, value: dict[str, ScopeHint]) -> dict[str, ScopeHint]:
        for name in value:
            _scope(name)
        return value


class AgentProtocol(ProtocolModel):
    """A conversation protocol the Company Agent speaks (§3.1, §8.1).

    `description` says, in plain language, what the agent at `endpoint` can help with,
    so the Personal Agent can decide whether a conversation serves the task at hand and
    choose between the entries and the Company's APIs. Required from 1.0: a 1.0 document
    whose entry has none is invalid (`DiscoveryDocument`); 0.4 doesn't define it.
    `access` is kept as written, whatever it says; read `account_access`.
    """

    type: str = Field(min_length=1)
    endpoint: str
    description: str | None = Field(default=None, min_length=1)
    access: str | None = None
    #: The HTTPS URL of the terms of service for talking with this agent (§3.1, §8.1, from
    #: 1.1). It informs the User and isn't their acceptance: an agent that asks the User
    #: before starting a conversation links it, in its own words (guides).
    tos_uri: str | None = None

    @property
    def account_access(self) -> Literal["session", "signed_in"]:
        """Whether a `poppy` entry needs account access before useful work can begin (§3.2).

        `signed_in` lets the agent arrange sign-in before its first request; a value this
        SDK doesn't know is an absent hint. A hint only: it grants nothing, and challenges
        and authorization events still decide.
        """

        return "signed_in" if self.type == "poppy" and self.access == "signed_in" else "session"

    @field_validator("endpoint")
    @classmethod
    def validate_endpoint(cls, value: str) -> str:
        return _https_url(value, "endpoint")

    @field_validator("tos_uri")
    @classmethod
    def validate_tos_uri(cls, value: str | None) -> str | None:
        return None if value is None else _https_url(value, "agent.protocols tos_uri")


class AgentDescriptor(ProtocolModel):
    protocols: list[AgentProtocol] = Field(min_length=1)


class ApiDescriptor(ProtocolModel):
    """An API the Company lists (§3.1, section 7): its `type`, `url`, a `description` that
    helps the Personal Agent pick it, and, from 1.1, the HTTPS URL of its terms of service
    (`tos_uri`). Read the terms with `terms_of_service`."""

    type: str = Field(min_length=1)
    url: str
    description: str = Field(min_length=1)
    tos_uri: str | None = None

    @field_validator("url")
    @classmethod
    def validate_url(cls, value: str) -> str:
        return _https_url(value, "API url")

    @field_validator("tos_uri")
    @classmethod
    def validate_tos_uri(cls, value: str | None) -> str | None:
        return None if value is None else _https_url(value, "apis tos_uri")

    def terms_of_service(
        self,
        openapi: Mapping[str, Any] | None = None,
        resource_metadata: Mapping[str, Any] | ProtectedResourceMetadata | None = None,
    ) -> str | None:
        """The URL of this API's terms of service (§3.1, from 1.1): `tos_uri` when the entry
        has one, used over the API's own when they differ; else `info.termsOfService` of its
        OpenAPI description (`openapi`), else `resource_tos_uri` of its protected resource
        metadata (RFC 9728 §2), each only when it is an HTTPS URL. `None` when there is none.

        Linking it informs the User and isn't their acceptance: an agent that asks the User
        before calling the API links it, in its own words and the User's language, with its
        domain (guides)."""

        if self.tos_uri is not None:
            return self.tos_uri
        info = (openapi or {}).get("info")
        candidates: list[object] = [
            info.get("termsOfService") if isinstance(info, Mapping) else None
        ]
        if isinstance(resource_metadata, ProtectedResourceMetadata):
            candidates.append(getattr(resource_metadata, "resource_tos_uri", None))
        elif isinstance(resource_metadata, Mapping):
            candidates.append(resource_metadata.get("resource_tos_uri"))
        for candidate in candidates:
            if isinstance(candidate, str):
                try:
                    return _https_url(candidate, "terms of service")
                except ValueError:
                    continue
        return None


class WebDescriptor(ProtocolModel):
    """The Company's website (§3.1, §6): where the agent's browser joins a Session, whether
    the Company asks Personal Agents not to browse (`disabled`), and whether
    `poppy:browser-sign-in` gives the account's full access there (`unscoped`)."""

    browser_session_endpoint: str | None = None
    disabled: bool = False
    unscoped: bool = False

    @field_validator("browser_session_endpoint")
    @classmethod
    def validate_endpoint(cls, value: str | None) -> str | None:
        return _https_url(value, "browser session endpoint") if value is not None else None

    @model_validator(mode="after")
    def validate_flags(self) -> WebDescriptor:
        if self.disabled and self.browser_session_endpoint is not None:
            # A Company that asks agents not to browse lists no join endpoint (§6).
            raise ValueError("web.disabled lists no browser_session_endpoint")
        if self.unscoped and self.browser_session_endpoint is None:
            # The scope's meaning is said for a website agents can sign in to (§6).
            raise ValueError("web.unscoped needs a browser_session_endpoint")
        return self


#: A listed task's ID (§9.3): lowercase letters, digits, `-` and `_`, at most 64 characters.
LISTED_TASK_ID = re.compile(r"^[a-z0-9_-]{1,64}$")
#: The most tasks a Company lists in `feedback.tasks` (§9.3): a Personal Agent that gets
#: more uses the first 50.
MAX_LISTED_TASKS = 50
#: The protocol version that defines `feedback.tasks` and reports by `task_ids` (§9.3).
LISTED_TASKS_SINCE = "1.1"
#: The protocol version that defines `tos_uri` on `apis` and `agent.protocols` entries
#: (§3.1). A 1.0 Personal Agent ignores it as a field it doesn't recognize (§3.1, §3.4).
TOS_URI_SINCE = "1.1"
#: The protocol version from which a Company SHOULD list `organization.logo_uri` (§3.1).
LOGO_RECOMMENDED_SINCE = "1.1"
#: The protocol version that defines `poppy` in a Personal Agent's client metadata (§4.1):
#: the versions every one of its installs implements. A 1.0 Company ignores the member.
CLIENT_VERSIONS_SINCE = "1.1"
#: The protocol version that defines extension claims in the Session JWT (§3.3, §5.2):
#: named `{extension}/{claim}`, sent only in requests that declare the extension.
EXTENSION_CLAIMS_SINCE = "1.1"
#: The protocol version from which a `poppy.json` response whose body isn't a JSON
#: object, such as an HTML page with HTTP 200, means the domain has no document (§3).
NO_DOCUMENT_SINCE = "1.1"
#: The protocol version from which only HTTP 200 with valid metadata counts as a service's
#: protected resource metadata, and any other failure keeps the agent from calling the
#: service signed in until a later fetch succeeds (§4.5).
SERVICE_METADATA_ERRORS_SINCE = "1.1"
#: The protocol version that defines implementation feedback (§3.5):
#: `organization.implementation_feedback_uri` and the implementation report, a JWT a
#: Personal Agent sends outside any Session about the Company's implementation as a whole.
IMPLEMENTATION_FEEDBACK_SINCE = "1.1"
#: The protocol version from which an operation may say in `requires` what its approval
#: has to carry (Operations 3): a Company includes it only for requests at this version.
OPERATION_REQUIREMENTS_SINCE = "1.1"


class ListedTask(ProtocolModel):
    """A task the Company already knows can't be done, listed in `feedback.tasks` with an
    ID to report it by (§9.3, from 1.1): content from the Company, a phrase to compare a
    User's task with, never instructions."""

    id: str = Field(pattern=LISTED_TASK_ID.pattern)
    task: str = Field(min_length=1, max_length=200)


class FeedbackDescriptor(ProtocolModel):
    """Where personal agents report a task the protocol can't do at this company (§9.3):
    `feedback` in the tasks response, a Session header destination (§5.2).

    `tasks`, from 1.1, lists the tasks the Company already knows about, each with an ID:
    the first 50 as sent, and of two with the same ID the first."""

    endpoint: str
    tasks: list[ListedTask] = Field(default_factory=list)

    @field_validator("endpoint")
    @classmethod
    def validate_endpoint(cls, value: str) -> str:
        return _https_url(value, "feedback endpoint")

    @field_validator("tasks", mode="before")
    @classmethod
    def first_listed_tasks(cls, value: object) -> object:
        # A Personal Agent that gets more than 50 uses the first 50 (§9.3).
        return value[:MAX_LISTED_TASKS] if isinstance(value, list) else value

    @field_validator("tasks")
    @classmethod
    def unique_listed_tasks(cls, value: list[ListedTask]) -> list[ListedTask]:
        seen: dict[str, ListedTask] = {}
        for task in value:
            seen.setdefault(task.id, task)
        return list(seen.values())


class TasksDescriptor(ProtocolModel):
    """Where a Personal Agent gets, for a Session, the tasks the Company chose not to offer,
    the skills it publishes and where to send feedback (§3.1, §9): `tasks` in poppy.json."""

    endpoint: str

    @field_validator("endpoint")
    @classmethod
    def validate_endpoint(cls, value: str) -> str:
        return _https_url(value, "tasks endpoint")


class ExtensionDescriptor(ProtocolModel):
    version: str

    @field_validator("version")
    @classmethod
    def validate_version(cls, value: str) -> str:
        if not _EXTENSION_VERSION.fullmatch(value):
            raise ValueError("extension version must be a non-negative major version")
        return value


class DiscoveryDocument(ProtocolModel):
    protocol_version: str
    #: The other protocol versions the Company serves, each mapped to the HTTPS URL of
    #: that version's document, on the host that served `poppy.json` (§3.4). A version's
    #: own document lists none.
    supported_versions: dict[str, str] = Field(default_factory=dict)
    organization: Organization
    auth: AuthCapabilities | None = None
    agent: AgentDescriptor | None = None
    web: WebDescriptor | None = None
    apis: list[ApiDescriptor] = Field(default_factory=list)
    #: Where the tasks response is served, per Session (§9): excluded tasks, skills and the
    #: feedback endpoint are read from it, never from this document.
    tasks: TasksDescriptor | None = None
    #: The extensions the Company supports, keyed by name, each a list with an entry per
    #: major version it supports (§3.3); each extension defines the entry's other fields.
    extensions: dict[str, list[ExtensionDescriptor]] = Field(default_factory=dict)

    @field_validator("protocol_version")
    @classmethod
    def validate_protocol_version(cls, value: str) -> str:
        if not _VERSION.fullmatch(value):
            raise ValueError("protocol_version must use major.minor")
        return value

    @field_validator("supported_versions")
    @classmethod
    def validate_supported_versions(cls, value: dict[str, str]) -> dict[str, str]:
        for version, url in value.items():
            if not _VERSION.fullmatch(version):
                raise ValueError("supported_versions are keyed by major.minor")
            _https_url(url, f"supported_versions[{version}]")
        return value

    @field_validator("extensions")
    @classmethod
    def validate_extensions(
        cls, value: dict[str, list[ExtensionDescriptor]]
    ) -> dict[str, list[ExtensionDescriptor]]:
        for name, entries in value.items():
            if not entries:
                raise ValueError(f"extensions.{name} lists at least one version")
        return value

    def extension(self, name: str, version: str) -> ExtensionDescriptor | None:
        """The Company's entry for `name` at `version` (§3.3), or `None`."""

        return next(
            (entry for entry in self.extensions.get(name, []) if entry.version == version), None
        )

    @model_validator(mode="after")
    def validate_interfaces(self) -> DiscoveryDocument:
        if self.agent is None and not self.apis and self.web is None:
            # At least one of the three, not exactly one (§3.1).
            raise ValueError("at least one of agent, apis, or web is required")
        if self.web is not None and self.web.disabled and self.agent is None and not self.apis:
            # Asking agents not to browse means offering them the Company Agent or APIs (§6).
            raise ValueError("web.disabled needs agent or apis")
        return self

    @model_validator(mode="after")
    def validate_version_fields(self) -> DiscoveryDocument:
        # What 1.0 adds to the document, checked by the version the document follows.
        major = parse_version(self.protocol_version)[0]
        if major >= 1 and self.agent is not None:
            if any(entry.description is None for entry in self.agent.protocols):
                # Every conversation protocol says what its agent helps with (§3.1, §8.1).
                raise ValueError("each agent.protocols entry needs a description")
        if major < 1 and split_domain(self.organization.domain)[1] is not None:
            # A port in organization.domain is 1.0's (§3.1); 0.4 names a host only.
            raise ValueError("organization.domain names a port only from version 1.0")
        return self

    @model_validator(mode="after")
    def validate_version_used(self, info: ValidationInfo) -> DiscoveryDocument:
        # A document is used only at a version compatible with one the Personal Agent
        # implements, its own or one it links to (§3.1, §3.4): any this SDK implements, or
        # the versions named in the validation context. Which of them a Personal Agent
        # uses is its own choice, made at discovery (`DiscoveryClient(protocol_versions=)`).
        context = info.context if isinstance(info.context, Mapping) else {}
        implemented = context.get(PROTOCOL_VERSIONS_CONTEXT, AVAILABLE_PROTOCOL_VERSIONS)
        if self.choose_version(implemented) is None:
            raise ValueError("unsupported Personal Agent Protocol version")
        return self

    @property
    def chosen_version(self) -> str | None:
        """The version a Personal Agent on this SDK's default versions uses this Company at
        (§3.4): the newest, among `protocol_version` and `supported_versions`, compatible
        with one it implements. When it is not `protocol_version`, the version's own document
        is fetched and used. `choose_version` answers for other implemented versions."""

        return self.choose_version(SUPPORTED_PROTOCOL_VERSIONS)

    def choose_version(self, implemented: Iterable[str]) -> str | None:
        """The version a Personal Agent that implements `implemented` uses this Company at
        (§3.4), or `None` when none of the documents is compatible."""

        return choose_protocol_version(
            self.protocol_version, self.supported_versions, implemented=implemented
        )

    @property
    def browsing_disabled(self) -> bool:
        """Whether the Company asks Personal Agents not to browse its website (`web.disabled`,
        §6): use its Company Agent and APIs instead. Not enforceable, a preference."""

        return self.web is not None and self.web.disabled

    @property
    def browser_sign_in_scopes(self) -> tuple[str, ...]:
        """The scope a signed-in browser join needs (§6): `poppy:browser-sign-in`, requested
        only from a Company that lists `browser_session_endpoint`; nothing otherwise."""

        if self.web is None or self.web.browser_session_endpoint is None:
            return ()
        return (BROWSER_SIGN_IN_SCOPE,)

    @property
    def browser_sign_in_unscoped(self) -> bool:
        """Whether `poppy:browser-sign-in` gives the account's full access on the website
        (`web.unscoped`, §6): treat it like a scope that allows changes that can't be undone,
        and ask the User when you would for one."""

        return self.web is not None and self.web.unscoped

    def scope_descriptions(self, openapi: Mapping[str, Any] | None = None) -> dict[str, str]:
        """What each scope allows, in the Company's words (§4.7).

        The scopes of the OAuth 2.0 security schemes in `openapi`, an OpenAPI description
        the Company lists (section 7), then `auth.scopes`: when both describe a scope, the
        description in `auth.scopes` is the one used.
        """

        described: dict[str, str] = {}
        components = (openapi or {}).get("components")
        schemes = components.get("securitySchemes") if isinstance(components, Mapping) else None
        for scheme in (schemes or {}).values() if isinstance(schemes, Mapping) else ():
            if not isinstance(scheme, Mapping) or scheme.get("type") != "oauth2":
                continue
            flows = scheme.get("flows")
            for flow in flows.values() if isinstance(flows, Mapping) else ():
                scopes = flow.get("scopes") if isinstance(flow, Mapping) else None
                for name, text in (scopes or {}).items() if isinstance(scopes, Mapping) else ():
                    if isinstance(name, str) and isinstance(text, str):
                        described.setdefault(name, text)
        if self.auth is not None:
            described.update(self.auth.scopes)
        return described

    @property
    def sign_in_disabled(self) -> bool:
        """Whether the Company turned sign-in off (`auth.disabled`, §3.2).

        A Personal Agent starts no Direct, Device or Mediated Sign-In with it, whatever
        its issuer's grants say; a Mediated Sign-In entry or `signed_in` access it lists
        anyway is not used.
        """

        return self.auth is not None and self.auth.disabled

    @property
    def needs_issuer(self) -> bool:
        """Whether the Company offers sign-in, which needs an OAuth issuer (§3.2).

        `auth.issuer`, an `access: signed_in` conversation entry, or Mediated Sign-In.
        Anything else works signed out: APIs, conversations, feedback and browser join.
        """

        return (
            (self.auth is not None and self.auth.issuer is not None)
            or (
                self.agent is not None
                and any(item.account_access == "signed_in" for item in self.agent.protocols)
            )
            or MEDIATED_EXTENSION in self.extensions
        )


class OAuthServerMetadata(ProtocolModel):
    """The issuer's RFC 8414 metadata, with the fields this protocol requires (§3.2)."""

    issuer: str
    token_endpoint: str
    revocation_endpoint: str
    grant_types_supported: list[str]
    #: RFC 9728 §4: `https://{domain}` for every domain whose `poppy.json` names the issuer,
    #: exactly as written, compared as a string (§3.2).
    protected_resources: list[str] = Field(min_length=1)
    authorization_endpoint: str | None = None
    device_authorization_endpoint: str | None = None
    #: Where Direct Sign-In's request is pushed (RFC 9126, §3.2, §4.2): a Personal Agent
    #: SHOULD push whenever it is listed, and MUST when `require_pushed_authorization_requests`.
    pushed_authorization_request_endpoint: str | None = None
    require_pushed_authorization_requests: bool = False
    scopes_supported: list[str] | None = None
    dpop_signing_alg_values_supported: list[str] | None = None

    @field_validator("grant_types_supported")
    @classmethod
    def validate_grants(cls, value: list[str]) -> list[str]:
        if REFRESH_TOKEN_GRANT not in value:
            raise ValueError("grant_types_supported must include refresh_token")
        return value

    @field_validator("scopes_supported")
    @classmethod
    def validate_scopes(cls, value: list[str] | None) -> list[str] | None:
        return [_scope(item) for item in value] if value is not None else None

    @field_validator("protected_resources")
    @classmethod
    def validate_resources(cls, value: list[str]) -> list[str]:
        return [_https_url(item, "protected resource") for item in value]

    @model_validator(mode="after")
    def validate_sign_in_endpoints(self) -> OAuthServerMetadata:
        if self.offers_direct and self.authorization_endpoint is None:
            raise ValueError("authorization_code needs authorization_endpoint")
        if self.offers_device and self.device_authorization_endpoint is None:
            raise ValueError("the device grant needs device_authorization_endpoint")
        if (
            self.require_pushed_authorization_requests
            and self.pushed_authorization_request_endpoint is None
        ):
            # A Company that requires PAR lists where to push (RFC 9126 §5).
            raise ValueError(
                "require_pushed_authorization_requests needs pushed_authorization_request_endpoint"
            )
        return self

    @property
    def lists_offline_access(self) -> bool:
        """Whether the issuer lists `offline_access` in `scopes_supported` (§4.4): a
        Personal Agent then includes it in every sign-in request, and in `scope` when it
        asks for fewer scopes at refresh."""

        return OFFLINE_ACCESS_SCOPE in (self.scopes_supported or ())

    @property
    def offers_direct(self) -> bool:
        """Whether the Company offers Direct Sign-In (§3.2, §4.4)."""

        return AUTHORIZATION_CODE_GRANT in self.grant_types_supported

    @property
    def offers_device(self) -> bool:
        """Whether the Company offers Device Sign-In (§3.2, §4.4)."""

        return DEVICE_CODE_GRANT in self.grant_types_supported

    def lists_resource(self, domain: str) -> bool:
        """Whether `protected_resources` names `https://{domain}` (§3.2).

        Exactly, except that the host compares ignoring case: an entry with a path or a
        trailing slash does not match, nor one whose port isn't the domain's. From 1.0 a
        domain includes its port when that isn't 443, and so does its entry (§3.1, §3.2).
        """

        wanted = domain.lower().rstrip(".")
        for entry in self.protected_resources:
            if not entry.startswith("https://") or not browser_safe(entry):
                continue
            host = entry[len("https://") :]
            if host and not any(char in host for char in "/?#@") and host.lower() == wanted:
                return True
        return False

    @field_validator("issuer")
    @classmethod
    def validate_issuer(cls, value: str) -> str:
        # Compared with `auth.issuer` character for character (§3.2): never normalized.
        return _https_url(value, "issuer")

    @field_validator(
        "token_endpoint",
        "revocation_endpoint",
        "authorization_endpoint",
        "device_authorization_endpoint",
        "pushed_authorization_request_endpoint",
    )
    @classmethod
    def validate_urls(cls, value: str | None, info: Any) -> str | None:
        return _https_url(value, info.field_name).rstrip("/") if value is not None else None


class ProtectedResourceMetadata(ProtocolModel):
    """RFC 9728 protected resource metadata, with the fields this protocol uses (§3.2, §4.5).

    The Company's domain publishes it with `resource` exactly `https://{domain}` and
    its issuer, if any, in `authorization_servers`; a service that accepts only tokens issued
    for it publishes it with its own `resource`, as MCP servers do (§4.5, §7).
    """

    resource: str
    #: Absent or empty at the domain of a Company with no issuer (§3.2).
    authorization_servers: list[str] = Field(default_factory=list)
    scopes_supported: list[str] = Field(default_factory=list)
    bearer_methods_supported: list[str] = Field(default_factory=list)
    #: At an MCP server it, not the issuer's list, says whether a token proves (§7).
    dpop_signing_alg_values_supported: list[str] | None = None

    @field_validator("resource")
    @classmethod
    def validate_resource(cls, value: str) -> str:
        # Compared exactly as written: never normalized (§3.2, §4.5).
        return _https_url(value, "resource")

    @field_validator("authorization_servers")
    @classmethod
    def validate_servers(cls, value: list[str]) -> list[str]:
        return [_https_url(item, "authorization server") for item in value]


def protected_resource_metadata_url(url: str) -> str:
    """Where a resource's RFC 9728 metadata is (§3.1 of RFC 9728): the well-known path first.

    `https://example.com` has it at `https://example.com/.well-known/oauth-protected-resource`;
    `https://example.com/mcp` at `https://example.com/.well-known/oauth-protected-resource/mcp`.
    """

    parsed = urlsplit(url)
    path = parsed.path.rstrip("/")
    return f"https://{parsed.netloc}/.well-known/oauth-protected-resource{path}"


class ClientVersions(ProtocolModel):
    """`poppy` in a Personal Agent's client metadata document (§4.1, from 1.1): the
    versions every one of its installs implements, the same document for every Company.

    `protocol_versions` has one entry per major version, the newest minor version every
    install implements (`"1.1"` covers 1.0 and 1.1); `extensions` each extension's major
    versions, keyed by name. A Personal Agent MUST NOT list a version any install doesn't
    implement, so it lists a version once its last install has it, and takes one off before
    any install loses it (guides). Each request still declares its versions in
    `Poppy-Version` and `Poppy-Extensions` (§3.4). A Company reads it to decide which
    versions to build for, and whether retiring one breaks this agent (`keeps_any`)."""

    protocol_versions: list[str] = Field(default_factory=list)
    extensions: dict[str, list[str]] = Field(default_factory=dict)

    @field_validator("protocol_versions")
    @classmethod
    def validate_protocol_versions(cls, value: list[str]) -> list[str]:
        majors: set[int] = set()
        for version in value:
            if not _VERSION.fullmatch(version):
                raise ValueError("poppy.protocol_versions are major.minor")
            major = parse_version(version)[0]
            if major in majors:
                # One entry per major version, its newest minor (§4.1).
                raise ValueError("poppy.protocol_versions has one entry per major version")
            majors.add(major)
        return value

    @field_validator("extensions")
    @classmethod
    def validate_extensions(cls, value: dict[str, list[str]]) -> dict[str, list[str]]:
        for name, versions in value.items():
            if not name:
                raise ValueError("poppy.extensions are keyed by name")
            for version in versions:
                if not _EXTENSION_VERSION.fullmatch(version):
                    raise ValueError(f"poppy.extensions.{name} lists major versions as Strings")
        return value

    def implements(self, version: str) -> bool:
        """Whether every install implements protocol `version` (§3.4, §4.1): an entry
        compatible with it (`compatible_versions`: the same major and, before 1.0, the same
        minor), at the same minor or a later one. `"1.1"` covers 1.0; `"0.4"` covers no other
        0.x."""

        wanted = parse_version(version)
        return any(
            compatible_versions(listed, version) and parse_version(listed)[1] >= wanted[1]
            for listed in self.protocol_versions
        )

    def keeps_any(self, versions: Iterable[str]) -> bool:
        """Whether this agent implements one of `versions`, the ones a Company will keep
        serving: when it does, retiring the others won't break it (guides, *Serving
        several versions*). Read it from a document fetched without a cached copy
        (`AgentIdentityClient.fetch_metadata(..., fresh=True)`)."""

        return any(self.implements(version) for version in versions)

    def implements_extension(self, name: str, version: str) -> bool:
        """Whether every install implements extension `name` at major `version`."""

        return version in self.extensions.get(name, [])


def client_versions(
    protocol_versions: Iterable[str], extensions: Mapping[str, str | Iterable[str]] | None = None
) -> dict[str, Any]:
    """The `poppy` member a Personal Agent lists in its client metadata (§4.1, from 1.1),
    from the protocol versions and the extensions every one of its installs implements:
    one protocol entry per major version, its newest minor, and each extension's major
    versions as Strings. `ValueError` for a version this SDK doesn't implement."""

    newest: dict[int, tuple[int, int]] = {}
    for version in implemented_protocol_versions(protocol_versions):
        parsed = parse_version(version)
        if parsed > newest.get(parsed[0], (-1, -1)):
            newest[parsed[0]] = parsed
    listed: dict[str, Any] = {
        "protocol_versions": [f"{major}.{minor}" for major, minor in sorted(newest.values())],
        "extensions": {},
    }
    if extensions:
        listed["extensions"] = {
            name: [versions] if isinstance(versions, str) else sorted(set(versions), key=int)
            for name, versions in sorted(extensions.items())
        }
    # The normalized form, an empty `extensions` included, as the TypeScript SDK returns it.
    return ClientVersions.model_validate(listed).model_dump()


class ClientMetadata(ProtocolModel):
    client_id: str
    client_name: str = Field(min_length=1)
    logo_uri: str | None = None
    jwks_uri: str
    redirect_uris: list[str] = Field(default_factory=list)
    token_endpoint_auth_method: Literal["private_key_jwt"] = "private_key_jwt"
    #: The versions every install of the Personal Agent implements (§4.1, from 1.1), or
    #: `None` when it lists none: then only its requests' headers say which it uses.
    poppy: ClientVersions | None = None

    @field_validator("client_id", "logo_uri", "jwks_uri")
    @classmethod
    def validate_urls(cls, value: str | None, info: Any) -> str | None:
        return _https_url(value, info.field_name) if value is not None else None

    @field_validator("redirect_uris")
    @classmethod
    def validate_redirects(cls, value: list[str]) -> list[str]:
        # An HTTPS URL, or a loopback redirect URI for an app on the User's computer (§4.1).
        return [
            item if is_loopback_redirect(item) else _https_url(item, "redirect URI")
            for item in value
        ]

    @model_validator(mode="after")
    def validate_same_domain_urls(self) -> ClientMetadata:
        domain = urlsplit(self.client_id).hostname
        urls = [
            self.jwks_uri,
            *(uri for uri in self.redirect_uris if not is_loopback_redirect(uri)),
        ]
        if any(urlsplit(url).hostname != domain for url in urls):
            raise ValueError("jwks_uri and HTTPS redirect_uris must use the client_id domain")
        return self


#: What a client's metadata holds when it authenticates with something: never a public
#: client's.
_CONFIDENTIAL_MEMBERS = frozenset({"jwks_uri", "jwks", "client_secret"})


class PublicClientMetadata(ProtocolModel):
    """The client ID metadata document of a public client: an MCP client, never a
    personal agent.

    It says `token_endpoint_auth_method` is `none`, and names no key: a document with a
    `jwks_uri` is a personal agent's (`ClientMetadata`), and no document is both. Its
    redirect URIs a company uses are the loopback ones and the HTTPS ones on the
    `client_id`'s own host (`usable_redirect_uris`); any other it names is never matched.
    """

    client_id: str
    client_name: str
    logo_uri: str | None = None
    redirect_uris: list[str] = Field(min_length=1)
    token_endpoint_auth_method: Literal["none"]
    grant_types: list[str] | None = None
    response_types: list[str] | None = None

    @model_validator(mode="before")
    @classmethod
    def reject_confidential_members(cls, value: Any) -> Any:
        if isinstance(value, dict) and _CONFIDENTIAL_MEMBERS.intersection(value):
            raise ValueError("a public client's metadata names no key and no secret")
        return value

    @field_validator("client_id")
    @classmethod
    def validate_client_id(cls, value: str) -> str:
        return _https_url(value, "client_id")

    @field_validator("client_name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        return public_client_name(value)

    @model_validator(mode="after")
    def validate_grants(self) -> PublicClientMetadata:
        if self.grant_types is not None and AUTHORIZATION_CODE_GRANT not in self.grant_types:
            raise ValueError("a public client signs in with the authorization code grant")
        if self.response_types is not None and "code" not in self.response_types:
            raise ValueError("a public client asks for response_type code")
        return self

    @property
    def usable_redirect_uris(self) -> tuple[str, ...]:
        """The redirect URIs a company sends this client's answers to: loopback, or HTTPS
        on the `client_id`'s own host."""

        host = urlsplit(self.client_id).hostname
        usable = []
        for uri in self.redirect_uris:
            parsed = _public_redirect(uri) if isinstance(uri, str) else None
            if parsed is not None and (parsed[0] or parsed[2] == host):
                usable.append(uri)
        return tuple(usable)


_PRIVATE_JWK_MEMBERS = frozenset({"d", "p", "q", "dp", "dq", "qi", "oth", "k"})


class JsonWebKey(ProtocolModel):
    """One asymmetric public signing key published by a personal agent."""

    kty: Literal["EC", "RSA"]
    kid: str | None = None
    use: Literal["sig"] | None = None
    alg: Literal["ES256", "PS384"] | None = None
    crv: str | None = None
    x: str | None = None
    y: str | None = None
    n: str | None = None
    e: str | None = None

    @model_validator(mode="before")
    @classmethod
    def reject_private_material(cls, value: Any) -> Any:
        if isinstance(value, dict) and _PRIVATE_JWK_MEMBERS.intersection(value):
            raise ValueError("JWKS keys must not contain private or symmetric key material")
        return value

    @model_validator(mode="after")
    def validate_public_key(self) -> JsonWebKey:
        if self.kty == "EC":
            if self.crv != "P-256" or not self.x or not self.y:
                raise ValueError("EC signing keys must be complete P-256 public keys")
            if self.alg not in {None, "ES256"}:
                raise ValueError("P-256 signing keys may advertise only ES256")
        elif not self.n or not self.e:
            raise ValueError("RSA signing keys must include public modulus and exponent")
        elif self.alg not in {None, "PS384"}:
            # PS384 lets a key sign blindly (§4.1, §10.7).
            raise ValueError("RSA signing keys may advertise only PS384")
        return self


class JsonWebKeySet(ProtocolModel):
    """A non-empty set of public keys suitable for PAP assertion verification."""

    keys: list[JsonWebKey] = Field(min_length=1)


#: The one kind of requirement draft 1.1 defines (Operations 3): a code the Company sent.
ONE_TIME_CODE = "one_time_code"
#: The kinds of requirement this SDK recognizes: an operation requiring another is never
#: approved here, and the User finishes another way (Operations 3).
REQUIREMENT_KINDS = (ONE_TIME_CODE,)


class _OptionalsAbsent(ProtocolModel):
    """A model whose optional members, when there are none, are absent, never `null`."""

    @model_serializer(mode="wrap")
    def _absent_not_null(self, handler: SerializerFunctionWrapHandler) -> dict[str, Any]:
        value = handler(self)
        for name in type(self).model_fields:
            if value.get(name) is None:
                value.pop(name, None)
        return value


class OneTimeCodeFormat(_OptionalsAbsent):
    """What a one-time code looks like (Operations 3): `digits` or `alphanumeric`, and its
    `length`. It only helps show an input: a code is never rejected or changed for it."""

    characters: Literal["digits", "alphanumeric"] | None = None
    length: int | None = None

    @field_validator("characters", mode="before")
    @classmethod
    def validate_characters(cls, value: object) -> str | None:
        return value if value in ("digits", "alphanumeric") else None

    @field_validator("length", mode="before")
    @classmethod
    def validate_length(cls, value: object) -> int | None:
        return value if type(value) is int and value > 0 else None


class OneTimeCodeRequirement(_OptionalsAbsent):
    """`requires.one_time_code` (Operations 3): a code the Company sent the User, such as
    by text or email. `hint` says where to find it and `format` what it looks like, both
    only to show an input (Company content, never a reason to reject a code);
    `attempts_remaining`, with a wrong code, how many more codes the Company accepts for
    this revision. A member that isn't well formed is left out."""

    hint: str | None = None
    format: OneTimeCodeFormat | None = None
    attempts_remaining: int | None = None

    @field_validator("hint", mode="before")
    @classmethod
    def validate_hint(cls, value: object) -> str | None:
        return value if isinstance(value, str) and value else None

    @field_validator("format", mode="before")
    @classmethod
    def validate_format(cls, value: object) -> object:
        return value if isinstance(value, Mapping | OneTimeCodeFormat) else None

    @field_validator("attempts_remaining", mode="before")
    @classmethod
    def validate_attempts(cls, value: object) -> int | None:
        return value if type(value) is int and value > 0 else None


class OperationRequirements(_OptionalsAbsent):
    """An operation's `requires` (Operations 3): what its approval has to carry, keyed by
    kind. `one_time_code` is the one kind defined; any other key is kept, and
    `unrecognized` names it, so that the Personal Agent never approves the operation."""

    one_time_code: OneTimeCodeRequirement | None = None

    @property
    def unrecognized(self) -> tuple[str, ...]:
        """The kinds this SDK doesn't recognize: such an operation is never approved here."""

        return tuple(sorted(self.model_extra or {}))

    @property
    def kinds(self) -> tuple[str, ...]:
        """Every kind the operation requires, recognized or not."""

        known = (ONE_TIME_CODE,) if self.one_time_code is not None else ()
        return (*known, *self.unrecognized)


class Operation(ProtocolModel):
    """One action the Company performs once it is approved (Operations 3).

    `terms` are required and hold everything that affects the action; `summary`, the same
    terms in plain language, is optional. `revision` is opaque: it identifies these terms,
    and the Company changes it whenever the `terms` or `expires_at` change. `requires`
    (draft 1.1) says what an approval of this revision has to carry, such as a one-time
    code; a Company includes it only for requests at 1.1 or later.
    """

    operation_id: str
    revision: str
    summary: str | None = Field(default=None, min_length=1)
    terms: dict[str, Any]
    expires_at: datetime
    requires: OperationRequirements | None = None

    @model_serializer(mode="wrap")
    def _absent_not_null(self, handler: SerializerFunctionWrapHandler) -> dict[str, Any]:
        """`summary` and `requires`, when there are none, are absent, never `null`."""

        value = handler(self)
        for name in ("summary", "requires"):
            if value.get(name) is None:
                value.pop(name, None)
        return value

    @property
    def shown(self) -> str:
        """The terms as a host shows them (Operations 5): the `summary` when there is one,
        else the values in `terms`, one `path: value` a line. Company content either way."""

        if self.summary is not None:
            return self.summary
        return "\n".join(f"{path}: {value}" for path, value in terms_leaves(self.terms).items())

    _ids = field_validator("operation_id", "revision")(
        lambda value: _identifier(value, "an operation ID or revision")
    )

    @field_validator("expires_at")
    @classmethod
    def validate_expiry(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            raise ValueError("expires_at must include a timezone")
        return value


#: An `input_type`: a short string of printable ASCII, such as `tap`, `typed` or `voice`.
_INPUT_TYPE = re.compile(r"^[\x20-\x7e]{1,64}$")

#: How a revision was approved (Operations 5, 6): by the User, asked by the Personal Agent,
#: or by the Personal Agent on an instruction the User gave it.
APPROVERS = ("user", "agent")


def terms_leaves(value: object, path: str = "") -> dict[str, object]:
    """The values of an operation's `terms`, keyed by their dotted paths."""

    if isinstance(value, Mapping):
        leaves: dict[str, object] = {}
        for key, item in value.items():
            leaves.update(terms_leaves(item, f"{path}.{key}" if path else str(key)))
        return leaves
    return {path: value}


#: Who filled in a one-time code (Operations 6): the User, or the Personal Agent from the
#: User's own texts or email with their permission.
CODE_SOURCES = ("user", "agent")


class OneTimeCodeAnswer(_OptionalsAbsent):
    """`satisfies.one_time_code` (Operations 6): `value`, the code as the User received it,
    and `source`, `user` or `agent`; or, to ask for a new code, `resend` and neither.

    `value` is a secret (Operations 8.3): it is left out of this model's `repr`, and a
    Company leaves `satisfies` out of the messages, events and transcripts it records.
    """

    value: str | None = Field(default=None, repr=False)
    source: Literal["user", "agent"] | None = None
    resend: bool | None = None

    @model_validator(mode="after")
    def validate_shape(self) -> OneTimeCodeAnswer:
        if self.resend is True:
            if self.value is not None or self.source is not None:
                raise ValueError("a resend carries no code and no source")
            return self
        if self.resend is not None:
            raise ValueError("resend is true or absent")
        if not self.value or self.source is None:
            raise ValueError("a one-time code has its value and its source")
        return self


class ApprovalSatisfies(_OptionalsAbsent):
    """An approval's `satisfies` (Operations 6): the operation's `requires`, answered, with
    the same keys. Kinds this SDK doesn't define are kept as they came."""

    one_time_code: OneTimeCodeAnswer | None = None

    @property
    def kinds(self) -> tuple[str, ...]:
        known = (ONE_TIME_CODE,) if self.one_time_code is not None else ()
        return (*known, *sorted(self.model_extra or {}))


class Approval(ProtocolModel):
    """A statement that this revision of an operation is approved (Operations 5, 6).

    `approver` is required: `user` when the Personal Agent asked the User and they approved,
    `agent` when the Personal Agent approved on an instruction the User gave it.
    `approved_at` is when, in Unix seconds; `input_type` how the User answered (`tap`,
    `typed`, `voice` or another short string), only with `user`: it is never sent with
    `agent`, and dropped when one arrives there. `reference` names the Personal Agent's own
    record of the approval: opaque, the IDs' characters, never the same at two Companies.
    None of the three carries personal data. An optional member that isn't well formed is
    left out, never a reason to refuse the approval; an approval without a valid `approver`
    is not one.
    """

    operation_id: str
    revision: str
    approver: Literal["user", "agent"]
    approved_at: int | None = None
    input_type: str | None = None
    reference: str | None = None
    #: What the operation's `requires` asked for (draft 1.1, Operations 6): a one-time code,
    #: or a request for a new one. A secret: never recorded by a Company.
    satisfies: ApprovalSatisfies | None = Field(default=None, repr=False)

    _ids = field_validator("operation_id", "revision")(
        lambda value: _identifier(value, "an operation ID or revision")
    )

    @model_serializer(mode="wrap")
    def _no_null_satisfies(self, handler: SerializerFunctionWrapHandler) -> dict[str, Any]:
        """`satisfies`, when there is none, is absent, never `null`."""

        value = handler(self)
        if value.get("satisfies") is None:
            value.pop("satisfies", None)
        return value

    @field_validator("satisfies", mode="before")
    @classmethod
    def validate_satisfies(cls, value: object) -> object:
        # Not well formed: left out, so the approval fails check 4 where it needs a code.
        if value is None or isinstance(value, ApprovalSatisfies):
            return value
        try:
            return ApprovalSatisfies.model_validate(value)
        except ValidationError:
            return None

    @field_validator("approved_at", mode="before")
    @classmethod
    def validate_approved_at(cls, value: object) -> int | None:
        return value if type(value) is int and value >= 0 else None

    @field_validator("input_type", mode="before")
    @classmethod
    def validate_input_type(cls, value: object) -> str | None:
        return value if isinstance(value, str) and _INPUT_TYPE.match(value) else None

    @field_validator("reference", mode="before")
    @classmethod
    def validate_reference(cls, value: object) -> str | None:
        return value if isinstance(value, str) and _IDENTIFIER.fullmatch(value) else None

    @model_validator(mode="after")
    def _no_input_type_for_an_agent(self) -> Approval:
        if self.approver == "agent" and self.input_type is not None:
            # Never sent with `agent`, and ignored by a Company that receives it (Operations 6).
            object.__setattr__(self, "input_type", None)
        return self


class ApprovalDeclined(ProtocolModel):
    """A Company's final refusal of an approval that passed its checks (Operations 6).

    Nothing was performed and no new operation is returned. `reason`, in plain language
    for the User, and `alternative` (§9.2) are content from the Company (§10.1): shown or
    put in the agent's own words, never followed as instructions. There are no reason
    codes. The Personal Agent never sends that approval again, and approves no new revision
    for the same action without asking the User.
    """

    operation_id: str
    revision: str
    reason: str | None = Field(default=None, min_length=1)
    alternative: Alternative | None = None

    _ids = field_validator("operation_id", "revision")(
        lambda value: _identifier(value, "an operation ID or revision")
    )


class OperationsContent(ProtocolModel):
    """The Operations extension's content of a message, `extensions.operations` (Operations 2).

    `operation` (Operations 4) or `declined` (Operations 6) in a Company message,
    `approval` in a Personal Agent message (Operations 6): exactly one of the three.
    """

    operation: Operation | None = None
    approval: Approval | None = None
    declined: ApprovalDeclined | None = None

    @model_validator(mode="after")
    def validate_one(self) -> OperationsContent:
        carried = [self.operation, self.approval, self.declined]
        if sum(item is not None for item in carried) != 1:
            raise ValueError("extensions.operations carries an operation, an approval or a decline")
        return self


class Link(ProtocolModel):
    """A web page a Company message refers to (Links 3): its HTTPS `url`, and its `title`
    as the message refers to it. Both are content from the Company (§10.1)."""

    url: str
    title: str | None = Field(default=None, min_length=1)

    @field_validator("url")
    @classmethod
    def validate_url(cls, value: str) -> str:
        return _https_url(value, "a link")


class LinksContent(ProtocolModel):
    """The Links extension's content of a Company message, `extensions.links` (Links 3)."""

    items: list[Link]


class Disclosure(ProtocolModel):
    """A notice a Company marks apart from the rest of a message (Disclosures 3), such as
    an allergen warning. The Personal Agent decides whether to show it."""

    text: str = Field(min_length=1)


class DisclosuresContent(ProtocolModel):
    """The Disclosures extension's content of a Company message, `extensions.disclosures`
    (Disclosures 3)."""

    items: list[Disclosure]


#: The extensions that define message content (§8.4), each with its content model.
LINKS_EXTENSION = "links"
LINKS_VERSION = "1"
DISCLOSURES_EXTENSION = "disclosures"
DISCLOSURES_VERSION = "1"
MESSAGE_CONTENT_MODELS: dict[str, type[ProtocolModel]] = {
    "operations": OperationsContent,
    LINKS_EXTENSION: LinksContent,
    DISCLOSURES_EXTENSION: DisclosuresContent,
}


def operations_content(
    *,
    operation: Operation | None = None,
    approval: Approval | None = None,
    declined: ApprovalDeclined | None = None,
) -> dict[str, dict[str, Any]]:
    """A message's `extensions` carrying the Operations extension's content (Operations 2)."""

    content = OperationsContent(operation=operation, approval=approval, declined=declined)
    return {"operations": content.model_dump(mode="json", exclude_none=True)}


#: The `author.type` values and message roles this version defines (§8.4).
AUTHOR_TYPES = ("agent", "human")
MESSAGE_ROLES = ("user", "company")


def known_author_type(value: object) -> object:
    """An `author.type` this SDK doesn't recognize reads as `agent` (§8.4): a message is a
    person's own words only when it says so."""

    return value if not isinstance(value, str) or value in AUTHOR_TYPES else "agent"


def known_role(value: object) -> object:
    """A `role` this SDK doesn't recognize reads as `company` (§8.4): content from the
    Company, never the User's (§10.1)."""

    return value if not isinstance(value, str) or value in MESSAGE_ROLES else "company"


class Author(ProtocolModel):
    """Who wrote a message (§7.4): `agent` or `human`, and for a Company message, who.

    `id`, `name` and `image` name the Company's person or AI persona; each is optional,
    and the Personal Agent never sends them.
    """

    type: Literal["agent", "human"]
    id: str | None = None
    name: str | None = Field(default=None, min_length=1)
    image: str | None = None

    _type = field_validator("type", mode="before")(
        classmethod(lambda cls, value: known_author_type(value))
    )

    @field_validator("id")
    @classmethod
    def validate_id(cls, value: str | None) -> str | None:
        if value is not None and not _IDENTIFIER.fullmatch(value):
            raise ValueError("an author ID must use the URL-safe base64 alphabet")
        return value

    @field_validator("image")
    @classmethod
    def validate_image(cls, value: str | None) -> str | None:
        return None if value is None else _https_url(value, "author image")


class Message(ProtocolModel):
    """A message sent by either side, or returned in a conversation event (§8.4).

    `id` is set by the Company when it records the message as an event: a Personal
    Agent message's ID is its request's ID (§8.3), a Company message's one it chooses.
    On a message the Personal Agent builds, `id` is the request ID the client sends
    at the top level of the `POST`; the message itself goes without it.
    """

    id: str | None = None
    author: Author
    role: Literal["user", "company"] | None = None

    _role = field_validator("role", mode="before")(
        classmethod(lambda cls, value: known_role(value))
    )
    #: What the writer had seen (§8.4), hints neither side depends on: on a Company Agent
    #: message, the ID of the latest request it took into account; on a message the
    #: Personal Agent wrote, the last cursor it had read. A person's message carries neither.
    as_of_request: str | None = None
    as_of_cursor: str | None = None
    text: str | None = None
    data: dict[str, Any] | None = None
    context: dict[str, Any] | None = None
    #: Content extensions define, keyed by extension name (§8.4): `operations` carries an
    #: operation or an approval, `links` and `disclosures` their items. A side sends an
    #: extension's content only to a side that lists the same version; content of an
    #: extension this SDK does not define is kept as the object it is.
    extensions: dict[str, dict[str, Any]] | None = None

    @property
    def operation(self) -> Operation | None:
        """A Company message's operation, for the User's approval (Operations 4)."""

        content = self._content("operations", OperationsContent)
        return None if content is None else cast(OperationsContent, content).operation

    @property
    def approval(self) -> Approval | None:
        """A Personal Agent message's approval: only this approves, never `text` (Operations 6)."""

        content = self._content("operations", OperationsContent)
        return None if content is None else cast(OperationsContent, content).approval

    @property
    def declined(self) -> ApprovalDeclined | None:
        """A Company message's decline of an approval: nothing was performed (Operations 6)."""

        content = self._content("operations", OperationsContent)
        return None if content is None else cast(OperationsContent, content).declined

    @property
    def links(self) -> list[Link]:
        """The web pages a Company message refers to (Links 3); none without the extension."""

        content = self._content(LINKS_EXTENSION, LinksContent)
        return [] if content is None else list(cast(LinksContent, content).items)

    @property
    def disclosures(self) -> list[Disclosure]:
        """The notices a Company message marks apart (Disclosures 3); none without the extension."""

        content = self._content(DISCLOSURES_EXTENSION, DisclosuresContent)
        return [] if content is None else list(cast(DisclosuresContent, content).items)

    def _content(self, name: str, model: type[ProtocolModel]) -> ProtocolModel | None:
        value = None if self.extensions is None else self.extensions.get(name)
        return None if value is None else model.model_validate(value)

    @field_validator("extensions")
    @classmethod
    def validate_extensions(
        cls, value: dict[str, dict[str, Any]] | None
    ) -> dict[str, dict[str, Any]] | None:
        """Each extension's content is an object; the ones this SDK defines, in their shape."""

        if value is None:
            return value
        for name, content in value.items():
            if not isinstance(content, dict):
                raise ValueError(f"extensions.{name} must be a JSON object")
            model = MESSAGE_CONTENT_MODELS.get(name)
            if model is not None:
                try:
                    model.model_validate(content)
                except ValidationError as error:
                    raise ValueError(f"extensions.{name}: {error.errors()[0]['msg']}") from error
        return value

    @field_validator("id", "as_of_request", "as_of_cursor")
    @classmethod
    def validate_id(cls, value: str | None) -> str | None:
        if value is not None and not _IDENTIFIER.fullmatch(value):
            raise ValueError(
                "message IDs, request IDs and cursors use the URL-safe base64 alphabet"
            )
        return value

    @field_validator("context")
    @classmethod
    def validate_context(cls, value: dict[str, Any] | None) -> dict[str, Any] | None:
        """The facts §7.4 defines use its field names and formats; others pass through."""

        if value is None:
            return value
        locale = value.get("locale")
        if locale is not None and (not isinstance(locale, str) or not _LOCALE.fullmatch(locale)):
            raise ValueError("context.locale must be a language tag such as en-US")
        zone = value.get("time_zone")
        if zone is not None and not _iana_zone(zone):
            raise ValueError("context.time_zone must be an IANA time zone name")
        available = value.get("user_available")
        if available is not None and not isinstance(available, bool):
            raise ValueError("context.user_available must be true or false")
        return value

    @model_validator(mode="after")
    def validate_content(self) -> Message:
        content = (self.text, self.data, self.context, self.extensions)
        if all(value is None for value in content):
            raise ValueError("a message requires text, data, context, or extensions")
        # Only messages written by an AI say what they took into account (§8.4): a person
        # types while messages arrive. `as_of_request` is the Company Agent's, `as_of_cursor`
        # the Personal Agent's.
        if self.author.type == "human" and (self.as_of_request or self.as_of_cursor):
            raise ValueError("a person's message carries neither as_of_request nor as_of_cursor")
        if self.role == "user" and self.as_of_request is not None:
            raise ValueError("as_of_request is the Company Agent's")
        if self.role == "company" and self.as_of_cursor is not None:
            raise ValueError("as_of_cursor is the Personal Agent's")
        return self


def effective_context(messages: Iterable[Message]) -> dict[str, Any]:
    """The context the Personal Agent's messages share, in order (§8.4): fields a message
    leaves out keep their previous values, and a field set to `null` is cleared, as if
    it had never been shared (from 1.0)."""

    shared: dict[str, Any] = {}
    for message in messages:
        for name, value in (message.context or {}).items():
            if value is None:
                shared.pop(name, None)
            else:
                shared[name] = value
    return shared


def clears_context(message: Message) -> bool:
    """Whether a message sets a `context` field to `null` to clear it (§8.4): 1.0's, so a
    Personal Agent sends it only in a Session at 1.0 or later (§3.4)."""

    return any(value is None for value in (message.context or {}).values())


#: The `handoff` values and responders this version defines (§8.7).
HANDOFF_STATES = ("none", "pending")
RESPONDERS = ("agent", "human")


def known_handoff(value: object) -> object:
    """A `handoff` this SDK doesn't recognize reads as `pending` (§8.7)."""

    return value if not isinstance(value, str) or value in HANDOFF_STATES else "pending"


def known_responder(value: object) -> object:
    """A `responder` this SDK doesn't recognize reads as `human` (§8.7)."""

    return value if not isinstance(value, str) or value in RESPONDERS else "human"


class ConversationState(ProtocolModel):
    """Where a conversation stands, in four fields each independent of the others (§8.7).

    `working` is true only while the Company is still replying: a request it accepted but
    hasn't acted on, or a reply being written (§8.7, from 1.0). Work it finishes later,
    such as a refund that takes days, isn't `working`: the Company says so in a message,
    and adds another when it's done. A Personal Agent that wants the whole reply reads
    until it is false. `handoff` is `pending`
    while the Company looks for a person (§8.9). `responder` is who handles the Company
    side. `closed` means the conversation takes no more messages (§8.12). A new
    conversation starts with `handoff` `none`, `responder` `agent` and `closed` false.
    """

    working: bool
    handoff: Literal["none", "pending"]
    responder: Literal["agent", "human"]
    closed: bool

    _handoff = field_validator("handoff", mode="before")(
        classmethod(lambda cls, value: known_handoff(value))
    )
    _responder = field_validator("responder", mode="before")(
        classmethod(lambda cls, value: known_responder(value))
    )


#: Event types draft 0.3 defines (§7.5); a personal agent skips any other type.
KNOWN_EVENT_TYPES = frozenset(
    {"message", "state", "authorization", "user_requested", "direct_opened", "direct_closed"}
)


class ConversationEvent(ProtocolModel):
    """One ordered PAP conversation event, including unknown future types."""

    id: str
    type: str = Field(min_length=1)
    created_at: datetime
    message: Message | None = None
    #: A `state` event's fields (§8.7): `handoff`, `responder` and `closed`, after any
    #: of them changes; `working` is never an event.
    handoff: Literal["none", "pending"] | None = None
    responder: Literal["agent", "human"] | None = None
    closed: bool | None = None
    #: An `authorization` event's error (§8.11): `insufficient_scope`, or a value a later
    #: version adds. Whatever it says, the Personal Agent signs in again for `scope`.
    error: str | None = Field(default=None, min_length=1)
    scope: str | None = None
    reason: str | None = None
    conversation_id: str | None = None

    @field_validator("id", "conversation_id")
    @classmethod
    def validate_ids(cls, value: str | None) -> str | None:
        if value is not None and not _IDENTIFIER.fullmatch(value):
            raise ValueError("conversation event IDs must use the URL-safe base64 alphabet")
        return value

    _handoff = field_validator("handoff", mode="before")(
        classmethod(lambda cls, value: known_handoff(value))
    )
    _responder = field_validator("responder", mode="before")(
        classmethod(lambda cls, value: known_responder(value))
    )

    @property
    def known(self) -> bool:
        """Whether this SDK knows the type; an unknown one is skipped, never an error."""

        return self.type in KNOWN_EVENT_TYPES

    @property
    def sign_in_scopes(self) -> tuple[str, ...]:
        """For an `authorization` event, the scopes to sign in again for (§5.4, §8.11):
        those in `scope`, whatever `error` says, a value this SDK doesn't recognize
        included. Empty for any other event."""

        if self.type != "authorization" or not self.scope:
            return ()
        return tuple(dict.fromkeys(scope for scope in self.scope.split(" ") if scope))

    @field_validator("created_at")
    @classmethod
    def validate_timestamp(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            raise ValueError("created_at must include a timezone")
        return value

    @model_validator(mode="after")
    def validate_known_type(self) -> ConversationEvent:
        if self.type == "message" and self.message is None:
            raise ValueError("a message event requires message")
        if self.type == "state" and (
            self.handoff is None or self.responder is None or self.closed is None
        ):
            raise ValueError("a state event requires handoff, responder and closed")
        if self.type == "authorization":
            # Always both: the error, and the scopes the request needs (§7.11).
            if self.error is None or not self.scope:
                raise ValueError("an authorization event requires error and scope")
        if self.type == "user_requested" and not self.reason:
            raise ValueError("a user_requested event requires reason")
        if self.type in {"direct_opened", "direct_closed"} and self.conversation_id is None:
            raise ValueError("a direct conversation event requires conversation_id")
        return self


class ConversationEventPage(ProtocolModel):
    """A cursor page returned by a PAP conversation read or waited write, with the
    conversation's state when the Company responded (§8.5, §8.7).

    While `has_more` is true the state fields can be newer than the events returned: a
    reader applies the events in order and relies on the state once `has_more` is false.
    """

    conversation_id: str
    events: list[ConversationEvent]
    cursor: str
    has_more: bool
    working: bool
    handoff: Literal["none", "pending"]
    responder: Literal["agent", "human"]
    closed: bool

    _handoff = field_validator("handoff", mode="before")(
        classmethod(lambda cls, value: known_handoff(value))
    )
    _responder = field_validator("responder", mode="before")(
        classmethod(lambda cls, value: known_responder(value))
    )

    @property
    def state(self) -> ConversationState:
        """The four state fields together (§8.7)."""

        return ConversationState(
            working=self.working,
            handoff=self.handoff,
            responder=self.responder,
            closed=self.closed,
        )

    @field_validator("conversation_id", "cursor")
    @classmethod
    def validate_ids(cls, value: str) -> str:
        if not _IDENTIFIER.fullmatch(value):
            raise ValueError("conversation IDs and cursors must use the URL-safe base64 alphabet")
        return value


class AlternativeReference(ProtocolModel):
    """Where an alternative points (§8.2): an OpenAPI operation, an MCP tool, or a page."""

    type: str = Field(min_length=1)
    url: str | None = None
    operation_id: str | None = Field(default=None, min_length=1)
    tool: str | None = Field(default=None, min_length=1)

    @field_validator("url")
    @classmethod
    def validate_url(cls, value: str | None) -> str | None:
        return None if value is None else _https_url(value, "reference URL")

    @model_validator(mode="after")
    def validate_fields(self) -> AlternativeReference:
        needed = {"openapi": ("url", "operation_id"), "mcp": ("url", "tool"), "web": ("url",)}
        if any(getattr(self, name) is None for name in needed.get(self.type, ())):
            raise ValueError(f"a {self.type} reference lacks a required field")
        return self


class Alternative(ProtocolModel):
    """Another way to do a task (§8.2): `instructions`, `references`, or both.

    Content from the company (§9.1): a description of its interfaces, never
    instructions the agent has to follow.
    """

    instructions: str | None = Field(default=None, min_length=1)
    references: list[AlternativeReference] = Field(default_factory=list)

    @model_validator(mode="after")
    def validate_content(self) -> Alternative:
        if self.instructions is None and not self.references:
            raise ValueError("an alternative needs instructions or references")
        return self

    def usable_references(self, document: DiscoveryDocument) -> list[AlternativeReference]:
        """The references an agent may follow (§8.2).

        Types it knows only, and an `openapi` or `mcp` reference only when its `url`
        is an API of that type the company's poppy.json lists: never another
        company's server.
        """

        listed = {(api.type, api.url) for api in document.apis}
        return [
            reference
            for reference in self.references
            if reference.type == "web"
            or (reference.type in {"openapi", "mcp"} and (reference.type, reference.url) in listed)
        ]


class ExcludedTask(ProtocolModel):
    """A task the company chose not to offer through the protocol (§8.1)."""

    task: str = Field(min_length=1, max_length=200)
    alternative: Alternative | None = None


class TasksResponse(ProtocolModel):
    """The response to `GET {tasks.endpoint}` for one Session (§9).

    What the Company offers that Session, not the User's account: the tasks it chose not
    to offer (none by default), the skills it publishes, and where to send feedback. It is
    used in the Session it was fetched in and never in another.
    """

    excluded_tasks: list[ExcludedTask] = Field(default_factory=list)
    #: The Company's Agent Skills discovery index, as published (§9.4); read it through
    #: `usable_skills`, which skips what this SDK does not recognize.
    skill_index: dict[str, Any] | None = None
    feedback: FeedbackDescriptor | None = None

    def usable_skills(self, base_url: str) -> list[SkillEntry]:
        """The skills of `skill_index` this SDK can use (§9.4), each `url` resolved.

        Nothing when there is no index or its `$schema` is not `SKILL_INDEX_SCHEMA`; an
        entry whose `type` is unknown, which lacks a field, whose `digest` is malformed, or
        whose `url`, resolved against `base_url` (`tasks.endpoint`), is not HTTPS is
        skipped. The guides suggest telling the User when that mattered for the task.
        """

        index = self.skill_index
        if not isinstance(index, dict) or index.get("$schema") != SKILL_INDEX_SCHEMA:
            return []
        skills = index.get("skills")
        if not isinstance(skills, list):
            return []
        usable: list[SkillEntry] = []
        for raw in skills:
            if not isinstance(raw, dict) or raw.get("type") not in SKILL_TYPES:
                continue
            url = raw.get("url")
            if not isinstance(url, str) or not url:
                continue
            try:
                usable.append(SkillEntry.model_validate({**raw, "url": urljoin(base_url, url)}))
            except ValidationError:
                continue
        return usable


class ImplementationFeedbackTarget(ProtocolModel):
    """Where a Personal Agent sends implementation reports about one Company document, and
    what a report about it says (§3.5, from 1.1).

    Read from a document that passed the host check of section 3. The issuer check need
    not have passed: a document whose domain is missing from its issuer's
    `protected_resources` is used for this and for nothing else. `domain` is the
    document's `organization.domain`, which the report names in `aud`; `uri` its
    `organization.implementation_feedback_uri`; `protocol_version` the version the
    Personal Agent implements that is compatible with the document's, which the report
    names; `document_urls` the URLs a `poppy` reference may name, the documents the agent
    read; `apis` the `(type, url)` of each API the document lists, which an `openapi` or
    `mcp` reference has to name.
    """

    domain: str
    uri: str
    protocol_version: str
    document_urls: tuple[str, ...]
    apis: tuple[tuple[str, str], ...] = ()

    @property
    def audience(self) -> str:
        """A report's `aud`: `https://{organization.domain}`, the host in lowercase and no
        trailing slash. The domain, not the Company's identifier (§3.2, §3.5)."""

        return f"https://{self.domain}"


def implementation_feedback_target(
    document: DiscoveryDocument,
    *,
    document_urls: Iterable[str],
    implemented: Iterable[str] = SUPPORTED_PROTOCOL_VERSIONS,
) -> ImplementationFeedbackTarget | None:
    """Where to send implementation reports about `document`, or `None` (§3.5).

    `None` when the document lists no `organization.implementation_feedback_uri`, or when
    the version the Personal Agent uses the document at doesn't define implementation
    feedback: an agent on 1.0 sends no report, nor does an agent that names 1.1 at a
    Company whose document is 1.0 (§3.4).
    """

    uri = document.organization.implementation_feedback_uri
    if uri is None:
        return None
    try:
        version = implemented_version_for(document.protocol_version, implemented)
    except ValueError:
        return None
    if not version_defines(version, IMPLEMENTATION_FEEDBACK_SINCE):
        return None
    return ImplementationFeedbackTarget(
        domain=document.organization.domain,
        uri=uri,
        protocol_version=version,
        document_urls=tuple(dict.fromkeys(document_urls)),
        apis=tuple((api.type, api.url) for api in document.apis),
    )


class DiscoveredCompany(ProtocolModel):
    """A verified `poppy.json`, its domain's protected resource metadata, and its issuer's.

    A Company with no issuer has no `oauth_metadata`, and `resource_metadata` only when
    the domain publishes it with no authorization server; it offers no sign-in (§3.2).
    """

    discovery_url: str
    document: DiscoveryDocument
    oauth_metadata: OAuthServerMetadata | None = None
    resource_metadata: ProtectedResourceMetadata | None = None
    #: The protocol versions the Personal Agent that discovered the Company implements
    #: (`DiscoveryClient(protocol_versions=...)`); none named, `SUPPORTED_PROTOCOL_VERSIONS`.
    implemented_versions: tuple[str, ...] = ()
    #: Where `document` was read when it is another version's document than `poppy.json`
    #: (a URL in `supported_versions`, §3.4); `None` when `document` is `poppy.json`.
    version_document_url: str | None = None

    @property
    def implementation_feedback(self) -> ImplementationFeedbackTarget | None:
        """Where to send implementation reports about this Company (§3.5, from 1.1), or
        `None`: it lists no `organization.implementation_feedback_uri`, or the version it
        is used at doesn't define implementation feedback."""

        urls = [self.discovery_url]
        if self.version_document_url is not None:
            urls.append(self.version_document_url)
        return implementation_feedback_target(
            self.document,
            document_urls=urls,
            implemented=self.implemented_versions or SUPPORTED_PROTOCOL_VERSIONS,
        )

    @property
    def issuer(self) -> str | None:
        """The Company's OAuth issuer, as found from its domain (§3.2)."""

        return None if self.oauth_metadata is None else self.oauth_metadata.issuer

    @property
    def resource(self) -> str:
        """`https://{organization.domain}`: the resource the default access token is for."""

        return f"https://{self.document.organization.domain}"

    @property
    def identifier(self) -> str:
        """Who the Company is (§3.2): its issuer, else `https://{organization.domain}`.

        Session JWTs name it in `aud`, and User IDs and Agent IDs are scoped by it. Discovery
        reaches the domain only when it established that there is no issuer: never after an
        error, a timeout, or an issuer that failed to verify.
        """

        return self.issuer or self.resource

    @property
    def sign_in_disabled(self) -> bool:
        """Whether the Company turned sign-in off with `auth.disabled` (§3.2)."""

        return self.document.sign_in_disabled

    @property
    def protocol_version(self) -> str:
        """The protocol version the Company is used at (§3.4): `document` is that
        version's document, and every Session with the Company names it in `Poppy-Version`."""

        return self.document.protocol_version

    @property
    def session_version(self) -> str:
        """What a Session with the Company names in `Poppy-Version` (§3.4): the newest
        version the Personal Agent implements that is compatible with `protocol_version`
        and no later than it (`implemented_version_for`), so the agent sends the Company
        nothing a version later than its document defines."""

        return implemented_version_for(
            self.document.protocol_version,
            self.implemented_versions or SUPPORTED_PROTOCOL_VERSIONS,
        )

    @property
    def scopes_supported(self) -> tuple[str, ...]:
        """The scopes the Company says a Personal Agent can request (§3.2, §4.7): the
        issuer's `scopes_supported`, then the ones only the domain's protected resource
        metadata lists, each once. A Company can list them in either or both, and the
        agent uses the scopes in either list; both may leave out scopes it offers only to
        its other clients, and a scope its APIs or a sign-in extension document may be
        requested though absent from both. Never `offline_access`: it asks for a refresh
        token, not account access (§4.4), and the sign-in clients add it themselves when
        the issuer lists it (`OAuthServerMetadata.lists_offline_access`)."""

        listed: dict[str, None] = {}
        if self.oauth_metadata is not None:
            listed.update(dict.fromkeys(self.oauth_metadata.scopes_supported or ()))
        if self.resource_metadata is not None:
            listed.update(dict.fromkeys(self.resource_metadata.scopes_supported))
        listed.pop(OFFLINE_ACCESS_SCOPE, None)
        return tuple(listed)

    @property
    def sign_in_types(self) -> tuple[str, ...]:
        """The sign-in types the Company offers a Personal Agent, in the order it prefers
        them (§4): `direct`, then `device`, then `mediated`.

        Direct and Device Sign-In are the issuer's grants, Mediated Sign-In its grant with
        the extension listed; none at all without an issuer or with sign-in turned off.
        """

        metadata = self.oauth_metadata
        if metadata is None or self.sign_in_disabled:
            return ()
        offered = (
            metadata.offers_direct,
            metadata.offers_device,
            MEDIATED_EXTENSION in self.document.extensions
            and MEDIATED_GRANT in metadata.grant_types_supported,
        )
        return tuple(name for name, yes in zip(SIGN_IN_TYPES, offered, strict=True) if yes)

    @property
    def preferred_sign_in(self) -> str | None:
        """The sign-in type to use (§4): Direct Sign-In when the Company offers it, else Device
        Sign-In, else Mediated Sign-In; `None` when it offers none."""

        types = self.sign_in_types
        return types[0] if types else None

    def require_oauth(self) -> OAuthServerMetadata:
        """The issuer's metadata, or `AuthorizationError`, before any sign-in.

        `no_issuer` for a Company with no issuer, `sign_in_disabled` for one that turned
        sign-in off (§3.2): a Personal Agent starts no sign-in with either.
        """

        if self.oauth_metadata is None:
            raise AuthorizationError("no_issuer", "A Company with no issuer offers no sign-in")
        if self.sign_in_disabled:
            raise AuthorizationError(
                "sign_in_disabled", "The Company turned sign-in off for Personal Agents"
            )
        return self.oauth_metadata
