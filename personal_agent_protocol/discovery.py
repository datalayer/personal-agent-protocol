# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""Safe discovery for Personal Agent Protocol companies."""

from __future__ import annotations

import hashlib
from collections.abc import Iterable
from typing import Any
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx
from pydantic import ValidationError
from reactor import PluginPlatform  # type: ignore[import-untyped]

from .caching import CacheBounds, MetadataCache
from .errors import DiscoveryError, ProtocolValidationError
from .json import loads_strict
from .models import (
    NO_DOCUMENT_SINCE,
    PROTOCOL_VERSIONS_CONTEXT,
    SERVICE_METADATA_ERRORS_SINCE,
    ApiDescriptor,
    DiscoveredCompany,
    DiscoveryDocument,
    OAuthServerMetadata,
    ProtectedResourceMetadata,
    SkillEntry,
    choose_protocol_version,
    implementation_feedback_target,
    implemented_protocol_versions,
    parse_version,
    protected_resource_metadata_url,
    split_domain,
    url_domain,
    version_defines,
)
from .reactor import (
    DISCOVERY_TRANSPORTS,
    URL_SAFETY_POLICIES,
    AddressResolver,
    ApprovedUrl,
    DiscoveryTransport,
    MetadataFetch,
    UrlSafetyPolicy,
    build_pap_reactor,
    first_contribution,
    resolve_addresses,
)
from .telemetry import by_domain, company_result, traced

#: The member of a `domain_not_authorized` error's `details` that holds, as JSON, the
#: `ImplementationFeedbackTarget` of the document that failed the issuer check (§3, §3.5):
#: `implementation_report_target` reads it.
IMPLEMENTATION_FEEDBACK_DETAIL = "implementation_feedback"

#: The most an OpenAPI description may weigh (`DiscoveryClient.fetch_api_description`): 10 MiB,
#: the limit upstream's company kit reads one at.
API_DESCRIPTION_BYTES = 10 * 1024 * 1024


def _metadata_url(issuer: str) -> str:
    """The issuer's RFC 8414 §3.1 metadata URL: the well-known path between host and path.

    `https://auth.provider.example/shop-a` has its metadata at
    `https://auth.provider.example/.well-known/oauth-authorization-server/shop-a` (§3.2).
    """

    parsed = urlsplit(issuer)
    path = parsed.path.rstrip("/")
    metadata_path = "/.well-known/oauth-authorization-server" + path
    return urlunsplit((parsed.scheme, parsed.netloc, metadata_path, "", ""))


class DiscoveryClient:
    """Discover and authenticate a company's PAP declaration."""

    def __init__(
        self,
        *,
        reactor: PluginPlatform | None = None,
        http_client: httpx.AsyncClient | None = None,
        address_resolver: AddressResolver = resolve_addresses,
        allow_private_networks: bool = False,
        max_redirects: int = 3,
        max_response_bytes: int = 100 * 1024,
        max_skill_bytes: int = 4 * 1024 * 1024,
        max_api_description_bytes: int = API_DESCRIPTION_BYTES,
        timeout: float = 5.0,
        cache_bounds: CacheBounds | None = None,
        protocol_versions: Iterable[str] | None = None,
        allow_ports: bool = False,
    ) -> None:
        """`protocol_versions` are the protocol versions this Personal Agent implements
        (§3.4): `SUPPORTED_PROTOCOL_VERSIONS`, 1.0 as published, by default, which uses a
        Company whose document is a later 1.x as 1.0 defines. Name `DRAFT_PROTOCOL_VERSION`,
        `("1.1",)`, to use what upstream's unpublished draft 1.1 adds with Companies that
        serve it, and `PROTOCOL_PROFILE` among them to use Companies that serve only 0.4
        as published, such as `("0.4", "1.0")`; the newest compatible version a Company
        serves is chosen.

        `allow_ports` uses a Company on a port other than 443, such as
        `shop.example:8443` for testing: from 1.0 its `organization.domain` includes the
        port (§3.1). Off by default: a Personal Agent uses such a Company only when
        configured to on purpose."""

        if timeout <= 0:
            raise ValueError("timeout must be positive")
        if reactor is None:
            reactor, owned_http = build_pap_reactor(
                http_client=http_client,
                address_resolver=address_resolver,
                allow_private_networks=allow_private_networks,
            )
        else:
            owned_http = None
        self.reactor = reactor
        self._owned_http = owned_http
        self._max_redirects = max_redirects
        self._max_bytes = max_response_bytes
        self._max_skill_bytes = max_skill_bytes
        if max_api_description_bytes <= 0:
            raise ValueError("max_api_description_bytes must be positive")
        self._max_api_description_bytes = max_api_description_bytes
        self._timeout = timeout
        self._cache = MetadataCache(reactor, cache_bounds)
        self.protocol_versions = implemented_protocol_versions(protocol_versions)
        self.allow_ports = allow_ports

    async def __aenter__(self) -> DiscoveryClient:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        if self._owned_http is not None:
            await self._owned_http.aclose()

    @traced("pap.discovery.discover", before=by_domain, after=company_result)
    async def discover(  # noqa: C901 - the checks of §3, §3.2 and §3.4, in order
        self, domain: str, *, fresh: bool = False
    ) -> DiscoveredCompany:
        """The Company at `domain`, at the newest protocol version compatible with this SDK.

        `poppy.json` is the document of the version the Company prefers; when another of
        its `supported_versions` is the one chosen, that version's document is fetched
        and used instead (§3.4). `fresh` reads `poppy.json` again, not a cached copy:
        after `version_unsupported`, when the Personal Agent chooses again.
        """

        requested_domain = self._normalize_domain(domain)
        discovery_url = f"https://{requested_domain}/.well-known/poppy.json"
        if fresh:
            await self._cache.delete(f"pap.metadata:{discovery_url}")
        document_data, final_url = await self._get_json(
            discovery_url, document=self.reads_no_document
        )
        # A redirect may change host, but only a document at the well-known path itself,
        # with no query, speaks for a domain: not an upload elsewhere on it (§3, §9.3).
        if final_url.path != "/.well-known/poppy.json" or final_url.query:
            raise DiscoveryError(
                "invalid_discovery_location",
                "Discovery redirects must end at /.well-known/poppy.json with no query",
            )
        if isinstance(document_data, dict) and self._chosen(document_data) is None:
            # Neither its own version nor one it links to is compatible with one this
            # SDK implements: none of the documents is used (§3.1, §3.4).
            raise DiscoveryError(
                "unsupported_protocol_version",
                "poppy.json follows no protocol version this personal agent supports",
            )
        try:
            document = DiscoveryDocument.model_validate(document_data, context=self._context)
        except ValidationError as exc:
            raise ProtocolValidationError(
                "invalid_discovery_document", "poppy.json failed protocol validation"
            ) from exc

        # The document speaks for the host that served it, after redirects, compared
        # ignoring case and nothing else (§3, §3.1).
        served_by = url_domain(str(final_url)) or ""
        if split_domain(served_by)[1] is not None and not self.allow_ports:
            # A Company on another port is used only when configured on purpose (§3.1).
            raise DiscoveryError(
                "port_not_allowed",
                "The company is served on a port other than 443: allow_ports uses it",
            )
        if document.organization.domain != served_by:
            raise DiscoveryError(
                "organization_domain_mismatch",
                "Discovery organization domain is not the host that served the document",
            )
        chosen = document.choose_version(self.protocol_versions)
        version_document_url: str | None = None
        if chosen is not None and chosen != document.protocol_version:
            version_document_url = document.supported_versions[chosen]
            document = await self._version_document(document, chosen, final_url)

        resource_metadata = await self._domain_resource_metadata(document)
        metadata: OAuthServerMetadata | None = None
        if resource_metadata is None or not resource_metadata.authorization_servers:
            # The only way to no issuer: 404, or metadata that lists none (§3.2).
            if document.needs_issuer:
                raise DiscoveryError(
                    "issuer_not_found",
                    "The company offers sign-in and its domain names no issuer",
                )
        else:
            issuer = self._issuer(document, resource_metadata)
            metadata_data, _ = await self._get_json(_metadata_url(issuer))
            try:
                metadata = OAuthServerMetadata.model_validate(metadata_data)
            except ValidationError as exc:
                raise ProtocolValidationError(
                    "invalid_oauth_metadata", "OAuth server metadata failed validation"
                ) from exc
            # Character for character: no case folding, no trailing-slash trimming (§3.2).
            if metadata.issuer != issuer:
                raise DiscoveryError(
                    "issuer_mismatch", "OAuth metadata issuer is not the issuer found"
                )
            # `https://{domain}` exactly, the host ignoring case (§3.2, RFC 9728 §3.3).
            if not metadata.lists_resource(document.organization.domain):
                # The document passed the host check and fails this one: a likely mistake
                # in a first integration. It is used to send an implementation report
                # about it, and for nothing else (§3, §3.5, from 1.1).
                target = implementation_feedback_target(
                    document,
                    document_urls=[
                        str(final_url),
                        *([] if version_document_url is None else [version_document_url]),
                    ],
                    implemented=self.protocol_versions,
                )
                raise DiscoveryError(
                    "domain_not_authorized",
                    "OAuth metadata does not authorize the discovered company domain",
                    details=(
                        {}
                        if target is None
                        else {IMPLEMENTATION_FEEDBACK_DETAIL: target.model_dump(mode="json")}
                    ),
                )

        return DiscoveredCompany(
            discovery_url=str(final_url),
            document=document,
            oauth_metadata=metadata,
            resource_metadata=resource_metadata,
            implemented_versions=tuple(sorted(self.protocol_versions, key=parse_version)),
            version_document_url=version_document_url,
        )

    @property
    def reads_no_document(self) -> bool:
        """Whether a `poppy.json` response whose body isn't a JSON object, such as an HTML
        page with HTTP 200, means the domain has no document (§3, from 1.1):
        `no_discovery_document`, as a 404 says. On when this Personal Agent names a version
        that defines it, such as `DRAFT_PROTOCOL_VERSION`; at 1.0 such a body is
        `invalid_content_type` or `invalid_json`, as before."""

        return any(version_defines(v, NO_DOCUMENT_SINCE) for v in self.protocol_versions)

    @property
    def _context(self) -> dict[str, object]:
        return {PROTOCOL_VERSIONS_CONTEXT: self.protocol_versions}

    def _chosen(self, data: dict[str, object]) -> str | None:
        version = data.get("protocol_version")
        supported = data.get("supported_versions")
        if not isinstance(version, str):
            return None
        others = [v for v in supported if isinstance(v, str)] if isinstance(supported, dict) else []
        return choose_protocol_version(version, others, implemented=self.protocol_versions)

    async def _version_document(
        self, preferred: DiscoveryDocument, version: str, poppy_url: httpx.URL
    ) -> DiscoveryDocument:
        """The document of `version`, one of the preferred document's `supported_versions`
        (§3.4): an HTTPS URL on the host that served `poppy.json`, fetched without
        following a redirect, with `version` as its `protocol_version`, no
        `supported_versions`, the same `organization.domain` and the same issuer."""

        url = preferred.supported_versions[version]
        host = (urlsplit(url).hostname or "").lower().rstrip(".")
        if host != (poppy_url.host or "").lower().rstrip("."):
            raise DiscoveryError(
                "version_document_host",
                "A version's document is on the host that served poppy.json, never another",
            )
        data, final_url = await self._get_json(url, follow_redirects=False)
        if str(final_url) != url:
            raise DiscoveryError(
                "version_document_redirect", "A version's document is served where it is listed"
            )
        mismatch = DiscoveryError(
            "version_document_mismatch",
            "A version's document has the version it is listed under, no supported_versions,"
            " and the Company's domain and issuer",
        )
        if not isinstance(data, dict) or data.get("protocol_version") != version:
            raise mismatch
        try:
            document = DiscoveryDocument.model_validate(data, context=self._context)
        except ValidationError as exc:
            raise ProtocolValidationError(
                "invalid_discovery_document", "A version's document failed protocol validation"
            ) from exc
        named = preferred.auth.issuer if preferred.auth is not None else None
        issuer = document.auth.issuer if document.auth is not None else None
        if (
            document.supported_versions
            or document.organization.domain != preferred.organization.domain
            or issuer != named
        ):
            raise mismatch
        return document

    async def _domain_resource_metadata(
        self, document: DiscoveryDocument
    ) -> ProtectedResourceMetadata | None:
        """The domain's protected resource metadata, which names its issuer (§3.2).

        Its `resource` is exactly `https://{organization.domain}`. `None` for a 404, which
        says the Company has no issuer; any other failure is raised, and never read so.
        """

        resource = f"https://{document.organization.domain}"
        try:
            data, _ = await self._get_json(protected_resource_metadata_url(resource))
        except DiscoveryError as exc:
            if exc.code == "http_error" and exc.status_code == 404:
                return None
            raise
        try:
            metadata = ProtectedResourceMetadata.model_validate(data)
        except ValidationError as exc:
            raise ProtocolValidationError(
                "invalid_resource_metadata", "Protected resource metadata failed validation"
            ) from exc
        if metadata.resource != resource:
            raise DiscoveryError(
                "resource_mismatch",
                "The domain's protected resource metadata names another resource",
            )
        return metadata

    @staticmethod
    def _issuer(document: DiscoveryDocument, metadata: ProtectedResourceMetadata) -> str:
        """The issuer the domain names (§3.1, §3.2).

        One authorization server is the issuer, and `auth.issuer`, if present, names
        it; with several, `auth.issuer` is required and must be one of them.
        """

        servers = metadata.authorization_servers
        named = document.auth.issuer if document.auth is not None else None
        if len(servers) == 1:
            if named is not None and named != servers[0]:
                raise DiscoveryError(
                    "issuer_mismatch", "auth.issuer is not the domain's authorization server"
                )
            return servers[0]
        if named is None:
            raise DiscoveryError(
                "issuer_not_named",
                "The domain lists several authorization servers and auth.issuer names none",
            )
        if named not in servers:
            raise DiscoveryError(
                "issuer_mismatch", "auth.issuer is not one of the domain's authorization servers"
            )
        return named

    async def resource_metadata(
        self, url: str, *, fresh: bool = False
    ) -> ProtectedResourceMetadata | None:
        """The protected resource metadata of the service at `url` (RFC 9728 §3.1), if any.

        `None` when the service publishes none (404), and when its `resource` isn't `url`,
        the URL the metadata URL was derived from: such metadata is treated as absent
        (RFC 9728 §3.3, §4.5). Cached as its headers allow; `fresh` reads it again, after
        a service said the agent's view is stale (§4.5).
        """

        metadata = await self._service_metadata(url, fresh=fresh)
        return metadata if metadata is not None and metadata.resource == url else None

    async def _service_metadata(
        self, url: str, *, fresh: bool = False
    ) -> ProtectedResourceMetadata | None:
        """The metadata at the URL RFC 9728 §3.1 derives from `url`, whatever its `resource`;
        `None` for a 404."""

        metadata_url = protected_resource_metadata_url(url)
        if fresh:
            await self._cache.delete(f"pap.metadata:{metadata_url}")
        try:
            data, _ = await self._get_json(metadata_url)
        except DiscoveryError as exc:
            if exc.code == "http_error" and exc.status_code == 404:
                return None
            raise
        try:
            return ProtectedResourceMetadata.model_validate(data)
        except ValidationError as exc:
            raise ProtocolValidationError(
                "invalid_resource_metadata", "Protected resource metadata failed validation"
            ) from exc

    async def service_resource(
        self, company: DiscoveredCompany, url: str, *, fresh: bool = False
    ) -> str | None:
        """The `resource` to request a token for before calling `url`, or `None` (§4.5).

        A service whose protected resource metadata names a `resource` other than
        `https://{organization.domain}` accepts only tokens issued for it, and its
        `authorization_servers` include the Company's issuer. Without metadata, or
        with the domain's own, the default token works there.
        """

        metadata = await self.service_metadata(company, url, fresh=fresh)
        return None if metadata is None else metadata.resource

    async def service_metadata(
        self, company: DiscoveredCompany, url: str, *, fresh: bool = False
    ) -> ProtectedResourceMetadata | None:
        """The metadata of a service that accepts only tokens issued for it, or `None` (§4.5).

        From 1.1, when the agent uses the Company at a version that defines it
        (`company.session_version`, `SERVICE_METADATA_ERRORS_SINCE`), metadata whose
        `resource` is neither `url` nor
        `https://{organization.domain}` is `service_metadata_unavailable`, as a timeout,
        another error status or invalid metadata already are: the agent doesn't call the
        service signed in until a later fetch succeeds, so the copy is not kept. At 1.0
        such metadata is treated as absent. A 404, or the domain's own metadata, is
        absent at every version: the default token works there.
        """

        strict = version_defines(company.session_version, SERVICE_METADATA_ERRORS_SINCE)
        if not strict:
            metadata = await self.resource_metadata(url, fresh=fresh)
        else:
            metadata = await self._service_metadata(url, fresh=fresh)
            if metadata is not None and metadata.resource not in (url, company.resource):
                await self._cache.delete(f"pap.metadata:{protected_resource_metadata_url(url)}")
                raise DiscoveryError(
                    "service_metadata_unavailable",
                    "The service's protected resource metadata names another resource: "
                    "it is not called signed in until a later fetch succeeds",
                )
        if metadata is None or metadata.resource == company.resource:
            return None
        if company.issuer is None or company.issuer not in metadata.authorization_servers:
            raise DiscoveryError(
                "invalid_resource_metadata",
                "The service's protected resource metadata names another authorization server",
            )
        return metadata

    def _normalize_domain(self, domain: str) -> str:
        value = domain.lower()
        if "://" in value or "/" in value or not value:
            raise DiscoveryError("invalid_domain", "Discovery requires a DNS domain name")
        try:
            host, port = split_domain(value)
        except ValueError as exc:
            raise DiscoveryError("invalid_domain", "Discovery requires a DNS domain name") from exc
        if port is not None and not self.allow_ports:
            raise DiscoveryError(
                "port_not_allowed", "A domain with a port is used only with allow_ports (§3.1)"
            )
        host = host.rstrip(".")
        return host if port is None else f"{host}:{port}"

    async def _get_json(
        self, url: str, *, follow_redirects: bool = True, document: bool = False
    ) -> tuple[object, httpx.URL]:
        """The document at `url`, from `pap.cache` while its `Cache-Control` allows (§3, §3.2)."""

        key = f"pap.metadata:{url}"
        cached = await self._cache.get(key)
        if cached is not None:
            # A copy another reader kept, at 1.0, may be no JSON object: from 1.1 that is no
            # document, read from the cache or not.
            if document and not isinstance(cached.value, dict):
                raise DiscoveryError(
                    "no_discovery_document",
                    "The response is not a JSON object: the domain has no poppy.json",
                    status_code=200,
                )
            return cached.value, httpx.URL(cached.final_url)
        value, final_url, headers = await self._fetch_json(
            url, follow_redirects=follow_redirects, document=document
        )
        await self._cache.put(key, value, final_url=str(final_url), headers=headers)
        return value, final_url

    async def _fetch_json(
        self, url: str, *, follow_redirects: bool = True, document: bool = False
    ) -> tuple[object, httpx.URL, dict[str, str]]:
        """A JSON response. With `document` (`poppy.json` from 1.1, §3), a body that isn't a
        JSON object is `no_discovery_document`, whatever its media type: the domain has no
        document. A JSON object is still read only as `application/json`."""

        content, final_url, headers = await self._fetch(
            url, max_bytes=self._max_bytes, follow_redirects=follow_redirects
        )
        if document:
            try:
                parsed = loads_strict(content)
            except ProtocolValidationError as exc:
                if exc.code != "invalid_json":
                    raise
                parsed = None
            if not isinstance(parsed, dict):
                raise DiscoveryError(
                    "no_discovery_document",
                    "The response is not a JSON object: the domain has no poppy.json",
                    status_code=200,
                )
        content_type = headers.get("content-type", "").split(";", 1)[0].strip()
        if content_type not in {"application/json", "application/poppy+json"}:
            raise DiscoveryError("invalid_content_type", "Discovery response must be JSON")
        return loads_strict(content), final_url, headers

    async def fetch_skill(self, skill: SkillEntry) -> bytes:
        """The artifact of one of a Company's skills, its `digest` verified (§9.4).

        `skill` is one of `SessionTasks.skills`, from the Session's tasks response: its
        `url` is resolved against `tasks.endpoint` and HTTPS, and
        it is fetched as other public metadata is, through the URL safety policy, redirects
        included, with no credential and no Session header, at most `max_skill_bytes`. The
        bytes are the artifact as published: the `SKILL.md` of a `skill-md` entry, or an
        archive, whose extraction, with the proposal's archive safety checks, is the host's.
        A digest that differs is `skill_digest_mismatch`. A skill is Company content
        (§10.1): its scripts run only when the host's configuration allows.
        """

        content, _, _ = await self._fetch(skill.url, max_bytes=self._max_skill_bytes)
        if f"sha256:{hashlib.sha256(content).hexdigest()}" != skill.digest:
            raise DiscoveryError(
                "skill_digest_mismatch", "The skill's content is not what its digest names"
            )
        return content

    async def fetch_api_description(self, api: ApiDescriptor) -> dict[str, Any]:
        """The OpenAPI description an `apis` entry of type `openapi` names (section 7), as a
        JSON object: fetched as other public metadata is, through the URL safety policy,
        redirects included, with no credential and no Session header, at most
        `max_api_description_bytes` (10 MiB by default, the limit upstream's company kit
        reads one at). A longer one is `response_too_large`, a body that is no JSON object
        `invalid_api_description`. The description is Company content (§10.1)."""

        if api.type != "openapi":
            raise DiscoveryError(
                "invalid_api_description", "Only an openapi entry has a description"
            )
        content, _, _ = await self._fetch(api.url, max_bytes=self._max_api_description_bytes)
        try:
            description = loads_strict(content)
        except ValueError as error:
            raise DiscoveryError(
                "invalid_api_description", "The API description is not JSON"
            ) from error
        if not isinstance(description, dict):
            raise DiscoveryError("invalid_api_description", "The API description is not an object")
        return description

    async def _fetch(  # noqa: C901 - one branch per redirect rule
        self, url: str, *, max_bytes: int, follow_redirects: bool = True
    ) -> tuple[bytes, httpx.URL, dict[str, str]]:
        """A public document at `url`, redirects followed within the address rules (§3),
        or refused when `follow_redirects` is off (a version's document, §3.4)."""

        transport = first_contribution(self.reactor, DISCOVERY_TRANSPORTS, "discovery transport")
        policy = first_contribution(self.reactor, URL_SAFETY_POLICIES, "URL safety policy")
        if not isinstance(transport, DiscoveryTransport):
            raise TypeError("PAP discovery transport contribution has an invalid contract")
        if not isinstance(policy, UrlSafetyPolicy):
            raise TypeError("PAP URL safety policy contribution has an invalid contract")
        current = url
        for redirect_count in range(self._max_redirects + 1):
            approved = await policy.assert_safe(current)
            if not isinstance(approved, ApprovedUrl) or approved.url != current:
                raise TypeError("PAP URL safety policy must return the ApprovedUrl it checked")
            response = await transport.get(
                current,
                fetch=MetadataFetch(approved=approved, max_bytes=max_bytes, timeout=self._timeout),
            )

            if response.is_redirect:
                if not follow_redirects:
                    raise DiscoveryError(
                        "version_document_redirect",
                        "A version's document is served where it is listed",
                    )
                if redirect_count == self._max_redirects:
                    raise DiscoveryError("too_many_redirects", "Discovery exceeded redirect limit")
                location = response.headers.get("location")
                if not location:
                    raise DiscoveryError("invalid_redirect", "Discovery redirect has no location")
                current = urljoin(response.url, location)
                continue

            if response.status_code != 200:
                raise DiscoveryError(
                    "http_error",
                    "Discovery endpoint returned an unsuccessful status",
                    status_code=response.status_code,
                )
            if len(response.content) > max_bytes:
                raise DiscoveryError("response_too_large", "Discovery response exceeds size limit")
            return response.content, httpx.URL(response.url), response.headers

        raise AssertionError("redirect loop exited unexpectedly")
