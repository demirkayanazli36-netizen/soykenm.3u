"""URL validation, domain allowlisting, relative resolution, and SSRF protection.

Faithfully ports the security model of Android's ``UrlValidator.kt`` to Python 3.12
and extends it with domain allowlisting, IPv4-mapped IPv6 checks, and credential stripping.
"""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit

ALLOWED_SCHEMES: frozenset[str] = frozenset({"http", "https"})
BLOCKED_HOSTNAMES: frozenset[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata.google.internal",
        "metadata",
    }
)
BLOCKED_HOST_SUFFIXES: tuple[str, ...] = (
    ".local",
    ".internal",
    ".localhost",
    ".home.arpa",
)

# CGNAT 100.64.0.0/10 (RFC 6598)
_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
# Cloud metadata / link-local 169.254.0.0/16
_LINK_LOCAL_V4 = ipaddress.ip_network("169.254.0.0/16")
# Benchmark / documentation ranges
_BENCHMARK_V4 = ipaddress.ip_network("198.18.0.0/15")


@dataclass(frozen=True, slots=True)
class UrlValidationResult:
    """Outcome of a URL security & policy validation check."""

    ok: bool
    normalized_url: str | None = None
    host: str | None = None
    reason: str | None = None


def is_safe_web_url(raw_url: str | None) -> bool:
    """Return True strictly for well-formed http/https URLs with no embedded credentials."""
    if not raw_url or not isinstance(raw_url, str):
        return False
    trimmed = raw_url.strip()
    if not trimmed or any(ch.isspace() for ch in trimmed):
        return False
    try:
        parsed = urlsplit(trimmed)
    except ValueError:
        return False

    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        return False
    if parsed.username is not None or parsed.password is not None:
        return False
    host = parsed.hostname
    if not host or not host.strip():
        return False
    try:
        # Touch port to ensure it is a valid integer 1..65535 when present
        port = parsed.port
        if port is not None and not (1 <= port <= 65535):
            return False
    except ValueError:
        return False
    return True


def extract_host(url: str) -> str:
    """Extract normalized lowercase hostname without leading ``www.``."""
    try:
        host = (urlsplit(url.strip()).hostname or "").lower()
        return host[4:] if host.startswith("www.") else host
    except ValueError:
        return ""


def strip_fragment(url: str) -> str:
    """Remove URL fragment (``#...``) for clean deduplication."""
    return url.strip().split("#", 1)[0]


def resolve_relative_url(base_url: str, relative_or_absolute: str) -> str | None:
    """Resolve a relative manifest or redirect URI safely against a base http(s) URL."""
    if not base_url or not relative_or_absolute:
        return None
    trimmed = relative_or_absolute.strip()
    if not trimmed or not is_safe_web_url(base_url):
        return None
    try:
        resolved = urljoin(base_url.strip(), trimmed)
    except ValueError:
        return None
    return resolved if is_safe_web_url(resolved) else None


def is_domain_allowed(url: str, allowed_domains: Iterable[str] | None) -> bool:
    """Verify that the URL's host matches an entry in ``allowed_domains``.

    Entries match exact hosts or subdomains (e.g., ``example.com`` matches
    ``example.com`` and ``cdn.example.com``, but never ``evilexample.com``).
    If ``allowed_domains`` is None, allowlist enforcement is skipped; if it is an
    empty sequence, all hosts are denied (fail-closed).
    """
    if allowed_domains is None:
        return True
    if not is_safe_web_url(url):
        return False

    host = (urlsplit(url.strip()).hostname or "").lower().rstrip(".")
    if not host:
        return False

    rules = [d.strip().lower().lstrip("*.").rstrip(".") for d in allowed_domains if d and d.strip()]
    if not rules:
        return False

    for domain in rules:
        if host == domain or host.endswith(f".{domain}"):
            return True
    return False


def is_public_ip(ip_str: str) -> bool:
    """Return True strictly if ``ip_str`` is a globally routable public IP address."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False

    # Unwrap IPv4-mapped IPv6 addresses (e.g., ::ffff:127.0.0.1 or ::ffff:169.254.169.254)
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped

    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return False

    if isinstance(ip_obj, ipaddress.IPv4Address):
        if ip_obj in _CGNAT_NETWORK or ip_obj in _LINK_LOCAL_V4 or ip_obj in _BENCHMARK_V4:
            return False
        if ip_obj.packed[0] == 0:
            return False

    return bool(ip_obj.is_global)


def resolve_host_ips(host: str) -> list[str]:
    """Resolve all A/AAAA IP addresses for a hostname using system DNS."""
    infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    ips: list[str] = []
    for info in infos:
        sockaddr = info[4]
        ip = sockaddr[0]
        if ip not in ips:
            ips.append(ip)
    return ips


def validate_outbound_url(
    raw_url: str | None,
    *,
    allowed_domains: Sequence[str] | None = None,
    dns_resolver=resolve_host_ips,
    allow_private_for_testing: bool = False,
) -> UrlValidationResult:
    """Perform full SSRF + scheme + domain allowlist validation before an outbound request.

    ``allow_private_for_testing`` MUST remain False in production. It exists solely so
    unit tests can bind a local ephemeral HTTP server without reaching the public internet.
    """
    if not is_safe_web_url(raw_url):
        return UrlValidationResult(
            ok=False,
            reason="Geçersiz veya güvenli olmayan URL şeması (yalnızca http/https izin verilir).",
        )

    assert raw_url is not None
    normalized = raw_url.strip()
    parsed = urlsplit(normalized)
    host = (parsed.hostname or "").lower().rstrip(".")

    if allowed_domains is not None and not is_domain_allowed(normalized, allowed_domains):
        return UrlValidationResult(
            ok=False,
            host=host,
            reason=f"Alan adı izin listesinde değil: {host}",
        )

    if allow_private_for_testing:
        return UrlValidationResult(ok=True, normalized_url=normalized, host=host)

    # Reject explicit local hostnames before DNS
    if host in BLOCKED_HOSTNAMES or any(host.endswith(suffix) for suffix in BLOCKED_HOST_SUFFIXES):
        return UrlValidationResult(
            ok=False,
            host=host,
            reason=f"SSRF koruması: yerel veya dahili alan adı engellendi ({host}).",
        )

    # Check literal IP addresses directly
    try:
        ipaddress.ip_address(host)
        if not is_public_ip(host):
            return UrlValidationResult(
                ok=False,
                host=host,
                reason=f"SSRF koruması: özel veya yerel IP adresi engellendi ({host}).",
            )
        return UrlValidationResult(ok=True, normalized_url=normalized, host=host)
    except ValueError:
        pass

    # Resolve DNS and verify every returned IP is public
    try:
        resolved_ips = dns_resolver(host)
    except OSError as exc:
        return UrlValidationResult(
            ok=False,
            host=host,
            reason=f"DNS çözümleme başarısız oldu ({host}): {exc}",
        )

    if not resolved_ips:
        return UrlValidationResult(
            ok=False,
            host=host,
            reason=f"Alan adı için geçerli IP çözümlenemedi: {host}",
        )

    for ip_str in resolved_ips:
        if not is_public_ip(ip_str):
            return UrlValidationResult(
                ok=False,
                host=host,
                reason=f"SSRF koruması: {host} özel/yerel IP adresine çözümlendi ({ip_str}).",
            )

    return UrlValidationResult(ok=True, normalized_url=normalized, host=host)
