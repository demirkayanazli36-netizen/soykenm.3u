"""Tests for SSRF protection, URL scheme validation, domain allowlist, and redirect guards."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ENGINE_DIR = Path(__file__).resolve().parents[1]
if str(ENGINE_DIR) not in sys.path:
    sys.path.insert(0, str(ENGINE_DIR))

from manifest_inspector import ManifestInspector, RawHttpResponse
from url_validator import (
    is_domain_allowed,
    is_public_ip,
    is_safe_web_url,
    resolve_relative_url,
    validate_outbound_url,
)


class _RedirectFakeFetcher:
    """In-memory fetcher simulating HTTP redirects to SSRF or unauthorized targets."""

    def __init__(self, responses: dict[str, RawHttpResponse]) -> None:
        self.responses = responses
        self.requested_urls: list[str] = []

    def get_bounded(self, url: str, *, headers: dict[str, str], timeout: float, max_bytes: int) -> RawHttpResponse:
        self.requested_urls.append(url)
        return self.responses[url]


class TestSsrfAndUrlValidator(unittest.TestCase):
    def test_blocks_unsafe_schemes_and_embedded_credentials(self) -> None:
        unsafe_urls = [
            None,
            "",
            "   ",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "data:text/plain;base64,SGVsbG8=",
            "ftp://example.org/stream.m3u8",
            "https://user:secret@example.org/master.m3u8",
            "https://example.org/path with spaces.m3u8",
            "https://example.org:99999/master.m3u8",
        ]
        for url in unsafe_urls:
            with self.subTest(url=url):
                self.assertFalse(is_safe_web_url(url))

    def test_blocks_private_loopback_link_local_cgnat_and_mapped_ipv6(self) -> None:
        blocked_ips = [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.5",
            "192.168.1.100",
            "169.254.169.254",  # AWS / GCP cloud metadata
            "100.64.0.1",       # CGNAT RFC 6598
            "198.18.0.1",       # Benchmark
            "0.0.0.0",
            "224.0.0.1",        # Multicast
            "::1",
            "fc00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:10.0.0.1",
        ]
        for ip in blocked_ips:
            with self.subTest(ip=ip):
                self.assertFalse(is_public_ip(ip))

        self.assertTrue(is_public_ip("93.184.216.34"))
        self.assertTrue(is_public_ip("1.1.1.1"))

    def test_blocks_internal_hostnames_and_metadata_endpoints(self) -> None:
        blocked_urls = [
            "http://localhost/master.m3u8",
            "http://127.0.0.1:8080/master.m3u8",
            "http://169.254.169.254/latest/meta-data/",
            "http://metadata.google.internal/computeMetadata/v1/",
            "https://service.internal/master.m3u8",
            "https://nas.local/video.m3u8",
            "https://router.home.arpa/stream.m3u8",
            "http://[::1]/master.m3u8",
        ]
        for url in blocked_urls:
            with self.subTest(url=url):
                res = validate_outbound_url(url)
                self.assertFalse(res.ok)

    def test_blocks_dns_rebinding_to_private_ip(self) -> None:
        def fake_dns(_host: str) -> list[str]:
            return ["93.184.216.34", "10.0.0.12"]

        res = validate_outbound_url(
            "https://streams.example.org/master.m3u8",
            allowed_domains=["example.org"],
            dns_resolver=fake_dns,
        )
        self.assertFalse(res.ok)
        self.assertIn("SSRF", res.reason or "")

    def test_allows_public_ip_within_domain_allowlist(self) -> None:
        def fake_dns(_host: str) -> list[str]:
            return ["93.184.216.34"]

        res = validate_outbound_url(
            "https://cdn.test-streams.mux.dev/x36xhzz/x36xhzz.m3u8",
            allowed_domains=["test-streams.mux.dev"],
            dns_resolver=fake_dns,
        )
        self.assertTrue(res.ok)
        self.assertEqual(res.host, "cdn.test-streams.mux.dev")

    def test_domain_allowlist_exact_subdomain_and_fail_closed(self) -> None:
        self.assertTrue(is_domain_allowed("https://mux.dev/a.m3u8", ["mux.dev"]))
        self.assertTrue(is_domain_allowed("https://test-streams.mux.dev/a.m3u8", ["mux.dev"]))
        self.assertFalse(is_domain_allowed("https://evilmux.dev/a.m3u8", ["mux.dev"]))
        self.assertFalse(is_domain_allowed("https://mux.dev.evil.org/a.m3u8", ["mux.dev"]))
        # Empty allowlist must fail-closed
        self.assertFalse(is_domain_allowed("https://mux.dev/a.m3u8", []))

    def test_blocks_redirect_to_cloud_metadata_ssrf(self) -> None:
        fetcher = _RedirectFakeFetcher(
            {
                "https://cdn.allowed.example/master.m3u8": RawHttpResponse(
                    status_code=302,
                    headers={"location": "http://169.254.169.254/latest/meta-data/"},
                    body=b"",
                )
            }
        )
        inspector = ManifestInspector(
            fetcher=fetcher,
            dns_resolver=lambda _host: ["93.184.216.34"],
            allow_private_for_testing=False,
        )
        res = inspector.inspect(
            "https://cdn.allowed.example/master.m3u8",
            allowed_domains=None,  # Even without domain allowlist, SSRF guard must block redirect target
        )
        self.assertFalse(res.manifest_accessible)
        self.assertEqual(res.error_code, "SSRF_BLOCKED")
        self.assertEqual(fetcher.requested_urls, ["https://cdn.allowed.example/master.m3u8"])

    def test_blocks_redirect_outside_allowed_domains(self) -> None:
        fetcher = _RedirectFakeFetcher(
            {
                "https://cdn.allowed.example/master.m3u8": RawHttpResponse(
                    status_code=302,
                    headers={"location": "https://untrusted.other.example/evil.m3u8"},
                    body=b"",
                )
            }
        )
        inspector = ManifestInspector(
            fetcher=fetcher,
            dns_resolver=lambda _host: ["93.184.216.34"],
            allow_private_for_testing=False,
        )
        res = inspector.inspect(
            "https://cdn.allowed.example/master.m3u8",
            allowed_domains=["allowed.example"],
        )
        self.assertFalse(res.manifest_accessible)
        self.assertEqual(res.error_code, "DOMAIN_NOT_ALLOWED")
        self.assertEqual(fetcher.requested_urls, ["https://cdn.allowed.example/master.m3u8"])

    def test_resolve_relative_url_rejects_unsafe_target(self) -> None:
        self.assertEqual(
            resolve_relative_url("https://cdn.example.org/hls/master.m3u8", "1080p/index.m3u8"),
            "https://cdn.example.org/hls/1080p/index.m3u8",
        )
        self.assertIsNone(
            resolve_relative_url("https://cdn.example.org/hls/master.m3u8", "javascript:alert(1)")
        )


if __name__ == "__main__":
    unittest.main()
