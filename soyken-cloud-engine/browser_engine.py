"""Playwright Chromium headless stream sniffer (cloud equivalent of BrowserWebView.kt).

Replaces Android's WebView with headless Chromium on Linux/GitHub Actions:
- Enforces SSRF and domain allowlist checks before page navigation and on intercepted routes.
- Captures M3U/M3U8 candidates from live network requests, HTTP response Content-Types,
  and the read-only ``DOM_AND_RESOURCE_SCAN_JS`` script ported from Android.
- Ranks unified Master playlists (SES + GÖRÜNTÜ) ahead of generic media playlists and
  suppresses split single-track audio/video/subtitle sub-playlists.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Protocol

try:
    from playwright.sync_api import sync_playwright  # type: ignore
except ImportError:  # pragma: no cover - optional in minimal test containers
    sync_playwright = None  # type: ignore

from manifest_inspector import (
    DEFAULT_USER_AGENT,
    DOM_AND_RESOURCE_SCAN_JS,
    DetectedStreamCandidate,
    TrackKind,
    detect_stream_from_url,
)
from url_validator import (
    is_domain_allowed,
    is_safe_web_url,
    resolve_host_ips,
    strip_fragment,
    validate_outbound_url,
)


class PlaywrightUnavailableError(RuntimeError):
    """Raised when headless browsing is invoked without Playwright installed."""


@dataclass(frozen=True, slots=True)
class BrowserCaptureResult:
    page_url: str
    page_title: str
    candidates: tuple[DetectedStreamCandidate, ...]
    blocked_requests: tuple[str, ...] = ()
    error: str | None = None


class StreamCaptureCollector:
    """Pure, testable collector for intercepted browser requests, responses, and DOM URLs."""

    def __init__(
        self,
        *,
        allowed_domains: Sequence[str] | None = None,
        only_combined_streams: bool = True,
        include_extra_video_streams: bool = False,
    ) -> None:
        self.allowed_domains = list(allowed_domains) if allowed_domains is not None else None
        self.only_combined_streams = only_combined_streams
        self.include_extra_video_streams = include_extra_video_streams
        self._candidates: dict[str, DetectedStreamCandidate] = {}
        self.blocked_requests: list[str] = []

    def observe(
        self,
        raw_url: str | None,
        *,
        accept_header: str | None = None,
        content_type_header: str | None = None,
    ) -> DetectedStreamCandidate | None:
        if not is_safe_web_url(raw_url):
            return None
        assert raw_url is not None

        if self.allowed_domains is not None and not is_domain_allowed(raw_url, self.allowed_domains):
            self.blocked_requests.append(raw_url)
            return None

        candidate = detect_stream_from_url(
            raw_url,
            accept_header=accept_header,
            content_type_header=content_type_header,
            include_extra_video_streams=self.include_extra_video_streams,
            only_combined_streams=self.only_combined_streams,
        )
        if candidate is None:
            return None

        key = strip_fragment(candidate.url)
        existing = self._candidates.get(key)
        if existing is None or (
            candidate.track_kind == TrackKind.COMBINED_MASTER
            and existing.track_kind != TrackKind.COMBINED_MASTER
        ):
            self._candidates[key] = candidate
        return candidate

    def ranked_candidates(self) -> tuple[DetectedStreamCandidate, ...]:
        """Return deduplicated candidates with COMBINED_MASTER ranked first."""
        priority = {
            TrackKind.COMBINED_MASTER: 0,
            TrackKind.COMBINED_MEDIA: 1,
            TrackKind.VIDEO_ONLY: 2,
            TrackKind.AUDIO_ONLY: 3,
            TrackKind.SUBTITLE_ONLY: 4,
            TrackKind.INVALID: 5,
        }
        return tuple(
            sorted(
                self._candidates.values(),
                key=lambda c: (priority.get(c.track_kind, 9), c.url),
            )
        )


class BrowserEngineProtocol(Protocol):
    def capture_streams(
        self,
        page_url: str,
        *,
        allowed_domains: Sequence[str] | None = None,
        only_combined_streams: bool = True,
        include_extra_video_streams: bool = False,
        wait_after_load_ms: int = 3500,
    ) -> BrowserCaptureResult:
        ...


class PlaywrightBrowserEngine:
    """Headless Chromium sniffer built on Playwright for GitHub Actions Ubuntu runners."""

    def __init__(
        self,
        *,
        navigation_timeout_ms: int = 20_000,
        user_agent: str = DEFAULT_USER_AGENT,
        dns_resolver=resolve_host_ips,
        allow_private_for_testing: bool = False,
    ) -> None:
        self.navigation_timeout_ms = navigation_timeout_ms
        self.user_agent = user_agent
        self.dns_resolver = dns_resolver
        self.allow_private_for_testing = allow_private_for_testing

    def capture_streams(
        self,
        page_url: str,
        *,
        allowed_domains: Sequence[str] | None = None,
        only_combined_streams: bool = True,
        include_extra_video_streams: bool = False,
        wait_after_load_ms: int = 3500,
    ) -> BrowserCaptureResult:
        validation = validate_outbound_url(
            page_url,
            allowed_domains=allowed_domains,
            dns_resolver=self.dns_resolver,
            allow_private_for_testing=self.allow_private_for_testing,
        )
        if not validation.ok:
            return BrowserCaptureResult(
                page_url=page_url,
                page_title="",
                candidates=(),
                error=validation.reason or "URL doğrulaması başarısız.",
            )

        if sync_playwright is None:
            raise PlaywrightUnavailableError(
                "Playwright yüklü değil. Kurulum: `pip install -r requirements.txt && playwright install chromium`"
            )

        collector = StreamCaptureCollector(
            allowed_domains=allowed_domains,
            only_combined_streams=only_combined_streams,
            include_extra_video_streams=include_extra_video_streams,
        )
        page_title = ""

        try:
            with sync_playwright() as p:
                browser = p.chromium.launch(
                    headless=True,
                    args=["--disable-dev-shm-usage", "--autoplay-policy=no-user-gesture-required"],
                )
                try:
                    context = browser.new_context(
                        user_agent=self.user_agent,
                        ignore_https_errors=False,
                    )
                    page = context.new_page()
                    page.set_default_navigation_timeout(self.navigation_timeout_ms)

                    def _route_guard(route) -> None:
                        req_url = route.request.url
                        # Always allow non-http sub-resources like blob:/data: media internals,
                        # but enforce SSRF + domain allowlist on all http/https outbound requests.
                        if req_url.startswith(("http://", "https://")):
                            check = validate_outbound_url(
                                req_url,
                                allowed_domains=allowed_domains,
                                dns_resolver=self.dns_resolver,
                                allow_private_for_testing=self.allow_private_for_testing,
                            )
                            if not check.ok:
                                collector.blocked_requests.append(req_url)
                                route.abort("blockedbyclient")
                                return
                        elif req_url.startswith(("file://", "ftp://", "javascript:")):
                            collector.blocked_requests.append(req_url)
                            route.abort("blockedbyclient")
                            return
                        route.continue_()

                    page.route("**/*", _route_guard)

                    def _on_request(request) -> None:
                        collector.observe(
                            request.url,
                            accept_header=request.headers.get("accept"),
                        )

                    def _on_response(response) -> None:
                        collector.observe(
                            response.url,
                            content_type_header=response.headers.get("content-type"),
                        )

                    page.on("request", _on_request)
                    page.on("response", _on_response)

                    page.goto(page_url, wait_until="domcontentloaded", timeout=self.navigation_timeout_ms)
                    page.wait_for_timeout(wait_after_load_ms)
                    page_title = page.title() or ""

                    dom_urls = page.evaluate(DOM_AND_RESOURCE_SCAN_JS) or []
                    if isinstance(dom_urls, list):
                        for item in dom_urls:
                            if isinstance(item, str):
                                collector.observe(item)
                finally:
                    browser.close()
        except Exception as exc:
            return BrowserCaptureResult(
                page_url=page_url,
                page_title=page_title,
                candidates=collector.ranked_candidates(),
                blocked_requests=tuple(collector.blocked_requests),
                error=f"Playwright tarama hatası: {exc}",
            )

        return BrowserCaptureResult(
            page_url=page_url,
            page_title=page_title,
            candidates=collector.ranked_candidates(),
            blocked_requests=tuple(collector.blocked_requests),
            error=None,
        )
