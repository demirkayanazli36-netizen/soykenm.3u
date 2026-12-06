"""HLS / M3U stream detection, manifest inspection, and playability verification.

Ports Android's ``StreamDetector.kt`` and ``ManifestInspector.kt`` to Python 3.12
with HTTPX as the primary HTTP engine, strict per-hop SSRF + domain-allowlist
validation, response-size bounding, and two-tier verification that explicitly
separates:
  1. Manifest accessibility (HTTP 200 + valid #EXTM3U / #EXT-X- structure)
  2. Actual media playability (variant manifest + first media segment probe)
"""

from __future__ import annotations

import re
import socket
import urllib.error
import urllib.request
from collections.abc import Sequence
from dataclasses import dataclass, field
from enum import Enum
from typing import Protocol
from urllib.parse import urlsplit

try:
    import httpx  # type: ignore
except ImportError:  # pragma: no cover - fallback for minimal test environments
    httpx = None  # type: ignore

from url_validator import (
    extract_host,
    is_safe_web_url,
    resolve_host_ips,
    resolve_relative_url,
    strip_fragment,
    validate_outbound_url,
)

UNIFIED_AUDIO_VIDEO_HINT = "SES + GÖRÜNTÜ"
MAX_MANIFEST_BYTES = 256 * 1024  # 256 KB safety limit
MAX_SEGMENT_PROBE_BYTES = 64 * 1024  # 64 KB cap for playability probe
MAX_REDIRECT_HOPS = 4
DEFAULT_TIMEOUT_SECONDS = 8.0
DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
)


class StreamType(str, Enum):
    M3U8 = "M3U8"
    M3U = "M3U"
    MPD = "MPD"
    MP4 = "MP4"


class TrackKind(str, Enum):
    COMBINED_MASTER = "COMBINED_MASTER"
    COMBINED_MEDIA = "COMBINED_MEDIA"
    VIDEO_ONLY = "VIDEO_ONLY"
    AUDIO_ONLY = "AUDIO_ONLY"
    SUBTITLE_ONLY = "SUBTITLE_ONLY"
    INVALID = "INVALID"


@dataclass(frozen=True, slots=True)
class DetectedStreamCandidate:
    url: str
    stream_type: StreamType
    host: str
    quality_hint: str | None
    track_kind: TrackKind = TrackKind.COMBINED_MEDIA


@dataclass(frozen=True, slots=True)
class HlsVariant:
    url: str
    resolution: str | None
    bandwidth_kbps: int | None
    codecs: str | None
    has_separate_audio_group: bool = False


@dataclass(frozen=True, slots=True)
class SegmentProbeResult:
    probed_url: str | None
    http_status: int | None
    content_type: str | None
    bytes_read: int
    playable: bool
    reason: str


@dataclass(frozen=True, slots=True)
class ManifestInfo:
    source_url: str
    final_url: str
    http_status: int
    is_master_playlist: bool
    is_live_stream: bool
    has_separate_audio_tracks: bool
    detected_track_kind: TrackKind
    variants: tuple[HlsVariant, ...]
    audio_track_urls: tuple[str, ...]
    subtitle_track_urls: tuple[str, ...]
    child_track_urls: frozenset[str]
    segment_urls: tuple[str, ...]
    segment_count: int
    content_type: str | None
    raw_preview_lines: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class ManifestInspectionResult:
    """Explicitly separates manifest reachability from actual media playability."""

    source_url: str
    final_url: str
    manifest_accessible: bool
    media_playable: bool
    is_unified_audio_video: bool
    http_status: int | None = None
    error_code: str | None = None
    error_message: str | None = None
    info: ManifestInfo | None = None
    variant_probe_url: str | None = None
    segment_probe: SegmentProbeResult | None = None

    @property
    def is_valid_for_update(self) -> bool:
        """True only when manifest is valid, playable, and unified audio+video."""
        return (
            self.manifest_accessible
            and self.media_playable
            and self.is_unified_audio_video
            and self.info is not None
        )


# ---------------------------------------------------------------------------
# Stream URL Classification (ported from StreamDetector.kt)
# ---------------------------------------------------------------------------

M3U8_PATH_REGEX = re.compile(
    r"(\.m3u8(\b|\?|&|#|$)|[?&](format|type|ext|mime)=m3u8(\b|&|$)|/hls/[^\s]*playlist)",
    re.IGNORECASE,
)
M3U_PATH_REGEX = re.compile(
    r"(\.m3u(\b|\?|&|#|$)|[?&](format|type|ext)=m3u(\b|&|$))",
    re.IGNORECASE,
)
MPD_PATH_REGEX = re.compile(r"\.mpd(\b|\?|&|#|$)", re.IGNORECASE)
MP4_PATH_REGEX = re.compile(r"\.mp4(\b|\?|&|#|$)", re.IGNORECASE)
QUALITY_HINT_REGEX = re.compile(
    r"(2160p|4k|1440p|1080p|720p|480p|360p|master|index|live|hd|fhd|uhd)",
    re.IGNORECASE,
)
IGNORED_EXTENSION_REGEX = re.compile(
    r"\.(ts|m4s|m4a|aac|vtt|srt|jpg|jpeg|png|webp|gif|svg|css|js|woff2?|ttf|ico)(\?|$)",
    re.IGNORECASE,
)
AUDIO_ONLY_REGEX = re.compile(
    r"(^|[/_.\-?&])(audio|aud|sound|mp4a|aac|opus|ac3|ec3|stereo|surround|ao|a[0-9]|"
    r"audio[_-]?only|audio[_-]?track|track=audio|type=audio|media[_-]?audio)([/_.\-?&=0-9]|$)",
    re.IGNORECASE,
)
SUBTITLE_OR_AUX_REGEX = re.compile(
    r"(^|[/_.\-?&])(sub|subs|subtitle|subtitles|caption|captions|webvtt|vtt|cc|"
    r"text[_-]?track|track=text|type=subtitle|iframe|iframes|trickplay|thumbnail|"
    r"thumbnails|preview[_-]?sprite)([/_.\-?&=0-9]|$)",
    re.IGNORECASE,
)
VIDEO_ONLY_SUBPLAYLIST_REGEX = re.compile(
    r"((^|[/_.\-?&])(video[_-]?only|vo|v[0-9]|track=video|type=video|chunklist|prog_index|rendition)"
    r"([/_.\-?&=0-9]|$)|/video/[^/]*\.m3u8|[/_-]video[_-]?\d{3,4}p?\.m3u8|[/_-]\d{3,4}x\d{3,4}[^/]*\.m3u8)",
    re.IGNORECASE,
)
MASTER_PLAYLIST_REGEX = re.compile(
    r"(^|[/_.\-?&])(master|manifest|playlist|main|hls_master|multi)([/_.\-?&=]|$)",
    re.IGNORECASE,
)

# Read-only DOM + PerformanceResourceTiming scanner ported directly from StreamDetector.kt
DOM_AND_RESOURCE_SCAN_JS = """
() => {
  try {
    const urls = new Set();
    const pattern = /\\.(m3u8|m3u|mpd|mp4)(\\?|#|&|$)/i;
    const queryPattern = /[?&](format|type|ext)=(m3u8|m3u)/i;

    function consider(raw) {
      if (!raw || typeof raw !== 'string') return;
      const trimmed = raw.trim();
      if (!trimmed || trimmed.startsWith('blob:') || trimmed.startsWith('data:')) return;
      try {
        const resolved = new URL(trimmed, window.location.href).href;
        if ((resolved.startsWith('http://') || resolved.startsWith('https://')) &&
            (pattern.test(resolved) || queryPattern.test(resolved))) {
          urls.add(resolved);
        }
      } catch (e) {}
    }

    document.querySelectorAll('video, source, audio').forEach((el) => {
      consider(el.src);
      consider(el.currentSrc);
      consider(el.getAttribute('src'));
      consider(el.getAttribute('data-src'));
    });

    document.querySelectorAll('a[href]').forEach((el) => {
      consider(el.href);
    });

    if (window.performance && window.performance.getEntriesByType) {
      window.performance.getEntriesByType('resource').forEach((res) => {
        consider(res.name);
      });
    }

    return Array.from(urls).slice(0, 60);
  } catch (e) {
    return [];
  }
}
""".strip()


def classify_track_kind_by_url(clean_url: str) -> TrackKind:
    """Classify a candidate stream URL into unified master/media vs split single-track."""
    try:
        parsed = urlsplit(clean_url)
        path_and_query = parsed.path + (f"?{parsed.query}" if parsed.query else "")
    except ValueError:
        path_and_query = clean_url

    if SUBTITLE_OR_AUX_REGEX.search(path_and_query):
        return TrackKind.SUBTITLE_ONLY
    if AUDIO_ONLY_REGEX.search(path_and_query) and not MASTER_PLAYLIST_REGEX.search(path_and_query):
        return TrackKind.AUDIO_ONLY
    if VIDEO_ONLY_SUBPLAYLIST_REGEX.search(path_and_query) and not MASTER_PLAYLIST_REGEX.search(
        path_and_query
    ):
        return TrackKind.VIDEO_ONLY
    if MASTER_PLAYLIST_REGEX.search(path_and_query):
        return TrackKind.COMBINED_MASTER
    return TrackKind.COMBINED_MEDIA


def is_split_single_track(kind: TrackKind) -> bool:
    return kind in (TrackKind.AUDIO_ONLY, TrackKind.VIDEO_ONLY, TrackKind.SUBTITLE_ONLY, TrackKind.INVALID)


def detect_stream_from_url(
    raw_url: str | None,
    *,
    accept_header: str | None = None,
    content_type_header: str | None = None,
    include_extra_video_streams: bool = False,
    only_combined_streams: bool = True,
) -> DetectedStreamCandidate | None:
    """Detect whether a URL represents an M3U/M3U8 (or optional MPD/MP4) stream."""
    if not is_safe_web_url(raw_url):
        return None
    assert raw_url is not None
    clean_url = strip_fragment(raw_url)
    path_only = urlsplit(clean_url).path or ""

    if IGNORED_EXTENSION_REGEX.search(path_only):
        return None

    accept_lower = (accept_header or "").lower()
    ctype_lower = (content_type_header or "").lower()

    stream_type: StreamType | None = None
    if (
        M3U8_PATH_REGEX.search(clean_url)
        or "mpegurl" in accept_lower
        or "mpegurl" in ctype_lower
    ):
        stream_type = StreamType.M3U8
    elif M3U_PATH_REGEX.search(clean_url):
        stream_type = StreamType.M3U
    elif include_extra_video_streams and MPD_PATH_REGEX.search(clean_url):
        stream_type = StreamType.MPD
    elif include_extra_video_streams and MP4_PATH_REGEX.search(clean_url):
        stream_type = StreamType.MP4

    if stream_type is None:
        return None

    track_kind = classify_track_kind_by_url(clean_url)
    if only_combined_streams and is_split_single_track(track_kind):
        return None

    host = extract_host(clean_url)
    all_hints = [m.group(0).upper() for m in QUALITY_HINT_REGEX.finditer(clean_url)]
    res_hints = [h for h in all_hints if h.endswith("P") or h in ("4K", "UHD", "FHD")]

    if track_kind == TrackKind.COMBINED_MASTER:
        quality_hint: str | None = "MASTER"
    elif track_kind == TrackKind.AUDIO_ONLY:
        quality_hint = "SES"
    elif track_kind == TrackKind.VIDEO_ONLY:
        quality_hint = "GÖRÜNTÜ"
    elif res_hints:
        quality_hint = res_hints[0]
    elif "MASTER" in all_hints:
        quality_hint = "MASTER"
    elif "LIVE" in all_hints:
        quality_hint = "CANLI"
    elif "INDEX" in all_hints:
        quality_hint = "PLAYLIST"
    else:
        quality_hint = all_hints[0] if all_hints else None

    return DetectedStreamCandidate(
        url=clean_url,
        stream_type=stream_type,
        host=host,
        quality_hint=quality_hint,
        track_kind=track_kind,
    )


# ---------------------------------------------------------------------------
# Pluggable Bounded HTTP Fetcher (HTTPX primary, stdlib urllib fallback)
# ---------------------------------------------------------------------------

@dataclass(frozen=True, slots=True)
class RawHttpResponse:
    status_code: int
    headers: dict[str, str]
    body: bytes
    truncated: bool = False


class HttpFetchError(Exception):
    """Raised on network or timeout failure during HTTP fetching."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


class HttpFetcher(Protocol):
    def get_bounded(
        self,
        url: str,
        *,
        headers: dict[str, str],
        timeout: float,
        max_bytes: int,
    ) -> RawHttpResponse:
        ...


class HttpxFetcher:
    """Production HTTPX fetcher with disabled redirects and bounded streaming."""

    def __init__(self, client: object | None = None):
        if httpx is None and client is None:
            raise RuntimeError("httpx paketi yüklü değil. `pip install -r requirements.txt` çalıştırın.")
        self._external_client = client

    def get_bounded(
        self,
        url: str,
        *,
        headers: dict[str, str],
        timeout: float,
        max_bytes: int,
    ) -> RawHttpResponse:
        assert httpx is not None or self._external_client is not None
        client_cm = (
            _NullContext(self._external_client)
            if self._external_client is not None
            else httpx.Client(follow_redirects=False, timeout=timeout)
        )
        try:
            with client_cm as client:
                with client.stream("GET", url, headers=headers, timeout=timeout) as resp:
                    chunks: list[bytes] = []
                    total = 0
                    truncated = False
                    for chunk in resp.iter_bytes(chunk_size=4096):
                        if not chunk:
                            continue
                        remaining = max_bytes - total
                        if remaining <= 0:
                            truncated = True
                            break
                        if len(chunk) > remaining:
                            chunks.append(chunk[:remaining])
                            total += remaining
                            truncated = True
                            break
                        chunks.append(chunk)
                        total += len(chunk)
                    norm_headers = {k.lower(): v for k, v in resp.headers.items()}
                    return RawHttpResponse(
                        status_code=resp.status_code,
                        headers=norm_headers,
                        body=b"".join(chunks),
                        truncated=truncated,
                    )
        except Exception as exc:
            if httpx is not None and isinstance(exc, httpx.TimeoutException):
                raise HttpFetchError("TIMEOUT", f"İstek zaman aşımına uğradı ({timeout}s).") from exc
            if httpx is not None and isinstance(exc, httpx.HTTPError):
                raise HttpFetchError("NETWORK_ERROR", f"HTTPX ağ hatası: {exc}") from exc
            raise HttpFetchError("NETWORK_ERROR", f"Ağ hatası: {exc}") from exc


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class UrllibFetcher:
    """Stdlib fallback fetcher with identical no-redirect and bounded-read semantics."""

    def __init__(self) -> None:
        self._opener = urllib.request.build_opener(_NoRedirectHandler())

    def get_bounded(
        self,
        url: str,
        *,
        headers: dict[str, str],
        timeout: float,
        max_bytes: int,
    ) -> RawHttpResponse:
        req = urllib.request.Request(url=url, headers=headers, method="GET")
        try:
            with self._opener.open(req, timeout=timeout) as resp:
                data, truncated = _read_bounded_stream(resp, max_bytes)
                norm_headers = {k.lower(): v for k, v in resp.headers.items()}
                return RawHttpResponse(
                    status_code=int(getattr(resp, "status", 200)),
                    headers=norm_headers,
                    body=data,
                    truncated=truncated,
                )
        except urllib.error.HTTPError as err:
            data, truncated = _read_bounded_stream(err, min(max_bytes, 4096))
            norm_headers = {k.lower(): v for k, v in err.headers.items()} if err.headers else {}
            return RawHttpResponse(
                status_code=int(err.code),
                headers=norm_headers,
                body=data,
                truncated=truncated,
            )
        except (TimeoutError, socket.timeout) as exc:
            raise HttpFetchError("TIMEOUT", f"İstek zaman aşımına uğradı ({timeout}s).") from exc
        except urllib.error.URLError as exc:
            if isinstance(exc.reason, (TimeoutError, socket.timeout)):
                raise HttpFetchError("TIMEOUT", f"Bağlantı zaman aşımına uğradı ({timeout}s).") from exc
            raise HttpFetchError("NETWORK_ERROR", f"Bağlantı kurulamadı: {exc.reason}") from exc


class _NullContext:
    def __init__(self, obj):
        self._obj = obj

    def __enter__(self):
        return self._obj

    def __exit__(self, *args):
        return False


def _read_bounded_stream(stream, max_bytes: int) -> tuple[bytes, bool]:
    chunks: list[bytes] = []
    total = 0
    truncated = False
    while True:
        to_read = min(4096, max_bytes - total)
        if to_read <= 0:
            peek = stream.read(1)
            truncated = bool(peek)
            break
        block = stream.read(to_read)
        if not block:
            break
        chunks.append(block)
        total += len(block)
    return b"".join(chunks), truncated


def build_default_fetcher() -> HttpFetcher:
    if httpx is not None:
        return HttpxFetcher()
    return UrllibFetcher()


# ---------------------------------------------------------------------------
# Manifest Inspector (ported & expanded from ManifestInspector.kt)
# ---------------------------------------------------------------------------

BANDWIDTH_REGEX = re.compile(r"BANDWIDTH=(\d+)")
RESOLUTION_REGEX = re.compile(r"RESOLUTION=(\d+x\d+)")
CODECS_REGEX = re.compile(r'CODECS="([^"]+)"')
AUDIO_GROUP_REGEX = re.compile(r'AUDIO="([^"]+)"')
URI_ATTR_REGEX = re.compile(r'URI="([^"]+)"')
MEDIA_TYPE_REGEX = re.compile(r"TYPE=([A-Z-]+)")
AUDIO_SEGMENT_REGEX = re.compile(r"\.(aac|m4a|mp3|ac3|ec3|opus)(\?|$)", re.IGNORECASE)
SUBTITLE_SEGMENT_REGEX = re.compile(r"\.(vtt|webvtt|ttml|srt)(\?|$)", re.IGNORECASE)
VIDEO_CODEC_HINT_REGEX = re.compile(r"(avc1|hvc1|hev1|vp09|vp9|av01)", re.IGNORECASE)
AUDIO_CODEC_HINT_REGEX = re.compile(r"(mp4a|ac-3|ec-3|opus|flac)", re.IGNORECASE)


class ManifestInspector:
    """Safely fetches, parses, classifies, and playability-tests M3U/HLS manifests."""

    def __init__(
        self,
        *,
        fetcher: HttpFetcher | None = None,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        max_manifest_bytes: int = MAX_MANIFEST_BYTES,
        max_segment_probe_bytes: int = MAX_SEGMENT_PROBE_BYTES,
        max_redirect_hops: int = MAX_REDIRECT_HOPS,
        user_agent: str = DEFAULT_USER_AGENT,
        dns_resolver=resolve_host_ips,
        allow_private_for_testing: bool = False,
    ) -> None:
        self.fetcher: HttpFetcher = fetcher or build_default_fetcher()
        self.timeout_seconds = timeout_seconds
        self.max_manifest_bytes = max_manifest_bytes
        self.max_segment_probe_bytes = max_segment_probe_bytes
        self.max_redirect_hops = max_redirect_hops
        self.user_agent = user_agent
        self.dns_resolver = dns_resolver
        self.allow_private_for_testing = allow_private_for_testing

    def inspect(
        self,
        raw_url: str,
        *,
        referer_url: str | None = None,
        allowed_domains: Sequence[str] | None = None,
        verify_playability: bool = True,
        only_combined_streams: bool = True,
    ) -> ManifestInspectionResult:
        """Fetch and validate a manifest URL, optionally probing actual media playability."""
        current_url = (raw_url or "").strip()
        fetched, final_url, err_code, err_msg = self._fetch_with_safe_redirects(
            current_url,
            referer_url=referer_url,
            allowed_domains=allowed_domains,
            accept="application/vnd.apple.mpegurl, audio/x-mpegurl, text/plain, */*",
            max_bytes=self.max_manifest_bytes,
        )
        if fetched is None:
            return ManifestInspectionResult(
                source_url=current_url,
                final_url=final_url,
                manifest_accessible=False,
                media_playable=False,
                is_unified_audio_video=False,
                http_status=None,
                error_code=err_code,
                error_message=err_msg,
            )

        if not (200 <= fetched.status_code < 300):
            return ManifestInspectionResult(
                source_url=current_url,
                final_url=final_url,
                manifest_accessible=False,
                media_playable=False,
                is_unified_audio_video=False,
                http_status=fetched.status_code,
                error_code=f"HTTP_{fetched.status_code}",
                error_message=(
                    f"Sunucu HTTP {fetched.status_code} yanıtı döndürdü. "
                    "Manifest erişilebilir değil."
                ),
            )

        if not fetched.body:
            return ManifestInspectionResult(
                source_url=current_url,
                final_url=final_url,
                manifest_accessible=False,
                media_playable=False,
                is_unified_audio_video=False,
                http_status=fetched.status_code,
                error_code="EMPTY_BODY",
                error_message="Sunucudan boş yanıt alındı.",
            )

        text = fetched.body.decode("utf-8", errors="replace")
        content_type = fetched.headers.get("content-type")
        info = self.parse_manifest_content(
            source_url=current_url,
            final_url=final_url,
            content=text,
            http_status=fetched.status_code,
            content_type=content_type,
        )
        if info is None:
            return ManifestInspectionResult(
                source_url=current_url,
                final_url=final_url,
                manifest_accessible=False,
                media_playable=False,
                is_unified_audio_video=False,
                http_status=fetched.status_code,
                error_code="INVALID_MANIFEST",
                error_message="Yanıt standart #EXTM3U / HLS manifest içeriği taşımıyor.",
            )

        is_unified = info.detected_track_kind in (
            TrackKind.COMBINED_MASTER,
            TrackKind.COMBINED_MEDIA,
        )
        if only_combined_streams and not is_unified:
            return ManifestInspectionResult(
                source_url=current_url,
                final_url=final_url,
                manifest_accessible=True,
                media_playable=False,
                is_unified_audio_video=False,
                http_status=fetched.status_code,
                error_code=f"SPLIT_TRACK_{info.detected_track_kind.value}",
                error_message=(
                    f"Akış tek kanallı parça olarak sınıflandırıldı ({info.detected_track_kind.value}); "
                    "ses + görüntü birleşik akış gerekiyor."
                ),
                info=info,
            )

        if not verify_playability:
            return ManifestInspectionResult(
                source_url=current_url,
                final_url=final_url,
                manifest_accessible=True,
                media_playable=False,
                is_unified_audio_video=is_unified,
                http_status=fetched.status_code,
                info=info,
            )

        # Tier 2: Verify real media playability (distinct from manifest accessibility)
        variant_probe_url: str | None = None
        segment_probe: SegmentProbeResult

        if info.is_master_playlist:
            if not info.variants:
                return ManifestInspectionResult(
                    source_url=current_url,
                    final_url=final_url,
                    manifest_accessible=True,
                    media_playable=False,
                    is_unified_audio_video=is_unified,
                    http_status=fetched.status_code,
                    error_code="NO_PLAYABLE_VARIANTS",
                    error_message="Master manifest erişilebilir ancak oynatılabilir video varyantı içermiyor.",
                    info=info,
                )

            # Probe the highest-bandwidth variant playlist, then its first segment
            variant_probe_url = info.variants[0].url
            var_fetched, var_final, var_err_code, var_err_msg = self._fetch_with_safe_redirects(
                variant_probe_url,
                referer_url=referer_url or final_url,
                allowed_domains=allowed_domains,
                accept="application/vnd.apple.mpegurl, audio/x-mpegurl, text/plain, */*",
                max_bytes=self.max_manifest_bytes,
            )
            if var_fetched is None or not (200 <= var_fetched.status_code < 300):
                status = var_fetched.status_code if var_fetched else None
                return ManifestInspectionResult(
                    source_url=current_url,
                    final_url=final_url,
                    manifest_accessible=True,
                    media_playable=False,
                    is_unified_audio_video=is_unified,
                    http_status=fetched.status_code,
                    error_code=var_err_code or f"VARIANT_HTTP_{status}",
                    error_message=(
                        var_err_msg
                        or f"Master manifest erişilebilir ancak alt varyant HTTP {status} döndürdü."
                    ),
                    info=info,
                    variant_probe_url=variant_probe_url,
                )

            var_info = self.parse_manifest_content(
                source_url=variant_probe_url,
                final_url=var_final,
                content=var_fetched.body.decode("utf-8", errors="replace"),
                http_status=var_fetched.status_code,
                content_type=var_fetched.headers.get("content-type"),
            )
            if var_info is None or not var_info.segment_urls:
                return ManifestInspectionResult(
                    source_url=current_url,
                    final_url=final_url,
                    manifest_accessible=True,
                    media_playable=False,
                    is_unified_audio_video=is_unified,
                    http_status=fetched.status_code,
                    error_code="VARIANT_NO_SEGMENTS",
                    error_message="Varyant listesi geçerli medya segmenti içermiyor.",
                    info=info,
                    variant_probe_url=variant_probe_url,
                )

            # If master references separate audio tracks, ensure at least one audio track is valid HLS
            if info.audio_track_urls:
                aud_fetched, aud_final, aud_err_code, aud_err_msg = self._fetch_with_safe_redirects(
                    info.audio_track_urls[0],
                    referer_url=referer_url or final_url,
                    allowed_domains=allowed_domains,
                    accept="application/vnd.apple.mpegurl, audio/x-mpegurl, text/plain, */*",
                    max_bytes=self.max_manifest_bytes,
                )
                aud_info = (
                    self.parse_manifest_content(
                        source_url=info.audio_track_urls[0],
                        final_url=aud_final,
                        content=aud_fetched.body.decode("utf-8", errors="replace"),
                        http_status=aud_fetched.status_code,
                        content_type=aud_fetched.headers.get("content-type"),
                    )
                    if aud_fetched is not None and 200 <= aud_fetched.status_code < 300
                    else None
                )
                if aud_fetched is None or not (200 <= aud_fetched.status_code < 300) or aud_info is None:
                    return ManifestInspectionResult(
                        source_url=current_url,
                        final_url=final_url,
                        manifest_accessible=True,
                        media_playable=False,
                        is_unified_audio_video=is_unified,
                        http_status=fetched.status_code,
                        error_code=aud_err_code or "AUDIO_TRACK_UNREACHABLE",
                        error_message=(
                            aud_err_msg
                            or "Master manifestteki ayrı ses kanalı geçerli veya erişilebilir değil."
                        ),
                        info=info,
                        variant_probe_url=variant_probe_url,
                    )

            segment_probe = self._probe_segment(
                var_info.segment_urls[0],
                referer_url=referer_url or var_final,
                allowed_domains=allowed_domains,
            )
        else:
            if not info.segment_urls:
                return ManifestInspectionResult(
                    source_url=current_url,
                    final_url=final_url,
                    manifest_accessible=True,
                    media_playable=False,
                    is_unified_audio_video=is_unified,
                    http_status=fetched.status_code,
                    error_code="NO_SEGMENTS",
                    error_message="Medya manifesti erişilebilir ancak oynatılabilir segment listelemiyor.",
                    info=info,
                )
            segment_probe = self._probe_segment(
                info.segment_urls[0],
                referer_url=referer_url or final_url,
                allowed_domains=allowed_domains,
            )

        return ManifestInspectionResult(
            source_url=current_url,
            final_url=final_url,
            manifest_accessible=True,
            media_playable=segment_probe.playable,
            is_unified_audio_video=is_unified,
            http_status=fetched.status_code,
            error_code=None if segment_probe.playable else "SEGMENT_UNPLAYABLE",
            error_message=None if segment_probe.playable else segment_probe.reason,
            info=info,
            variant_probe_url=variant_probe_url,
            segment_probe=segment_probe,
        )

    def _probe_segment(
        self,
        segment_url: str,
        *,
        referer_url: str | None,
        allowed_domains: Sequence[str] | None,
    ) -> SegmentProbeResult:
        fetched, final_url, err_code, err_msg = self._fetch_with_safe_redirects(
            segment_url,
            referer_url=referer_url,
            allowed_domains=allowed_domains,
            accept="*/*",
            max_bytes=self.max_segment_probe_bytes,
            extra_headers={"Range": f"bytes=0-{self.max_segment_probe_bytes - 1}"},
        )
        if fetched is None:
            return SegmentProbeResult(
                probed_url=final_url,
                http_status=None,
                content_type=None,
                bytes_read=0,
                playable=False,
                reason=f"Medya segmentine ulaşılamadı ({err_code}): {err_msg}",
            )

        ctype = (fetched.headers.get("content-type") or "").lower()
        if fetched.status_code not in (200, 206):
            return SegmentProbeResult(
                probed_url=final_url,
                http_status=fetched.status_code,
                content_type=ctype,
                bytes_read=len(fetched.body),
                playable=False,
                reason=f"Medya segmenti HTTP {fetched.status_code} döndürdü.",
            )

        if len(fetched.body) == 0:
            return SegmentProbeResult(
                probed_url=final_url,
                http_status=fetched.status_code,
                content_type=ctype,
                bytes_read=0,
                playable=False,
                reason="Medya segmenti boş (0 bayt) döndü.",
            )

        # Guard against soft error pages (HTML returned with HTTP 200)
        head_sample = fetched.body[:128].lstrip().lower()
        if "text/html" in ctype or head_sample.startswith((b"<!doctype html", b"<html")):
            return SegmentProbeResult(
                probed_url=final_url,
                http_status=fetched.status_code,
                content_type=ctype,
                bytes_read=len(fetched.body),
                playable=False,
                reason="Medya segmenti yerine HTML hata sayfası döndü.",
            )

        return SegmentProbeResult(
            probed_url=final_url,
            http_status=fetched.status_code,
            content_type=ctype,
            bytes_read=len(fetched.body),
            playable=True,
            reason="Medya segmenti doğrulandı.",
        )

    def _fetch_with_safe_redirects(
        self,
        raw_url: str,
        *,
        referer_url: str | None,
        allowed_domains: Sequence[str] | None,
        accept: str,
        max_bytes: int,
        extra_headers: dict[str, str] | None = None,
    ) -> tuple[RawHttpResponse | None, str, str | None, str | None]:
        current_url = (raw_url or "").strip()
        safe_referer = (
            referer_url.strip()
            if referer_url and is_safe_web_url(referer_url.strip())
            else None
        )

        for hop in range(self.max_redirect_hops + 1):
            validation = validate_outbound_url(
                current_url,
                allowed_domains=allowed_domains,
                dns_resolver=self.dns_resolver,
                allow_private_for_testing=self.allow_private_for_testing,
            )
            if not validation.ok:
                code = "DOMAIN_NOT_ALLOWED" if "izin listesinde değil" in (validation.reason or "") else "SSRF_BLOCKED"
                return None, current_url, code, validation.reason

            headers = {
                "User-Agent": self.user_agent,
                "Accept": accept,
            }
            if safe_referer and hop == 0:
                headers["Referer"] = safe_referer
            if extra_headers:
                headers.update(extra_headers)

            try:
                resp = self.fetcher.get_bounded(
                    current_url,
                    headers=headers,
                    timeout=self.timeout_seconds,
                    max_bytes=max_bytes,
                )
            except HttpFetchError as err:
                return None, current_url, err.code, err.message

            if 300 <= resp.status_code < 400:
                location = resp.headers.get("location")
                next_url = resolve_relative_url(current_url, location) if location else None
                if not next_url:
                    return (
                        None,
                        current_url,
                        "INVALID_REDIRECT",
                        "Yönlendirilen hedef adres geçersiz veya güvenli değil.",
                    )
                current_url = next_url
                continue

            return resp, current_url, None, None

        return (
            None,
            current_url,
            "TOO_MANY_REDIRECTS",
            f"Yönlendirme sınırı ({self.max_redirect_hops}) aşıldı.",
        )

    def parse_manifest_content(
        self,
        *,
        source_url: str,
        final_url: str | None = None,
        content: str,
        http_status: int = 200,
        content_type: str | None = None,
    ) -> ManifestInfo | None:
        """Pure manifest parser (ports ManifestInspector.kt#parseManifestContent)."""
        base_url = final_url or source_url
        lines = [line.strip() for line in content.splitlines() if line.strip()]
        if not lines:
            return None

        looks_like_m3u = any(
            line.upper().startswith(("#EXTM3U", "#EXTINF", "#EXT-X-"))
            for line in lines
        )
        if not looks_like_m3u:
            return None

        variants = self._parse_master_variants(base_url, lines)
        audio_urls, subtitle_urls, other_media_urls = self._parse_ext_x_media(base_url, lines)
        is_master = bool(variants or audio_urls or subtitle_urls or other_media_urls)
        has_separate_audio = bool(audio_urls) or any(v.has_separate_audio_group for v in variants)

        segment_count = sum(1 for line in lines if line.upper().startswith("#EXTINF"))
        has_end_list = any(line.upper().startswith("#EXT-X-ENDLIST") for line in lines)
        is_vod_tag = any(line.upper() == "#EXT-X-PLAYLIST-TYPE:VOD" for line in lines)
        is_live = (not is_master) and segment_count > 0 and (not has_end_list) and (not is_vod_tag)

        segment_urls: list[str] = []
        if not is_master:
            for line in lines:
                if not line.startswith("#"):
                    resolved = resolve_relative_url(base_url, line)
                    if resolved:
                        segment_urls.append(resolved)

        if is_master:
            detected_kind = self._classify_master_track_kind(variants, audio_urls)
        else:
            detected_kind = self._classify_media_track_kind(base_url, lines)

        all_children = frozenset(
            [v.url for v in variants] + audio_urls + subtitle_urls + other_media_urls
        )

        sorted_variants = tuple(sorted(variants, key=lambda v: v.bandwidth_kbps or 0, reverse=True))

        return ManifestInfo(
            source_url=source_url,
            final_url=base_url,
            http_status=http_status,
            is_master_playlist=is_master,
            is_live_stream=is_live,
            has_separate_audio_tracks=has_separate_audio,
            detected_track_kind=detected_kind,
            variants=sorted_variants,
            audio_track_urls=tuple(dict.fromkeys(audio_urls)),
            subtitle_track_urls=tuple(dict.fromkeys(subtitle_urls)),
            child_track_urls=all_children,
            segment_urls=tuple(segment_urls),
            segment_count=segment_count,
            content_type=content_type,
            raw_preview_lines=tuple(lines[:12]),
        )

    @staticmethod
    def _classify_master_track_kind(
        variants: list[HlsVariant], audio_urls: list[str]
    ) -> TrackKind:
        if not variants and audio_urls:
            return TrackKind.AUDIO_ONLY
        if not variants:
            return TrackKind.SUBTITLE_ONLY
        # If CODECS is present on all variants and none contain video codecs, it's audio-only
        all_have_codecs = all(v.codecs for v in variants)
        if all_have_codecs:
            has_video = any(VIDEO_CODEC_HINT_REGEX.search(v.codecs or "") for v in variants)
            has_audio = any(AUDIO_CODEC_HINT_REGEX.search(v.codecs or "") for v in variants)
            if not has_video and has_audio:
                return TrackKind.AUDIO_ONLY
            # If video-only codec with no audio codec AND no AUDIO group/EXT-X-MEDIA audio
            if has_video and not has_audio and not audio_urls and not any(v.has_separate_audio_group for v in variants):
                return TrackKind.VIDEO_ONLY
        return TrackKind.COMBINED_MASTER

    @staticmethod
    def _parse_ext_x_media(
        base_url: str, lines: list[str]
    ) -> tuple[list[str], list[str], list[str]]:
        audio_urls: list[str] = []
        subtitle_urls: list[str] = []
        other_urls: list[str] = []

        for line in lines:
            upper = line.upper()
            if upper.startswith("#EXT-X-MEDIA:"):
                m_type = MEDIA_TYPE_REGEX.search(line)
                media_type = m_type.group(1).upper() if m_type else ""
                m_uri = URI_ATTR_REGEX.search(line)
                resolved = resolve_relative_url(base_url, m_uri.group(1)) if m_uri else None
                if resolved:
                    if media_type == "AUDIO":
                        audio_urls.append(resolved)
                    elif media_type in ("SUBTITLES", "CLOSED-CAPTIONS"):
                        subtitle_urls.append(resolved)
                    else:
                        other_urls.append(resolved)
            elif upper.startswith("#EXT-X-I-FRAME-STREAM-INF:"):
                m_uri = URI_ATTR_REGEX.search(line)
                resolved = resolve_relative_url(base_url, m_uri.group(1)) if m_uri else None
                if resolved:
                    other_urls.append(resolved)
        return audio_urls, subtitle_urls, other_urls

    @staticmethod
    def _classify_media_track_kind(source_url: str, lines: list[str]) -> TrackKind:
        segment_lines = [ln for ln in lines if not ln.startswith("#")][:10]
        if segment_lines:
            if all(SUBTITLE_SEGMENT_REGEX.search(seg) for seg in segment_lines):
                return TrackKind.SUBTITLE_ONLY
            if all(AUDIO_SEGMENT_REGEX.search(seg) for seg in segment_lines):
                return TrackKind.AUDIO_ONLY
        return classify_track_kind_by_url(source_url)

    @staticmethod
    def _parse_master_variants(base_url: str, lines: list[str]) -> list[HlsVariant]:
        variants: list[HlsVariant] = []
        seen_urls: set[str] = set()
        idx = 0
        while idx < len(lines):
            line = lines[idx]
            if line.upper().startswith("#EXT-X-STREAM-INF:"):
                bw_m = BANDWIDTH_REGEX.search(line)
                res_m = RESOLUTION_REGEX.search(line)
                cod_m = CODECS_REGEX.search(line)
                has_audio_grp = bool(AUDIO_GROUP_REGEX.search(line))

                next_idx = idx + 1
                while next_idx < len(lines) and lines[next_idx].startswith("#"):
                    next_idx += 1

                if next_idx < len(lines):
                    resolved = resolve_relative_url(base_url, lines[next_idx])
                    if resolved and resolved not in seen_urls:
                        seen_urls.add(resolved)
                        bw_kbps = int(bw_m.group(1)) // 1000 if bw_m else None
                        variants.append(
                            HlsVariant(
                                url=resolved,
                                resolution=res_m.group(1) if res_m else None,
                                bandwidth_kbps=bw_kbps,
                                codecs=cod_m.group(1) if cod_m else None,
                                has_separate_audio_group=has_audio_grp,
                            )
                        )
                    idx = next_idx + 1
                    continue
            idx += 1
        return variants
