"""Tests for ManifestInspector, HLS classification, playability probing, timeouts, and StreamCaptureCollector."""

from __future__ import annotations

import http.server
import socketserver
import sys
import threading
import time
import unittest
from pathlib import Path

ENGINE_DIR = Path(__file__).resolve().parents[1]
if str(ENGINE_DIR) not in sys.path:
    sys.path.insert(0, str(ENGINE_DIR))

from browser_engine import PlaywrightBrowserEngine, StreamCaptureCollector
from manifest_inspector import ManifestInspector, TrackKind, detect_stream_from_url

MASTER_HLS_OK = """#EXTM3U
#EXT-X-VERSION:3
#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID="audio-tr",NAME="Türkçe",LANGUAGE="tr",DEFAULT=YES,AUTOSELECT=YES,URI="audio_tr.m3u8"
#EXT-X-MEDIA:TYPE=SUBTITLES,GROUP-ID="subs",NAME="Türkçe Altyazı",LANGUAGE="tr",URI="sub_tr.m3u8"
#EXT-X-STREAM-INF:BANDWIDTH=3500000,RESOLUTION=1920x1080,CODECS="avc1.640028,mp4a.40.2",AUDIO="audio-tr"
variant_1080.m3u8
#EXT-X-STREAM-INF:BANDWIDTH=1800000,RESOLUTION=1280x720,CODECS="avc1.4d401f,mp4a.40.2",AUDIO="audio-tr"
variant_720.m3u8
"""

MASTER_HLS_BROKEN_SEGMENT = """#EXTM3U
#EXT-X-VERSION:3
#EXT-X-STREAM-INF:BANDWIDTH=2500000,RESOLUTION=1280x720,CODECS="avc1.4d401f,mp4a.40.2"
variant_broken_seg.m3u8
"""

MASTER_HLS_HTML_SEGMENT = """#EXTM3U
#EXT-X-VERSION:3
#EXT-X-STREAM-INF:BANDWIDTH=2500000,RESOLUTION=1280x720,CODECS="avc1.4d401f,mp4a.40.2"
variant_html_seg.m3u8
"""

MASTER_VIDEO_ONLY = """#EXTM3U
#EXT-X-VERSION:3
#EXT-X-STREAM-INF:BANDWIDTH=3000000,RESOLUTION=1920x1080,CODECS="avc1.640028"
variant_1080.m3u8
"""

VARIANT_OK = """#EXTM3U
#EXT-X-VERSION:3
#EXT-X-TARGETDURATION:6
#EXT-X-MEDIA-SEQUENCE:0
#EXTINF:6.0,
seg1.ts
#EXT-X-ENDLIST
"""

VARIANT_BROKEN_SEG = """#EXTM3U
#EXT-X-VERSION:3
#EXT-X-TARGETDURATION:6
#EXTINF:6.0,
missing_seg.ts
#EXT-X-ENDLIST
"""

VARIANT_HTML_SEG = """#EXTM3U
#EXT-X-VERSION:3
#EXT-X-TARGETDURATION:6
#EXTINF:6.0,
html_seg.ts
#EXT-X-ENDLIST
"""

AUDIO_ONLY_PLAYLIST = """#EXTM3U
#EXT-X-VERSION:3
#EXT-X-TARGETDURATION:6
#EXTINF:6.0,
chunk_001.aac
#EXTINF:6.0,
chunk_002.aac
#EXT-X-ENDLIST
"""

SUBTITLE_ONLY_PLAYLIST = """#EXTM3U
#EXT-X-VERSION:3
#EXT-X-TARGETDURATION:6
#EXTINF:6.0,
sub_001.vtt
#EXT-X-ENDLIST
"""

# Minimal valid MPEG-TS 188-byte packet starting with sync byte 0x47
MPEG_TS_SAMPLE = b"\x47\x40\x00\x10" + (b"\x00" * 184)


class _ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class _LocalManifestHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):  # noqa: A002 - silence test logs
        return

    def do_GET(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path == "/master.m3u8":
            self._send(200, "application/vnd.apple.mpegurl", MASTER_HLS_OK.encode("utf-8"))
        elif path == "/master_broken_seg.m3u8":
            self._send(200, "application/vnd.apple.mpegurl", MASTER_HLS_BROKEN_SEGMENT.encode("utf-8"))
        elif path == "/master_html_seg.m3u8":
            self._send(200, "application/vnd.apple.mpegurl", MASTER_HLS_HTML_SEGMENT.encode("utf-8"))
        elif path == "/video_only_master.m3u8":
            self._send(200, "application/vnd.apple.mpegurl", MASTER_VIDEO_ONLY.encode("utf-8"))
        elif path == "/variant_1080.m3u8":
            self._send(200, "application/vnd.apple.mpegurl", VARIANT_OK.encode("utf-8"))
        elif path == "/variant_broken_seg.m3u8":
            self._send(200, "application/vnd.apple.mpegurl", VARIANT_BROKEN_SEG.encode("utf-8"))
        elif path == "/variant_html_seg.m3u8":
            self._send(200, "application/vnd.apple.mpegurl", VARIANT_HTML_SEG.encode("utf-8"))
        elif path == "/audio_tr.m3u8":
            self._send(200, "application/vnd.apple.mpegurl", AUDIO_ONLY_PLAYLIST.encode("utf-8"))
        elif path == "/sub_tr.m3u8":
            self._send(200, "application/vnd.apple.mpegurl", SUBTITLE_ONLY_PLAYLIST.encode("utf-8"))
        elif path == "/seg1.ts":
            self._send(200, "video/mp2t", MPEG_TS_SAMPLE)
        elif path == "/html_seg.ts":
            self._send(200, "text/html; charset=utf-8", b"<!DOCTYPE html><html>Blocked</html>")
        elif path == "/invalid.m3u8":
            self._send(200, "text/html", b"<html><body>Not a manifest</body></html>")
        elif path == "/forbidden.m3u8":
            self._send(403, "text/plain", b"Forbidden")
        elif path == "/notfound.m3u8":
            self._send(404, "text/plain", b"Not Found")
        elif path == "/slow.m3u8":
            time.sleep(0.9)
            self._send(200, "application/vnd.apple.mpegurl", VARIANT_OK.encode("utf-8"))
        elif path == "/huge.m3u8":
            payload = "#EXTM3U\n" + ("#EXTINF:6.0,\nseg1.ts\n" * 4000)
            self._send(200, "application/vnd.apple.mpegurl", payload.encode("utf-8"))
        elif path == "/redirect_ok":
            self.send_response(302)
            self.send_header("Location", "/master.m3u8")
            self.end_headers()
        elif path == "/redirect_loop":
            self.send_response(302)
            self.send_header("Location", "/redirect_loop")
            self.end_headers()
        else:
            self._send(404, "text/plain", b"Missing")

    def _send(self, code: int, ctype: str, body: bytes) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except BrokenPipeError:
            pass


class TestManifestInspector(unittest.TestCase):
    server: _ThreadingHTTPServer
    thread: threading.Thread
    base_url: str

    @classmethod
    def setUpClass(cls) -> None:
        cls.server = _ThreadingHTTPServer(("127.0.0.1", 0), _LocalManifestHandler)
        port = cls.server.server_address[1]
        cls.base_url = f"http://127.0.0.1:{port}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def _make_inspector(self, **kwargs) -> ManifestInspector:
        return ManifestInspector(allow_private_for_testing=True, **kwargs)

    def test_valid_master_manifest_with_separate_audio_and_playable_segment(self) -> None:
        inspector = self._make_inspector()
        res = inspector.inspect(
            f"{self.base_url}/master.m3u8",
            allowed_domains=["127.0.0.1"],
            verify_playability=True,
            only_combined_streams=True,
        )
        self.assertTrue(res.is_valid_for_update)
        self.assertTrue(res.manifest_accessible)
        self.assertTrue(res.media_playable)
        self.assertTrue(res.is_unified_audio_video)
        self.assertIsNotNone(res.info)
        assert res.info is not None
        self.assertTrue(res.info.is_master_playlist)
        self.assertTrue(res.info.has_separate_audio_tracks)
        self.assertEqual(res.info.detected_track_kind, TrackKind.COMBINED_MASTER)
        self.assertEqual(len(res.info.variants), 2)
        self.assertEqual(res.info.variants[0].resolution, "1920x1080")
        self.assertEqual(len(res.info.audio_track_urls), 1)
        self.assertEqual(len(res.info.subtitle_track_urls), 1)
        self.assertIsNotNone(res.segment_probe)
        assert res.segment_probe is not None
        self.assertTrue(res.segment_probe.playable)
        self.assertEqual(res.segment_probe.bytes_read, len(MPEG_TS_SAMPLE))

    def test_separates_manifest_accessibility_from_media_playability_on_404_segment(self) -> None:
        inspector = self._make_inspector()
        res = inspector.inspect(
            f"{self.base_url}/master_broken_seg.m3u8",
            allowed_domains=["127.0.0.1"],
        )
        self.assertTrue(res.manifest_accessible)
        self.assertFalse(res.media_playable)
        self.assertFalse(res.is_valid_for_update)
        self.assertEqual(res.error_code, "SEGMENT_UNPLAYABLE")
        self.assertIsNotNone(res.segment_probe)
        assert res.segment_probe is not None
        self.assertEqual(res.segment_probe.http_status, 404)

    def test_rejects_html_soft_error_returned_as_media_segment(self) -> None:
        inspector = self._make_inspector()
        res = inspector.inspect(
            f"{self.base_url}/master_html_seg.m3u8",
            allowed_domains=["127.0.0.1"],
        )
        self.assertTrue(res.manifest_accessible)
        self.assertFalse(res.media_playable)
        self.assertFalse(res.is_valid_for_update)

    def test_classifies_and_rejects_audio_video_subtitle_single_tracks(self) -> None:
        inspector = self._make_inspector()

        audio_res = inspector.inspect(f"{self.base_url}/audio_tr.m3u8", allowed_domains=["127.0.0.1"])
        self.assertTrue(audio_res.manifest_accessible)
        self.assertFalse(audio_res.is_unified_audio_video)
        self.assertEqual(audio_res.error_code, "SPLIT_TRACK_AUDIO_ONLY")

        video_res = inspector.inspect(f"{self.base_url}/video_only_master.m3u8", allowed_domains=["127.0.0.1"])
        self.assertTrue(video_res.manifest_accessible)
        self.assertFalse(video_res.is_unified_audio_video)
        self.assertEqual(video_res.error_code, "SPLIT_TRACK_VIDEO_ONLY")

        sub_res = inspector.inspect(f"{self.base_url}/sub_tr.m3u8", allowed_domains=["127.0.0.1"])
        self.assertTrue(sub_res.manifest_accessible)
        self.assertFalse(sub_res.is_unified_audio_video)
        self.assertEqual(sub_res.error_code, "SPLIT_TRACK_SUBTITLE_ONLY")

    def test_rejects_invalid_manifest_content(self) -> None:
        inspector = self._make_inspector()
        res = inspector.inspect(f"{self.base_url}/invalid.m3u8", allowed_domains=["127.0.0.1"])
        self.assertFalse(res.manifest_accessible)
        self.assertFalse(res.media_playable)
        self.assertEqual(res.error_code, "INVALID_MANIFEST")

    def test_handles_http_403_and_404(self) -> None:
        inspector = self._make_inspector()

        r403 = inspector.inspect(f"{self.base_url}/forbidden.m3u8", allowed_domains=["127.0.0.1"])
        self.assertFalse(r403.manifest_accessible)
        self.assertEqual(r403.http_status, 403)
        self.assertEqual(r403.error_code, "HTTP_403")

        r404 = inspector.inspect(f"{self.base_url}/notfound.m3u8", allowed_domains=["127.0.0.1"])
        self.assertFalse(r404.manifest_accessible)
        self.assertEqual(r404.http_status, 404)
        self.assertEqual(r404.error_code, "HTTP_404")

    def test_handles_timeout(self) -> None:
        inspector = self._make_inspector(timeout_seconds=0.2)
        res = inspector.inspect(f"{self.base_url}/slow.m3u8", allowed_domains=["127.0.0.1"])
        self.assertFalse(res.manifest_accessible)
        self.assertEqual(res.error_code, "TIMEOUT")

    def test_enforces_response_size_bound_and_redirect_limit(self) -> None:
        inspector = self._make_inspector(max_manifest_bytes=1024, max_redirect_hops=2)

        huge = inspector.inspect(
            f"{self.base_url}/huge.m3u8",
            allowed_domains=["127.0.0.1"],
            verify_playability=False,
        )
        self.assertTrue(huge.manifest_accessible)
        assert huge.info is not None
        # Bounded at 1024 bytes so far fewer than 4000 segments were read
        self.assertLess(huge.info.segment_count, 100)

        loop_res = inspector.inspect(f"{self.base_url}/redirect_loop", allowed_domains=["127.0.0.1"])
        self.assertFalse(loop_res.manifest_accessible)
        self.assertEqual(loop_res.error_code, "TOO_MANY_REDIRECTS")

        ok_redir = inspector.inspect(f"{self.base_url}/redirect_ok", allowed_domains=["127.0.0.1"])
        self.assertTrue(ok_redir.is_valid_for_update)
        self.assertEqual(ok_redir.final_url, f"{self.base_url}/master.m3u8")

    def test_stream_capture_collector_ranks_master_first_and_filters_splits(self) -> None:
        collector = StreamCaptureCollector(
            allowed_domains=["cdn.example.org"],
            only_combined_streams=True,
        )
        collector.observe("https://cdn.example.org/hls/audio_only.m3u8")
        collector.observe("https://cdn.example.org/hls/video_1080p.m3u8")
        collector.observe("https://cdn.example.org/hls/subtitles_tr.m3u8")
        collector.observe("https://cdn.example.org/hls/index.m3u8")
        collector.observe("https://cdn.example.org/hls/master.m3u8")
        collector.observe("https://blocked.evil.org/hls/master.m3u8")

        ranked = collector.ranked_candidates()
        self.assertEqual(len(ranked), 2)
        self.assertEqual(ranked[0].url, "https://cdn.example.org/hls/master.m3u8")
        self.assertEqual(ranked[0].track_kind, TrackKind.COMBINED_MASTER)
        self.assertEqual(len(collector.blocked_requests), 1)
        self.assertIsNone(
            detect_stream_from_url("https://cdn.example.org/audio_track.m3u8", only_combined_streams=True)
        )

    def test_browser_engine_blocks_ssrf_before_launching_playwright(self) -> None:
        engine = PlaywrightBrowserEngine()
        res = engine.capture_streams("http://169.254.169.254/latest/meta-data/")
        self.assertEqual(res.candidates, ())
        self.assertIsNotNone(res.error)
        self.assertIn("SSRF", res.error or "")


if __name__ == "__main__":
    unittest.main()
