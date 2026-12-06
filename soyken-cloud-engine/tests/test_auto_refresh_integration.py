"""End-to-end integration tests for SOYKEN AUTO REFRESH 2.0 orchestrator in dry-run mode."""

from __future__ import annotations

import hashlib
import http.server
import json
import shutil
import socketserver
import sys
import tempfile
import threading
import unittest
from pathlib import Path

ENGINE_DIR = Path(__file__).resolve().parents[1]
if str(ENGINE_DIR) not in sys.path:
    sys.path.insert(0, str(ENGINE_DIR))

from auto_refresh import run_auto_refresh
from browser_engine import BrowserCaptureResult
from manifest_inspector import DetectedStreamCandidate, ManifestInspector, StreamType, TrackKind
from playlist_updater import parse_m3u_text

FIXTURE_M3U = Path(__file__).resolve().parent / "fixtures" / "sample_series.m3u"

MASTER_EP1 = """#EXTM3U
#EXT-X-VERSION:3
#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID="aud",NAME="TR",DEFAULT=YES,URI="audio.m3u8"
#EXT-X-STREAM-INF:BANDWIDTH=2800000,RESOLUTION=1920x1080,CODECS="avc1.640028,mp4a.40.2",AUDIO="aud"
var_ep1.m3u8
"""

MASTER_EP2 = """#EXTM3U
#EXT-X-VERSION:3
#EXT-X-STREAM-INF:BANDWIDTH=2400000,RESOLUTION=1280x720,CODECS="avc1.4d401f,mp4a.40.2"
var_ep2.m3u8
"""

VARIANT_PLAYLIST = """#EXTM3U
#EXT-X-VERSION:3
#EXT-X-TARGETDURATION:6
#EXTINF:6.0,
chunk.ts
#EXT-X-ENDLIST
"""

AUDIO_PLAYLIST = """#EXTM3U
#EXT-X-VERSION:3
#EXT-X-TARGETDURATION:6
#EXTINF:6.0,
audio.aac
#EXT-X-ENDLIST
"""

MPEG_TS_CHUNK = b"\x47\x40\x00\x10" + (b"\x01" * 184)


class _ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class _IntegrationHandler(http.server.BaseHTTPRequestHandler):
    hit_paths: list[str] = []

    def log_message(self, format, *args):  # noqa: A002
        return

    def do_GET(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        type(self).hit_paths.append(path)

        if path == "/ep1/master.m3u8":
            self._send(200, "application/vnd.apple.mpegurl", MASTER_EP1.encode("utf-8"))
        elif path == "/ep1/var_ep1.m3u8":
            self._send(200, "application/vnd.apple.mpegurl", VARIANT_PLAYLIST.encode("utf-8"))
        elif path == "/ep1/audio.m3u8":
            self._send(200, "application/vnd.apple.mpegurl", AUDIO_PLAYLIST.encode("utf-8"))
        elif path == "/ep1/chunk.ts":
            self._send(200, "video/mp2t", MPEG_TS_CHUNK)
        elif path == "/ep2/master.m3u8":
            self._send(200, "application/vnd.apple.mpegurl", MASTER_EP2.encode("utf-8"))
        elif path == "/ep2/var_ep2.m3u8":
            self._send(200, "application/vnd.apple.mpegurl", VARIANT_PLAYLIST.encode("utf-8"))
        elif path == "/ep2/chunk.ts":
            self._send(200, "video/mp2t", MPEG_TS_CHUNK)
        elif path == "/cukur/forbidden.m3u8":
            self._send(403, "text/plain", b"Forbidden")
        elif path == "/kizil/notfound.m3u8":
            self._send(404, "text/plain", b"Not Found")
        elif path == "/unpermitted/master.m3u8":
            self._send(200, "application/vnd.apple.mpegurl", MASTER_EP2.encode("utf-8"))
        else:
            self._send(404, "text/plain", b"Not Found")

    def _send(self, code: int, ctype: str, body: bytes) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _StubBrowserEngine:
    """Stub browser engine returning a verified Master candidate for page_sniff testing."""

    def __init__(self, master_url: str) -> None:
        self.master_url = master_url

    def capture_streams(
        self,
        page_url: str,
        *,
        allowed_domains=None,
        only_combined_streams: bool = True,
        include_extra_video_streams: bool = False,
        wait_after_load_ms: int = 3500,
    ) -> BrowserCaptureResult:
        return BrowserCaptureResult(
            page_url=page_url,
            page_title="Test Player Page",
            candidates=(
                DetectedStreamCandidate(
                    url=self.master_url,
                    stream_type=StreamType.M3U8,
                    host="127.0.0.1",
                    quality_hint="MASTER",
                    track_kind=TrackKind.COMBINED_MASTER,
                ),
            ),
        )


class TestAutoRefreshIntegration(unittest.TestCase):
    server: _ThreadingHTTPServer
    thread: threading.Thread
    base_url: str

    @classmethod
    def setUpClass(cls) -> None:
        cls.server = _ThreadingHTTPServer(("127.0.0.1", 0), _IntegrationHandler)
        port = cls.server.server_address[1]
        cls.base_url = f"http://127.0.0.1:{port}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def test_end_to_end_dry_run_preserves_main_playlist_and_generates_reports(self) -> None:
        _IntegrationHandler.hit_paths.clear()

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            playlist_file = tmp_dir / "sample_series.m3u"
            shutil.copy2(FIXTURE_M3U, playlist_file)
            original_hash = hashlib.sha256(playlist_file.read_bytes()).hexdigest()

            sources_file = tmp_dir / "sources.json"
            sources_payload = {
                "schema_version": "2.0",
                "sources": [
                    {
                        "source_id": "ep1-direct-ok",
                        "display_title": "Açık Test Dizisi S01E01",
                        "series_name": "Açık Test Dizisi",
                        "season": 1,
                        "episode": 1,
                        "channel_id": "open-test-s01e01",
                        "resolution_mode": "direct_m3u8",
                        "target_url": f"{self.base_url}/ep1/master.m3u8",
                        "allowed_domains": ["127.0.0.1"],
                        "publishing_allowed": True,
                    },
                    {
                        "source_id": "ep2-browser-ok",
                        "display_title": "Açık Test Dizisi S01E02",
                        "series_name": "Açık Test Dizisi",
                        "season": 1,
                        "episode": 2,
                        "channel_id": "open-test-s01e02",
                        "resolution_mode": "page_sniff",
                        "target_url": f"{self.base_url}/watch/ep2",
                        "allowed_domains": ["127.0.0.1"],
                        "publishing_allowed": True,
                    },
                    {
                        "source_id": "unpermitted-skip",
                        "display_title": "İzinsiz Örnek Kaynak S01E03",
                        "series_name": "İzinsiz Örnek Kaynak",
                        "season": 1,
                        "episode": 3,
                        "channel_id": "unpermitted-s01e03",
                        "resolution_mode": "direct_m3u8",
                        "target_url": f"{self.base_url}/unpermitted/master.m3u8",
                        "allowed_domains": ["127.0.0.1"],
                        "publishing_allowed": False,
                    },
                    {
                        "source_id": "cukur-403",
                        "display_title": "Çukur 1. Sezon 5. Bölüm",
                        "series_name": "Çukur",
                        "season": 1,
                        "episode": 5,
                        "channel_id": None,
                        "resolution_mode": "direct_m3u8",
                        "target_url": f"{self.base_url}/cukur/forbidden.m3u8",
                        "allowed_domains": ["127.0.0.1"],
                        "publishing_allowed": True,
                    },
                    {
                        "source_id": "kizil-404",
                        "display_title": "Kızıl Goncalar 2. Sezon 14. Bölüm",
                        "series_name": "Kızıl Goncalar",
                        "season": 2,
                        "episode": 14,
                        "channel_id": None,
                        "resolution_mode": "direct_m3u8",
                        "target_url": f"{self.base_url}/kizil/notfound.m3u8",
                        "allowed_domains": ["127.0.0.1"],
                        "publishing_allowed": True,
                    },
                    {
                        "source_id": "wrong-episode-s01e99",
                        "display_title": "Açık Test Dizisi S01E99",
                        "series_name": "Açık Test Dizisi",
                        "season": 1,
                        "episode": 99,
                        "channel_id": None,
                        "resolution_mode": "direct_m3u8",
                        "target_url": f"{self.base_url}/ep1/master.m3u8",
                        "allowed_domains": ["127.0.0.1"],
                        "publishing_allowed": True,
                    },
                ],
            }
            sources_file.write_text(json.dumps(sources_payload, ensure_ascii=False, indent=2), encoding="utf-8")

            backup_dir = tmp_dir / "backups"
            report_dir = tmp_dir / "reports"

            report, update_res = run_auto_refresh(
                playlist_path=playlist_file,
                sources_path=sources_file,
                dry_run=True,
                backup_dir=backup_dir,
                report_dir=report_dir,
                base_dir=tmp_dir,
                inspector=ManifestInspector(allow_private_for_testing=True),
                browser_engine=_StubBrowserEngine(f"{self.base_url}/ep2/master.m3u8"),
            )

            # Main M3U file MUST remain byte-for-byte identical in dry-run mode
            self.assertEqual(hashlib.sha256(playlist_file.read_bytes()).hexdigest(), original_hash)
            self.assertTrue(report.dry_run)
            self.assertFalse(report.applied)
            self.assertEqual(report.updated_count, 2)
            self.assertEqual(report.preserved_on_failure_count, 3)  # unpermitted + 403 + 404
            self.assertEqual(report.skipped_count, 1)  # wrong episode S01E99
            self.assertEqual(report.original_entry_count, report.resulting_entry_count)
            self.assertIsNone(report.gate_error)

            # Unpermitted source must NEVER even be fetched over the network
            self.assertNotIn("/unpermitted/master.m3u8", _IntegrationHandler.hit_paths)

            # Reports & dry-run preview & snapshot backup exist
            self.assertTrue((report_dir / "change-report.json").is_file())
            self.assertTrue((report_dir / "change-report.md").is_file())
            preview_path = report_dir / "dryrun-preview.m3u"
            self.assertTrue(preview_path.is_file())
            self.assertIsNotNone(report.backup_path)
            assert report.backup_path is not None
            self.assertTrue(Path(report.backup_path).is_file())

            # Preview M3U has updated URLs for EP1 & EP2, preserved old URLs for failed/unpermitted items
            preview_doc = parse_m3u_text(preview_path.read_text(encoding="utf-8"))
            self.assertEqual(preview_doc.entries[0].url, f"{self.base_url}/ep1/master.m3u8")
            self.assertEqual(preview_doc.entries[1].url, f"{self.base_url}/ep2/master.m3u8")
            self.assertEqual(preview_doc.entries[3].url, "https://example.org/legacy/unpermitted-s01e03.m3u8")
            self.assertEqual(preview_doc.entries[4].url, "https://example.org/legacy/cukur-s01e05.m3u8")
            self.assertEqual(preview_doc.entries[5].url, "https://example.org/legacy/kizil-goncalar-s02e14.m3u8")


if __name__ == "__main__":
    unittest.main()
