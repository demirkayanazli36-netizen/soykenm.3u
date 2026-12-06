"""Tests for metadata preservation, duplicate guards, failure URL retention, and dry-run safety."""

from __future__ import annotations

import hashlib
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ENGINE_DIR = Path(__file__).resolve().parents[1]
if str(ENGINE_DIR) not in sys.path:
    sys.path.insert(0, str(ENGINE_DIR))

from playlist_updater import UpdateProposal, apply_updates_to_playlist, parse_m3u_text

FIXTURE_M3U = Path(__file__).resolve().parent / "fixtures" / "sample_series.m3u"


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class TestPlaylistUpdater(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)
        self.playlist = self.tmp_dir / "test.m3u"
        shutil.copy2(FIXTURE_M3U, self.playlist)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_preserves_all_metadata_order_and_player_directives(self) -> None:
        original_doc = parse_m3u_text(self.playlist.read_text(encoding="utf-8"))
        proposal = UpdateProposal(
            source_id="src-s01e01",
            series_name="Açık Test Dizisi",
            season=1,
            episode=1,
            display_title="Açık Test Dizisi S01E01",
            channel_id="open-test-s01e01",
            candidate_url="https://test-streams.mux.dev/x36xhzz/x36xhzz.m3u8",
            publishing_allowed=True,
            manifest_accessible=True,
            media_playable=True,
            is_unified_audio_video=True,
        )

        res = apply_updates_to_playlist(
            self.playlist,
            [proposal],
            dry_run=True,
            base_dir=self.tmp_dir,
        )
        self.assertTrue(res.dry_run)
        self.assertFalse(res.applied)
        self.assertEqual(res.updated_count, 1)
        self.assertEqual(res.original_entry_count, res.resulting_entry_count)
        self.assertIsNone(res.gate_error)

        updated_doc = parse_m3u_text(res.rendered_content)
        self.assertEqual(updated_doc.header_lines, original_doc.header_lines)
        self.assertEqual(len(updated_doc.entries), len(original_doc.entries))

        for orig, new in zip(original_doc.entries, updated_doc.entries):
            self.assertEqual(orig.extinf_line, new.extinf_line)
            self.assertEqual(orig.extra_directives, new.extra_directives)
            self.assertEqual(orig.leading_comments, new.leading_comments)
            self.assertEqual(orig.attributes, new.attributes)
            self.assertEqual(orig.display_name, new.display_name)
            if orig.index == 0:
                self.assertEqual(new.url, "https://test-streams.mux.dev/x36xhzz/x36xhzz.m3u8")
            else:
                self.assertEqual(new.url, orig.url)

    def test_preserves_old_url_on_validation_failure_or_unauthorized_source(self) -> None:
        proposals = [
            UpdateProposal(
                source_id="fail-404",
                series_name="Açık Test Dizisi",
                season=1,
                episode=1,
                display_title="Açık Test Dizisi S01E01",
                channel_id="open-test-s01e01",
                candidate_url="https://example.org/broken.m3u8",
                publishing_allowed=True,
                manifest_accessible=False,
                media_playable=False,
                is_unified_audio_video=False,
                validation_error="HTTP 404",
            ),
            UpdateProposal(
                source_id="unauth-s01e03",
                series_name="İzinsiz Örnek Kaynak",
                season=1,
                episode=3,
                display_title="İzinsiz Örnek Kaynak S01E03",
                channel_id="unpermitted-s01e03",
                candidate_url="https://example.org/new-master.m3u8",
                publishing_allowed=False,
                manifest_accessible=True,
                media_playable=True,
                is_unified_audio_video=True,
            ),
        ]
        res = apply_updates_to_playlist(self.playlist, proposals, dry_run=True, base_dir=self.tmp_dir)
        self.assertEqual(res.updated_count, 0)
        self.assertEqual(res.preserved_on_failure_count, 2)
        self.assertEqual(res.records[0].action, "PRESERVED_OLD_URL")
        self.assertEqual(res.records[1].action, "SKIPPED_UNAUTHORIZED")

        parsed = parse_m3u_text(res.rendered_content)
        self.assertEqual(parsed.entries[0].url, "https://example.org/legacy/open-test-s01e01.m3u8")
        self.assertEqual(parsed.entries[3].url, "https://example.org/legacy/unpermitted-s01e03.m3u8")

    def test_prevents_duplicate_source_ids_and_duplicate_url_collisions(self) -> None:
        proposals = [
            UpdateProposal(
                source_id="dup-src",
                series_name="Açık Test Dizisi",
                season=1,
                episode=1,
                display_title="Açık Test Dizisi S01E01",
                channel_id=None,
                candidate_url="https://example.org/verified/shared-url.m3u8",
                publishing_allowed=True,
                manifest_accessible=True,
                media_playable=True,
                is_unified_audio_video=True,
            ),
            # Exact duplicate source_id
            UpdateProposal(
                source_id="dup-src",
                series_name="Açık Test Dizisi",
                season=1,
                episode=2,
                display_title="Açık Test Dizisi S01E02",
                channel_id=None,
                candidate_url="https://example.org/verified/ep2.m3u8",
                publishing_allowed=True,
                manifest_accessible=True,
                media_playable=True,
                is_unified_audio_video=True,
            ),
            # Different source trying to assign the same URL already used by S01E01
            UpdateProposal(
                source_id="dup-url-collision",
                series_name="Açık Test Dizisi",
                season=1,
                episode=2,
                display_title="Açık Test Dizisi S01E02",
                channel_id=None,
                candidate_url="https://example.org/verified/shared-url.m3u8",
                publishing_allowed=True,
                manifest_accessible=True,
                media_playable=True,
                is_unified_audio_video=True,
            ),
        ]
        res = apply_updates_to_playlist(self.playlist, proposals, dry_run=True, base_dir=self.tmp_dir)
        self.assertEqual(res.updated_count, 1)
        self.assertEqual(res.skipped_count, 2)
        self.assertEqual(res.records[0].action, "UPDATED")
        self.assertEqual(res.records[1].action, "SKIPPED_DUPLICATE")
        self.assertEqual(res.records[2].action, "SKIPPED_DUPLICATE")
        self.assertEqual(res.original_entry_count, res.resulting_entry_count)

    def test_dry_run_never_modifies_target_file_on_disk(self) -> None:
        hash_before = _sha256(self.playlist)
        bytes_before = self.playlist.read_bytes()

        proposal = UpdateProposal(
            source_id="dryrun-check",
            series_name="Çukur",
            season=1,
            episode=5,
            display_title="Çukur S01E05",
            channel_id=None,
            candidate_url="https://example.org/verified/cukur-s01e05-master.m3u8",
            publishing_allowed=True,
            manifest_accessible=True,
            media_playable=True,
            is_unified_audio_video=True,
        )
        res = apply_updates_to_playlist(self.playlist, [proposal], dry_run=True, base_dir=self.tmp_dir)
        self.assertEqual(res.updated_count, 1)
        self.assertFalse(res.applied)
        self.assertEqual(_sha256(self.playlist), hash_before)
        self.assertEqual(self.playlist.read_bytes(), bytes_before)

    def test_apply_creates_timestamped_backup_and_updates_atomically(self) -> None:
        backup_dir = self.tmp_dir / "backups"
        original_content = self.playlist.read_text(encoding="utf-8")

        proposal = UpdateProposal(
            source_id="apply-check",
            series_name="Kızıl Goncalar",
            season=2,
            episode=14,
            display_title="Kızıl Goncalar S02E14",
            channel_id=None,
            candidate_url="https://example.org/verified/kizil-s02e14.m3u8",
            publishing_allowed=True,
            manifest_accessible=True,
            media_playable=True,
            is_unified_audio_video=True,
        )
        res = apply_updates_to_playlist(
            self.playlist,
            [proposal],
            dry_run=False,
            backup_dir=backup_dir,
            base_dir=self.tmp_dir,
        )
        self.assertTrue(res.applied)
        self.assertIsNotNone(res.backup_path)
        assert res.backup_path is not None
        self.assertEqual(Path(res.backup_path).read_text(encoding="utf-8"), original_content)

        reloaded = parse_m3u_text(self.playlist.read_text(encoding="utf-8"))
        self.assertEqual(reloaded.entries[5].url, "https://example.org/verified/kizil-s02e14.m3u8")

    def test_blocks_path_traversal_outside_base_dir(self) -> None:
        outside_path = self.tmp_dir.parent / "escaped.m3u"
        with self.assertRaises(ValueError):
            apply_updates_to_playlist(outside_path, [], dry_run=True, base_dir=self.tmp_dir)


if __name__ == "__main__":
    unittest.main()
