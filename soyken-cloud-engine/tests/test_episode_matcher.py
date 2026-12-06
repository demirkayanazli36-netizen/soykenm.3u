"""Tests for Turkish-aware series/season/episode matching and wrong-episode blocking."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ENGINE_DIR = Path(__file__).resolve().parents[1]
if str(ENGINE_DIR) not in sys.path:
    sys.path.insert(0, str(ENGINE_DIR))

from episode_matcher import (
    MatchStatus,
    compare_episode_identifiers,
    find_exact_playlist_match,
    parse_episode_identifier,
)


class TestEpisodeMatcher(unittest.TestCase):
    def test_parses_turkish_and_international_season_episode_formats(self) -> None:
        cases = [
            ("Açık Test Dizisi S01E05 [1080p]", "acik test dizisi", 1, 5),
            ("Çukur 1. Sezon 5. Bölüm FHD TR Dublaj", "cukur", 1, 5),
            ("Kızıl Goncalar Sezon 2 - 14. Bölüm", "kizil goncalar", 2, 14),
            ("Şahsiyet 2x08 (HD)", "sahsiyet", 2, 8),
            ("İstanbullu Gelin Season 3 Episode 12", "istanbullu gelin", 3, 12),
        ]
        for raw, expected_key, expected_season, expected_ep in cases:
            with self.subTest(raw=raw):
                ident = parse_episode_identifier(raw)
                self.assertEqual(ident.series_key, expected_key)
                self.assertEqual(ident.season, expected_season)
                self.assertEqual(ident.episode, expected_ep)

    def test_matches_identical_episode_across_different_naming_formats(self) -> None:
        target = parse_episode_identifier(
            "Çukur",
            explicit_series="Çukur",
            explicit_season=1,
            explicit_episode=5,
        )
        playlist_entry = parse_episode_identifier("Cukur 1. Sezon 5. Bolum [1080p]")
        self.assertEqual(compare_episode_identifiers(target, playlist_entry), MatchStatus.EXACT_MATCH)

    def test_blocks_wrong_episode_in_same_season(self) -> None:
        target = parse_episode_identifier("Açık Test Dizisi S01E05")
        playlist_ids = [
            parse_episode_identifier("Açık Test Dizisi S01E01"),
            parse_episode_identifier("Açık Test Dizisi S01E04"),
            parse_episode_identifier("Açık Test Dizisi S01E06"),
        ]
        evaluation = find_exact_playlist_match(target, playlist_ids)
        self.assertEqual(evaluation.status, MatchStatus.WRONG_EPISODE)
        self.assertIsNone(evaluation.matched_index)

    def test_blocks_wrong_season_with_same_episode_number(self) -> None:
        target = parse_episode_identifier("Açık Test Dizisi S02E01")
        playlist_ids = [
            parse_episode_identifier("Açık Test Dizisi S01E01"),
            parse_episode_identifier("Açık Test Dizisi S01E02"),
        ]
        evaluation = find_exact_playlist_match(target, playlist_ids)
        self.assertEqual(evaluation.status, MatchStatus.WRONG_SEASON)
        self.assertIsNone(evaluation.matched_index)

    def test_blocks_partial_series_name_collision(self) -> None:
        target = parse_episode_identifier("Kurtlar Vadisi S01E01")
        playlist_ids = [parse_episode_identifier("Kurtlar Vadisi Pusu S01E01")]
        evaluation = find_exact_playlist_match(target, playlist_ids)
        self.assertEqual(evaluation.status, MatchStatus.NO_MATCH)
        self.assertIsNone(evaluation.matched_index)

    def test_blocks_seasonless_ambiguous_episode_match(self) -> None:
        target = parse_episode_identifier("Çukur 5. Bölüm")
        playlist_ids = [parse_episode_identifier("Çukur 1. Sezon 5. Bölüm")]
        evaluation = find_exact_playlist_match(target, playlist_ids)
        self.assertEqual(evaluation.status, MatchStatus.AMBIGUOUS)
        self.assertIsNone(evaluation.matched_index)

    def test_blocks_duplicate_entries_in_playlist_as_ambiguous(self) -> None:
        target = parse_episode_identifier("Açık Test Dizisi S01E01")
        playlist_ids = [
            parse_episode_identifier("Açık Test Dizisi S01E01"),
            parse_episode_identifier("Açık Test Dizisi 1. Sezon 1. Bölüm"),
        ]
        evaluation = find_exact_playlist_match(target, playlist_ids)
        self.assertEqual(evaluation.status, MatchStatus.AMBIGUOUS)
        self.assertEqual(evaluation.candidate_indices, (0, 1))

    def test_episodic_item_never_overrides_wrong_episode_even_with_same_channel_id(self) -> None:
        target = parse_episode_identifier("Açık Test Dizisi S01E02")
        playlist_ids = [parse_episode_identifier("Açık Test Dizisi S01E01")]
        evaluation = find_exact_playlist_match(
            target,
            playlist_ids,
            target_channel_id="same-id",
            playlist_channel_ids=["same-id"],
        )
        self.assertEqual(evaluation.status, MatchStatus.WRONG_EPISODE)
        self.assertIsNone(evaluation.matched_index)


if __name__ == "__main__":
    unittest.main()
