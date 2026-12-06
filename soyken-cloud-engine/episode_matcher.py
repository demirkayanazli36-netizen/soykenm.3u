"""Strict series, season, and episode parser and matcher for Turkish/international titles.

Designed to prevent wrong-episode or wrong-season overwrites in M3U playlists:
- Normalizes Turkish characters (İ/ı, Ş/ş, Ğ/ğ, Ü/ü, Ö/ö, Ç/ç) deterministically.
- Strips quality/language noise tags (1080p, HD, FHD, 4K, TR Dublaj, Altyazılı, etc.).
- Extracts exact (series_key, season, episode) identifiers.
- Rejects ambiguous, partial, or conflicting season/episode pairs (fail-closed).
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Sequence
from dataclasses import dataclass
from enum import Enum

# Ordered most-specific to least-specific
_SEASON_EPISODE_PATTERNS: tuple[re.Pattern[str], ...] = (
    # S01E05, S1 E5, S01.E05, S01-E05, S01_E05
    re.compile(
        r"(?i)(?:^|[\s._\-(\[])s(?P<season>\d{1,2})[\s._\-]*e(?:p)?(?P<episode>\d{1,4})(?:$|[\s._\-)\]])"
    ),
    # 1x05, 02x14
    re.compile(
        r"(?i)(?:^|[\s._\-(\[])(?P<season>\d{1,2})\s*x\s*(?P<episode>\d{1,4})(?:$|[\s._\-)\]])"
    ),
    # 1. Sezon 5. Bölüm, 2 Sezon 14 Bolum, 1.Sezon 5.Bölüm
    re.compile(
        r"(?i)(?:^|[\s._\-(\[])(?P<season>\d{1,2})\.?\s*sezon[\s._\-:]*(?P<episode>\d{1,4})\.?\s*b[oö]l[uü]m(?:$|[\s._\-)\]])"
    ),
    # Sezon 1 Bölüm 5, Sezon 1 - 5. Bölüm
    re.compile(
        r"(?i)(?:^|[\s._\-(\[])sezon[\s._\-:]*(?P<season>\d{1,2})[\s._\-:]*(?:b[oö]l[uü]m[\s._\-:]*)?(?P<episode>\d{1,4})(?:\.?\s*b[oö]l[uü]m)?(?:$|[\s._\-)\]])"
    ),
    # Season 1 Episode 5
    re.compile(
        r"(?i)(?:^|[\s._\-(\[])season[\s._\-:]*(?P<season>\d{1,2})[\s._\-:]*episode[\s._\-:]*(?P<episode>\d{1,4})(?:$|[\s._\-)\]])"
    ),
)

_EPISODE_ONLY_PATTERNS: tuple[re.Pattern[str], ...] = (
    # 15. Bölüm / 15 Bolum
    re.compile(r"(?i)(?:^|[\s._\-(\[])(?P<episode>\d{1,4})\.?\s*b[oö]l[uü]m(?:$|[\s._\-)\]])"),
    # Bölüm 15
    re.compile(r"(?i)(?:^|[\s._\-(\[])b[oö]l[uü]m[\s._\-:]*(?P<episode>\d{1,4})(?:$|[\s._\-)\]])"),
    # Episode 15 / Ep 15
    re.compile(r"(?i)(?:^|[\s._\-(\[])(?:episode|ep\.?)[\s._\-:]*(?P<episode>\d{1,4})(?:$|[\s._\-)\]])"),
)

# Standalone quality / stream format / release tags to strip from series titles
_NOISE_TOKENS_REGEX = re.compile(
    r"(?i)\b(2160p|1440p|1080p|720p|480p|360p|uhd|fhd|hd|sd|4k|8k|hevc|h264|h265|x264|x265|"
    r"web-dl|webdl|webrip|bluray|hls|m3u8|tr\s*dublaj|dublaj|altyazili|altyazi|turkce|dual|raw|vip|yeni|final|sezon\s*finali)\b"
)
_BRACKETED_NOISE_REGEX = re.compile(r"[\[(][^\]()]{1,30}[\])]")
_NON_ALNUM_REGEX = re.compile(r"[^a-z0-9\s]+")
_MULTI_SPACE_REGEX = re.compile(r"\s+")

_TURKISH_FOLD_MAP = str.maketrans(
    {
        "İ": "i",
        "I": "i",
        "ı": "i",
        "Ş": "s",
        "ş": "s",
        "Ğ": "g",
        "ğ": "g",
        "Ü": "u",
        "ü": "u",
        "Ö": "o",
        "ö": "o",
        "Ç": "c",
        "ç": "c",
    }
)


class MatchStatus(str, Enum):
    EXACT_MATCH = "EXACT_MATCH"
    NO_MATCH = "NO_MATCH"
    WRONG_EPISODE = "WRONG_EPISODE"
    WRONG_SEASON = "WRONG_SEASON"
    AMBIGUOUS = "AMBIGUOUS"


@dataclass(frozen=True, slots=True)
class EpisodeIdentifier:
    """Normalized structural identity of a series episode or channel title."""

    raw_title: str
    series_key: str
    season: int | None
    episode: int | None

    @property
    def is_episodic(self) -> bool:
        return self.episode is not None

    @property
    def canonical_code(self) -> str:
        if self.season is not None and self.episode is not None:
            return f"{self.series_key}::S{self.season:02d}E{self.episode:02d}"
        if self.episode is not None:
            return f"{self.series_key}::E{self.episode:03d}"
        return self.series_key


@dataclass(frozen=True, slots=True)
class MatchEvaluation:
    status: MatchStatus
    matched_index: int | None = None
    reason: str = ""
    candidate_indices: tuple[int, ...] = ()


def normalize_turkish_text(text: str) -> str:
    """Fold Turkish characters and accents into canonical lowercase ASCII."""
    folded = text.translate(_TURKISH_FOLD_MAP).lower()
    decomposed = unicodedata.normalize("NFKD", folded)
    ascii_only = "".join(ch for ch in decomposed if not unicodedata.combining(ch))
    cleaned = _NON_ALNUM_REGEX.sub(" ", ascii_only)
    return _MULTI_SPACE_REGEX.sub(" ", cleaned).strip()


def normalize_series_name(raw_name: str) -> str:
    """Strip release/quality tags and fold Turkish letters into a canonical series key."""
    without_brackets = _BRACKETED_NOISE_REGEX.sub(" ", raw_name)
    folded = without_brackets.translate(_TURKISH_FOLD_MAP).lower()
    decomposed = unicodedata.normalize("NFKD", folded)
    ascii_only = "".join(ch for ch in decomposed if not unicodedata.combining(ch))
    without_noise = _NOISE_TOKENS_REGEX.sub(" ", ascii_only)
    cleaned = _NON_ALNUM_REGEX.sub(" ", without_noise)
    return _MULTI_SPACE_REGEX.sub(" ", cleaned).strip()


def parse_episode_identifier(
    raw_title: str,
    *,
    explicit_series: str | None = None,
    explicit_season: int | None = None,
    explicit_episode: int | None = None,
) -> EpisodeIdentifier:
    """Extract canonical ``(series_key, season, episode)`` from a display title or metadata."""
    text = (raw_title or "").strip()
    season: int | None = explicit_season
    episode: int | None = explicit_episode
    series_part = explicit_series or text

    if explicit_season is None or explicit_episode is None:
        matched_span: tuple[int, int] | None = None
        for pattern in _SEASON_EPISODE_PATTERNS:
            m = pattern.search(text)
            if m:
                if season is None:
                    season = int(m.group("season"))
                if episode is None:
                    episode = int(m.group("episode"))
                matched_span = m.span()
                break

        if episode is None:
            for pattern in _EPISODE_ONLY_PATTERNS:
                m = pattern.search(text)
                if m:
                    episode = int(m.group("episode"))
                    matched_span = m.span()
                    break

        if explicit_series is None and matched_span is not None:
            prefix = text[: matched_span[0]].strip(" -–—|:._")
            suffix = text[matched_span[1] :].strip(" -–—|:._")
            # Prefer prefix (standard "Dizi Adı S01E05"), fall back to full cleaned title
            series_part = prefix if prefix else (suffix if suffix else text)

    series_key = normalize_series_name(series_part)
    return EpisodeIdentifier(
        raw_title=text,
        series_key=series_key,
        season=season,
        episode=episode,
    )


def compare_episode_identifiers(
    target: EpisodeIdentifier,
    candidate: EpisodeIdentifier,
) -> MatchStatus:
    """Strictly compare two ``EpisodeIdentifier`` objects.

    Rules:
    - ``series_key`` must be non-empty and match EXACTLY.
    - If either side is episodic, both must be episodic with exact episode match.
    - Season numbers must match EXACTLY; if one side has a season number and the
      other lacks one, returns ``AMBIGUOUS`` (never guesses season 1).
    """
    if not target.series_key or not candidate.series_key:
        return MatchStatus.NO_MATCH

    if target.series_key != candidate.series_key:
        return MatchStatus.NO_MATCH

    # Non-episodic live channel / movie exact title match
    if not target.is_episodic and not candidate.is_episodic:
        return MatchStatus.EXACT_MATCH

    # One is episodic and the other is not -> refuse match
    if target.is_episodic != candidate.is_episodic:
        return MatchStatus.AMBIGUOUS

    # Both have episode numbers; verify season compatibility first
    if (target.season is None) != (candidate.season is None):
        return MatchStatus.AMBIGUOUS

    if target.season is not None and candidate.season is not None:
        if target.season != candidate.season:
            return MatchStatus.WRONG_SEASON

    if target.episode != candidate.episode:
        return MatchStatus.WRONG_EPISODE

    return MatchStatus.EXACT_MATCH


def find_exact_playlist_match(
    target: EpisodeIdentifier,
    playlist_identifiers: Sequence[EpisodeIdentifier],
    *,
    target_channel_id: str | None = None,
    playlist_channel_ids: Sequence[str | None] | None = None,
) -> MatchEvaluation:
    """Locate a single unambiguous matching entry index in a playlist.

    If ``target_channel_id`` is provided AND non-episodic, exact ``tvg-id`` /
    ``#SOYKEN-ID`` match is checked first. For episodic items, series + season +
    episode MUST match strictly even when a channel ID is present, preventing
    accidental cross-episode overwrites.
    """
    if (
        target_channel_id
        and not target.is_episodic
        and playlist_channel_ids is not None
    ):
        norm_id = target_channel_id.strip().lower()
        id_matches = [
            idx
            for idx, cid in enumerate(playlist_channel_ids)
            if cid and cid.strip().lower() == norm_id
        ]
        if len(id_matches) == 1:
            return MatchEvaluation(
                status=MatchStatus.EXACT_MATCH,
                matched_index=id_matches[0],
                reason=f"Kesin kanal kimliği eşleşmesi: {target_channel_id}",
                candidate_indices=(id_matches[0],),
            )
        if len(id_matches) > 1:
            return MatchEvaluation(
                status=MatchStatus.AMBIGUOUS,
                reason=f"Birden fazla kayıt aynı kanal kimliğine sahip: {target_channel_id}",
                candidate_indices=tuple(id_matches),
            )

    exact_indices: list[int] = []
    ambiguous_indices: list[int] = []
    wrong_season_seen = False
    wrong_episode_seen = False

    for idx, entry_id in enumerate(playlist_identifiers):
        status = compare_episode_identifiers(target, entry_id)
        if status == MatchStatus.EXACT_MATCH:
            exact_indices.append(idx)
        elif status == MatchStatus.AMBIGUOUS:
            ambiguous_indices.append(idx)
        elif status == MatchStatus.WRONG_SEASON:
            wrong_season_seen = True
        elif status == MatchStatus.WRONG_EPISODE:
            wrong_episode_seen = True

    if len(exact_indices) == 1:
        return MatchEvaluation(
            status=MatchStatus.EXACT_MATCH,
            matched_index=exact_indices[0],
            reason=f"Kesin eşleşme: {target.canonical_code}",
            candidate_indices=(exact_indices[0],),
        )

    if len(exact_indices) > 1:
        return MatchEvaluation(
            status=MatchStatus.AMBIGUOUS,
            reason=(
                f"Mükerrer veya belirsiz eşleşme: '{target.canonical_code}' "
                f"{len(exact_indices)} farklı kayda denk geliyor; güncelleme iptal edildi."
            ),
            candidate_indices=tuple(exact_indices),
        )

    if ambiguous_indices:
        return MatchEvaluation(
            status=MatchStatus.AMBIGUOUS,
            reason=f"Sezon/bölüm bilgisi belirsiz olduğu için eşleşme reddedildi ({target.raw_title}).",
            candidate_indices=tuple(ambiguous_indices),
        )

    if wrong_season_seen:
        return MatchEvaluation(
            status=MatchStatus.WRONG_SEASON,
            reason=f"Dizi adı eşleşti ancak sezon numarası uyuşmadı ({target.canonical_code}).",
        )

    if wrong_episode_seen:
        return MatchEvaluation(
            status=MatchStatus.WRONG_EPISODE,
            reason=f"Dizi ve sezon eşleşti ancak bölüm numarası uyuşmadı ({target.canonical_code}).",
        )

    return MatchEvaluation(
        status=MatchStatus.NO_MATCH,
        reason=f"Eşleşen M3U kaydı bulunamadı ({target.canonical_code}).",
    )
