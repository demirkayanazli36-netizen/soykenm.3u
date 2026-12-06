"""Structure-preserving M3U playlist parser, validator, and fail-safe updater.

Core guarantees:
- Preserves header lines (#EXTM3U, x-tvg-url), comments, channel names, tvg-id,
  tvg-name, tvg-logo, group-title, ordering, and player directives (#EXTVLCOPT,
  #KODIPROP, #EXTGRP, #SOYKEN-ID) byte-for-byte.
- Replaces ONLY the URL line of an entry when:
    1. publishing_allowed is True
    2. Match is EXACT and UNAMBIGUOUS (series + season + episode or channel_id)
    3. Candidate URL passed manifest + playability validation
    4. Candidate URL does not create a duplicate URL collision
- Never creates duplicate entries and never deletes existing entries.
- Defaults to dry_run=True so the target M3U file is never modified unless
  explicitly instructed outside dry-run mode.
"""

from __future__ import annotations

import os
import re
import shutil
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Sequence

from episode_matcher import (
    EpisodeIdentifier,
    MatchStatus,
    find_exact_playlist_match,
    parse_episode_identifier,
)
from url_validator import is_safe_web_url, strip_fragment

_ATTR_REGEX = re.compile(r'([A-Za-z0-9_-]+)="([^"]*)"')
_SOYKEN_ID_REGEX = re.compile(r"^#SOYKEN-ID\s*:\s*(.+)$", re.IGNORECASE)


@dataclass
class PlaylistEntry:
    """Represents a single M3U channel/episode block preserving exact raw lines."""

    index: int
    extinf_line: str
    extra_directives: list[str]
    url: str
    attributes: dict[str, str]
    display_name: str
    soyken_id: str | None = None
    leading_comments: list[str] = field(default_factory=list)

    @property
    def effective_channel_id(self) -> str | None:
        return self.soyken_id or self.attributes.get("tvg-id") or None

    @property
    def episode_identifier(self) -> EpisodeIdentifier:
        # Prefer explicit display_name (part after comma in #EXTINF); fall back to tvg-name
        title_source = self.display_name or self.attributes.get("tvg-name", "")
        return parse_episode_identifier(title_source)

    def render_lines(self) -> list[str]:
        return [*self.leading_comments, self.extinf_line, *self.extra_directives, self.url]


@dataclass
class M3uDocument:
    """Parsed structure-preserving representation of an M3U file."""

    header_lines: list[str]
    entries: list[PlaylistEntry]
    trailing_lines: list[str]
    line_ending: str = "\n"

    def render(self) -> str:
        all_lines: list[str] = list(self.header_lines)
        for entry in self.entries:
            all_lines.extend(entry.render_lines())
        all_lines.extend(self.trailing_lines)
        return self.line_ending.join(all_lines) + self.line_ending


@dataclass(frozen=True, slots=True)
class UpdateProposal:
    """A candidate URL update for a specific series/episode or channel."""

    source_id: str
    series_name: str | None
    season: int | None
    episode: int | None
    display_title: str
    channel_id: str | None
    candidate_url: str | None
    publishing_allowed: bool
    manifest_accessible: bool
    media_playable: bool
    is_unified_audio_video: bool
    validation_error: str | None = None


@dataclass(frozen=True, slots=True)
class EntryUpdateRecord:
    source_id: str
    action: str  # UPDATED, UNCHANGED, PRESERVED_OLD_URL, SKIPPED_UNAUTHORIZED, SKIPPED_DUPLICATE, SKIPPED_NO_MATCH, SKIPPED_AMBIGUOUS
    matched_entry_index: int | None
    matched_display_name: str | None
    old_url: str | None
    new_url: str | None
    reason: str


@dataclass(frozen=True, slots=True)
class PlaylistUpdateResult:
    dry_run: bool
    applied: bool
    original_entry_count: int
    resulting_entry_count: int
    updated_count: int
    unchanged_count: int
    preserved_on_failure_count: int
    skipped_count: int
    records: tuple[EntryUpdateRecord, ...]
    rendered_content: str
    backup_path: str | None = None
    gate_error: str | None = None


def parse_m3u_text(content: str) -> M3uDocument:
    """Parse an M3U playlist while retaining every comment, directive, and attribute."""
    line_ending = "\r\n" if "\r\n" in content else "\n"
    raw_lines = content.splitlines()

    header_lines: list[str] = []
    entries: list[PlaylistEntry] = []
    pending_comments: list[str] = []

    idx = 0
    # Consume header (#EXTM3U) and any initial comments before the first #EXTINF
    while idx < len(raw_lines):
        line = raw_lines[idx]
        if line.lstrip().upper().startswith("#EXTINF"):
            break
        if line.lstrip().upper().startswith("#SOYKEN-ID:"):
            pending_comments.append(line)
        elif not header_lines and line.lstrip().upper().startswith("#EXTM3U"):
            header_lines.append(line)
        elif not entries and not pending_comments and (not line.strip() or line.lstrip().startswith("#")):
            header_lines.append(line)
        else:
            pending_comments.append(line)
        idx += 1

    if not header_lines:
        header_lines.append("#EXTM3U")

    while idx < len(raw_lines):
        line = raw_lines[idx]
        stripped = line.strip()

        if not stripped:
            pending_comments.append(line)
            idx += 1
            continue

        if stripped.upper().startswith("#EXTINF"):
            extinf_line = line
            extra_directives: list[str] = []
            soyken_id: str | None = None

            for comment in pending_comments:
                m_id = _SOYKEN_ID_REGEX.match(comment.strip())
                if m_id:
                    soyken_id = m_id.group(1).strip()

            idx += 1
            url_line = ""
            while idx < len(raw_lines):
                sub = raw_lines[idx]
                sub_stripped = sub.strip()
                if not sub_stripped:
                    extra_directives.append(sub)
                    idx += 1
                    continue
                if sub_stripped.startswith("#"):
                    if sub_stripped.upper().startswith("#EXTINF"):
                        # Malformed entry with missing URL; do not swallow next entry
                        break
                    m_id = _SOYKEN_ID_REGEX.match(sub_stripped)
                    if m_id and soyken_id is None:
                        soyken_id = m_id.group(1).strip()
                    extra_directives.append(sub)
                    idx += 1
                    continue
                url_line = sub_stripped
                idx += 1
                break

            attrs, display_name = _parse_extinf_metadata(extinf_line)
            entries.append(
                PlaylistEntry(
                    index=len(entries),
                    extinf_line=extinf_line,
                    extra_directives=extra_directives,
                    url=url_line,
                    attributes=attrs,
                    display_name=display_name,
                    soyken_id=soyken_id,
                    leading_comments=pending_comments,
                )
            )
            pending_comments = []
            continue

        pending_comments.append(line)
        idx += 1

    return M3uDocument(
        header_lines=header_lines,
        entries=entries,
        trailing_lines=pending_comments,
        line_ending=line_ending,
    )


def _parse_extinf_metadata(extinf_line: str) -> tuple[dict[str, str], str]:
    # Split on the LAST comma outside quotes to extract the display name cleanly
    in_quotes = False
    split_pos = -1
    for i, ch in enumerate(extinf_line):
        if ch == '"':
            in_quotes = not in_quotes
        elif ch == "," and not in_quotes:
            split_pos = i

    if split_pos >= 0:
        header_part = extinf_line[:split_pos]
        display_name = extinf_line[split_pos + 1 :].strip()
    else:
        header_part = extinf_line
        display_name = ""

    attributes = {m.group(1): m.group(2) for m in _ATTR_REGEX.finditer(header_part)}
    return attributes, display_name


def validate_updated_playlist(
    original_doc: M3uDocument,
    updated_content: str,
) -> tuple[bool, str | None]:
    """Pre-commit integrity gate ensuring zero metadata/entry loss and valid URLs."""
    reparsed = parse_m3u_text(updated_content)
    if not reparsed.header_lines or not reparsed.header_lines[0].lstrip().upper().startswith("#EXTM3U"):
        return False, "Doğrulama kapısı hatası: #EXTM3U başlığı eksik."

    if len(reparsed.entries) != len(original_doc.entries):
        return (
            False,
            f"Doğrulama kapısı hatası: kayıt sayısı değişti "
            f"({len(original_doc.entries)} -> {len(reparsed.entries)}).",
        )

    for orig, new in zip(original_doc.entries, reparsed.entries):
        if orig.extinf_line != new.extinf_line:
            return False, f"Doğrulama kapısı hatası: #{orig.index} #EXTINF satırı bozuldu."
        if orig.extra_directives != new.extra_directives:
            return False, f"Doğrulama kapısı hatası: #{orig.index} özel oynatıcı direktifleri bozuldu."
        if new.url and not is_safe_web_url(new.url):
            return False, f"Doğrulama kapısı hatası: #{orig.index} geçersiz URL içeriyor ({new.url})."

    return True, None


def _confine_path(target_path: Path, base_dir: Path | None) -> Path:
    resolved_target = target_path.resolve()
    if base_dir is not None:
        resolved_base = base_dir.resolve()
        if resolved_target != resolved_base and resolved_base not in resolved_target.parents:
            raise ValueError(
                f"Yol güvenlik ihlali: '{resolved_target}' izin verilen dizin '{resolved_base}' dışında."
            )
    return resolved_target


def apply_updates_to_playlist(
    playlist_path: Path,
    proposals: Sequence[UpdateProposal],
    *,
    dry_run: bool = True,
    backup_dir: Path | None = None,
    base_dir: Path | None = None,
    max_failure_ratio: float = 0.75,
) -> PlaylistUpdateResult:
    """Evaluate proposals against an M3U file and update only verified URL lines.

    In ``dry_run=True`` mode (the strict default), the playlist file on disk is
    NEVER modified and no backup overwrite occurs.
    """
    safe_playlist_path = _confine_path(playlist_path, base_dir)
    original_text = safe_playlist_path.read_text(encoding="utf-8")
    doc = parse_m3u_text(original_text)
    original_snapshot = parse_m3u_text(original_text)

    playlist_ids = [entry.episode_identifier for entry in doc.entries]
    playlist_channel_ids = [entry.effective_channel_id for entry in doc.entries]

    # Map normalized URL -> entry index to detect duplicate URL collisions
    url_to_entry_index: dict[str, int] = {}
    for entry in doc.entries:
        if entry.url:
            url_to_entry_index.setdefault(strip_fragment(entry.url), entry.index)

    records: list[EntryUpdateRecord] = []
    updated_count = 0
    unchanged_count = 0
    preserved_on_failure_count = 0
    skipped_count = 0
    seen_source_ids: set[str] = set()
    updated_entry_indices: set[int] = set()

    for prop in proposals:
        # Prevent duplicate proposals for the same source in a single run
        if prop.source_id in seen_source_ids:
            skipped_count += 1
            records.append(
                EntryUpdateRecord(
                    source_id=prop.source_id,
                    action="SKIPPED_DUPLICATE",
                    matched_entry_index=None,
                    matched_display_name=None,
                    old_url=None,
                    new_url=prop.candidate_url,
                    reason=f"Aynı kaynak kimliği ({prop.source_id}) bu çalıştırmada mükerrer geldi.",
                )
            )
            continue
        seen_source_ids.add(prop.source_id)

        target_ident = parse_episode_identifier(
            prop.display_title,
            explicit_series=prop.series_name,
            explicit_season=prop.season,
            explicit_episode=prop.episode,
        )

        match_eval = find_exact_playlist_match(
            target_ident,
            playlist_ids,
            target_channel_id=prop.channel_id,
            playlist_channel_ids=playlist_channel_ids,
        )

        if match_eval.status != MatchStatus.EXACT_MATCH or match_eval.matched_index is None:
            skipped_count += 1
            action = (
                "SKIPPED_AMBIGUOUS"
                if match_eval.status == MatchStatus.AMBIGUOUS
                else "SKIPPED_NO_MATCH"
            )
            records.append(
                EntryUpdateRecord(
                    source_id=prop.source_id,
                    action=action,
                    matched_entry_index=None,
                    matched_display_name=None,
                    old_url=None,
                    new_url=prop.candidate_url,
                    reason=match_eval.reason,
                )
            )
            continue

        entry = doc.entries[match_eval.matched_index]

        if not prop.publishing_allowed:
            preserved_on_failure_count += 1
            records.append(
                EntryUpdateRecord(
                    source_id=prop.source_id,
                    action="SKIPPED_UNAUTHORIZED",
                    matched_entry_index=entry.index,
                    matched_display_name=entry.display_name,
                    old_url=entry.url,
                    new_url=entry.url,
                    reason="Yayınlama/yeniden dağıtım izni (publishing_allowed=false) yok; eski URL korundu.",
                )
            )
            continue

        if (
            not prop.candidate_url
            or not is_safe_web_url(prop.candidate_url)
            or not prop.manifest_accessible
            or not prop.media_playable
            or not prop.is_unified_audio_video
        ):
            preserved_on_failure_count += 1
            reason = prop.validation_error or (
                f"Doğrulama başarısız (manifest={prop.manifest_accessible}, "
                f"playable={prop.media_playable}, unified={prop.is_unified_audio_video}); "
                "eski URL korundu."
            )
            records.append(
                EntryUpdateRecord(
                    source_id=prop.source_id,
                    action="PRESERVED_OLD_URL",
                    matched_entry_index=entry.index,
                    matched_display_name=entry.display_name,
                    old_url=entry.url,
                    new_url=entry.url,
                    reason=reason,
                )
            )
            continue

        clean_candidate = strip_fragment(prop.candidate_url)

        # Already pointing to the exact same verified URL -> unchanged
        if strip_fragment(entry.url) == clean_candidate:
            unchanged_count += 1
            records.append(
                EntryUpdateRecord(
                    source_id=prop.source_id,
                    action="UNCHANGED",
                    matched_entry_index=entry.index,
                    matched_display_name=entry.display_name,
                    old_url=entry.url,
                    new_url=entry.url,
                    reason="Mevcut URL zaten güncel ve doğrulanmış.",
                )
            )
            continue

        # Prevent assigning a URL that already belongs to a different playlist entry
        existing_owner = url_to_entry_index.get(clean_candidate)
        if existing_owner is not None and existing_owner != entry.index:
            skipped_count += 1
            records.append(
                EntryUpdateRecord(
                    source_id=prop.source_id,
                    action="SKIPPED_DUPLICATE",
                    matched_entry_index=entry.index,
                    matched_display_name=entry.display_name,
                    old_url=entry.url,
                    new_url=entry.url,
                    reason=(
                        f"Mükerrer URL engellendi: aday bağlantı zaten #{existing_owner} "
                        "kaydında kullanılıyor; eski URL korundu."
                    ),
                )
            )
            continue

        # Prevent two different proposals from mutating the same entry in one pass
        if entry.index in updated_entry_indices:
            skipped_count += 1
            records.append(
                EntryUpdateRecord(
                    source_id=prop.source_id,
                    action="SKIPPED_DUPLICATE",
                    matched_entry_index=entry.index,
                    matched_display_name=entry.display_name,
                    old_url=entry.url,
                    new_url=entry.url,
                    reason="Bu kayıt aynı çalıştırmada zaten güncellendi; mükerrer değişiklik engellendi.",
                )
            )
            continue

        old_url = entry.url
        old_clean = strip_fragment(old_url)
        if url_to_entry_index.get(old_clean) == entry.index:
            del url_to_entry_index[old_clean]

        entry.url = clean_candidate
        url_to_entry_index[clean_candidate] = entry.index
        updated_entry_indices.add(entry.index)
        updated_count += 1
        records.append(
            EntryUpdateRecord(
                source_id=prop.source_id,
                action="UPDATED",
                matched_entry_index=entry.index,
                matched_display_name=entry.display_name,
                old_url=old_url,
                new_url=clean_candidate,
                reason="Doğrulanmış ses + görüntü birleşik bağlantı ile güncellendi.",
            )
        )

    rendered = doc.render()
    gate_ok, gate_err = validate_updated_playlist(original_snapshot, rendered)

    # Global failure-ratio circuit breaker
    total_evaluated = updated_count + unchanged_count + preserved_on_failure_count
    if gate_ok and total_evaluated >= 4:
        failure_ratio = preserved_on_failure_count / total_evaluated
        if failure_ratio > max_failure_ratio and updated_count > 0:
            gate_ok = False
            gate_err = (
                f"Devre kesici tetiklendi: başarısızlık oranı {failure_ratio:.0%} "
                f"(eşik {max_failure_ratio:.0%}); dosya değişikliği durduruldu."
            )

    backup_path_str: str | None = None
    applied = False

    if not dry_run and gate_ok and updated_count > 0:
        if backup_dir is not None:
            safe_backup_dir = _confine_path(backup_dir, base_dir)
            safe_backup_dir.mkdir(parents=True, exist_ok=True)
            ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            backup_file = safe_backup_dir / f"{safe_playlist_path.stem}.{ts}.bak.m3u"
            shutil.copy2(safe_playlist_path, backup_file)
            backup_path_str = str(backup_file)

        tmp_path = safe_playlist_path.with_suffix(safe_playlist_path.suffix + ".tmp")
        tmp_path.write_text(rendered, encoding="utf-8")
        os.replace(tmp_path, safe_playlist_path)
        applied = True

    return PlaylistUpdateResult(
        dry_run=dry_run,
        applied=applied,
        original_entry_count=len(original_snapshot.entries),
        resulting_entry_count=len(doc.entries),
        updated_count=updated_count,
        unchanged_count=unchanged_count,
        preserved_on_failure_count=preserved_on_failure_count,
        skipped_count=skipped_count,
        records=tuple(records),
        rendered_content=rendered,
        backup_path=backup_path_str,
        gate_error=gate_err,
    )
