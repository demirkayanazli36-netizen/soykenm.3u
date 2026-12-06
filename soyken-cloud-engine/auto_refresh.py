"""SOYKEN AUTO REFRESH 2.0 — Independent M3U Bulucu Cloud Engine Orchestrator.

Runs completely independently of the Android device (e.g., on GitHub Actions Ubuntu
while the phone is powered off):
  1. Loads permitted broadcast/test sources from ``sources.json``.
  2. Resolves stream URLs via direct HTTPX manifest probing or Playwright Chromium sniffing.
  3. Validates SSRF safety, domain allowlist, Master HLS structure, unified audio+video
     tracks, and actual media segment playability.
  4. Matches series name + season + episode (or channel_id) strictly and updates ONLY
     the URL line while preserving every M3U metadata attribute and directive.
  5. Defaults to ``dry_run=True`` so target playlists are never modified unless explicitly
     applied outside dry-run mode.
  6. Generates structured JSON & Markdown change reports and optional timestamped backups.
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from browser_engine import BrowserEngineProtocol, PlaywrightBrowserEngine
from manifest_inspector import ManifestInspectionResult, ManifestInspector
from playlist_updater import (
    PlaylistUpdateResult,
    UpdateProposal,
    apply_updates_to_playlist,
)
from url_validator import is_safe_web_url


@dataclass(frozen=True, slots=True)
class SourceConfig:
    source_id: str
    display_title: str
    series_name: str | None
    season: int | None
    episode: int | None
    channel_id: str | None
    resolution_mode: str  # "direct_m3u8" | "page_sniff"
    target_url: str
    referer_url: str | None
    allowed_domains: tuple[str, ...]
    publishing_allowed: bool
    only_combined_streams: bool = True
    verify_playability: bool = True
    enabled: bool = True


@dataclass(frozen=True, slots=True)
class SourceCheckReport:
    source_id: str
    resolution_mode: str
    publishing_allowed: bool
    resolved_url: str | None
    manifest_accessible: bool
    media_playable: bool
    is_unified_audio_video: bool
    http_status: int | None
    error_code: str | None
    error_message: str | None


@dataclass(frozen=True, slots=True)
class AutoRefreshRunReport:
    engine_version: str
    started_at_utc: str
    finished_at_utc: str
    dry_run: bool
    applied: bool
    playlist_path: str
    backup_path: str | None
    total_sources_evaluated: int
    original_entry_count: int
    resulting_entry_count: int
    updated_count: int
    unchanged_count: int
    preserved_on_failure_count: int
    skipped_count: int
    gate_error: str | None
    source_checks: tuple[SourceCheckReport, ...]
    update_records: tuple[dict[str, Any], ...]


def load_sources_config(sources_path: Path) -> list[SourceConfig]:
    """Load and validate JSON source definitions."""
    raw = json.loads(sources_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or not isinstance(raw.get("sources"), list):
        raise ValueError("sources.json geçerli bir 'sources' listesi içermelidir.")

    configs: list[SourceConfig] = []
    for item in raw["sources"]:
        if not isinstance(item, dict):
            continue
        source_id = str(item.get("source_id", "")).strip()
        if not source_id:
            raise ValueError("Her kaynak kaydında boş olmayan bir 'source_id' bulunmalıdır.")

        allowed = item.get("allowed_domains")
        if not isinstance(allowed, list) or not all(isinstance(d, str) and d.strip() for d in allowed):
            raise ValueError(
                f"Kaynak '{source_id}' geçerli ve boş olmayan bir 'allowed_domains' listesi tanımlamalıdır."
            )

        mode = str(item.get("resolution_mode", "direct_m3u8")).strip().lower()
        if mode not in ("direct_m3u8", "page_sniff"):
            raise ValueError(f"Desteklenmeyen resolution_mode '{mode}' ({source_id}).")

        season_val = item.get("season")
        episode_val = item.get("episode")
        configs.append(
            SourceConfig(
                source_id=source_id,
                display_title=str(item.get("display_title", source_id)).strip(),
                series_name=str(item["series_name"]).strip() if item.get("series_name") else None,
                season=int(season_val) if season_val is not None else None,
                episode=int(episode_val) if episode_val is not None else None,
                channel_id=str(item["channel_id"]).strip() if item.get("channel_id") else None,
                resolution_mode=mode,
                target_url=str(item.get("target_url", "")).strip(),
                referer_url=str(item["referer_url"]).strip() if item.get("referer_url") else None,
                allowed_domains=tuple(d.strip().lower() for d in allowed),
                publishing_allowed=bool(item.get("publishing_allowed", False)),
                only_combined_streams=bool(item.get("only_combined_streams", True)),
                verify_playability=bool(item.get("verify_playability", True)),
                enabled=bool(item.get("enabled", True)),
            )
        )
    return configs


def resolve_source(
    source: SourceConfig,
    *,
    inspector: ManifestInspector,
    browser_engine: BrowserEngineProtocol | None = None,
) -> tuple[UpdateProposal, SourceCheckReport]:
    """Resolve and verify a single permitted source without touching any playlist file."""
    if not source.publishing_allowed:
        msg = "Yayınlama/yeniden dağıtım izni (publishing_allowed=false) kapalı; ağ sorgusu atlandı."
        return (
            UpdateProposal(
                source_id=source.source_id,
                series_name=source.series_name,
                season=source.season,
                episode=source.episode,
                display_title=source.display_title,
                channel_id=source.channel_id,
                candidate_url=None,
                publishing_allowed=False,
                manifest_accessible=False,
                media_playable=False,
                is_unified_audio_video=False,
                validation_error=msg,
            ),
            SourceCheckReport(
                source_id=source.source_id,
                resolution_mode=source.resolution_mode,
                publishing_allowed=False,
                resolved_url=None,
                manifest_accessible=False,
                media_playable=False,
                is_unified_audio_video=False,
                http_status=None,
                error_code="PUBLISHING_NOT_ALLOWED",
                error_message=msg,
            ),
        )

    candidate_urls: list[str] = []
    referer = source.referer_url

    if source.resolution_mode == "direct_m3u8":
        if not is_safe_web_url(source.target_url):
            msg = f"Geçersiz target_url: {source.target_url}"
            return _failed_pair(source, None, "INVALID_URL", msg)
        candidate_urls.append(source.target_url)
    else:
        if browser_engine is None:
            msg = "page_sniff modu için Playwright tarayıcı motoru gerekli."
            return _failed_pair(source, None, "BROWSER_ENGINE_MISSING", msg)

        capture = browser_engine.capture_streams(
            source.target_url,
            allowed_domains=source.allowed_domains,
            only_combined_streams=source.only_combined_streams,
        )
        if capture.error and not capture.candidates:
            return _failed_pair(source, None, "BROWSER_CAPTURE_FAILED", capture.error)
        if not capture.candidates:
            return _failed_pair(
                source,
                None,
                "NO_STREAM_DETECTED",
                "Sayfada izinli alan adlarından geçerli bir M3U/M3U8 akışı yakalanamadı.",
            )
        candidate_urls = [c.url for c in capture.candidates]
        referer = referer or source.target_url

    # Probe candidates in priority order; suppress child tracks discovered from any Master playlist
    known_child_urls: set[str] = set()
    last_result: ManifestInspectionResult | None = None

    for url in candidate_urls:
        if source.only_combined_streams and url in known_child_urls:
            continue

        result = inspector.inspect(
            url,
            referer_url=referer,
            allowed_domains=source.allowed_domains,
            verify_playability=source.verify_playability,
            only_combined_streams=source.only_combined_streams,
        )
        last_result = result

        if result.info and result.info.is_master_playlist:
            known_child_urls.update(result.info.child_track_urls)

        playable_ok = result.media_playable if source.verify_playability else result.manifest_accessible
        if result.manifest_accessible and playable_ok and (
            result.is_unified_audio_video or not source.only_combined_streams
        ):
            proposal = UpdateProposal(
                source_id=source.source_id,
                series_name=source.series_name,
                season=source.season,
                episode=source.episode,
                display_title=source.display_title,
                channel_id=source.channel_id,
                candidate_url=result.final_url,
                publishing_allowed=source.publishing_allowed,
                manifest_accessible=result.manifest_accessible,
                media_playable=result.media_playable if source.verify_playability else True,
                is_unified_audio_video=result.is_unified_audio_video,
                validation_error=None,
            )
            check = SourceCheckReport(
                source_id=source.source_id,
                resolution_mode=source.resolution_mode,
                publishing_allowed=source.publishing_allowed,
                resolved_url=result.final_url,
                manifest_accessible=result.manifest_accessible,
                media_playable=result.media_playable,
                is_unified_audio_video=result.is_unified_audio_video,
                http_status=result.http_status,
                error_code=None,
                error_message=None,
            )
            return proposal, check

    assert last_result is not None
    return (
        UpdateProposal(
            source_id=source.source_id,
            series_name=source.series_name,
            season=source.season,
            episode=source.episode,
            display_title=source.display_title,
            channel_id=source.channel_id,
            candidate_url=last_result.final_url,
            publishing_allowed=source.publishing_allowed,
            manifest_accessible=last_result.manifest_accessible,
            media_playable=last_result.media_playable,
            is_unified_audio_video=last_result.is_unified_audio_video,
            validation_error=last_result.error_message,
        ),
        SourceCheckReport(
            source_id=source.source_id,
            resolution_mode=source.resolution_mode,
            publishing_allowed=source.publishing_allowed,
            resolved_url=last_result.final_url,
            manifest_accessible=last_result.manifest_accessible,
            media_playable=last_result.media_playable,
            is_unified_audio_video=last_result.is_unified_audio_video,
            http_status=last_result.http_status,
            error_code=last_result.error_code,
            error_message=last_result.error_message,
        ),
    )


def _failed_pair(
    source: SourceConfig,
    url: str | None,
    code: str,
    message: str,
) -> tuple[UpdateProposal, SourceCheckReport]:
    return (
        UpdateProposal(
            source_id=source.source_id,
            series_name=source.series_name,
            season=source.season,
            episode=source.episode,
            display_title=source.display_title,
            channel_id=source.channel_id,
            candidate_url=url,
            publishing_allowed=source.publishing_allowed,
            manifest_accessible=False,
            media_playable=False,
            is_unified_audio_video=False,
            validation_error=message,
        ),
        SourceCheckReport(
            source_id=source.source_id,
            resolution_mode=source.resolution_mode,
            publishing_allowed=source.publishing_allowed,
            resolved_url=url,
            manifest_accessible=False,
            media_playable=False,
            is_unified_audio_video=False,
            http_status=None,
            error_code=code,
            error_message=message,
        ),
    )


def run_auto_refresh(
    *,
    playlist_path: Path,
    sources_path: Path,
    dry_run: bool = True,
    backup_dir: Path | None = None,
    report_dir: Path | None = None,
    base_dir: Path | None = None,
    inspector: ManifestInspector | None = None,
    browser_engine: BrowserEngineProtocol | None = None,
) -> tuple[AutoRefreshRunReport, PlaylistUpdateResult]:
    """Execute a complete SOYKEN AUTO REFRESH pass and write reports/backups."""
    started_at = datetime.now(timezone.utc).isoformat()
    active_inspector = inspector or ManifestInspector()
    sources = [s for s in load_sources_config(sources_path) if s.enabled]

    proposals: list[UpdateProposal] = []
    checks: list[SourceCheckReport] = []

    for src in sources:
        prop, chk = resolve_source(
            src,
            inspector=active_inspector,
            browser_engine=browser_engine,
        )
        proposals.append(prop)
        checks.append(chk)

    # In dry-run mode, optionally save a read-only snapshot backup for auditability
    dry_run_backup_path: str | None = None
    if dry_run and backup_dir is not None:
        safe_playlist = playlist_path.resolve()
        safe_backup = backup_dir.resolve()
        if base_dir is not None:
            resolved_base = base_dir.resolve()
            if safe_playlist != resolved_base and resolved_base not in safe_playlist.parents:
                raise ValueError("Playlist yolu izin verilen çalışma dizini dışında.")
            if safe_backup != resolved_base and resolved_base not in safe_backup.parents:
                raise ValueError("Yedek dizini izin verilen çalışma dizini dışında.")
        safe_backup.mkdir(parents=True, exist_ok=True)
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        snapshot_file = safe_backup / f"{safe_playlist.stem}.{ts}.dryrun-snapshot.m3u"
        shutil.copy2(safe_playlist, snapshot_file)
        dry_run_backup_path = str(snapshot_file)

    update_result = apply_updates_to_playlist(
        playlist_path=playlist_path,
        proposals=proposals,
        dry_run=dry_run,
        backup_dir=None if dry_run else backup_dir,
        base_dir=base_dir,
    )

    finished_at = datetime.now(timezone.utc).isoformat()
    report = AutoRefreshRunReport(
        engine_version="2.0.0-dryrun",
        started_at_utc=started_at,
        finished_at_utc=finished_at,
        dry_run=dry_run,
        applied=update_result.applied,
        playlist_path=str(playlist_path),
        backup_path=update_result.backup_path or dry_run_backup_path,
        total_sources_evaluated=len(sources),
        original_entry_count=update_result.original_entry_count,
        resulting_entry_count=update_result.resulting_entry_count,
        updated_count=update_result.updated_count,
        unchanged_count=update_result.unchanged_count,
        preserved_on_failure_count=update_result.preserved_on_failure_count,
        skipped_count=update_result.skipped_count,
        gate_error=update_result.gate_error,
        source_checks=tuple(checks),
        update_records=tuple(asdict(r) for r in update_result.records),
    )

    if report_dir is not None:
        safe_report_dir = report_dir.resolve()
        if base_dir is not None:
            resolved_base = base_dir.resolve()
            if safe_report_dir != resolved_base and resolved_base not in safe_report_dir.parents:
                raise ValueError("Rapor dizini izin verilen çalışma dizini dışında.")
        safe_report_dir.mkdir(parents=True, exist_ok=True)
        (safe_report_dir / "change-report.json").write_text(
            json.dumps(asdict(report), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        (safe_report_dir / "change-report.md").write_text(
            render_markdown_report(report),
            encoding="utf-8",
        )
        if dry_run:
            (safe_report_dir / "dryrun-preview.m3u").write_text(
                update_result.rendered_content,
                encoding="utf-8",
            )

    return report, update_result


def render_markdown_report(report: AutoRefreshRunReport) -> str:
    """Format a concise Markdown summary suitable for GitHub Actions Job Summary."""
    mode_label = "DRY-RUN (Salt-Okunur — Ana Dosya Değiştirilmedi)" if report.dry_run else "APPLY"
    lines = [
        "# SOYKEN AUTO REFRESH 2.0 — Değişiklik Raporu",
        "",
        f"- **Mod:** {mode_label}",
        f"- **Başlangıç (UTC):** `{report.started_at_utc}`",
        f"- **Bitiş (UTC):** `{report.finished_at_utc}`",
        f"- **Hedef Playlist:** `{report.playlist_path}`",
        f"- **Kayıt Sayısı:** {report.original_entry_count} → {report.resulting_entry_count}",
        f"- **Güncellenen (Aday):** {report.updated_count}",
        f"- **Değişmeyen (Güncel):** {report.unchanged_count}",
        f"- **Hata / İzinsiz (Eski URL Korundu):** {report.preserved_on_failure_count}",
        f"- **Atlanan (Eşleşmedi / Mükerrer / Belirsiz):** {report.skipped_count}",
    ]
    if report.backup_path:
        lines.append(f"- **Yedek Kopya:** `{report.backup_path}`")
    if report.gate_error:
        lines.append(f"- **Doğrulama Kapısı Uyarısı:** `{report.gate_error}`")

    lines.extend(
        [
            "",
            "## Kaynak Kontrol Özeti",
            "",
            "| Kaynak | Mod | İzin | Manifest | Oynatılabilir | Birleşik | Durum |",
            "|---|---|---|---|---|---|---|",
        ]
    )
    for chk in report.source_checks:
        status_text = chk.error_code or "OK"
        lines.append(
            f"| `{chk.source_id}` | `{chk.resolution_mode}` | "
            f"{'Evet' if chk.publishing_allowed else 'Hayır'} | "
            f"{'Evet' if chk.manifest_accessible else 'Hayır'} | "
            f"{'Evet' if chk.media_playable else 'Hayır'} | "
            f"{'Evet' if chk.is_unified_audio_video else 'Hayır'} | "
            f"`{status_text}` |"
        )

    lines.extend(
        [
            "",
            "## M3U Güncelleme Kayıtları",
            "",
            "| Kaynak | İşlem | Eşleşen İçerik | Açıklama |",
            "|---|---|---|---|",
        ]
    )
    for rec in report.update_records:
        name = rec.get("matched_display_name") or "-"
        lines.append(
            f"| `{rec['source_id']}` | `{rec['action']}` | {name} | {rec['reason']} |"
        )
    lines.append("")
    return "\n".join(lines)


def build_cli_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="SOYKEN AUTO REFRESH 2.0 — Bağımsız M3U Bulucu Bulut Motoru"
    )
    parser.add_argument("--playlist", required=True, type=Path, help="Hedef M3U dosya yolu")
    parser.add_argument(
        "--sources",
        default=Path(__file__).with_name("sources.json"),
        type=Path,
        help="Kaynak yapılandırma JSON dosyası",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        default=True,
        help="Salt-okunur deneme modu (varsayılan: etkin, ana M3U dosyası değiştirilmez)",
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        default=False,
        help="Değişiklikleri dosyaya uygula (yalnızca yerel/yetkili ortamlarda; GitHub Actions v1'de kapalıdır)",
    )
    parser.add_argument("--backup-dir", type=Path, default=None, help="Yedek dizini")
    parser.add_argument("--report-dir", type=Path, default=None, help="Rapor çıktı dizini")
    parser.add_argument(
        "--base-dir",
        type=Path,
        default=None,
        help="Dosya yolu kısıtlaması için izin verilen kök çalışma dizini",
    )
    parser.add_argument(
        "--use-browser",
        action="store_true",
        default=False,
        help="page_sniff kaynakları için Playwright Chromium motorunu etkinleştir",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=8.0,
        help="HTTP istek zaman aşımı (saniye, varsayılan: 8.0)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_cli_parser().parse_args(argv)
    effective_dry_run = not args.apply

    inspector = ManifestInspector(timeout_seconds=args.timeout)
    browser_engine = PlaywrightBrowserEngine() if args.use_browser else None

    report, _ = run_auto_refresh(
        playlist_path=args.playlist,
        sources_path=args.sources,
        dry_run=effective_dry_run,
        backup_dir=args.backup_dir,
        report_dir=args.report_dir,
        base_dir=args.base_dir,
        inspector=inspector,
        browser_engine=browser_engine,
    )
    print(render_markdown_report(report))
    return 0 if report.gate_error is None else 2


if __name__ == "__main__":
    sys.exit(main())
