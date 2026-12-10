"""Real browser screenshot capture, SHA-256 hashing, organised layout, and retention management."""

from __future__ import annotations

import hashlib
import logging
import shutil
import struct
import uuid
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

from playwright.async_api import Locator, Page

from consentwatch.models import EvidenceType, ScenarioType, ScreenshotEvidence, utc_now
from consentwatch.security.redaction import safe_filename, safe_resolve_under

logger = logging.getLogger("consentwatch.evidence")


def compute_file_sha256(file_path: Path) -> str:
    h = hashlib.sha256()
    with file_path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def read_png_dimensions(file_path: Path) -> tuple[int | None, int | None]:
    """Read (width, height) from PNG IHDR header without external imaging libraries."""
    try:
        with file_path.open("rb") as fh:
            header = fh.read(24)
        if len(header) >= 24 and header[:8] == b"\x89PNG\r\n\x1a\n":
            width, height = struct.unpack(">II", header[16:24])
            return int(width), int(height)
    except OSError:
        pass
    return None, None


class EvidenceManager:
    """Manages organised screenshot evidence under output/<run_id>/websites/<website_id>/<scenario>/."""

    def __init__(
        self,
        output_root: Path,
        run_id: str,
        *,
        capture_screenshots: bool = True,
        hash_evidence: bool = True,
    ) -> None:
        self.output_root = output_root.resolve()
        self.run_id = safe_filename(run_id, max_length=64, fallback="run")
        self.run_dir = safe_resolve_under(self.output_root, self.run_id)
        self.capture_screenshots = capture_screenshots
        self.hash_evidence = hash_evidence
        self.run_dir.mkdir(parents=True, exist_ok=True)

    def scenario_dir(self, website_id: str, scenario: ScenarioType) -> Path:
        safe_site = safe_filename(website_id, max_length=64, fallback="site")
        rel = Path("websites") / safe_site / scenario.value.lower()
        target = safe_resolve_under(self.run_dir, rel)
        target.mkdir(parents=True, exist_ok=True)
        return target

    async def capture_screenshot(
        self,
        page: Page,
        *,
        website_id: str,
        scenario: ScenarioType,
        evidence_type: EvidenceType,
        element_locator: Locator | None = None,
    ) -> ScreenshotEvidence | None:
        """Capture a real browser PNG screenshot (element-targeted for banners when possible)."""
        if not self.capture_screenshots:
            return None

        target_dir = self.scenario_dir(website_id, scenario)
        filename = f"{evidence_type.value.lower()}.png"
        file_path = safe_resolve_under(target_dir, filename)

        try:
            captured = False
            if element_locator is not None and evidence_type == EvidenceType.COOKIE_BANNER:
                try:
                    if await element_locator.is_visible():
                        await element_locator.screenshot(path=str(file_path), timeout=5000)
                        captured = True
                except Exception:  # noqa: BLE001
                    captured = False

            if not captured:
                await page.screenshot(path=str(file_path), full_page=False, timeout=8000)
        except Exception as exc:  # noqa: BLE001
            logger.warning(
                "Could not capture %s screenshot for %s/%s: %s",
                evidence_type.value,
                website_id,
                scenario.value,
                exc,
            )
            return None

        rel_posix = file_path.relative_to(self.run_dir).as_posix()
        digest = compute_file_sha256(file_path) if self.hash_evidence else None
        width, height = read_png_dimensions(file_path)
        return ScreenshotEvidence(
            evidence_id=f"ev_{uuid.uuid4().hex[:14]}",
            run_id=self.run_id,
            website_id=website_id,
            scenario=scenario,
            evidence_type=evidence_type,
            relative_path=rel_posix,
            sha256=digest,
            captured_at=utc_now(),
            width=width,
            height=height,
        )

    def create_evidence_archive(self, destination_zip: Path | None = None) -> Path:
        """Bundle CSV reports, manifest, and screenshots for this run into a ZIP archive."""
        archive_path = destination_zip or (self.run_dir / f"{self.run_id}_evidence.zip")
        archive_path.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for item in sorted(self.run_dir.rglob("*")):
                if item.is_file() and item.resolve() != archive_path.resolve():
                    # Exclude client-private anonymisation map from research archives
                    if "anonymisation_map" in item.name.lower():
                        continue
                    zf.write(item, arcname=item.relative_to(self.run_dir).as_posix())
        return archive_path


def prune_expired_screenshots(output_root: Path, retention_days: int) -> list[str]:
    """Delete screenshot files older than retention_days, returning removed relative paths."""
    cutoff = datetime.now(UTC) - timedelta(days=retention_days)
    removed: list[str] = []
    if not output_root.exists():
        return removed

    for png in output_root.rglob("*.png"):
        try:
            mtime = datetime.fromtimestamp(png.stat().st_mtime, tz=UTC)
            if mtime < cutoff:
                rel = png.relative_to(output_root).as_posix()
                png.unlink()
                removed.append(rel)
        except OSError as exc:
            logger.warning("Failed pruning screenshot %s: %s", png, exc)
    return removed


def delete_run_evidence_dir(output_root: Path, run_id: str) -> bool:
    """Safely remove a run's evidence directory under output_root."""
    safe_id = safe_filename(run_id, max_length=64, fallback="")
    if not safe_id:
        return False
    target = safe_resolve_under(output_root, safe_id)
    if target.exists() and target.is_dir():
        shutil.rmtree(target)
        return True
    return False
