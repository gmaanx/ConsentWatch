"""Evidence and screenshot management package."""

from consentwatch.evidence.manager import (
    EvidenceManager,
    compute_file_sha256,
    delete_run_evidence_dir,
    prune_expired_screenshots,
    read_png_dimensions,
)

__all__ = [
    "EvidenceManager",
    "compute_file_sha256",
    "delete_run_evidence_dir",
    "prune_expired_screenshots",
    "read_png_dimensions",
]
