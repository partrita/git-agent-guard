"""Thresholds and switches for a guard run."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class GuardConfig:
    """All limits are overridable from the CLI; defaults catch what agents usually break."""

    fail_on: str = "medium"
    max_binary_kb: int = 512
    max_text_kb: int = 1024
    max_deleted_lines: int = 200
    max_deletion_ratio: float = 0.5
    min_deletions_for_ratio: int = 50
    max_total_deleted: int = 400
    ignore: tuple[str, ...] = ()
    mask_reveal: int = 4
