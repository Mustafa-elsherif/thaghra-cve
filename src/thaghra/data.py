"""Labels and the three periods: fit on CVEs published before 2023, calibrate on 2023, test on 2024.

A CVE counts as exploited when it is in CISA's catalogue at the pinned commit. CVEs from 2025
on are scored as a recent check, but CISA has had less time to list them, so their labels are
still filling in.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import date
from pathlib import Path

from . import kev, records
from .records import Record

PERIODS = {"fit": ("2000-01-01", "2023-01-01"), "calibrate": ("2023-01-01", "2024-01-01"),
           "test": ("2024-01-01", "2025-01-01"), "recent": ("2025-01-01", "2100-01-01")}  # fmt: skip


@dataclass(frozen=True, slots=True)
class Example:
    record: Record
    exploited: bool
    days_to_listing: int | None  # from publication to the day CISA listed it


def period_of(published: str) -> str:
    for name, (start, end) in PERIODS.items():
        if start <= published < end:
            return name
    raise ValueError(published)


def examples(rows: Iterable[Record], catalogue: dict[str, kev.Listing]) -> dict[str, list[Example]]:
    split: dict[str, list[Example]] = {name: [] for name in PERIODS}
    for r in rows:
        listing = catalogue.get(r.id)
        days = (listing.added - date.fromisoformat(r.published)).days if listing else None
        split[period_of(r.published)].append(Example(r, listing is not None, days))
    return split


def load(root: Path) -> dict[str, list[Example]]:
    catalogue = kev.read(root / "data" / "raw" / "known_exploited_vulnerabilities.json")
    return examples(records.read(root / "data" / "records.jsonl.gz"), catalogue)
