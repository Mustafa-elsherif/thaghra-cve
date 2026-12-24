"""CISA's Known Exploited Vulnerabilities catalogue: the label, and when it became true."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import date
from pathlib import Path


@dataclass(frozen=True, slots=True)
class Listing:
    added: date
    ransomware: bool
    vendor: str
    product: str


def read(path: Path) -> dict[str, Listing]:
    catalogue = json.loads(path.read_text(encoding="utf-8"))
    return {
        v["cveID"]: Listing(
            added=date.fromisoformat(v["dateAdded"]),
            ransomware=v.get("knownRansomwareCampaignUse") == "Known",
            vendor=v.get("vendorProject", ""),
            product=v.get("product", ""),
        )
        for v in catalogue["vulnerabilities"]
    }
