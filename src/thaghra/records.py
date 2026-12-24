"""One small row per CVE, keeping only what was known, or nearly so, when it was published.

The NVD record is today's record, not the one published on day one. Fields that are added later
are left out on purpose: references (exploit links and tags accumulate after attacks), CISA's
SSVC "exploitation" decision, and the KEV fields NVD copies in. What stays is the text, the
weakness, the vendor and product, the CNA that wrote it and the CVSS vector, preferring the
CNA's own score, which comes with the record, over NVD's, which can come weeks later.
"""

from __future__ import annotations

import gzip
import json
import lzma
from collections.abc import Iterable, Iterator
from dataclasses import asdict, dataclass, field
from pathlib import Path

CVSS3 = ("attackVector", "attackComplexity", "privilegesRequired", "userInteraction", "scope",
         "confidentialityImpact", "integrityImpact", "availabilityImpact")  # fmt: skip


@dataclass(slots=True)
class Record:
    id: str
    published: str  # YYYY-MM-DD
    cna: str
    text: str
    cwes: list[str] = field(default_factory=list)
    vendor: str = ""
    product: str = ""
    score: float | None = None
    score_from: str = ""  # "cna", "nvd" or ""
    vector: dict[str, str] = field(default_factory=dict)


def _english(descriptions: list[dict]) -> str:
    for d in descriptions:
        if d.get("lang", "").startswith("en"):
            return " ".join(d.get("value", "").split())
    return ""


def _cvss(metrics: dict, cna: str) -> tuple[float | None, str, dict[str, str]]:
    rows = [m for key in ("cvssMetricV31", "cvssMetricV30") for m in metrics.get(key, [])]
    # Only the CNA's own score. Other "Secondary" scores include those CISA adds later through
    # its Vulnrichment programme, often to vulnerabilities it has seen exploited: a leak.
    own = [m for m in rows if cna and m.get("source") == cna]
    nvd = [m for m in rows if m.get("source") == "nvd@nist.gov"]
    for chosen, origin in ((own, "cna"), (nvd, "nvd")):
        if chosen:
            data = chosen[0]["cvssData"]
            return float(data["baseScore"]), origin, {k: data[k] for k in CVSS3 if k in data}
    return None, "", {}


def _cwes(weaknesses: list[dict]) -> list[str]:
    found = []
    for w in weaknesses:
        for d in w.get("description", []):
            value = d.get("value", "")
            if value.startswith("CWE-") and value not in found:
                found.append(value)
    return found


def _vendor_product(item: dict) -> tuple[str, str]:
    for a in item.get("affected", []):
        for data in a.get("affectedData", []):
            vendor, product = data.get("vendor", ""), data.get("product", "")
            if vendor and vendor.lower() not in {"n/a", "unknown"}:
                return vendor.strip().lower(), product.strip().lower()
    for config in item.get("configurations", []):
        for node in config.get("nodes", []):
            for match in node.get("cpeMatch", []):
                parts = match.get("criteria", "").split(":")
                if len(parts) > 4 and match.get("vulnerable"):
                    return parts[3].replace("_", " "), parts[4].replace("_", " ")
    return "", ""


def parse(item: dict) -> Record | None:
    """A row, or None for a rejected or empty record."""
    if item.get("vulnStatus") == "Rejected":
        return None
    text = _english(item.get("descriptions", []))
    if not text or text.startswith("** REJECT"):
        return None
    cna = item.get("sourceIdentifier", "")
    score, origin, vector = _cvss(item.get("metrics", {}), cna)
    vendor, product = _vendor_product(item)
    return Record(id=item["id"], published=item["published"][:10], cna=cna, text=text,
                  cwes=_cwes(item.get("weaknesses", [])), vendor=vendor, product=product,
                  score=score, score_from=origin, vector=vector)  # fmt: skip


def read_feed(path: Path) -> Iterator[Record]:
    """Stream a yearly feed; the 2026 file alone is close to a gigabyte of JSON."""
    import ijson  # Only needed to rebuild the data, not to score.

    with lzma.open(path, "rb") as f:
        for item in ijson.items(f, "cve_items.item", use_float=True):
            record = parse(item)
            if record is not None:
                yield record


def write(records: Iterable[Record], target: Path) -> int:
    partial, n = target.with_name(target.name + ".part"), 0
    with gzip.open(partial, "wt", encoding="utf-8") as out:
        for r in records:
            out.write(json.dumps(asdict(r), ensure_ascii=False, separators=(",", ":")) + "\n")
            n += 1
    partial.replace(target)
    return n


def read(path: Path) -> Iterator[Record]:
    with gzip.open(path, "rt", encoding="utf-8") as f:
        for line in f:
            yield Record(**json.loads(line))
