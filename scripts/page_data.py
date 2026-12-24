"""Write docs/site/data.json for the page: the 2024 test curves and the latest watch list.

Everything comes from the shipped model and the pinned data. Nothing here is fitted again.
"""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np

from thaghra import data
from thaghra.cli import VECTOR
from thaghra.features import words
from thaghra.model import Model

ROOT = Path(__file__).resolve().parent.parent
SHARES = [0.001, 0.002, 0.005, 0.01, 0.02, 0.03, 0.05, 0.075, 0.1, 0.15, 0.2]


def letters(vector: dict[str, str]) -> str:
    """The record's CVSS fields back as a vector string such as AV:N/AC:L."""
    back = {
        name: (key, {v: k for k, v in values.items()}) for key, (name, values) in VECTOR.items()
    }
    return "/".join(
        f"{back[f][0]}:{back[f][1][v]}" for f, v in vector.items() if f in back and v in back[f][1]
    )


def curve(labels: np.ndarray, scores: np.ndarray) -> list[float]:
    order = np.argsort(-scores, kind="stable")
    found = np.cumsum(labels[order])
    return [
        round(float(found[max(1, round(s * len(scores))) - 1] / labels.sum()), 4) for s in SHARES
    ]


if __name__ == "__main__":
    model = Model.load(ROOT / "model" / "thaghra.json.gz")
    split = data.load(ROOT)
    test = split["test"]
    labels = np.array([e.exploited for e in test], dtype=int)
    ours = np.array([model.raw(e.record) for e in test])
    # Ties in CVSS are broken by a fixed tiny jitter so the curve does not depend on file order.
    rng = np.random.default_rng(7)
    cvss = np.array([e.record.score if e.record.score is not None else -1.0 for e in test])
    cvss = cvss + rng.uniform(0, 1e-6, len(cvss))
    recent = sorted(split["recent"], key=lambda e: e.record.published)
    last_day = recent[-1].record.published
    window = [e for e in recent if e.record.published >= f"{last_day[:7]}-01"] or recent[-2000:]
    scored = sorted(window, key=lambda e: -model.raw(e.record))
    # Vendors often publish a run of near-identical CVEs; show each run once, with its size.
    groups: dict[tuple[str, str], list] = {}
    for place, e in enumerate(scored):
        key = (e.record.vendor, " ".join(words(e.record.text)[:12]))
        groups.setdefault(key, []).append((place, e))
    runs = sorted(groups.values(), key=lambda g: g[0][0])[:15]
    watch = [{"id": e.record.id, "published": e.record.published,
              "vendor": e.record.vendor, "product": e.record.product,
              "text": e.record.text[:320], "cwes": e.record.cwes, "score": e.record.score,
              "probability": round(model.probability(e.record), 4), "rank_score": round(model.raw(e.record), 3),
              "reasons": [t for t, _ in model.reasons(e.record, 4)],
              "cna": e.record.cna, "vector": letters(e.record.vector),
              "listed_days": e.days_to_listing, "rank": place + 1, "similar": len(g) - 1,
              "similar_listed": sum(x.exploited for _, x in g[1:])}
             for g in runs for place, e in g[:1]]  # fmt: skip
    results = json.loads((ROOT / "docs" / "results.json").read_text())
    payload = {"shares": SHARES, "curves": {"Thaghra": curve(labels, ours), "CVSS base score": curve(labels, cvss)},
               "test": {"cves": len(test), "exploited": int(labels.sum())},
               "window": {"from": window[0].record.published, "to": last_day, "cves": len(window),
                          "listed": sum(e.exploited for e in window)},
               "watch": watch, "bands": model.meta["bands_2024"],
               "calibration": results["periods"]["test"]["calibration"],
               "headline": results["periods"]["test"]["models"]}  # fmt: skip
    target = ROOT / "docs" / "site" / "data.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(payload, ensure_ascii=False, indent=1) + "\n")
    print(payload["curves"], payload["window"], [w["id"] for w in watch[:5]])
