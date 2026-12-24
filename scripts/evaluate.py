"""Test on CVEs published in 2024, against the rules teams use today, with 95% intervals.

Baselines: the CVSS base score; how often the vendor's earlier CVEs were exploited; and the
model with parts of its evidence taken away, to show what each part adds. 2025 and 2026 are
reported as a recent check whose labels are still filling in.
"""

from __future__ import annotations

import json
import statistics
from collections import defaultdict
from pathlib import Path

import numpy as np
from sklearn.feature_extraction.text import CountVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score

from thaghra import data
from thaghra.features import tokens
from thaghra.metrics import average_precision, bootstrap, precision_at, recall_at
from thaghra.model import Model

ROOT = Path(__file__).resolve().parent.parent


def vendor_rate(fit):
    """Exploited share of each vendor's earlier CVEs, pulled toward the overall rate."""
    seen, hit = defaultdict(int), defaultdict(int)
    for e in fit:
        seen[e.record.vendor] += 1
        hit[e.record.vendor] += e.exploited
    prior = sum(hit.values()) / sum(seen.values())
    return lambda r: (hit[r.vendor] + 20 * prior) / (seen[r.vendor] + 20)


def ablation(fit, keep, strength):
    """Refit the model on a subset of its tokens."""
    analyzer = lambda r: [t for t in tokens(r) if keep(t)]  # noqa: E731
    v = CountVectorizer(analyzer=analyzer, binary=True, min_df=8)
    X = v.fit_transform([e.record for e in fit])
    lr = LogisticRegression(alpha=1 / strength, max_iter=3000).fit(X, [e.exploited for e in fit])
    return lambda rows: lr.decision_function(v.transform(rows))


def report(rows, labels, days, scores):
    out = {"average_precision": round(average_precision(labels, scores), 4),
           "roc_auc": round(float(roc_auc_score(labels, scores)), 4),
           "recall_top_1pct": round(recall_at(labels, scores, 0.01), 4),
           "recall_top_5pct": round(recall_at(labels, scores, 0.05), 4),
           "precision_top_100": round(precision_at(labels, scores, 100), 4)}  # fmt: skip
    top = set(np.argsort(-scores, kind="stable")[: max(1, round(0.01 * len(scores)))])
    caught = [days[i] for i in range(len(rows)) if labels[i] and i in top]
    later = [i for i in range(len(rows)) if labels[i] and days[i] is not None and days[i] >= 7]
    out["listed_a_week_or_more_later"] = len(later)
    out["of_those_in_top_1pct_on_day_one"] = sum(i in top for i in later)
    out["median_days_flagged_before_listing"] = (
        statistics.median([max(d, 0) for d in caught]) if caught else None
    )
    return out


if __name__ == "__main__":
    split = data.load(ROOT)
    model = Model.load(ROOT / "model" / "thaghra.json.gz")
    strength = model.meta["strength"]
    fit = split["fit"]
    rate = vendor_rate(fit)
    text_only = ablation(fit, lambda t: not t.startswith("="), strength)
    facts_only = ablation(fit, lambda t: t.startswith("="), strength)
    no_vendor = ablation(
        fit, lambda t: not t.startswith(("=vendor:", "=product:", "=cna:")), strength
    )
    results = {"model": model.meta, "periods": {}}
    for period in ("test", "recent"):
        ex = split[period]
        rows = [e.record for e in ex]
        labels = np.array([e.exploited for e in ex], dtype=int)
        days = [e.days_to_listing for e in ex]
        ours = np.array([model.raw(r) for r in rows])
        cvss = np.array([(r.score if r.score is not None else -1.0) for r in rows])
        candidates = {
            "Thaghra": ours,
            "CVSS base score": cvss + 1e-6 * np.array([rate(r) for r in rows]),
            "Vendor's past exploit rate": np.array([rate(r) for r in rows]) + 1e-6 * cvss,
            "Text only": text_only(rows),
            "Facts only (CWE, CVSS, vendor, CNA)": facts_only(rows),
            "Without vendor, product and CNA": no_vendor(rows),
        }
        block = {"cves": len(ex), "exploited": int(labels.sum()), "models": {}}
        for name, scores in candidates.items():
            block["models"][name] = report(rows, labels, days, scores)
            print(period, f"{name:38s}", block["models"][name], flush=True)
        if period == "test":
            block["interval_95"] = {
                "average_precision": [round(x, 4) for x in bootstrap(labels, ours, average_precision)],
                "recall_top_1pct": [round(x, 4) for x in bootstrap(labels, ours, lambda a, b: recall_at(a, b, 0.01))],
                "cvss_recall_top_1pct": [round(x, 4) for x in bootstrap(labels, cvss, lambda a, b: recall_at(a, b, 0.01))],
            }  # fmt: skip
            probs = np.array([model.probability(r) for r in rows])
            # Bands by rank on the raw score: the probability table has ties at the top.
            rank = np.argsort(np.argsort(-ours, kind="stable"), kind="stable") / len(ours)
            block["calibration"] = [
                {"band": name, "cves": int(m.sum()), "mean_forecast": round(float(probs[m].mean()), 4),
                 "share_exploited": round(float(labels[m].mean()), 4)}
                for name, m in (("top 0.1%", rank < 0.001), ("99-99.9%", (rank >= 0.001) & (rank < 0.01)),
                                ("90-99%", (rank >= 0.01) & (rank < 0.1)), ("bottom 90%", rank >= 0.1))
            ]  # fmt: skip
        results["periods"][period] = block
    (ROOT / "docs" / "results.json").write_text(
        json.dumps(results, indent=1, ensure_ascii=False) + "\n"
    )
