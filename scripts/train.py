"""Fit the model on CVEs published before 2023, pick its strength and calibrate it on 2023."""

from __future__ import annotations

import json
import time
from pathlib import Path

import numpy as np
from sklearn.feature_extraction.text import CountVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score

from thaghra import data
from thaghra.features import tokens
from thaghra.model import Model, calibration

ROOT = Path(__file__).resolve().parent.parent
STRENGTHS = (0.1, 0.3, 1.0, 3.0, 10.0)  # inverse penalty, alpha = 1 / strength

if __name__ == "__main__":
    started = time.perf_counter()
    split = data.load(ROOT)
    fit, cal = split["fit"], split["calibrate"]
    vectorizer = CountVectorizer(analyzer=lambda r: list(tokens(r)), binary=True, min_df=8)
    X = vectorizer.fit_transform([e.record for e in fit])
    y = np.array([e.exploited for e in fit], dtype=int)
    Xc = vectorizer.transform([e.record for e in cal])
    yc = np.array([e.exploited for e in cal], dtype=int)
    print(
        f"{X.shape[0]:,} fitting CVEs, {int(y.sum())} exploited, {X.shape[1]:,} tokens", flush=True
    )
    tried = {}
    for c in STRENGTHS:
        lr = LogisticRegression(alpha=1 / c, max_iter=3000).fit(X, y)
        tried[c] = (average_precision_score(yc, lr.decision_function(Xc)), lr)
        print(f"strength {c}: average precision on 2023 {tried[c][0]:.3f}", flush=True)
    best = max(tried, key=lambda c: tried[c][0])
    lr = tried[best][1]
    names = vectorizer.get_feature_names_out()
    weights = {
        str(t): round(float(w), 5)
        for t, w in zip(names, lr.coef_[0], strict=True)
        if abs(w) >= 1e-3
    }
    raw = Model(weights, round(float(lr.intercept_[0]), 5), [], [0.0], {})
    scores = [raw.raw(e.record) for e in cal]
    cuts, probs = calibration(scores, [int(e.exploited) for e in cal])
    meta = {"strength": best, "fitting_cves": int(X.shape[0]), "fitting_exploited": int(y.sum()),
            "tokens_kept": len(weights), "calibration_cves": len(cal),
            "trained_on": "CVEs published before 2023-01-01", "calibrated_on": "CVEs published in 2023",
            "sources": {"nvd_release": "v2026.12.24-010015", "kev_commit": "2907ab2297f5f3350e92cc0e1359bcc703371a57"}}  # fmt: skip
    model = Model(
        weights, raw.intercept, [round(c, 5) for c in cuts], [round(p, 6) for p in probs], meta
    )
    (ROOT / "model").mkdir(exist_ok=True)
    model.save(ROOT / "model" / "thaghra.json.gz")
    (ROOT / "docs" / "training.json").write_text(json.dumps(
        {"strengths": {str(c): round(v[0], 4) for c, v in tried.items()}, **meta}, indent=1) + "\n")  # fmt: skip
    print(
        f"kept {len(weights):,} weights, {len(cuts)} calibration steps, {time.perf_counter() - started:.0f} s"
    )
