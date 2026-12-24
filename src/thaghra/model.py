"""Train, calibrate and export the ranking model; score with nothing but the standard library.

The model is a logistic regression over the tokens in features.py. Its raw score is turned into
a probability by a monotone table fitted on the validation year, so that "1 in 20" means about
1 in 20 there. The exported file holds the weights of the tokens it kept, the intercept and that
table, and nothing that could run code when loaded.
"""

from __future__ import annotations

import bisect
import gzip
import json
import math
from dataclasses import dataclass
from pathlib import Path

from .features import tokens
from .records import Record

FORMAT = "thaghra-model/1"


@dataclass(frozen=True)
class Model:
    weights: dict[str, float]
    intercept: float
    cuts: list[float]  # raw scores at which the calibrated probability changes
    probs: list[float]  # probability for raw scores below each cut, and above the last
    meta: dict

    def raw(self, r: Record) -> float:
        return self.intercept + sum(self.weights.get(t, 0.0) for t in tokens(r))

    def probability(self, r: Record) -> float:
        return self.probs[bisect.bisect_right(self.cuts, self.raw(r))]

    def reasons(self, r: Record, n: int = 5) -> list[tuple[str, float]]:
        """The tokens that pushed this record up the most."""
        found = sorted(((t, self.weights[t]) for t in set(tokens(r)) if t in self.weights),
                       key=lambda x: -x[1])  # fmt: skip
        return [x for x in found if x[1] > 0][:n]

    def save(self, path: Path) -> None:
        payload = {"format": FORMAT, "intercept": self.intercept, "cuts": self.cuts,
                   "probs": self.probs, "meta": self.meta,
                   "weights": dict(sorted(self.weights.items()))}  # fmt: skip
        with gzip.open(path, "wt", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False, separators=(",", ":"))

    @classmethod
    def load(cls, path: Path) -> Model:
        with gzip.open(path, "rt", encoding="utf-8") as f:
            payload = json.load(f)
        if payload.get("format") != FORMAT:
            raise ValueError("not a Thaghra model file")
        weights = {str(k): float(v) for k, v in payload["weights"].items()}
        if not all(math.isfinite(v) for v in weights.values()):
            raise ValueError("the model file holds a weight that is not a number")
        cuts, probs = [float(c) for c in payload["cuts"]], [float(p) for p in payload["probs"]]
        if len(probs) != len(cuts) + 1 or cuts != sorted(cuts):
            raise ValueError("the calibration table is malformed")
        return cls(weights, float(payload["intercept"]), cuts, probs, payload.get("meta", {}))


def calibration(
    raw: list[float], labels: list[int], least: int = 50
) -> tuple[list[float], list[float]]:
    """A monotone step table from raw score to probability, fitted on the validation year.

    Pool adjacent violators, as isotonic regression does, but never leave a step with fewer than
    `least` CVEs: a top step of three CVEs, all exploited, would otherwise promise certainty.
    """
    order = sorted(range(len(raw)), key=lambda i: raw[i])
    # Each block: [lowest raw, highest raw, exploited, count]
    blocks: list[list[float]] = []
    for i in order:
        blocks.append([raw[i], raw[i], labels[i], 1])
        while len(blocks) > 1 and blocks[-2][2] / blocks[-2][3] >= blocks[-1][2] / blocks[-1][3]:
            hi = blocks.pop()
            blocks[-1][1], blocks[-1][2], blocks[-1][3] = (
                hi[1],
                blocks[-1][2] + hi[2],
                blocks[-1][3] + hi[3],
            )
    # Merge small blocks into their neighbour below until every step is large enough.
    merged: list[list[float]] = []
    for b in blocks:
        if merged and (merged[-1][3] < least or b[3] < least):
            m = merged[-1]
            m[1], m[2], m[3] = b[1], m[2] + b[2], m[3] + b[3]
        else:
            merged.append(list(b))
    while len(merged) > 1 and merged[-1][3] < least:
        hi = merged.pop()
        merged[-1][1], merged[-1][2], merged[-1][3] = (
            hi[1],
            merged[-1][2] + hi[2],
            merged[-1][3] + hi[3],
        )
    # Merging can break the order of rates; pool again until they rise.
    i = 1
    while i < len(merged):
        if merged[i - 1][2] / merged[i - 1][3] >= merged[i][2] / merged[i][3]:
            hi = merged.pop(i)
            merged[i - 1][1], merged[i - 1][2], merged[i - 1][3] = (
                hi[1],
                merged[i - 1][2] + hi[2],
                merged[i - 1][3] + hi[3],
            )
            i = max(1, i - 1)
        else:
            i += 1
    cuts = [(merged[k - 1][1] + merged[k][0]) / 2 for k in range(1, len(merged))]
    return cuts, [m[2] / m[3] for m in merged]
