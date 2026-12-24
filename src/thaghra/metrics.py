"""Ranking measures for a rare label, written out so the numbers can be checked by hand."""

from __future__ import annotations

import numpy as np


def average_precision(labels: np.ndarray, scores: np.ndarray) -> float:
    order = np.argsort(-scores, kind="stable")
    hits = labels[order].astype(float)
    if hits.sum() == 0:
        return float("nan")
    precision = np.cumsum(hits) / np.arange(1, len(hits) + 1)
    return float((precision * hits).sum() / hits.sum())


def recall_at(labels: np.ndarray, scores: np.ndarray, share: float) -> float:
    """Share of all positives that sit in the top `share` of the ranking."""
    k = max(1, round(share * len(scores)))
    top = np.argsort(-scores, kind="stable")[:k]
    return float(labels[top].sum() / max(labels.sum(), 1))


def precision_at(labels: np.ndarray, scores: np.ndarray, k: int) -> float:
    top = np.argsort(-scores, kind="stable")[:k]
    return float(labels[top].mean())


def bootstrap(labels: np.ndarray, scores: np.ndarray, measure, rounds: int = 1000, seed: int = 7):
    """A 95% interval by resampling CVEs with replacement."""
    rng = np.random.default_rng(seed)
    n, values = len(labels), []
    for _ in range(rounds):
        i = rng.integers(0, n, n)
        if labels[i].sum():
            values.append(measure(labels[i], scores[i]))
    return float(np.percentile(values, 2.5)), float(np.percentile(values, 97.5))
