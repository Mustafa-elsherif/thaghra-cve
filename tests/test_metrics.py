import numpy as np

from thaghra.metrics import average_precision, bootstrap, precision_at, recall_at

LABELS = np.array([1, 0, 1, 0, 0, 0, 0, 0, 0, 1])
SCORES = np.array([0.9, 0.8, 0.7, 0.6, 0.5, 0.4, 0.3, 0.2, 0.1, 0.05])


def test_average_precision_by_hand():
    # Hits at ranks 1, 3 and 10: (1/1 + 2/3 + 3/10) / 3
    assert abs(average_precision(LABELS, SCORES) - (1 + 2 / 3 + 0.3) / 3) < 1e-12


def test_recall_and_precision_at_the_top():
    assert recall_at(LABELS, SCORES, 0.3) == 2 / 3
    assert precision_at(LABELS, SCORES, 2) == 0.5


def test_a_perfect_ranking_has_a_tight_interval():
    low, high = bootstrap(LABELS, LABELS.astype(float), average_precision, rounds=200)
    assert low == high == 1.0
