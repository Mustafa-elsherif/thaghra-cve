import gzip
import json
from pathlib import Path

import pytest

from thaghra.model import FORMAT, Model
from thaghra.records import Record

ROOT = Path(__file__).resolve().parents[1]
SHIPPED = ROOT / "model" / "thaghra.json.gz"
R = Record(id="CVE-2026-1", published="2026-05-01", cna="psirt@x.com",
           text="Unauthenticated remote code execution in the management interface.",
           cwes=["CWE-78"], vendor="example", product="gateway", score=9.8, score_from="cna",
           vector={"attackVector": "NETWORK", "privilegesRequired": "NONE"})  # fmt: skip


def write(tmp_path, **changes):
    payload = {"format": FORMAT, "intercept": -5.0, "cuts": [-4.0, -2.0], "probs": [0.01, 0.1, 0.5],
               "meta": {}, "weights": {"remote": 1.0, "code execution": 2.0}} | changes  # fmt: skip
    path = tmp_path / "m.json.gz"
    with gzip.open(path, "wt") as f:
        json.dump(payload, f)
    return path


def test_probability_follows_the_calibration_steps(tmp_path):
    m = Model.load(write(tmp_path))
    assert m.raw(R) == pytest.approx(-2.0)
    assert m.probability(R) == 0.5  # raw -2.0 sits on the last cut
    plain = Record(id="CVE-2026-2", published="2026-05-01", cna="", text="A typo.")
    assert m.probability(plain) == 0.01


def test_reasons_are_the_strongest_positive_tokens(tmp_path):
    assert Model.load(write(tmp_path)).reasons(R) == [("code execution", 2.0), ("remote", 1.0)]


@pytest.mark.parametrize("changes", [{"format": "pickle"}, {"weights": {"x": float("nan")}},
                                     {"cuts": [1.0, 0.0]}, {"probs": [0.1]}])  # fmt: skip
def test_a_bad_file_is_refused(tmp_path, changes):
    with pytest.raises(ValueError):
        Model.load(write(tmp_path, **changes))


def test_the_shipped_model_ranks_a_classic_rce_above_a_ui_bug():
    m = Model.load(SHIPPED)
    ui = Record(id="CVE-2026-3", published="2026-05-01", cna="psirt@x.com",
                text="A cross-site scripting issue in the help page lets an administrator inject "
                "markup.", cwes=["CWE-79"], score=4.8, score_from="cna",
                vector={"attackVector": "NETWORK", "privilegesRequired": "HIGH"})  # fmt: skip
    assert m.probability(R) > m.probability(ui)
    assert 0 <= m.probability(ui) <= m.probability(R) <= 1
    assert m.meta["trained_on"] == "CVEs published before 2023-01-01"


def test_calibration_rises_and_keeps_every_step_large():
    from thaghra.model import calibration

    raw = [i / 100 for i in range(1000)]
    labels = [1 if i % 97 == 0 or i > 996 else 0 for i in range(1000)]  # three sure ones on top
    cuts, probs = calibration(raw, labels, least=50)
    assert probs == sorted(probs) and len(probs) == len(cuts) + 1
    assert max(probs) < 0.2  # three of three at the very top do not become certainty
    assert cuts == sorted(cuts)
