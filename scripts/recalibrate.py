"""Refit only the calibration table of the shipped model on 2023, keeping its weights."""

from pathlib import Path

from thaghra import data
from thaghra.model import Model, calibration

ROOT = Path(__file__).resolve().parent.parent

if __name__ == "__main__":
    path = ROOT / "model" / "thaghra.json.gz"
    model = Model.load(path)
    cal = data.load(ROOT)["calibrate"]
    cuts, probs = calibration([model.raw(e.record) for e in cal], [int(e.exploited) for e in cal])
    meta = {**model.meta, "calibration_steps": len(probs), "least_per_step": 50}
    Model(model.weights, model.intercept, [round(c, 5) for c in cuts],
          [round(p, 6) for p in probs], meta).save(path)  # fmt: skip
    print(len(probs), "steps, top", probs[-3:])
