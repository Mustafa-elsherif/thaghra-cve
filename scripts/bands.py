"""Add to the model file the probabilities that mark the top 10%, 1% and 0.1% of 2024's CVEs.

The CLI and the page use them to say where a new CVE would have ranked in a real year.
"""

from pathlib import Path

from thaghra import records
from thaghra.model import Model

ROOT = Path(__file__).resolve().parent.parent

if __name__ == "__main__":
    path = ROOT / "model" / "thaghra.json.gz"
    model = Model.load(path)
    probs = sorted(
        (model.probability(r) for r in records.read(ROOT / "data" / "records.jsonl.gz")
         if "2024-01-01" <= r.published < "2025-01-01"),
        reverse=True,
    )  # fmt: skip
    bands = {name: probs[max(0, round(share * len(probs)) - 1)]
             for name, share in (("top 0.1%", 0.001), ("top 1%", 0.01), ("top 10%", 0.1))}  # fmt: skip
    Model(model.weights, model.intercept, model.cuts, model.probs,
          {**model.meta, "bands_2024": bands, "cves_2024": len(probs)}).save(path)  # fmt: skip
    print(len(probs), bands)
