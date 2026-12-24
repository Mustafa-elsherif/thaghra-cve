# Architecture

```
pinned feeds ──► records.py ──► records.jsonl.gz ──► train.py ──► thaghra.json.gz
 (SHA-256)        day-one fields    355,102 rows       fit, calibrate     weights + table
                                                                              │
             ┌──────────────────────────┬──────────────────────────┬──────────┘
             ▼                          ▼                          ▼
      thaghra score / rank        thaghra serve-mcp           docs/site/score.mjs
      (standard library)          (two bounded tools)         (the browser)
```

**One scorer, three places.** `features.py` and `model.py` use only the standard library, so the command line, the MCP server and the container need no numeric packages. The browser has its own copy in JavaScript; `tests/parity.test.mjs` checks on 300 real CVEs that both produce the same tokens, the same raw score to six decimals and the same probability.

**Ranking and probability.** Lists are ordered by the raw score. The probability comes from a step table, and several CVEs can share a step, so ordering by probability would tie them.

**Training tools are optional.** scikit-learn, NumPy and ijson are needed to rebuild the data and the model, and are kept in the `build` extra.

**The page.** Static files with a strict content security policy: scripts and data from the site itself, no outside requests, no cookies or storage. The weights file is decompressed in the browser with `DecompressionStream`.
