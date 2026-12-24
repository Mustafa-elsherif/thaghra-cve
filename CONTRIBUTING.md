# Contributing

1. `pip install ".[dev]"`. The JavaScript tests need only Node, with `node --test`; there are no npm packages.
2. Before a pull request: `ruff check . && ruff format --check . && pytest -q && node --test tests/parity.test.mjs`.
3. A change to `features.py` must be made in `docs/site/score.mjs` too; regenerate the parity cases with `python scripts/parity_cases.py`.
4. Do not add any field to the records that can change after a CVE is published. Say in the pull request why a new field is known on day one.
5. Retraining changes the test. Report the old and new numbers side by side.
