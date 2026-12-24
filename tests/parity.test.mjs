import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { gunzipSync } from "node:zlib";
import { scorer, tokens, words } from "../docs/site/score.mjs";

const model = JSON.parse(gunzipSync(readFileSync("model/thaghra.json.gz")));
const score = scorer(model);
const cases = JSON.parse(readFileSync("tests/parity.json", "utf8"));

test("the browser makes the same tokens and scores as Python on 300 real CVEs", () => {
  for (const c of cases) {
    assert.deepEqual(tokens(c.record), c.tokens, c.record.id);
    assert.ok(Math.abs(score.raw(c.record) - c.raw) < 1e-6, c.record.id);
    assert.equal(score.probability(c.record), c.probability, c.record.id);
  }
});

test("versions and filler words are dropped", () => {
  assert.deepEqual(words("Versions 2.4.1 and 3.0 of the Router allow RCE."), ["router", "allow", "rce"]);
});

test("a file in another format is refused", () => {
  assert.throws(() => scorer({ ...model, format: "pickle" }));
});
