// The same scorer as src/thaghra/features.py and model.py, for the browser and for Node.
// tests/parity.test.mjs checks it against the Python one on real CVEs.

const WORD = /[a-z][a-z0-9_+#.-]*[a-z0-9]|[a-z]/g;
const VERSION = /(?<![\p{L}\p{N}_])\d+(?:\.\d+)+[\p{L}\p{N}_]*(?![\p{L}\p{N}_])/gu;
const DROP = new Set(`a an and are as at be by can could for from has have in is it its may of on or
that the this to was were which with via when where through prior before after versions version
cve`.split(/\s+/));
const SHORT = { attackVector: "av", attackComplexity: "ac", privilegesRequired: "pr", userInteraction: "ui",
  scope: "s", confidentialityImpact: "c", integrityImpact: "i", availabilityImpact: "a" };

export function words(text) {
  const plain = text.toLowerCase().replace(VERSION, " ");
  return (plain.match(WORD) || []).filter((w) => !DROP.has(w) && !/^\d/.test(w));
}

export function tokens(r) {
  const out = [], seen = new Set(), w = words(r.text);
  const pairs = w.slice(1).map((b, i) => w[i] + " " + b);
  for (const t of [...w, ...pairs]) if (!seen.has(t)) { seen.add(t); out.push(t); }
  for (const cwe of r.cwes && r.cwes.length ? r.cwes : ["none"]) out.push("=cwe:" + cwe);
  if (r.vendor) {
    out.push("=vendor:" + r.vendor);
    if (r.product) out.push(`=product:${r.vendor}/${r.product}`);
  }
  out.push("=cna:" + (r.cna || ""));
  out.push("=score_from:" + (r.score_from || "none"));
  if (r.score !== null && r.score !== undefined) {
    out.push("=score:" + Math.trunc(r.score));
    if (r.score >= 9) out.push("=critical");
  }
  for (const [key, value] of Object.entries(r.vector || {})) out.push(`=${SHORT[key] || key}:${value.toLowerCase()}`);
  return out;
}

export function scorer(model) {
  if (model.format !== "thaghra-model/1") throw new Error("not a Thaghra model file");
  const weights = new Map(Object.entries(model.weights));
  const raw = (r) => tokens(r).reduce((s, t) => s + (weights.get(t) || 0), model.intercept);
  const probability = (r) => {
    const x = raw(r);
    let lo = 0, hi = model.cuts.length; // first cut above x, as Python's bisect_right
    while (lo < hi) { const mid = (lo + hi) >> 1; if (model.cuts[mid] <= x) lo = mid + 1; else hi = mid; }
    return model.probs[lo];
  };
  const reasons = (r, n = 5) => [...new Set(tokens(r))].filter((t) => (weights.get(t) || 0) > 0)
    .map((t) => [t, weights.get(t)]).sort((a, b) => b[1] - a[1]).slice(0, n);
  return { raw, probability, reasons };
}
