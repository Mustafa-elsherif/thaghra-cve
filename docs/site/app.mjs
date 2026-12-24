// The page: the 2024 test, this month's watch list, and a scorer that runs here.
import { scorer } from "./score.mjs";

const $ = (id) => document.getElementById(id);
const NS = "http://www.w3.org/2000/svg";
const pct = (x, d = 1) => (x * 100).toFixed(d).replace(/\.0$/, "") + "%";
const make = (tag, cls, text) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text !== undefined) n.textContent = text; return n; };
const svg = (tag, attrs, text) => { const n = document.createElementNS(NS, tag); for (const k in attrs) n.setAttribute(k, attrs[k]); if (text !== undefined) n.textContent = text; return n; };
const VECTOR = { AV: ["attackVector", { N: "NETWORK", A: "ADJACENT_NETWORK", L: "LOCAL", P: "PHYSICAL" }],
  AC: ["attackComplexity", { L: "LOW", H: "HIGH" }], PR: ["privilegesRequired", { N: "NONE", L: "LOW", H: "HIGH" }],
  UI: ["userInteraction", { N: "NONE", R: "REQUIRED" }], S: ["scope", { U: "UNCHANGED", C: "CHANGED" }],
  C: ["confidentialityImpact", { N: "NONE", L: "LOW", H: "HIGH" }], I: ["integrityImpact", { N: "NONE", L: "LOW", H: "HIGH" }],
  A: ["availabilityImpact", { N: "NONE", L: "LOW", H: "HIGH" }] };

async function gunzipJSON(url) {
  const r = await fetch(url);
  if (!r.ok) throw new Error(url + " " + r.status);
  const text = await new Response(r.body.pipeThrough(new DecompressionStream("gzip"))).text();
  return JSON.parse(text);
}

function parseVector(text) {
  const out = {};
  for (const part of text.replace(/^CVSS:3\.[01]\//, "").split("/").filter(Boolean)) {
    const [k, v] = part.split(":");
    if (!VECTOR[k] || !VECTOR[k][1][v]) throw new Error("Not a CVSS 3 vector part: " + part);
    out[VECTOR[k][0]] = VECTOR[k][1][v];
  }
  return out;
}

function band(bands, raw) {
  for (const [name, cut] of Object.entries(bands)) if (raw >= cut) return name;
  return "below the top 10%";
}

function curve(data) {
  const el = $("curve"), w = 900, h = 380, pad = { l: 56, r: 190, t: 18, b: 46 };
  el.setAttribute("viewBox", `0 0 ${w} ${h}`);
  el.replaceChildren();
  const xs = data.shares, maxX = xs.at(-1);
  const X = (s) => pad.l + (w - pad.l - pad.r) * s / maxX, Y = (v) => h - pad.b - (h - pad.t - pad.b) * v;
  for (const v of [0, 0.2, 0.4, 0.6, 0.8]) {
    el.append(svg("line", { class: "grid", x1: pad.l, x2: w - pad.r, y1: Y(v), y2: Y(v) }));
    el.append(svg("text", { x: pad.l - 8, y: Y(v) + 4, "text-anchor": "end" }, pct(v, 0)));
  }
  for (const s of [0.01, 0.05, 0.1, 0.15, 0.2]) el.append(svg("text", { x: X(s), y: h - pad.b + 20, "text-anchor": "middle" }, pct(s, 0)));
  el.append(svg("text", { x: (pad.l + w - pad.r) / 2, y: h - 6, "text-anchor": "middle" }, "share of the year's CVEs checked, from the top"));
  el.append(svg("line", { class: "axis", x1: pad.l, x2: w - pad.r, y1: Y(0), y2: Y(0) }));
  for (const [name, cls] of [["CVSS base score", "cvss"], ["Thaghra", "ours"]]) {
    const ys = data.curves[name];
    const d = "M" + [[0, 0], ...xs.map((s, i) => [s, ys[i]])].map(([s, v]) => `${X(s).toFixed(1)} ${Y(v).toFixed(1)}`).join(" L");
    el.append(svg("path", { class: cls, d }));
    const i1 = xs.indexOf(0.01);
    el.append(svg("circle", { class: cls, cx: X(0.01), cy: Y(ys[i1]), r: 5 }));
    el.append(svg("text", { class: "label " + cls, x: X(maxX) + 10, y: Y(ys.at(-1)) + 5 }, name + " " + pct(ys.at(-1), 0)));
  }
  const a = data.curves.Thaghra[xs.indexOf(0.01)], b = data.curves["CVSS base score"][xs.indexOf(0.01)];
  el.setAttribute("aria-label", `Checking the top 1% of 2024's CVEs finds ${pct(a, 0)} of the exploited ones with Thaghra and ${pct(b, 0)} with CVSS.`);
}

function watch(data) {
  const wnd = data.window;
  $("w-note").textContent = `The top of ${wnd.cves.toLocaleString("en")} CVEs published from ${wnd.from} to ${wnd.to}, the last day in the pinned data, with runs of near-identical CVEs shown once. ${wnd.listed} of the month's CVEs are already on CISA's list; a red edge marks those near the top.`;
  $("watch").replaceChildren(...data.watch.map((v) => {
    const li = make("li", v.listed_days !== null || v.similar_listed ? "listed" : "");
    const body = make("div");
    const h = make("h3", "", v.id);
    h.append(make("small", "", [v.vendor, v.product].filter(Boolean).join(" · ") + " · " + v.published));
    body.append(h, make("p", "", v.text), make("p", "why", "because: " + v.reasons.join(", ")));
    if (v.similar) body.append(make("p", "why", `and ${v.similar} more like it` + (v.similar_listed ? `, ${v.similar_listed} of them listed` : "")));
    const p = make("div", "p", "#" + v.rank);
    p.append(make("small", "dim", pct(v.probability) + " chance"));
    if (v.listed_days !== null) p.append(make("small", "", `listed ${v.listed_days} day${v.listed_days === 1 ? "" : "s"} later`));
    li.append(body, p);
    return li;
  }));
}

function tryIt(data, score) {
  const fields = ["text", "cwe", "vendor", "product", "score", "vector"].map((k) => $("f-" + k));
  const out = $("verdict");
  const run = () => {
    const [text, cwe, vendor, product, score_, vector] = fields.map((f) => f.value.trim());
    out.replaceChildren();
    if (!text) { out.append(make("p", "", "Paste a description to score it.")); return; }
    let r;
    try {
      const cwes = cwe ? cwe.split(",").map((c) => c.trim().toUpperCase()).filter(Boolean) : [];
      if (cwes.some((c) => !/^CWE-\d+$/.test(c))) throw new Error("Weaknesses look like CWE-78.");
      const s = score_ === "" ? null : Number(score_);
      if (s !== null && !(s >= 0 && s <= 10)) throw new Error("A CVSS score is between 0 and 10.");
      r = { text: text.replace(/\s+/g, " "), cwes, vendor: vendor.toLowerCase(), product: product.toLowerCase(),
        cna: fields.cna || "", score: s, score_from: s === null ? "" : "cna", vector: vector ? parseVector(vector) : {} };
    } catch (e) { out.append(make("p", "", e.message)); return; }
    r.cna = out.dataset.cna || "";
    const p = score.probability(r), b = band(data.bands, score.raw(r));
    out.append(make("div", "p", pct(p)), make("span", "band " + (b === "top 0.1%" ? "hot" : b === "top 1%" ? "warm" : ""), b + " of 2024"));
    out.append(make("p", "", "chance of joining CISA's exploited list, judged on the day of publication"));
    const reasons = score.reasons(r, 6), top = reasons.length ? reasons[0][1] : 1;
    const ul = make("ul");
    for (const [t, wgt] of reasons) {
      const li = make("li"), bar = make("b");
      bar.style.width = Math.max(4, 100 * wgt / top) + "%";
      li.append(make("span", "", t.replace(/^=/, "")), bar);
      ul.append(li);
    }
    if (reasons.length) out.append(make("p", "", "What pushed it up:"), ul);
  };
  for (const f of fields) f.addEventListener("input", () => { out.dataset.cna = ""; run(); });
  const ex = $("examples");
  ex.append("Try: ");
  for (const v of data.watch.filter((w, i, a) => a.findIndex((x) => x.text.slice(0, 40) === w.text.slice(0, 40)) === i).slice(0, 4)) {
    const b = make("button", "", v.id);
    b.type = "button";
    b.addEventListener("click", () => {
      fields[0].value = v.text; fields[1].value = v.cwes.join(", "); fields[2].value = v.vendor; fields[3].value = v.product;
      fields[4].value = v.score ?? ""; fields[5].value = v.vector || "";
      out.dataset.cna = v.cna || "";
      run();
    });
    ex.append(b);
  }
  ex.querySelector("button")?.click();
}

const [data, model] = await Promise.all([fetch("data.json").then((r) => r.json()), gunzipJSON("thaghra.json.gz")]);
const score = scorer(model);
const h = data.headline;
$("h-ours").textContent = pct(h.Thaghra.recall_top_1pct, 0);
$("h-cvss").textContent = pct(h["CVSS base score"].recall_top_1pct, 0);
$("h-test").textContent = data.test.cves.toLocaleString("en");
curve(data);
watch(data);
tryIt(data, score);
const c = data.calibration;
$("calib").textContent = "How honest the percentages were on 2024: " + c.map((r) => `${r.band}, forecast ${pct(r.mean_forecast)} and ${pct(r.share_exploited)} exploited`).join("; ") + ".";
