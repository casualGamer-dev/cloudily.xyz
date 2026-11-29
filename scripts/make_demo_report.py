"""Build a self-contained, offline model-statistics page (demo/model_report.html): confusion matrix, accuracy, precision, recall, F1, ROC and precision-recall curves.

    python scripts/make_demo_report.py [--model "label=weights.bin[,meta.json]"]... [--out demo/model_report.html]

Scores the shipped base model (models/cloudboot.bin) and, when present, the node's own evolved model (data/cmp/node_now.bin, copied from the VPS)
on the public CIC-DDoS2019 test day (data/cic/test_sample.npz, a day the models were never trained on). Every figure is computed here; none is typed in.
"""
import argparse
import html
import json
import time
from pathlib import Path

import numpy as np
from sklearn.metrics import average_precision_score, matthews_corrcoef, precision_recall_curve, roc_auc_score, roc_curve

ROOT = Path(__file__).resolve().parent.parent
N_IN, H1, H2 = 45, 128, 64
COL = {"v2": "#8fa3b8", "node": "#e0a030"}
esc = html.escape


def load_net(path):
    f = np.frombuffer(Path(path).read_bytes()[4:], "<f4")
    sz, o, P = [H1 * N_IN, H1, H2 * H1, H2, H2, 1], 0, []
    for s in sz:
        P.append(f[o:o + s]); o += s
    assert o == len(f), "unexpected model size"
    return P


def predict(P, Z):
    h = np.maximum(Z @ P[0].reshape(H1, N_IN).T + P[1], 0)
    h = np.maximum(h @ P[2].reshape(H2, H1).T + P[3], 0)
    return 1 / (1 + np.exp(-(h @ P[4].reshape(1, H2).T + P[5])[:, 0]))


def stats(y, s, t):
    p = s >= t
    tp, fn = int((p & (y == 1)).sum()), int((~p & (y == 1)).sum())
    fp, tn = int((p & (y == 0)).sum()), int((~p & (y == 0)).sum())
    div = lambda a, b: a / b if b else 0.0
    prec, rec, spec = div(tp, tp + fp), div(tp, tp + fn), div(tn, tn + fp)
    return {"tp": tp, "fn": fn, "fp": fp, "tn": tn, "accuracy": div(tp + tn, len(y)), "balanced_accuracy": (rec + spec) / 2, "precision": prec, "recall": rec,
            "specificity": spec, "fpr": 1 - spec, "fnr": 1 - rec, "f1": div(2 * prec * rec, prec + rec), "mcc": float(matthews_corrcoef(y, p)),
            "auc": float(roc_auc_score(y, s)), "ap": float(average_precision_score(y, s)), "threshold": t}


def thin(a, b, n=160):
    i = np.unique(np.linspace(0, len(a) - 1, n).astype(int))
    return a[i], b[i]


def curve_svg(curves, kind, w=420, h=330):
    """ROC (log false-positive axis, so the useful corner is visible) or precision-recall."""
    L, B, T, R = 46, 34, 10, 12
    pw, ph = w - L - R, h - T - B
    lo = 1e-4
    X = (lambda v: L + pw * (np.log10(max(v, lo)) - np.log10(lo)) / -np.log10(lo)) if kind == "roc" else (lambda v: L + pw * v)
    Y = lambda v: T + ph * (1 - v)
    o = [f'<svg viewBox="0 0 {w} {h}" class="chart" role="img" aria-label="{kind} curves">']
    for v in (0, .25, .5, .75, 1):
        o.append(f'<line x1="{L}" x2="{w - R}" y1="{Y(v):.1f}" y2="{Y(v):.1f}" class="grid"/><text x="{L - 6}" y="{Y(v) + 4:.1f}" text-anchor="end" class="lab">{v:g}</text>')
    ticks = (1e-4, 1e-3, 1e-2, 1e-1, 1) if kind == "roc" else (0, .25, .5, .75, 1)
    for v in ticks:
        o.append(f'<text x="{X(v):.1f}" y="{h - 14}" text-anchor="middle" class="lab">{v:g}</text>')
    o.append(f'<text x="{L + pw / 2}" y="{h - 1}" text-anchor="middle" class="lab">{"false positive rate (log scale)" if kind == "roc" else "recall"}</text>')
    o.append(f'<text x="10" y="{T + ph / 2}" class="lab" transform="rotate(-90 10 {T + ph / 2})" text-anchor="middle">{"recall" if kind == "roc" else "precision"}</text>')
    for k, (xs, ys, op) in curves.items():
        pts = " ".join(f"{X(a):.1f},{Y(b):.1f}" for a, b in zip(xs, ys))
        o.append(f'<polyline points="{pts}" fill="none" stroke="{COL.get(k, "#999")}" stroke-width="2"/><circle cx="{X(op[0]):.1f}" cy="{Y(op[1]):.1f}" r="4.5" fill="{COL.get(k, "#999")}" stroke="#0a121c" stroke-width="1.5"/>')
    o.append("</svg>")
    return "".join(o)


def matrix(name, st):
    n_att, n_ben = st["tp"] + st["fn"], st["fp"] + st["tn"]
    cell = lambda cls, v, row: f'<td class="{cls}"><b>{v:,}</b><span>{100 * v / row:.2f}% of row</span></td>'
    return (f'<div class="cm"><h3>{esc(name)}</h3><table class="cmt"><thead><tr><th></th><th>predicted attack</th><th>predicted normal</th></tr></thead><tbody>'
            f'<tr><th>actual attack ({n_att:,})</th>{cell("good", st["tp"], n_att)}{cell("bad", st["fn"], n_att)}</tr>'
            f'<tr><th>actual normal ({n_ben:,})</th>{cell("bad", st["fp"], n_ben)}{cell("good", st["tn"], n_ben)}</tr></tbody></table>'
            f'<p class="cap">true positives {st["tp"]:,} · false negatives {st["fn"]:,} · false positives {st["fp"]:,} · true negatives {st["tn"]:,}</p></div>')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", action="append", default=[], help='extra model: "label=weights.bin[,meta.json]"')
    ap.add_argument("--node-label", default="v7", help="version of the node snapshot, as the dashboard shows it")
    ap.add_argument("--out", default=str(ROOT / "demo" / "model_report.html"))
    ap.add_argument("--publish-to", default=None, help="also write the JSON here (e.g. the backend's storage dir) so GET /v1/model-stats picks it up live")
    a = ap.parse_args()
    base = json.loads((ROOT / "models/cloudboot_meta.json").read_text())
    models = {"v2": (ROOT / "models/cloudboot.bin", base, "v2 (shipped base model)")}
    if (ROOT / "data/cmp/node_now.bin").exists():
        models["node"] = (ROOT / "data/cmp/node_now.bin", base, f"node snapshot {a.node_label} (self-learned)")
    for spec in a.model:
        k, rest = spec.split("=", 1)
        w, _, m = rest.partition(",")
        models[k] = (Path(w), json.loads(Path(m).read_text()) if m else base, k)

    te = np.load(ROOT / "data/cic/test_sample.npz", allow_pickle=True)
    X, y, fam = te["X"].astype(np.float32), te["y"].astype(int), te["label"]
    S, ST, CV = {}, {}, {}
    for k, (w, meta, _) in models.items():
        Z = ((np.sign(X) * np.log1p(np.abs(X)) - np.array(meta["mean"], np.float32)) / np.array(meta["std"], np.float32)).astype(np.float32)
        S[k] = predict(load_net(w), Z)
        ST[k] = stats(y, S[k], float(meta["threshold"]))
        fpr, tpr, _ = roc_curve(y, S[k]); pr, rc, _ = precision_recall_curve(y, S[k])
        op_roc = (ST[k]["fpr"], ST[k]["recall"]); op_pr = (ST[k]["recall"], ST[k]["precision"])
        CV[k] = {"roc": (*thin(fpr, tpr), op_roc), "pr": (*thin(rc, pr), op_pr)}
    keys = list(models)
    n, n_att = len(y), int(y.sum())

    rows = [("Accuracy", "accuracy", "{:.2%}", "share of all flows classified correctly (misleading on its own: most flows are attacks here)"),
            ("Balanced accuracy", "balanced_accuracy", "{:.2%}", "average of recall and specificity; ignores the class imbalance"),
            ("Precision", "precision", "{:.2%}", "of the flows flagged, how many were really attacks"),
            ("Recall (true positive rate)", "recall", "{:.2%}", "of the real attacks, how many were flagged"),
            ("Specificity (true negative rate)", "specificity", "{:.2%}", "of the normal flows, how many were left alone"),
            ("False positive rate", "fpr", "{:.3%}", "normal flows wrongly flagged"),
            ("False negative rate", "fnr", "{:.2%}", "attacks missed"),
            ("F1 score", "f1", "{:.3f}", "balance of precision and recall"),
            ("Matthews correlation (MCC)", "mcc", "{:.3f}", "single score from all four matrix cells; 1 is perfect, 0 is chance"),
            ("ROC AUC", "auc", "{:.4f}", "how well scores rank attacks above normal flows, at every threshold"),
            ("Average precision (PR AUC)", "ap", "{:.4f}", "area under the precision-recall curve"),
            ("Decision threshold", "threshold", "{:.2f}", "score at or above this is flagged")]
    head = "".join(f"<th>{esc(models[k][2])}</th>" for k in keys)
    table = "<table><thead><tr><th>Metric</th>" + head + "</tr></thead><tbody>" + "".join(
        f"<tr><td>{esc(lab)}<span class='note'>{esc(note)}</span></td>" + "".join(f"<td class='num'>{fmt.format(ST[k][key])}</td>" for k in keys) + "</tr>" for lab, key, fmt, note in rows) + "</tbody></table>"

    fams = sorted(set(fam[y == 1]), key=lambda f: -(fam == f).sum())
    fam_rows = ""
    for f in fams:
        m = fam == f
        fam_rows += f"<tr><td>{esc(str(f))}</td><td class='num'>{int(m.sum()):,}</td>" + "".join(f"<td class='num'>{(S[k][m] >= ST[k]['threshold']).mean():.1%}</td>" for k in keys) + "</tr>"

    legend = "".join(f'<span class="key"><i style="background:{COL.get(k, "#999")}"></i>{esc(models[k][2])}</span>' for k in keys)
    doc = f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>cloudily detector: model statistics</title>
<style>
:root{{color-scheme:dark;--bg:#0a121c;--card:#101b29;--rule:#233349;--ink:#e8edf3;--dim:#93a4b8;--tide:#4cc2c4;--hot:#ff6044}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--ink);font:16px/1.5 system-ui,Segoe UI,sans-serif}}main{{max-width:1080px;margin:0 auto;padding:24px 16px 64px}}
h1{{font-size:28px;margin:0 0 4px}}h2{{font-size:19px;margin:34px 0 6px}}h3{{font-size:15px;margin:0 0 8px}}p{{margin:6px 0;color:var(--dim)}}
.card{{background:var(--card);border:1px solid var(--rule);border-radius:10px;padding:16px;margin-top:12px;overflow-x:auto}}
.band{{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));border:1px solid var(--rule);border-radius:10px;background:var(--card);margin-top:14px}}
.band div{{padding:14px 18px;border-left:1px solid var(--rule)}}.band div:first-child{{border-left:0}}.band b{{display:block;font-size:24px}}.band span{{font-size:12px;color:var(--dim);text-transform:uppercase;letter-spacing:.06em}}
table{{border-collapse:collapse;width:100%;font-size:14px}}th,td{{text-align:left;padding:8px 10px;border-bottom:1px solid var(--rule);vertical-align:top}}th{{color:var(--dim);font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.05em}}
.num{{text-align:right;font-variant-numeric:tabular-nums}}.note{{display:block;color:var(--dim);font-size:12px}}
.cms{{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:22px}}.cmt th,.cmt td{{border:1px solid var(--rule);text-align:center;padding:10px;font-size:13px}}.cmt th{{text-transform:none;letter-spacing:0;font-size:12px}}
.cmt td b{{display:block;font-size:20px;font-variant-numeric:tabular-nums}}.cmt td span{{font-size:11px;color:var(--dim)}}.cmt td.good{{background:#4cc2c41c}}.cmt td.bad{{background:#ff60441f}}.cap{{font-size:12px}}
.curves{{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:22px}}.chart{{width:100%;height:auto;max-width:460px}}.lab{{fill:var(--dim);font-size:11px}}.grid{{stroke:var(--rule);stroke-width:1}}
.key{{display:inline-flex;align-items:center;margin-right:16px;font-size:13px;color:var(--ink)}}.key i{{width:12px;height:12px;border-radius:3px;margin-right:6px;display:inline-block}}
</style></head><body><main>
<h1>Detector model statistics</h1>
<p>The detector is a small neural network that reads 45 numbers describing a network flow and returns a score from 0 to 1; a score at or above the threshold is flagged as an attack. These are its standard classifier statistics on an unseen test day of the public CIC-DDoS2019 dataset. Generated {np.datetime64('now')} UTC by <code>scripts/make_demo_report.py</code>; every figure is computed from the test file.</p>

<div class="band"><div><span>Test flows</span><b>{n:,}</b></div><div><span>Attacks / normal</span><b>{n_att:,} / {n - n_att:,}</b></div><div><span>Inputs</span><b>45</b></div><div><span>Layers</span><b>128 → 64 → 1</b></div><div><span>Parameters</span><b>{(N_IN * H1 + H1 + H1 * H2 + H2 + H2 + 1):,}</b></div><div><span>Model file</span><b>{models['v2'][0].stat().st_size / 1024:.0f} KB</b></div></div>

<h2>Confusion matrices</h2>
<p>Rows are what the flow really was, columns are what the model said. Teal cells are correct, red cells are mistakes.</p>
<div class="card cms">{"".join(matrix(models[k][2], ST[k]) for k in keys)}</div>

<h2>Metrics</h2>
<div class="card">{table}</div>

<h2>Curves</h2>
<p>Each line shows the trade-off at every possible threshold; the dot is the threshold the model actually uses. Closer to the top-left corner is better (ROC), closer to the top-right corner is better (precision-recall).</p>
<div class="card"><div style="margin-bottom:10px">{legend}</div><div class="curves"><div><h3>ROC curve</h3>{curve_svg({k: CV[k]["roc"] for k in keys}, "roc")}</div><div><h3>Precision-recall curve</h3>{curve_svg({k: CV[k]["pr"] for k in keys}, "pr")}</div></div></div>

<h2>Recall by attack family</h2>
<p>Share of each attack type that the model flags at its threshold.</p>
<div class="card"><table><thead><tr><th>Attack family</th><th class="num">Flows</th>{head}</tr></thead><tbody>{fam_rows}</tbody></table></div>
</main></body></html>"""
    report = {
        "generated_at": time.time(),
        "meta": {"n": n, "n_attack": n_att, "n_benign": n - n_att, "n_in": N_IN, "layers": [H1, H2, 1],
                 "params": N_IN * H1 + H1 + H1 * H2 + H2 + H2 + 1, "model_file_kb": round(models["v2"][0].stat().st_size / 1024)},
        "models": [{"key": k, "label": models[k][2], "color": COL.get(k, "#999"), "stats": ST[k],
                    "curves": {"roc": {"x": CV[k]["roc"][0].tolist(), "y": CV[k]["roc"][1].tolist(), "op": list(CV[k]["roc"][2])},
                               "pr": {"x": CV[k]["pr"][0].tolist(), "y": CV[k]["pr"][1].tolist(), "op": list(CV[k]["pr"][2])}}} for k in keys],
        "families": [{"name": str(f), "flows": int((fam == f).sum()), "recall": {k: float((S[k][fam == f] >= ST[k]["threshold"]).mean()) for k in keys}} for f in fams],
    }
    out = Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(doc, encoding="utf-8")
    out.with_suffix(".json").write_text(json.dumps(report, indent=1))
    if a.publish_to:
        pub = Path(a.publish_to)
        pub.mkdir(parents=True, exist_ok=True)
        (pub / "model_report.json").write_text(json.dumps(report, indent=1))
        print("published to", pub / "model_report.json")
    print("wrote", out)
    for k in keys:
        s = ST[k]
        print(f"{k:5s} acc {s['accuracy']:.4f} bal {s['balanced_accuracy']:.4f} prec {s['precision']:.4f} rec {s['recall']:.4f} f1 {s['f1']:.4f} auc {s['auc']:.4f} | TP {s['tp']} FN {s['fn']} FP {s['fp']} TN {s['tn']}")


if __name__ == "__main__":
    main()
