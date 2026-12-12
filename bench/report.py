"""Turn a results.json from `bench.run` into paper material.

    python -m bench.report --in results/<run>/results.json [--out DIR] [--formats pdf,png,svg]

Writes (default DIR = <run>/report):

    REPORT.md          index: environment, figures, every table
    FINDINGS.md        key numbers, computed from the data, by research question
    csv/*.csv          flat data, one row per measurement
    tables/*.tex       booktabs tables (\\usepackage{booktabs}); wide ones use table*
    tables/tables.md   the same tables in Markdown
    figures/*.pdf|png  IEEE column widths, serif 8 pt, embedded fonts
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import shutil
from collections import OrderedDict

FORM_LABEL = {
    "full": "Full",
    "full+PSK": "Full + PSK",
    "cached": "Cached certs",
    "resume+KEM": "Resume + KEM",
    "resume PSK": "Resume, PSK only",
}
COMPONENTS = [
    ("certificates", "Certificates"),
    ("cert_verify", "CertificateVerify"),
    ("key_exchange", "Key exchange"),
    ("other", "Other"),
]
# Four series per line figure (all-pairs palette); the tables carry the rest.
LINE_SIGNERS = [("C", None), ("PQ", None), ("FN", None), ("PQ", "SLH-DSA-SHA2-128s")]
TPUT_SUITES = ("C", "HK", "PQ", "HQ")
AVAIL_SUITES = ("C", "PQ", "HQ", "SLH")


# ------------------------------------------------------------------ loading


class Results:
    def __init__(self, path):
        with open(path) as f:
            self.raw = json.load(f)
        if self.raw.get("env", {}).get("schema") != 3:
            raise SystemExit(f"{path}: not a schema-3 results file (re-run bench.run)")
        self.path = path
        self.env = self.raw["env"]
        self.exps = self.raw["experiments"]
        self.rq = self.raw.get("research_questions", {})

    def data(self, name):
        e = self.exps.get(name)
        return e["data"] if e and e.get("status") == "done" else None

    def status(self, name):
        e = self.exps.get(name)
        return (e or {}).get("status", "not run"), (e or {}).get("reason", "")

    @property
    def hs(self):
        d = self.data("handshake")
        return {(r["suite"], r["mode"]): r for r in d["rows"]} if d else {}

    @property
    def suites(self):
        d = self.data("handshake")
        return list(OrderedDict.fromkeys(r["suite"] for r in d["rows"])) if d else []

    @property
    def modes(self):
        d = self.data("handshake")
        return list(OrderedDict.fromkeys(r["mode"] for r in d["rows"])) if d else []


# ---------------------------------------------------------------- formatting


def num(x, d=2):
    if x is None:
        return "—"
    if abs(x) >= 10000:
        return f"{x:,.0f}"
    if abs(x) >= 100:
        return f"{x:,.{min(d, 1)}f}" if d and abs(x) < 1000 else f"{x:,.0f}"
    return f"{x:.{d}f}"


def intc(x):
    return f"{int(round(x)):,}"


def ci(s, d=2):
    if not s or not s.get("n"):
        return "—"
    if "ci95_lo" in s:
        return f"{num(s['mean'], d)} [{num(s['ci95_lo'], d)}, {num(s['ci95_hi'], d)}]"
    return num(s["mean"], d)


def tex_escape(s):
    out = str(s)
    for a, b in [
        ("\\", r"\textbackslash{}"),
        ("&", r"\&"),
        ("%", r"\%"),
        ("_", r"\_"),
        ("#", r"\#"),
        ("µs", r"$\mu$s"),
        ("±", r"$\pm$"),
        ("×", r"$\times$"),
        ("→", r"$\rightarrow$"),
        ("—", "--"),
        ("λ", r"$\lambda$"),
        ("≤", r"$\leq$"),
        ("≥", r"$\geq$"),
        ("−", r"$-$"),
        ("–", "--"),
        ("∞", r"$\infty$"),
        ("ρ", r"$\rho$"),
        ("µ", r"$\mu$"),
        ("·", r"$\cdot$"),
    ]:
        out = out.replace(a, b)
    return out


class Bold(str):
    """A table cell rendered in bold: the number the text discusses."""


# The key number(s) of each table: (row filter by column value, columns to bold).
EMPHASIS = {
    "baseline": [({"Metric": "Handshake bytes (full, JSON)"}, ["This run"])],
    "primitives": [({"Operation": "ML-DSA-65 sign"}, ["Mean [95% CI]"])],
    "handshake": [({"Suite": "PQ"}, ["Total (B)"])],
    "breakdown": [({"Suite": "PQ"}, ["Certificates", "CertificateVerify"])],
    "forms": [({"Suite": "PQ"}, ["Resume + KEM"])],
    "records": [({"Suite": "PQ", "Checkpoint signer": "ML-DSA-65"}, ["B = 1", "B = 64"])],
    "attribution": [
        (
            {"Suite": "PQ", "Checkpoint signer": "ML-DSA-65", "B": "64"},
            ["B/record", "Worst latency (s)"],
        )
    ],
    "links_modelled": [({"Suite": "PQ", "Form": "Full"}, ["WAN", "NB-IoT"])],
    "netem": [({"Suite": "PQ", "Form": "Full"}, ["NB-IoT"])],
    "availability": [
        (
            {"Population": "MNAR", "Suite": "PQ"},
            ["Top-decile weight, full", "Top-decile weight, resume"],
        )
    ],
    "throughput": [({"Suite": "PQ", "Form": "Full"}, ["Max (workers)"])],
    "verdicts": [({"Suite": "PQ"}, ["JSON (B)"])],
    "cap": [({"Suite": "PQ", "k": "64"}, ["On the wire (B)"])],
}


def emphasise(name, headers, rows):
    """Wrap the key cells of a table in Bold; returns the number marked."""
    marked = 0
    for match, cols in EMPHASIS.get(name, []):
        if not all(k in headers for k in [*match, *cols]):
            continue
        for r in rows:
            if all(str(r[headers.index(k)]) == v for k, v in match.items()):
                for c in cols:
                    j = headers.index(c)
                    if str(r[j]) not in ("—", ""):
                        r[j] = Bold(str(r[j]))
                        marked += 1
    return marked


class Table:
    def __init__(self, name, caption, headers, rows, align=None, note=None, wide=False):
        rows = [list(r) for r in rows]
        if emphasise(name, headers, rows):
            caption = caption + " Bold: the value discussed in the text."
        self.name, self.caption, self.headers, self.rows = name, caption, headers, rows
        self.align = align or ("l" + "r" * (len(headers) - 1))
        self.note, self.env = note, ("table*" if wide else "table")

    @staticmethod
    def _tex_cell(c):
        t = tex_escape(c)
        return f"\\textbf{{{t}}}" if isinstance(c, Bold) else t

    @staticmethod
    def _md_cell(c):
        return f"**{c}**" if isinstance(c, Bold) else str(c)

    def latex(self):
        head = " & ".join(tex_escape(h) for h in self.headers) + r" \\"
        body = "\n".join(
            "    " + " & ".join(self._tex_cell(c) for c in r) + r" \\" for r in self.rows
        )
        note = f"\n  \\par\\smallskip\\footnotesize {tex_escape(self.note)}" if self.note else ""
        return (
            "% Generated by bench.report; requires \\usepackage{booktabs}\n"
            f"\\begin{{{self.env}}}[t]\n  \\centering\n  \\scriptsize\n"
            "  \\setlength{\\tabcolsep}{3pt}\n"
            f"  \\caption{{{tex_escape(self.caption)}}}\n  \\label{{tab:{self.name}}}\n"
            f"  \\begin{{tabular}}{{{self.align}}}\n    \\toprule\n    {head}\n    \\midrule\n"
            f"{body}\n    \\bottomrule\n  \\end{{tabular}}{note}\n\\end{{{self.env}}}\n"
        )

    def markdown(self):
        lines = [
            f"**Table `{self.name}`. {self.caption}**",
            "",
            "| " + " | ".join(self.headers) + " |",
            "|" + "|".join("---" if a == "l" else "---:" for a in self.align) + "|",
        ]
        lines += ["| " + " | ".join(self._md_cell(c) for c in r) + " |" for r in self.rows]
        if self.note:
            lines += ["", f"*{self.note}*"]
        return "\n".join(lines) + "\n"


def write_csv(path, rows):
    if not rows:
        return False
    keys = list(OrderedDict.fromkeys(k for r in rows for k in r))
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=keys)
        w.writeheader()
        w.writerows(rows)
    return True


def flat(d, prefix=""):
    """Flatten nested dicts for CSV (lists of repeat means are joined)."""
    out = {}
    for k, v in d.items():
        key = f"{prefix}{k}"
        if isinstance(v, dict):
            out.update(flat(v, key + "_"))
        elif isinstance(v, list):
            out[key] = ";".join(str(x) for x in v)
        else:
            out[key] = v
    return out


# ---------------------------------------------------------------------- CSV


def export_csv(R, out):
    os.makedirs(out, exist_ok=True)
    made = []
    plan = {
        "primitives": ("primitives", "rows"),
        "handshake": ("handshake", "rows"),
        "tcp_loopback": ("tcp", "rows"),
        "records": ("records", "rows"),
        "attribution": ("attribution", "rows"),
        "links_modelled": ("links", "rows"),
        "netem_measured": ("netem", "rows"),
        "availability": ("availability", "rows"),
        "availability_curves": ("availability", "curves"),
        "availability_scatter_pq": ("availability", "scatter_pq"),
        "throughput": ("throughput", "rows"),
        "responder_capacity": ("throughput", "responder_capacity"),
        "verdicts": ("verdicts", "rows"),
        "cap": ("cap", "rows"),
        "baseline_vs_paper": ("baseline", "rows"),
    }
    for fname, (exp, key) in plan.items():
        d = R.data(exp)
        if d and d.get(key):
            rows = [flat(r) for r in d[key]]
            if exp == "handshake":
                for r in rows:
                    r.pop("description", None)
            if write_csv(os.path.join(out, f"{fname}.csv"), rows):
                made.append(f"{fname}.csv")
    status = [
        {
            "experiment": k,
            "status": R.status(k)[0],
            "reason": R.status(k)[1],
            "seconds": R.exps.get(k, {}).get("seconds"),
        }
        for k in R.exps
    ]
    write_csv(os.path.join(out, "experiment_status.csv"), status)
    made.append("experiment_status.csv")
    with open(os.path.join(out, "environment.json"), "w") as f:
        json.dump(R.env, f, indent=2)
    return made + ["environment.json"]


# ------------------------------------------------------------------- tables


def build_tables(R):
    T, hs = [], R.hs
    full = [hs[(s, "full")] for s in R.suites if (s, "full") in hs]
    if full:
        T.append(
            Table(
                "suites",
                "Cipher suites.",
                ["Suite", "Key establishment", "Signature"],
                [[r["suite"], r["kem"], r["sig"]] for r in full],
                align="lll",
            )
        )

    if d := R.data("primitives"):
        T.append(
            Table(
                "primitives",
                "Per-operation time in µs: mean [95% CI], median and p95.",
                ["Operation", "Mean [95% CI]", "Median", "p95", "n"],
                [
                    [
                        p["op"],
                        ci(p["time_us"], 1),
                        num(p["time_us"]["median"], 1),
                        num(p["time_us"]["p95"], 1),
                        p["time_us"]["n"],
                    ]
                    for p in d["rows"]
                ],
            )
        )

    tcp = {(r["suite"], r["mode"]): r for r in (R.data("tcp") or {}).get("rows", [])}
    if full:
        T.append(
            Table(
                "handshake",
                "Full handshake in the published JSON format: bytes per flow and in total, the same messages in binary encoding, CPU (ms, mean [95% CI]) split by party, and loopback TCP latency (ms).",
                [
                    "Suite",
                    "Flow 1/2/3 (B)",
                    "Total (B)",
                    "Binary (B)",
                    "CPU both",
                    "Initiator",
                    "Responder",
                    "TCP",
                ],
                [
                    [
                        r["suite"],
                        "/".join(intc(b) for b in r["bytes_flow"]),
                        intc(r["bytes_total"]),
                        intc(r["bytes_total_binary"]) if "bytes_total_binary" in r else "—",
                        ci(r["cpu_ms"]),
                        num(r["initiator_ms"]["mean"]),
                        num(r["responder_ms"]["mean"]),
                        ci(tcp[(r["suite"], "full")]["latency_ms"])
                        if (r["suite"], "full") in tcp
                        else "—",
                    ]
                    for r in full
                ],
                wide=True,
            )
        )
        T.append(
            Table(
                "breakdown",
                "Where the bytes of a full handshake go (bytes, share).",
                ["Suite"] + [c[1] for c in COMPONENTS],
                [
                    [r["suite"]]
                    + [
                        f"{intc(r['bytes_breakdown'][k])} "
                        f"({100 * r['bytes_breakdown'][k] / r['bytes_total']:.0f}%)"
                        for k, _ in COMPONENTS
                    ]
                    for r in full
                ],
            )
        )
    if len(R.modes) > 1:
        T.append(
            Table(
                "forms",
                "Handshake forms: bytes / CPU of both parties (ms, mean).",
                ["Suite"] + [FORM_LABEL[m] for m in R.modes],
                [
                    [s]
                    + [
                        f"{intc(hs[(s, m)]['bytes_total'])} / {num(hs[(s, m)]['cpu_ms']['mean'])}"
                        if (s, m) in hs
                        else "—"
                        for m in R.modes
                    ]
                    for s in R.suites
                ],
                wide=True,
            )
        )

    if d := R.data("records"):
        batches = sorted({r["batch"] for r in d["rows"]})
        series = list(OrderedDict.fromkeys((r["suite"], r["anchor"]) for r in d["rows"]))
        rows = []
        for suite, anchor in series:
            sel = {
                r["batch"]: r for r in d["rows"] if r["suite"] == suite and r["anchor"] == anchor
            }
            signer = f"{anchor} (anchor)" if anchor else next(iter(sel.values()))["sig"]
            rows.append(
                [suite, signer]
                + [
                    f"{num(sel[b]['overhead_bytes']['mean'], 1)} / {num(sel[b]['send_us']['mean'], 1)}"
                    if b in sel
                    else "—"
                    for b in batches
                ]
            )
        T.append(
            Table(
                "records",
                "Record layer, 1 KB payloads: overhead (B/record) / sender CPU (µs/record) by checkpoint batch size B; B = 1 is a signature on every record (Eq. 9).",
                ["Suite", "Checkpoint signer"] + [f"B = {b}" for b in batches],
                rows,
                align="ll" + "r" * len(batches),
                wide=True,
                note="Every record carries 31 B of fixed framing. — : not run (small batches with a signer slower than the time budget).",
            )
        )

    if d := R.data("attribution"):
        lam = 100 if 100 in d["rates"] else d["rates"][0]
        rows = [
            [
                r["suite"],
                r["signer"] + (" (anchor)" if r["anchor"] else ""),
                r["batch"],
                num(r["bytes_per_record"], 1),
                num(r["latency_worst_s"], 3),
                num(r["max_rate_per_core"], 0),
            ]
            for r in d["rows"]
            if r["rate_per_s"] == lam
        ]
        T.append(
            Table(
                "attribution",
                f"Attribution latency at λ = {lam} records/s: bytes per record, worst-case seconds until a record is attributable, and records/s one core can checkpoint.",
                [
                    "Suite",
                    "Checkpoint signer",
                    "B",
                    "B/record",
                    "Worst latency (s)",
                    "Max rate/core",
                ],
                rows,
                align="llrrrr",
                wide=True,
                note="Derived: (B−1)/λ + signing + verification time, from measured times.",
            )
        )

    if d := R.data("links"):
        by = OrderedDict()
        for r in d["rows"]:
            by.setdefault((r["suite"], r["mode"]), {})[r["profile"]] = r["handshake_ms"]
        keep = [k for k in by if k[1] in ("full", "cached", "resume+KEM", "resume PSK")]
        T.append(
            Table(
                "links_modelled",
                "Modelled handshake completion time (ms).",
                ["Suite", "Form"] + d["profiles"],
                [
                    [s, FORM_LABEL[m]] + [num(by[(s, m)][p], 1) for p in d["profiles"]]
                    for s, m in keep
                ],
                align="ll" + "r" * len(d["profiles"]),
                wide=True,
                note="Propagation, serialisation and slow start from a 10-segment initial window, plus measured CPU; no loss.",
            )
        )

    if d := R.data("netem"):
        model = {
            (r["suite"], r["mode"], r["profile"]): r["handshake_ms"]
            for r in (R.data("links") or {}).get("rows", [])
        }
        rows = []
        for r in d["rows"]:
            m = model.get((r["suite"], r["mode"], r["profile"]))
            med = r["latency_ms"]["median"]
            rows.append(
                [
                    r["profile"],
                    r["suite"],
                    FORM_LABEL[r["mode"]],
                    ci(r["latency_ms"], 0),
                    num(med, 0),
                    num(r["latency_ms"]["p95"], 0),
                    num(m, 0) if m else "—",
                    f"{100 * (med - m) / m:+.0f}%" if m else "—",
                ]
            )
        T.append(
            Table(
                "netem",
                "Measured handshake time under tc netem (ms) against the model.",
                [
                    "Profile",
                    "Suite",
                    "Form",
                    "Mean [95% CI]",
                    "Median",
                    "p95",
                    "Model",
                    "Median vs model",
                ],
                rows,
                align="lll" + "r" * 5,
                wide=True,
            )
        )

    if d := R.data("availability"):
        rows = []
        idx = {(r["population"], str(r["lifetime"]), r["suite"], r["policy"]): r for r in d["rows"]}
        for pop in ("MNAR", "MCAR"):
            for s in [
                x
                for x in ("C", "HK", "PQ", "PQ87", "HQ", "FN", "SLH")
                if (pop, "10", x, "full") in idx
            ]:
                f = idx[(pop, "10", s, "full")]
                r50 = idx.get((pop, "50", s, "resume"))
                rinf = idx.get((pop, "inf", s, "resume"))
                row = [
                    pop,
                    s,
                    intc(f["bytes_per_round_mean"]),
                    intc(r50["bytes_per_round_mean"]) if r50 else "—",
                    intc(rinf["bytes_per_round_mean"]) if rinf else "—",
                ]
                if pop == "MNAR":
                    row += [
                        intc(f["top_decile_bytes_per_round"]),
                        intc(rinf["top_decile_bytes_per_round"]) if rinf else "—",
                        num(f["spearman_weight_vs_cost"], 2),
                    ]
                else:
                    row += ["—", "—", "—"]
                rows.append(row)
        p = d["params"]
        T.append(
            Table(
                "availability",
                f"Intermittent clients (simulation, {intc(p['clients'])} clients × {intc(p['rounds'])} rounds): handshake bytes per round of participation.",
                [
                    "Population",
                    "Suite",
                    "Full",
                    "Resume (L=50)",
                    "Resume (L=∞)",
                    "Top-decile weight, full",
                    "Top-decile weight, resume",
                    "Spearman(w, cost)",
                ],
                rows,
                align="ll" + "r" * 6,
                wide=True,
                note="L: ticket lifetime in rounds. Weight w = 1/availability. Full: a full handshake on every reconnect; resume: resumption with a fresh KEM while the ticket is valid.",
            )
        )

    if d := R.data("throughput"):
        by = OrderedDict()
        for r in d["rows"]:
            by.setdefault((r["suite"], r["mode"]), {})[r["workers"]] = r["handshakes_per_s"]
        cap = {(r["suite"], r["mode"]): r for r in d["responder_capacity"]}
        rows = []
        for (s, m), v in by.items():
            w1, wmax = v[min(v)], v[max(v)]
            c = cap.get((s, m), {})
            rows.append(
                [
                    s,
                    FORM_LABEL[m],
                    num(w1, 0),
                    f"{num(wmax, 0)} ({max(v)})",
                    f"{wmax / w1:.1f}×",
                    num(c.get("responder_per_core_per_s"), 0),
                ]
            )
        T.append(
            Table(
                "throughput",
                f"Complete handshakes per second (both parties in-process) on {d['cpus']} CPUs, and responder-only capacity per core.",
                ["Suite", "Form", "1 worker", "Max (workers)", "Speed-up", "Responder/core"],
                rows,
                align="ll" + "r" * 4,
            )
        )

    if d := R.data("baseline"):

        def pv(r):
            if r["paper"] is None:
                return "—"
            sd = f" ± {num(r['paper_sd'], 1 if r['unit'] != 'ms' else 2)}" if r["paper_sd"] else ""
            return (
                intc(r["paper"])
                if r["unit"] == "B"
                else num(r["paper"], 1 if r["unit"] != "ms" else 2)
            ) + sd

        def ov(r):
            d_ = 1 if r["unit"] != "ms" else 2
            if r["unit"] == "B":
                return intc(r["ours"])
            lo, hi = r["ours_ci"]
            return f"{num(r['ours'], d_)} [{num(lo, d_)}, {num(hi, d_)}]"

        T.append(
            Table(
                "baseline",
                f"Classical SACP (suite C, published JSON format) against the published measurements. Paper: {d['paper_hardware']}, mean ± sd; this run: mean [95% CI].",
                ["Source", "Metric", "Paper", "This run", "Unit"],
                [[r["table"], r["metric"], pv(r), ov(r), r["unit"]] for r in d["rows"]],
                align="llrrl",
                note="Different processors and library versions: compare orders of magnitude, not decimals. The binary row has no published counterpart.",
            )
        )

    if d := R.data("verdicts"):
        T.append(
            Table(
                "verdicts",
                "Signed verdicts (Eq. 10): DETECTION_RESULT message size and time to sign and encode, and to decode and verify (µs, mean [95% CI]).",
                ["Suite", "Signature", "JSON (B)", "Binary (B)", "Sign", "Verify"],
                [
                    [
                        r["suite"],
                        r["sig"],
                        intc(r["bytes_json"]),
                        intc(r["bytes_binary"]),
                        ci(r["sign_us"], 1),
                        ci(r["verify_us"], 1),
                    ]
                    for r in d["rows"]
                ],
                align="llrrrr",
                wide=True,
            )
        )

    if d := R.data("cap"):
        T.append(
            Table(
                "cap",
                f"Capability attestation (Algorithm 2) over SACP with {d['transport']}: bytes of the four CAP messages, bytes on the wire, and CPU of both parties per run (ms, mean [95% CI]), for k samples.",
                ["Suite", "Signature", "k", "CAP messages (B)", "On the wire (B)", "CPU per run"],
                [
                    [
                        r["suite"],
                        r["sig"],
                        r["k"],
                        intc(r["message_bytes"]),
                        intc(r["wire_bytes"]),
                        ci(r["cpu_ms"]),
                    ]
                    for r in d["rows"]
                ],
                align="llrrrr",
                wide=True,
                note="CAP commitments are SHA-256 based, so the CAP messages are the same for every suite; the difference is the record layer's signatures.",
            )
        )

    if d := R.data("tests"):
        T.append(
            Table(
                "tests",
                "Test suite run at the start of the experiment.",
                ["Command", "Result"],
                [[d["command"], d["summary"]]],
                align="ll",
            )
        )
    return T


# ------------------------------------------------------------------ figures


def log_err(vals: list[dict]) -> list[list[float]]:
    """Asymmetric error bars from 95% CIs for a log axis. A lower bound at or
    below zero (possible with few repetitions) cannot be drawn on a log scale,
    so it is floored at 1% of the mean; the tables keep the exact interval."""
    lo = [v["mean"] - max(v.get("ci95_lo", v["mean"]), 0.01 * v["mean"]) for v in vals]
    hi = [v.get("ci95_hi", v["mean"]) - v["mean"] for v in vals]
    return [lo, hi]


def build_figures(R, out, formats):
    from bench import style

    style.apply()
    import matplotlib.pyplot as plt
    from matplotlib.lines import Line2D
    from matplotlib.ticker import FuncFormatter, NullFormatter

    os.makedirs(out, exist_ok=True)
    made = []
    hs = R.hs

    def save(fig, name):
        for ext in formats:
            fig.savefig(os.path.join(out, f"{name}.{ext}"))
        plt.close(fig)
        made.append(name)

    def bytes_fmt(x, _p):
        return f"{x / 1000:g} KB" if x >= 1000 else f"{x:g} B"

    def gfmt(x, _p):
        return f"{x:g}"

    full = [hs[(s, "full")] for s in R.suites if (s, "full") in hs]

    # Fig. 1 — composition of full-handshake bytes.
    if full:
        fig, ax = plt.subplots(figsize=(style.ONE_COLUMN_IN, 0.22 * len(full) + 0.95))
        ys = list(range(len(full)))[::-1]
        left = [0.0] * len(full)
        for k, (key, label) in enumerate(COMPONENTS):
            share = [100 * r["bytes_breakdown"][key] / r["bytes_total"] for r in full]
            ax.barh(
                ys,
                share,
                left=left,
                height=0.62,
                color=style.PALETTE[k],
                hatch=style.HATCHES[k],
                edgecolor="white",
                linewidth=0.8,
                label=label,
            )
            left = [a + b for a, b in zip(left, share, strict=True)]
        for y, r in zip(ys, full, strict=True):
            ax.text(101.5, y, f"{r['bytes_total'] / 1000:.1f} KB", va="center", fontsize=6.5)
        ax.set_yticks(ys, [r["suite"] for r in full])
        ax.set_xlim(0, 100)
        ax.set_xlabel("Share of full-handshake bytes (%)")
        ax.grid(axis="x")
        ax.grid(axis="y", visible=False)
        ax.legend(ncol=2, loc="lower left", bbox_to_anchor=(0, 1.0), handlelength=1.2)
        save(fig, "fig1_handshake_composition")

    # Fig. 2 — bytes per handshake form.
    forms = [m for m in ("full", "cached", "resume+KEM", "resume PSK") if m in R.modes]
    if len(forms) > 1:
        fig, ax = plt.subplots(figsize=(style.TWO_COLUMN_IN, 2.1))
        w = 0.8 / len(forms)
        for k, m in enumerate(forms):
            xs = [i + (k - (len(forms) - 1) / 2) * w for i in range(len(R.suites))]
            ax.bar(
                xs,
                [hs[(s, m)]["bytes_total"] if (s, m) in hs else 0 for s in R.suites],
                width=w * 0.92,
                color=style.PALETTE[k],
                hatch=style.HATCHES[k],
                edgecolor="white",
                linewidth=0.6,
                label=FORM_LABEL[m],
            )
        ax.set_yscale("log")
        ax.set_ylim(100, max(r["bytes_total"] for r in hs.values()) * 1.8)
        ax.yaxis.set_major_formatter(FuncFormatter(bytes_fmt))
        ax.yaxis.set_minor_formatter(NullFormatter())
        ax.set_xticks(range(len(R.suites)), R.suites)
        ax.set_xlim(-0.6, len(R.suites) - 0.4)
        ax.set_ylabel("Handshake bytes (log)")
        ax.legend(ncol=len(forms), loc="lower left", bbox_to_anchor=(0, 1.0))
        save(fig, "fig2_handshake_forms")

    # Fig. 3 — CPU per party, full vs resumed, with 95% CIs.
    if full:
        cmp_modes = [m for m in ("full", "resume+KEM") if m in R.modes]
        suites = [s for s in R.suites if s not in ("SLH",)]  # SLH: 1000x scale, in the table
        fig, axes = plt.subplots(
            1, len(cmp_modes), figsize=(style.TWO_COLUMN_IN, 2.1), sharey=True, squeeze=False
        )
        for ax, m in zip(axes[0], cmp_modes, strict=True):
            for k, party in enumerate(("initiator_ms", "responder_ms")):
                xs = [i + (k - 0.5) * 0.38 for i in range(len(suites))]
                vals = [hs[(s, m)][party] for s in suites]
                err = log_err(vals)
                ax.bar(
                    xs,
                    [v["mean"] for v in vals],
                    width=0.36,
                    color=style.PALETTE[k],
                    hatch=style.HATCHES[k],
                    edgecolor="white",
                    linewidth=0.6,
                    yerr=err,
                    error_kw={"elinewidth": 0.6, "capsize": 1.5, "ecolor": style.TEXT},
                    label="Initiator (agent)" if k == 0 else "Responder (orchestrator)",
                )
            ax.set_yscale("log")
            ax.yaxis.set_major_formatter(FuncFormatter(gfmt))
            ax.yaxis.set_minor_formatter(NullFormatter())
            ax.set_xticks(range(len(suites)), suites)
            ax.set_title(f"({'ab'[cmp_modes.index(m)]}) {FORM_LABEL[m]}", loc="left")
        axes[0][0].set_ylabel("CPU per handshake (ms, log)")
        h, lab = axes[0][0].get_legend_handles_labels()
        fig.legend(h, lab, ncol=2, loc="lower center", bbox_to_anchor=(0.5, 1.0))
        fig.tight_layout()
        save(fig, "fig3_cpu_by_party")

    # Fig. 4 — record batching (two panels) and Fig. 5 — attribution trade-off.
    rec = R.data("records")
    if rec:
        series = []
        for suite, anchor in LINE_SIGNERS:
            rows = sorted(
                (r for r in rec["rows"] if r["suite"] == suite and r["anchor"] == anchor),
                key=lambda r: r["batch"],
            )
            if rows:
                label = (f"{anchor} anchor" if anchor else rows[0]["sig"]).replace("SHA2-", "")
                series.append((label, rows))
        if series:
            fig, axes = plt.subplots(1, 2, figsize=(style.TWO_COLUMN_IN, 2.3))
            for k, (label, rows) in enumerate(series):
                kw = dict(
                    color=style.LINES[k],
                    marker=style.MARKERS[k],
                    label=label,
                    markeredgecolor="white",
                    markeredgewidth=0.5,
                    linestyle="--" if "anchor" in label else "-",
                )
                xb = [r["batch"] for r in rows]
                axes[0].plot(xb, [r["overhead_bytes"]["mean"] for r in rows], **kw)
                axes[1].errorbar(
                    xb,
                    [r["send_us"]["mean"] for r in rows],
                    yerr=log_err([r["send_us"] for r in rows]),
                    capsize=1.5,
                    elinewidth=0.6,
                    **kw,
                )
            axes[0].axhline(31, color=style.TEXT_2, linewidth=0.6, linestyle=":")
            axes[0].text(1.05, 34, "framing floor (31 B)", fontsize=6.5, color=style.TEXT_2)
            axes[0].set_ylabel("Overhead per 1 KB record (bytes)")
            axes[1].set_ylabel("Sender CPU per record (µs)")
            for ax in axes:
                ax.set_xscale("log", base=2)
                ax.set_yscale("log")
                ax.set_xlabel("Records per checkpoint B (1 = signature per record)")
                ax.xaxis.set_major_formatter(FuncFormatter(gfmt))
                ax.yaxis.set_minor_formatter(NullFormatter())
                ax.grid(axis="both", which="major")
            axes[0].set_title("(a) Wire overhead", loc="left")
            axes[1].set_title("(b) Signing cost", loc="left")
            h, lab = axes[0].get_legend_handles_labels()
            fig.legend(h, lab, ncol=len(series), loc="lower center", bbox_to_anchor=(0.5, 1.0))
            fig.tight_layout()
            save(fig, "fig4_record_batching")

    att = R.data("attribution")
    if att:
        lam = 100 if 100 in att["rates"] else att["rates"][0]
        fig, ax = plt.subplots(figsize=(style.ONE_COLUMN_IN, 2.4))
        k = 0
        for suite, anchor in LINE_SIGNERS:
            rows = sorted(
                (
                    r
                    for r in att["rows"]
                    if r["suite"] == suite
                    and r["anchor"] == bool(anchor)
                    and r["rate_per_s"] == lam
                    and (anchor is None or r["signer"] == anchor)
                ),
                key=lambda r: r["batch"],
            )
            if not rows:
                continue
            label = (f"{anchor} anchor" if anchor else rows[0]["signer"]).replace("SHA2-", "")
            ax.plot(
                [r["latency_worst_s"] for r in rows],
                [r["bytes_per_record"] for r in rows],
                color=style.LINES[k],
                marker=style.MARKERS[k],
                label=label,
                markeredgecolor="white",
                markeredgewidth=0.5,
                linestyle="--" if anchor else "-",
            )
            k += 1
        ax.set_xscale("log")
        ax.set_yscale("log")
        ax.xaxis.set_major_formatter(FuncFormatter(gfmt))
        ax.yaxis.set_minor_formatter(NullFormatter())
        ax.yaxis.set_major_formatter(FuncFormatter(gfmt))
        ax.set_xlabel(f"Worst-case attribution latency (s) at {lam} records/s")
        ax.set_ylabel("Overhead per record (bytes)")
        ax.grid(axis="both", which="major")
        ax.legend(loc="upper right", fontsize=6.5)
        save(fig, "fig5_attribution_tradeoff")

    # Fig. 6 — links: measured (netem) where available, otherwise modelled.
    net, lk = R.data("netem"), R.data("links")
    if net or lk:
        if net:
            profiles = list(OrderedDict.fromkeys(r["profile"] for r in net["rows"]))
            val = {
                (r["suite"], r["mode"], r["profile"]): r["latency_ms"]["median"] / 1e3
                for r in net["rows"]
            }
            title_suffix = "measured (netem), median"
        else:
            profiles = [p for p in lk["profiles"] if p in ("LTE-M", "NB-IoT")]
            val = {
                (r["suite"], r["mode"], r["profile"]): r["handshake_ms"] / 1e3 for r in lk["rows"]
            }
            title_suffix = "modelled"
        modes = [m for m in ("full", "cached", "resume+KEM") if any(k[1] == m for k in val)]
        suites = [s for s in R.suites if any((s, m, p) in val for m in modes for p in profiles)]
        fig, axes = plt.subplots(
            1, len(profiles), figsize=(style.TWO_COLUMN_IN, 2.2), sharey=True, squeeze=False
        )
        w = 0.8 / len(modes)
        for ax, p in zip(axes[0], profiles, strict=True):
            for k, m in enumerate(modes):
                xs = [i + (k - (len(modes) - 1) / 2) * w for i in range(len(suites))]
                ax.bar(
                    xs,
                    [val.get((s, m, p), 0) for s in suites],
                    width=w * 0.92,
                    color=style.PALETTE[k],
                    hatch=style.HATCHES[k],
                    edgecolor="white",
                    linewidth=0.6,
                    label=FORM_LABEL[m],
                )
            ax.set_yscale("log")
            ax.set_ylim(0.05, max(val.values()) * 1.8)
            ax.yaxis.set_major_formatter(FuncFormatter(gfmt))
            ax.yaxis.set_minor_formatter(NullFormatter())
            ax.set_xticks(range(len(suites)), suites, fontsize=6)
            ax.set_title(f"({'ab'[profiles.index(p)]}) {p}", loc="left")
        axes[0][0].set_ylabel(f"Handshake time (s, log; {title_suffix.split(',')[0]})")
        h, lab = axes[0][0].get_legend_handles_labels()
        fig.legend(h, lab, ncol=len(modes), loc="lower center", bbox_to_anchor=(0.5, 1.0))
        fig.tight_layout()
        save(fig, "fig6_links")

    # Fig. 7 — availability: per-round handshake bytes against availability.
    av = R.data("availability")
    if av and av["curves"]:
        fig, ax = plt.subplots(figsize=(style.ONE_COLUMN_IN, 2.5))
        suites = [s for s in AVAIL_SUITES if any(c["suite"] == s for c in av["curves"])]
        for k, s in enumerate(suites):
            for pol, ls in (("full", "-"), ("resume", "--")):
                c = sorted(
                    (x for x in av["curves"] if x["suite"] == s and x["policy"] == pol),
                    key=lambda x: x["availability"],
                )
                ax.plot(
                    [x["availability"] for x in c],
                    [x["bytes_per_round"] for x in c],
                    color=style.LINES[k],
                    marker=style.MARKERS[k],
                    linestyle=ls,
                    markersize=3,
                    markeredgecolor="white",
                    markeredgewidth=0.4,
                    label=f"{s}, {pol}",
                )
        ax.set_yscale("log")
        ax.yaxis.set_major_formatter(FuncFormatter(bytes_fmt))
        ax.yaxis.set_minor_formatter(NullFormatter())
        ax.set_xlabel("Client availability π (weight w = 1/π)")
        ax.set_ylabel("Handshake bytes per round online")
        ax.grid(axis="both", which="major")
        handles = [
            Line2D([], [], color=style.LINES[k], marker=style.MARKERS[k], markersize=3, label=s)
            for k, s in enumerate(suites)
        ] + [
            Line2D([], [], color="#555555", linestyle="-", label="full"),
            Line2D([], [], color="#555555", linestyle="--", label="resume"),
        ]
        ax.legend(
            handles=handles,
            ncol=3,
            fontsize=6.5,
            loc="lower left",
            bbox_to_anchor=(0, 1.0),
            handlelength=2.2,
        )
        save(fig, "fig7_availability")

    # Fig. 9 — provenance: signed verdicts and CAP runs per suite.
    ver, capd = R.data("verdicts"), R.data("cap")
    if ver and ver["rows"] and capd and capd["rows"]:
        k_fig = (
            max(r["k"] for r in capd["rows"] if r["k"] <= 64)
            if any(r["k"] <= 64 for r in capd["rows"])
            else max(r["k"] for r in capd["rows"])
        )
        vrows = ver["rows"]
        crows = [r for r in capd["rows"] if r["k"] == k_fig]
        fig, axes = plt.subplots(1, 2, figsize=(style.TWO_COLUMN_IN, 2.1))
        ax = axes[0]
        xs = range(len(vrows))
        ax.bar(
            xs,
            [r["bytes_json"] for r in vrows],
            width=0.6,
            color=style.PALETTE[0],
            edgecolor="white",
            linewidth=0.6,
        )
        ax.set_xticks(list(xs), [r["suite"] for r in vrows])
        ax.set_yscale("log")
        ax.yaxis.set_major_formatter(FuncFormatter(bytes_fmt))
        ax.yaxis.set_minor_formatter(NullFormatter())
        ax.set_ylim(100, max(r["bytes_json"] for r in vrows) * 2)
        ax.set_ylabel("Bytes (log)")
        ax.set_title("(a) Signed verdict (Eq. 10)", loc="left")
        ax = axes[1]
        xs = range(len(crows))
        ax.bar(
            xs,
            [r["wire_bytes"] for r in crows],
            width=0.6,
            color=style.PALETTE[1],
            hatch=style.HATCHES[1],
            edgecolor="white",
            linewidth=0.6,
            label="on the wire",
        )
        ax.axhline(
            crows[0]["message_bytes"],
            color="#444444",
            linestyle=":",
            linewidth=1,
            label="CAP messages",
        )
        ax.set_xticks(list(xs), [r["suite"] for r in crows])
        ax.set_yscale("log")
        ax.yaxis.set_major_formatter(FuncFormatter(bytes_fmt))
        ax.yaxis.set_minor_formatter(NullFormatter())
        ax.set_ylim(
            min(100, crows[0]["message_bytes"] / 2), max(r["wire_bytes"] for r in crows) * 2
        )
        ax.set_title(f"(b) One CAP run, k = {k_fig}", loc="left")
        ax.legend(loc="upper left", fontsize=6.5)
        for a_ in axes:
            a_.grid(axis="y", which="major")
        fig.tight_layout()
        save(fig, "fig9_provenance")

    # Fig. 8 — throughput scaling.
    tp = R.data("throughput")
    if tp and tp["rows"]:
        modes = [m for m in ("full", "resume+KEM") if any(r["mode"] == m for r in tp["rows"])]
        fig, axes = plt.subplots(
            1, len(modes), figsize=(style.TWO_COLUMN_IN, 2.2), sharey=True, squeeze=False
        )
        for ax, m in zip(axes[0], modes, strict=True):
            k = 0
            for s in TPUT_SUITES:
                rows = sorted(
                    (r for r in tp["rows"] if r["suite"] == s and r["mode"] == m),
                    key=lambda r: r["workers"],
                )
                if not rows:
                    continue
                ax.plot(
                    [r["workers"] for r in rows],
                    [r["handshakes_per_s"] for r in rows],
                    color=style.LINES[k],
                    marker=style.MARKERS[k],
                    label=s,
                    markeredgecolor="white",
                    markeredgewidth=0.5,
                )
                k += 1
            ax.set_xscale("log", base=2)
            ax.set_yscale("log")
            counts = sorted({r["workers"] for r in tp["rows"] if r["mode"] == m})
            ax.set_xticks(counts)
            ax.xaxis.set_minor_formatter(NullFormatter())
            ax.xaxis.set_major_formatter(FuncFormatter(gfmt))
            ax.yaxis.set_major_formatter(
                FuncFormatter(lambda v, _: f"{v / 1000:g}k" if v >= 1000 else f"{v:g}")
            )
            ax.yaxis.set_minor_formatter(NullFormatter())
            ax.set_xlabel("Worker processes")
            ax.set_title(f"({'ab'[modes.index(m)]}) {FORM_LABEL[m]}", loc="left")
            ax.grid(axis="both", which="major")
        axes[0][0].set_ylabel("Handshakes per second (log)")
        h, lab = axes[0][0].get_legend_handles_labels()
        fig.legend(h, lab, ncol=len(h), loc="lower center", bbox_to_anchor=(0.5, 1.0))
        fig.tight_layout()
        save(fig, "fig8_throughput")
    return made


CAPTIONS = {
    "fig1_handshake_composition": "Composition of full-handshake bytes per suite; total size at right.",
    "fig2_handshake_forms": "Bytes on the wire for each handshake form (log scale).",
    "fig3_cpu_by_party": "CPU per handshake for initiator and responder, full and resumed (mean, 95% CI; SLH omitted for scale, see Table handshake).",
    "fig4_record_batching": "Record-layer cost against checkpoint batch size: (a) wire overhead, (b) sender signing CPU (mean, 95% CI).",
    "fig5_attribution_tradeoff": "Overhead per record against worst-case attribution latency as the batch size grows (derived).",
    "fig6_links": "Handshake completion time on constrained links per form (measured with netem when available, otherwise modelled; the y-label says which).",
    "fig7_availability": "Simulated handshake bytes per round of participation against client availability: full handshake on every reconnect (solid) or resumption (dashed). MNAR population, tickets never expire.",
    "fig8_throughput": "Complete handshakes per second against worker processes.",
    "fig9_provenance": "Provenance under each suite: (a) size of one signed verdict in the published JSON format; (b) bytes on the wire for one capability attestation (four messages, one signature per record), against the CAP messages themselves (dotted).",
}


# ----------------------------------------------------------------- write-up


def write_report(R, out, tables, figures, csvs, formats):
    from bench.findings import findings_markdown

    lines = [
        "# PQ-SACP experiment report",
        "",
        f"Generated from `{os.path.relpath(R.path, out)}`. Key numbers by research "
        "question are in [FINDINGS.md](FINDINGS.md).",
        "",
        "## Environment",
        "",
        "| Item | Value |",
        "|---|---|",
    ]
    for k, v in R.env.items():
        if k == "preset":
            v = ", ".join(
                f"{a}={b}"
                for a, b in v.items()
                if a not in ("netem_profiles", "extra") and b is not None
            )
        lines.append(f"| {k} | {v} |")
    lines += [
        "",
        "## Experiments",
        "",
        "| Experiment | Status | Minutes | Note |",
        "|---|---|---:|---|",
    ]
    for k, e in R.exps.items():
        mins = f"{e['seconds'] / 60:.1f}" if e.get("seconds") is not None else ""
        lines.append(f"| {k} | {e.get('status')} | {mins} | {e.get('reason', '')[:120]} |")
    lines += ["", "## Figures", ""]
    for name in figures:
        img = f"figures/{name}.png" if "png" in formats else f"figures/{name}.{formats[0]}"
        lines += [f"![{name}]({img})", "", f"*{name}*: {CAPTIONS.get(name, '')}", ""]
    lines += ["## Tables", "", "LaTeX versions are in `tables/`.", ""]
    lines += [t.markdown() for t in tables]
    lines += ["## Data files", ""] + [f"* `csv/{c}`" for c in csvs]
    with open(os.path.join(out, "REPORT.md"), "w") as f:
        f.write("\n".join(lines) + "\n")
    with open(os.path.join(out, "FINDINGS.md"), "w") as f:
        f.write(findings_markdown(R))


def main(argv=None):
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("--in", dest="inp", required=True, help="run directory or its results.json")
    ap.add_argument("--out", help="output directory (default: <results dir>/report)")
    ap.add_argument("--formats", default="pdf,png")
    ap.add_argument("--no-figures", action="store_true")
    args = ap.parse_args(argv)
    if os.path.isdir(args.inp):
        args.inp = os.path.join(args.inp, "results.json")
    R = Results(args.inp)
    out = args.out or os.path.join(os.path.dirname(os.path.abspath(args.inp)), "report")
    if os.path.isdir(out):
        shutil.rmtree(out)
    os.makedirs(os.path.join(out, "tables"))
    csvs = export_csv(R, os.path.join(out, "csv"))
    tables = build_tables(R)
    for t in tables:
        with open(os.path.join(out, "tables", f"{t.name}.tex"), "w") as f:
            f.write(t.latex())
    with open(os.path.join(out, "tables", "tables.md"), "w") as f:
        f.write("\n".join(t.markdown() for t in tables))
    formats = [x.strip() for x in args.formats.split(",") if x.strip()]
    figures = [] if args.no_figures else build_figures(R, os.path.join(out, "figures"), formats)
    write_report(R, out, tables, figures, csvs, formats)
    print(f"report: {out} ({len(csvs)} data files, {len(tables)} tables, {len(figures)} figures)")
    return out


if __name__ == "__main__":
    main()
