"""FINDINGS.md: the key numbers of a run, computed from its data and grouped by
research question. Every sentence names the table it comes from, so a claim in
the paper can be traced to a measurement. Sentences whose data is missing
(for example HQC suites without liboqs, or netem without root) are left out.
"""

from __future__ import annotations


def _pct(a, b):
    return 100 * (a - b) / b


def _fmt_bytes(n):
    return f"{n / 1000:.1f} KB" if n >= 1000 else f"{n:.0f} B"


def _ci(s, unit="ms", d=2):
    if "ci95_lo" in s:
        return f"{s['mean']:.{d}f} {unit} (95% CI {s['ci95_lo']:.{d}f}–{s['ci95_hi']:.{d}f})"
    return f"{s['mean']:.{d}f} {unit}"


def findings_markdown(R) -> str:
    out = [
        "# Findings",
        "",
        "Computed from this run's data. Numbers come from the tables named in brackets "
        "(see REPORT.md). Simulated and modelled results are labelled as such.",
        "",
    ]
    hs = R.hs

    def section(rq, items):
        items = [x for x in items if x]
        if items:
            out.extend([f"## {rq}. {R.rq.get(rq, '')}", ""] + [f"* {x}" for x in items] + [""])

    def g(fn):
        try:
            return fn()
        except (KeyError, TypeError, ValueError, ZeroDivisionError, StopIteration):
            return None

    tcp = {(r["suite"], r["mode"]): r for r in (R.data("tcp") or {}).get("rows", [])}

    # ---------------------------------------------------------------- RQ0
    base = {r["metric"]: r for r in (R.data("baseline") or {}).get("rows", [])}

    def rq0_format():
        r = base["Handshake bytes (full, JSON)"]
        return (
            "Handshake, verdict and CAP messages follow the published JSON format field by "
            f"field (Appendix B). The classical handshake is {r['ours']:,} B against "
            f"{r['paper']:,} B in the paper's Table 4 ({_pct(r['ours'], r['paper']):+.0f}%; the "
            "paper does not specify how certificates and identifiers are encoded). [baseline]"
        )

    def rq0_latency():
        r = base["Handshake latency, loopback"]
        return (
            f"Classical handshake latency over loopback: {r['ours']:.2f} ms "
            f"(95% CI {r['ours_ci'][0]:.2f}–{r['ours_ci'][1]:.2f}) against "
            f"{r['paper']:.2f} ± {r['paper_sd']:.2f} ms published. [baseline]"
        )

    def rq0_prims():
        pairs = []
        for name in (
            "Ed25519 verify (64 B msg)",
            "X25519 shared secret",
            "Ed25519 sign (64 B msg)",
        ):
            r = base[name]
            pairs.append(f"{name.split(' (')[0]} {r['ours']:.1f} vs {r['paper']:.1f} µs")
        r = base["AES-256-GCM enc (1 KB)"]
        far = r["paper"] / r["ours"]
        tail = (
            f" AES-256-GCM on 1 KB takes {r['ours']:.1f} µs against {r['paper']:.1f} µs "
            f"published ({far:.0f}× apart); the published description does not say what that "
            "timing includes."
            if far > 3 or far < 1 / 3
            else ""
        )
        return (
            "Primitive costs (this run vs published, different processors): "
            + "; ".join(pairs)
            + "."
            + tail
            + " [baseline]"
        )

    def rq0_verdict():
        s_, v_ = (
            base["Verdict signature (sign + encode)"],
            base["Verdict verification (decode + verify)"],
        )
        return (
            f"Signing a verdict takes {s_['ours']:.1f} µs and verifying it {v_['ours']:.1f} µs, "
            f"against {s_['paper']:.1f} and {v_['paper']:.1f} µs published. [baseline]"
        )

    section("RQ0", [g(rq0_format), g(rq0_latency), g(rq0_prims), g(rq0_verdict)])

    # ---------------------------------------------------------------- RQ1
    def rq1_bytes():
        c, hk, pq = hs[("C", "full")], hs[("HK", "full")], hs[("PQ", "full")]
        return (
            f"A full handshake grows from {c['bytes_total']:,} B (classical) to "
            f"{hk['bytes_total']:,} B with the hybrid KEM only (HK) and "
            f"{pq['bytes_total']:,} B with ML-KEM-768 + ML-DSA-65 (PQ), "
            f"{pq['bytes_total'] / c['bytes_total']:.1f}× classical. [handshake]"
        )

    def rq1_share():
        pq = hs[("PQ", "full")]
        b = pq["bytes_breakdown"]
        sig = b["certificates"] + b["cert_verify"]
        return (
            f"Signatures account for {100 * sig / pq['bytes_total']:.0f}% of PQ handshake "
            f"bytes (certificates {100 * b['certificates'] / pq['bytes_total']:.0f}%, "
            f"CertificateVerify {100 * b['cert_verify'] / pq['bytes_total']:.0f}%); key "
            f"exchange {100 * b['key_exchange'] / pq['bytes_total']:.0f}%. [breakdown]"
        )

    def rq1_cpu():
        c, pq = hs[("C", "full")], hs[("PQ", "full")]
        return (
            f"CPU for both parties: {_ci(c['cpu_ms'])} classical vs {_ci(pq['cpu_ms'])} PQ "
            f"({pq['cpu_ms']['mean'] / c['cpu_ms']['mean']:.1f}×); for PQ the initiator "
            f"spends {pq['initiator_ms']['mean']:.2f} ms and the responder "
            f"{pq['responder_ms']['mean']:.2f} ms. [handshake]"
        )

    def rq1_tcp():
        c, pq = tcp[("C", "full")]["latency_ms"], tcp[("PQ", "full")]["latency_ms"]
        return f"Loopback TCP handshake latency: {_ci(c)} classical vs {_ci(pq)} PQ. [handshake]"

    def rq1_encoding():
        c, pq = hs[("C", "full")], hs[("PQ", "full")]
        saving = _pct(pq["bytes_total_binary"], pq["bytes_total"])
        return (
            f"Encoding matters: in the published JSON format (binary fields hex-encoded) the PQ "
            f"handshake is {pq['bytes_total']:,} B; the same fields in binary take "
            f"{pq['bytes_total_binary']:,} B ({saving:.0f}%). "
            f"PQ is {pq['bytes_total'] / c['bytes_total']:.1f}× classical in JSON and "
            f"{pq['bytes_total_binary'] / c['bytes_total_binary']:.1f}× in binary. [handshake]"
        )

    section("RQ1", [g(rq1_bytes), g(rq1_share), g(rq1_encoding), g(rq1_cpu), g(rq1_tcp)])

    # ---------------------------------------------------------------- RQ2
    def rq2_pq():
        f, c = hs[("PQ", "full")], hs[("PQ", "cached")]
        rk, rp = hs[("PQ", "resume+KEM")], hs[("PQ", "resume PSK")]
        return (
            f"For PQ, cached certificates cut handshake bytes by "
            f"{-_pct(c['bytes_total'], f['bytes_total']):.0f}% ({c['bytes_total']:,} B); "
            f"resumption with a fresh ML-KEM exchange by "
            f"{-_pct(rk['bytes_total'], f['bytes_total']):.0f}% ({rk['bytes_total']:,} B) "
            f"with {f['cpu_ms']['mean'] / rk['cpu_ms']['mean']:.1f}× less CPU; PSK-only "
            f"resumption by {-_pct(rp['bytes_total'], f['bytes_total']):.0f}% "
            f"({rp['bytes_total']:,} B). [forms]"
        )

    def rq2_sigfree():
        # Suites with an ML-KEM exchange; C has none, HQ keeps HQC in every resumption.
        names = [s for s in R.suites if s not in ("C", "HQ") and (s, "resume+KEM") in hs]
        vals = {s: hs[(s, "resume+KEM")]["bytes_total"] for s in names}
        fulls = {s: hs[(s, "full")]["bytes_total"] for s in names}
        lo_f, hi_f, lo_r, hi_r = (
            min(fulls.values()),
            max(fulls.values()),
            min(vals.values()),
            max(vals.values()),
        )
        return (
            f"Resumption makes the handshake size nearly independent of the signature "
            f"scheme: across the suites with an ML-KEM exchange ({', '.join(names)}), full "
            f"handshakes range {lo_f:,}–{hi_f:,} B ({hi_f / lo_f:.0f}×) and resumed ones "
            f"{lo_r:,}–{hi_r:,} B ({hi_r / lo_r:.1f}×). [forms]"
        )

    section("RQ2", [g(rq2_pq), g(rq2_sigfree)])

    # ---------------------------------------------------------------- RQ3
    rec = R.data("records")
    recs = {(r["suite"], r["anchor"], r["batch"]): r for r in (rec or {}).get("rows", [])}
    att = R.data("attribution")
    atts = {
        (r["suite"], r["signer"], r["batch"], r["rate_per_s"]): r
        for r in (att or {}).get("rows", [])
    }

    def rq3_perrecord():
        p1, p64 = recs[("PQ", None, 1)], recs[("PQ", None, 64)]
        return (
            f"Per-record ML-DSA-65 signatures (Eq. 9) add "
            f"{p1['overhead_bytes']['mean']:,.0f} B and {p1['send_us']['mean']:.0f} µs of "
            f"sender CPU to every 1 KB record; batched checkpoints at B = 64 add "
            f"{p64['overhead_bytes']['mean']:.1f} B and {p64['send_us']['mean']:.1f} µs "
            f"({p1['overhead_bytes']['mean'] / p64['overhead_bytes']['mean']:.0f}× fewer "
            f"bytes, {p1['send_us']['mean'] / p64['send_us']['mean']:.0f}× less CPU). "
            f"[records]"
        )

    def rq3_latency():
        bs = sorted(
            b
            for (s, sg, b, lam) in atts
            if s == "PQ" and sg == "ML-DSA-65" and lam == 100 and b > 1
        )
        parts = [
            f"{atts[('PQ', 'ML-DSA-65', b, 100)]['latency_worst_s']:.2f} s at B = {b}" for b in bs
        ]
        return (
            f"The price is attribution latency: at 100 records/s a record becomes "
            f"attributable within {', '.join(parts)} (derived). [attribution]"
        )

    def rq3_anchor():
        bmax = max(b for (s, a_, b) in recs if s == "PQ" and a_ == "SLH-DSA-SHA2-128s")
        an = recs[("PQ", "SLH-DSA-SHA2-128s", bmax)]
        p64 = recs[("PQ", None, 64)]
        a = atts[("PQ", "SLH-DSA-SHA2-128s", bmax, 100)]
        return (
            f"Hash-based anchors (SLH-DSA-SHA2-128s) at B = {bmax} cost "
            f"{an['overhead_bytes']['mean']:.1f} B per record (ML-DSA-65 at B = 64: "
            f"{p64['overhead_bytes']['mean']:.1f} B) and {an['send_us']['mean']:.0f} µs of "
            f"sender CPU per record; one core sustains about "
            f"{a['max_rate_per_core']:,.0f} records/s of checkpoint signing. "
            f"[records, attribution]"
        )

    section("RQ3", [g(rq3_perrecord), g(rq3_latency), g(rq3_anchor)])

    # ---------------------------------------------------------------- RQ4
    def rq4_psk():
        f, p = hs[("PQ", "full")], hs[("PQ", "full+PSK")]
        return (
            f"An external PSK adds {p['bytes_total'] - f['bytes_total']} bytes; CPU "
            f"{_ci(p['cpu_ms'])} with PSK vs {_ci(f['cpu_ms'])} without. [forms]"
        )

    def rq4_hq():
        hq, pq = hs[("HQ", "full")], hs[("PQ", "full")]
        r = hs[("HQ", "resume+KEM")]
        return (
            f"Adding code-based HQC-3 to the hybrid (HQ) costs "
            f"{_fmt_bytes(hq['bytes_total'] - pq['bytes_total'])} more per full handshake "
            f"({_pct(hq['bytes_total'], pq['bytes_total']):+.0f}%, "
            f"{hq['bytes_total']:,} B), and a forward-secret resumption still carries "
            f"{r['bytes_total']:,} B. [forms]"
        )

    def rq4_pq87():
        a, b = hs[("PQ87", "full")], hs[("PQ", "full")]
        return (
            f"The highest lattice category (ML-KEM-1024 + ML-DSA-87) costs "
            f"{_pct(a['bytes_total'], b['bytes_total']):+.0f}% bytes "
            f"({a['bytes_total']:,} B) and {a['cpu_ms']['mean'] / b['cpu_ms']['mean']:.2f}× "
            f"CPU relative to PQ. [handshake]"
        )

    def rq4_slh():
        f, r = hs[("SLH", "full")], hs[("SLH", "resume+KEM")]
        return (
            f"Hash-based handshake authentication (SLH-DSA-SHA2-192s) costs "
            f"{f['bytes_total']:,} B and {f['cpu_ms']['mean']:,.0f} ms CPU per full "
            f"handshake; each resumption after it costs {r['bytes_total']:,} B and "
            f"{r['cpu_ms']['mean']:.2f} ms. [forms]"
        )

    def rq4_fn():
        a, b = hs[("FN", "full")], hs[("PQ", "full")]
        return (
            f"FN-DSA-512 (lattice, category 1) is the size fix, not a hedge: "
            f"{a['bytes_total']:,} B ({_pct(a['bytes_total'], b['bytes_total']):+.0f}% "
            f"vs PQ). [handshake]"
        )

    section("RQ4", [g(rq4_psk), g(rq4_hq), g(rq4_pq87), g(rq4_slh), g(rq4_fn)])

    # ---------------------------------------------------------------- RQ5
    links = {
        (r["suite"], r["mode"], r["profile"]): r["handshake_ms"]
        for r in (R.data("links") or {}).get("rows", [])
    }

    def rq5_model():
        c, f = links[("C", "full", "NB-IoT")], links[("PQ", "full", "NB-IoT")]
        r = links[("PQ", "resume+KEM", "NB-IoT")]
        return (
            f"Modelled on an NB-IoT-class link (600 ms RTT, 60 kb/s): classical "
            f"{c / 1e3:.2f} s, PQ full {f / 1e3:.2f} s ({f / c:.1f}×), PQ resumed "
            f"{r / 1e3:.2f} s ({r / c:.1f}×). [links_modelled]"
        )

    def rq5_netem():
        rows = R.data("netem")["rows"]
        errs = []
        for x in rows:
            m = links.get((x["suite"], x["mode"], x["profile"]))
            if m:
                errs.append(_pct(x["latency_ms"]["median"], m))
        pq = [x for x in rows if x["suite"] == "PQ" and x["mode"] == "full"]
        parts = ", ".join(f"{x['profile']} {x['latency_ms']['median'] / 1e3:.2f} s" for x in pq)
        s = f"Measured with tc netem, PQ full handshake medians: {parts}."
        if errs:
            s += (
                f" Measured medians differ from the model by {min(errs):+.0f}% to "
                f"{max(errs):+.0f}%."
            )
        return s + " [netem]"

    st, reason = R.status("netem")
    section(
        "RQ5",
        [
            g(rq5_model),
            g(rq5_netem)
            if R.data("netem")
            else f"Real link measurements were not taken in this run ({st}: {reason}); "
            "the link results above are modelled.",
        ],
    )

    # ---------------------------------------------------------------- RQ6
    av = R.data("availability")
    idx = {
        (r["population"], str(r["lifetime"]), r["suite"], r["policy"]): r
        for r in (av or {}).get("rows", [])
    }

    def rq6_pq():
        f, r = idx[("MNAR", "10", "PQ", "full")], idx[("MNAR", "inf", "PQ", "resume")]
        r50 = idx[("MNAR", "50", "PQ", "resume")]
        return (
            f"Simulation (MNAR population): with a full PQ handshake on every reconnect, "
            f"clients spend {f['bytes_per_round_mean']:,.0f} B of handshake per round "
            f"online on average; resumption cuts this to {r50['bytes_per_round_mean']:,.0f} B "
            f"(ticket lifetime 50 rounds) and {r['bytes_per_round_mean']:,.0f} B (no expiry). "
            f"[availability]"
        )

    def rq6_top():
        f, r = idx[("MNAR", "10", "PQ", "full")], idx[("MNAR", "inf", "PQ", "resume")]
        return (
            f"The cost falls on the least available, highest-weight clients: the top weight "
            f"decile pays {f['top_decile_vs_median_per_round']:.1f}× the median client per "
            f"round (Spearman ρ between weight and cost {f['spearman_weight_vs_cost']:.2f}) "
            f"and accounts for {100 * f['top_decile_share_of_bytes']:.0f}% of all handshake "
            f"bytes. Resumption keeps that ordering (ρ {r['spearman_weight_vs_cost']:.2f}) "
            f"but cuts the top decile's per-round cost from "
            f"{f['top_decile_bytes_per_round']:,.0f} B to "
            f"{r['top_decile_bytes_per_round']:,.0f} B. [availability]"
        )

    def rq6_spread():
        suites = [s for s in ("PQ", "PQ87", "FN", "SLH") if ("MNAR", "inf", s, "resume") in idx]
        fl = [idx[("MNAR", "10", s, "full")]["top_decile_bytes_per_round"] for s in suites]
        rs = [idx[("MNAR", "inf", s, "resume")]["top_decile_bytes_per_round"] for s in suites]
        return (
            f"Across post-quantum signature schemes ({', '.join(suites)}), the top decile's "
            f"per-round handshake bytes span {max(fl) / min(fl):.1f}× with full handshakes but "
            f"{max(rs) / min(rs):.1f}× with resumption: reconnect cost becomes nearly "
            f"independent of the signature scheme. [availability]"
        )

    section("RQ6", [g(rq6_pq), g(rq6_top), g(rq6_spread)])

    # ---------------------------------------------------------------- RQ7
    tp = R.data("throughput")

    def rq7():
        rows = tp["rows"]
        mw = max(r["workers"] for r in rows)

        def at(s, m, w):
            return next(
                r["handshakes_per_s"]
                for r in rows
                if r["suite"] == s and r["mode"] == m and r["workers"] == w
            )

        return (
            f"With {mw} worker processes on {tp['cpus']} CPUs: classical "
            f"{at('C', 'full', mw):,.0f} full handshakes/s, PQ {at('PQ', 'full', mw):,.0f}/s "
            f"full and {at('PQ', 'resume+KEM', mw):,.0f}/s resumed "
            f"(speed-up over one worker {at('PQ', 'full', mw) / at('PQ', 'full', 1):.1f}×). "
            f"[throughput]"
        )

    def rq7_resp():
        cap = {(r["suite"], r["mode"]): r for r in tp["responder_capacity"]}
        pq, c = cap[("PQ", "full")], cap[("C", "full")]
        return (
            f"Responder-only capacity per core (derived from responder CPU): "
            f"{c['responder_per_core_per_s']:,.0f} classical vs "
            f"{pq['responder_per_core_per_s']:,.0f} PQ full handshakes/s. [throughput]"
        )

    section("RQ7", [g(rq7), g(rq7_resp)])

    # ---------------------------------------------------------------- RQ8
    ver = {r["suite"]: r for r in (R.data("verdicts") or {}).get("rows", [])}
    caprows = (R.data("cap") or {}).get("rows", [])

    def rq8_size():
        c, pq = ver["C"], ver["PQ"]
        extra = [
            f"{ver[s]['bytes_json']:,} B with {ver[s]['sig']}" for s in ("FN", "SLH") if s in ver
        ]
        return (
            f"A signed verdict (Eq. 10) is {c['bytes_json']:,} B classical and "
            f"{pq['bytes_json']:,} B with ML-DSA-65 ({pq['bytes_json'] / c['bytes_json']:.1f}×)"
            + (", " + ", ".join(extra) if extra else "")
            + ". [verdicts]"
        )

    def rq8_time():
        c, pq = ver["C"], ver["PQ"]
        return (
            f"Signing a verdict takes {_ci(c['sign_us'], 'µs', 1)} classical vs "
            f"{_ci(pq['sign_us'], 'µs', 1)} with ML-DSA-65; verifying "
            f"{_ci(c['verify_us'], 'µs', 1)} vs {_ci(pq['verify_us'], 'µs', 1)}. [verdicts]"
        )

    def rq8_cap():
        ks = sorted({r["k"] for r in caprows})
        k = 64 if 64 in ks else ks[-1]
        by = {r["suite"]: r for r in caprows if r["k"] == k}
        c, pq = by["C"], by["PQ"]
        return (
            f"CAP itself needs no migration: its commitments are SHA-256, and its four messages "
            f"are {c['message_bytes']:,} B for k = {k} samples in every suite. Carried over SACP "
            f"with a signature per record (Eq. 9), one run costs {c['wire_bytes']:,} B classical "
            f"and {pq['wire_bytes']:,} B with ML-DSA-65 "
            f"({pq['wire_bytes'] / c['wire_bytes']:.1f}×), and "
            f"{c['cpu_ms']['mean']:.2f} vs {pq['cpu_ms']['mean']:.2f} ms of CPU. [cap]"
        )

    section("RQ8", [g(rq8_size), g(rq8_time), g(rq8_cap)])

    t = R.data("tests")
    out += [
        "## Validation",
        "",
        f"* Test suite at the start of the run: {t['summary']}."
        if t
        else "* The test suite was not run as part of this run.",
        "",
    ]
    e = R.env
    out += [
        "## Setup to report",
        "",
        f"* {e.get('cpu')}, {e.get('cpus')} CPUs, {e.get('os')}, CPU governor "
        f"{e.get('cpu_governor') or 'not reported'}; Python {e.get('python')}, cryptography "
        f"{e.get('cryptography')} ({e.get('openssl')}), liboqs {e.get('liboqs')} "
        f"({e.get('liboqs_commit')}); pq-sacp {e.get('pq_sacp_commit')}"
        f"{' (modified)' if e.get('pq_sacp_dirty') else ''}.",
        "* Messages in the published JSON format (Appendix B of the SACP paper); record "
        "frames binary.",
        f"* Preset `{e['preset']['name']}`: {e['preset']['repeats']} independent "
        f"repetition(s) with fresh keys; 95% confidence intervals are "
        + (
            "t-intervals over repetition means."
            if e["preset"]["repeats"] >= 2
            else "bootstrap intervals over samples (one repetition: use the final preset for "
            "publishable intervals)."
        ),
        "",
    ]
    return "\n".join(out)
