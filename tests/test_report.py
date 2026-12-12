"""The benchmark pipeline end to end on a tiny configuration: the orchestrator
writes resumable raw records, the report turns them into CSV, LaTeX tables,
figures and findings, and the statistics and link model behave as documented."""

import csv
import json
import os

import pytest

from bench import report, run
from bench.linkmodel import flight_time_ms
from bench.stats import summarize

EXPS = "primitives,handshake,tcp,records,verdicts,cap,attribution,links,availability,baseline"


def test_flight_time_adds_round_trip_past_initial_window():
    small = flight_time_ms(14_000, rtt_ms=100, bw=1e9)
    large = flight_time_ms(15_000, rtt_ms=100, bw=1e9)
    assert large - small == pytest.approx(100, abs=1)  # one extra RTT, serialisation ~0


def test_summarize_t_interval_over_repeats():
    reps = [[10.0, 10.0, 10.0], [12.0, 12.0, 12.0], [11.0, 11.0, 11.0]]
    s = summarize(reps, "us", seed=1)
    assert s["n"] == 9 and s["repeats"] == 3
    assert s["mean"] == pytest.approx(11.0)
    assert s["ci_method"].startswith("t")
    assert s["ci95_lo"] < 11.0 < s["ci95_hi"]
    assert s["p5"] <= s["median"] <= s["p95"] <= s["p99"] <= s["max"]


def test_summarize_single_repeat_uses_bootstrap():
    s = summarize([[float(x) for x in range(1, 101)]], "us", seed=1)
    assert s["ci_method"].startswith("bootstrap")
    assert s["ci95_lo"] < s["mean"] < s["ci95_hi"]


@pytest.fixture(scope="module")
def tiny_run(tmp_path_factory):
    out = str(tmp_path_factory.mktemp("run") / "r")
    argv = ["--preset", "smoke", "--suites", "C,PQ", "--out", out, "--no-report"]
    run.main([*argv, "--only", EXPS])
    return out, argv


def test_run_writes_raw_records(tiny_run):
    out, _ = tiny_run
    res = json.load(open(os.path.join(out, "results.json")))
    assert res["env"]["preset"]["name"] == "smoke"
    assert set(res["research_questions"]) >= {f"RQ{i}" for i in range(1, 8)}
    for name in EXPS.split(","):
        assert res["experiments"][name]["status"] == "done", name
    hs = res["experiments"]["handshake"]["data"]["rows"]
    c_full = next(r for r in hs if r["suite"] == "C" and r["mode"] == "full")
    assert c_full["wire"] == "json"
    assert c_full["bytes_total_binary"] < c_full["bytes_total"] < 2.5 * c_full["bytes_total_binary"]
    base = {r["metric"]: r for r in res["experiments"]["baseline"]["data"]["rows"]}
    assert base["Handshake bytes (full, JSON)"]["ours"] == c_full["bytes_total"]
    assert base["Handshake bytes (full, JSON)"]["paper"] == 1284
    cap = res["experiments"]["cap"]["data"]["rows"]
    assert len({r["message_bytes"] for r in cap}) == 1  # CAP messages do not depend on the suite


def test_resume_keeps_done_and_runs_the_rest(tiny_run):
    out, argv = tiny_run
    before = os.path.getmtime(os.path.join(out, "raw", "handshake.json"))
    with pytest.raises(SystemExit):  # an existing run needs --resume
        run.main([*argv, "--only", "tcp"])
    with pytest.raises(SystemExit):  # and the same preset
        run.main(["--preset", "quick", "--out", out, "--resume", "--only", "tcp"])
    os.remove(os.path.join(out, "raw", "tcp.json"))
    run.main([*argv, "--resume", "--only", EXPS])
    assert os.path.getmtime(os.path.join(out, "raw", "handshake.json")) == before
    tcp = json.load(open(os.path.join(out, "raw", "tcp.json")))
    assert tcp["status"] == "done"
    assert "kept" in open(os.path.join(out, "run.log")).read()


def test_report_outputs(tiny_run):
    out, _ = tiny_run
    pytest.importorskip("matplotlib")
    rep = report.main(["--in", out, "--out", os.path.join(out, "report"), "--formats", "pdf"])
    for name in (
        "suites",
        "primitives",
        "handshake",
        "breakdown",
        "forms",
        "records",
        "baseline",
        "verdicts",
        "cap",
    ):
        tex = open(os.path.join(rep, "tables", f"{name}.tex")).read()
        assert "\\toprule" in tex and "\\bottomrule" in tex
        assert "_" not in tex.replace("\\_", "")
    for f in os.listdir(os.path.join(rep, "tables")):
        if f.endswith(".tex"):
            tex = open(os.path.join(rep, "tables", f), encoding="utf-8").read()
            assert tex.isascii(), f"non-ASCII character in {f}"
    with open(os.path.join(rep, "csv", "handshake.csv")) as f:
        rows = list(csv.DictReader(f))
    assert {r["suite"] for r in rows} == {"C", "PQ"}
    figs = set(os.listdir(os.path.join(rep, "figures")))
    for f in (
        "fig1_handshake_composition.pdf",
        "fig2_handshake_forms.pdf",
        "fig3_cpu_by_party.pdf",
        "fig4_record_batching.pdf",
        "fig5_attribution_tradeoff.pdf",
        "fig6_links.pdf",
        "fig7_availability.pdf",
        "fig9_provenance.pdf",
    ):
        assert f in figs, f
    hs_tex = open(os.path.join(rep, "tables", "handshake.tex")).read()
    pq_row = next(line for line in hs_tex.splitlines() if line.strip().startswith("PQ &"))
    assert pq_row.count("\\textbf{") == 1  # the key number is bold, once
    assert "Bold: the value discussed in the text." in hs_tex
    findings = open(os.path.join(rep, "FINDINGS.md")).read()
    assert "RQ1" in findings and "[handshake]" in findings
    assert "RQ0" in findings and "1,284 B" in findings and "RQ8" in findings
    assert os.path.exists(os.path.join(rep, "REPORT.md"))
