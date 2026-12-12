# pq-sacp

[![CI](https://github.com/aMorteza/pq-sacp/actions/workflows/ci.yml/badge.svg)](https://github.com/aMorteza/pq-sacp/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue.svg)

A post-quantum extension of SACP, the Secure Agent Communication Protocol of
González-Gorrín and Prieto-Blázquez (*Scientific Reports*, 2026,
[doi:10.1038/s41598-026-66312-8](https://doi.org/10.1038/s41598-026-66312-8)),
with a benchmark suite that measures what the migration costs and which
mechanisms recover that cost.

The classical protocol is reimplemented from the published paper alone
(Algorithm 1, Eqs. 3–10, Appendix B). On top of it, pq-sacp adds post-quantum
and hybrid suites, cached certificates, session resumption, an external
pre-shared key, batched Merkle-checkpoint record signing and hash-based audit
anchors. `DESIGN.md` describes each mechanism and its security argument.

> **Research code.** It is not audited and must not protect real data. See
> [SECURITY.md](SECURITY.md).

## Quick start

Linux (glibc 2.28 or newer) or macOS, Python 3.12 or newer, git and a C compiler.
No root needed. `requirements.txt` pins the exact package versions.

```bash
git clone https://github.com/aMorteza/pq-sacp.git
cd pq-sacp
bash scripts/setup.sh            # .venv, dependencies, pinned liboqs (about 2 minutes)
source .venv/bin/activate
make test-fast                   # about 30 seconds
make smoke                       # every experiment at tiny sizes, about 3 minutes
make final                       # the full study, about 1 hour, resumable
```

[RUNNING.md](RUNNING.md) is the step-by-step guide, including running on a
remote server over SSH, resuming an interrupted run and using the output in a
paper.

All cryptography runs on the CPU. A GPU is not used.

## Suites

| Suite | Key establishment | Signatures | Role |
|---|---|---|---|
| `C` | X25519 | Ed25519 | classical baseline (the published protocol) |
| `HK` | X25519 + ML-KEM-768 | Ed25519 | confidentiality migrated first |
| `H` | X25519 + ML-KEM-768 | Ed25519 + ML-DSA-65 (composite) | full hybrid |
| `PQ` | ML-KEM-768 | ML-DSA-65 | post-quantum, category 3 |
| `PQ44` | ML-KEM-768 | ML-DSA-44 | smaller signatures, category 2 |
| `PQ87` | ML-KEM-1024 | ML-DSA-87 | highest lattice category |
| `HQ` | X25519 + ML-KEM-768 + HQC-3 | ML-DSA-65 | code-based hedge in the KEM |
| `SLH` | X25519 + ML-KEM-768 | SLH-DSA-SHA2-192s | hash-based authentication |
| `SLHf` | X25519 + ML-KEM-768 | SLH-DSA-SHA2-192f | same, fast signing |
| `FN` | ML-KEM-768 | FN-DSA-512 (Falcon, padded) | smallest lattice signatures |

ML-KEM and ML-DSA come from `cryptography` (OpenSSL). HQC, SLH-DSA and FN-DSA
come from [liboqs](https://github.com/open-quantum-safe/liboqs), built at a
pinned commit by `scripts/build_liboqs.sh`; without it the last four suites
are not available.

## Research questions

`python -m bench.run --preset final` runs every experiment needed to answer:

| | Question | Experiments |
|---|---|---|
| RQ1 | What does post-quantum migration cost SACP's handshake (bytes, CPU, latency), and where do the bytes go? | primitives, handshake, tcp |
| RQ2 | How much of that cost do cached certificates and session resumption recover? | handshake, tcp |
| RQ3 | Can per-record attribution (Eq. 9) survive post-quantum signatures, and what does batching cost in bytes, CPU and attribution latency? | records, attribution |
| RQ4 | What do hedges against a structured-lattice failure cost (external PSK, HQC, ML-DSA-87, SLH-DSA, FN-DSA, hash-based anchors)? | primitives, handshake, records |
| RQ5 | How do the handshake forms behave on constrained links? | links (model), netem (measured) |
| RQ6 | For intermittently available clients, does resumption remove the dependence of reconnect cost on the signature scheme, and how is cost distributed under missing-not-at-random availability? | availability |
| RQ7 | What responder capacity does each suite allow on a multi-core machine? | throughput |

The run starts with the full test suite and stops if any test fails. Timed
experiments repeat 5 times with fresh keys and report mean, median, p5/p95/p99
and a 95% confidence interval over the repetition means.

| Preset | Repeats | Purpose | Time (2-core VM) |
|---|---|---|---|
| `smoke` | 1 | checks the setup and the pipeline | about 3 minutes |
| `quick` | 2 | a preview with the same experiments | about 7 minutes |
| `final` | 5 | the numbers for a paper | about 1 hour |

## Output

```
results/final-<host>-<date>/
  environment.json          machine, load, CPU governor, versions, commits, preset
  raw/<experiment>.json     one file per experiment, written when it finishes
  results.json              everything merged
  run.log                   progress log
  report/
    FINDINGS.md             a short answer to each research question, with numbers
    REPORT.md               environment, experiment status, all figures and tables
    csv/*.csv               every measurement
    tables/*.tex            booktabs tables (tables.md: the same in Markdown)
    figures/*.pdf, *.png    IEEE column widths, serif 8 pt, embedded fonts
```

| Figure | Shows |
|---|---|
| `fig1_handshake_composition` | Share of full-handshake bytes: certificates, CertificateVerify, key exchange, other |
| `fig2_handshake_forms` | Bytes of full, cached-certificate and resumed handshakes per suite |
| `fig3_cpu_by_party` | Initiator and responder CPU per handshake, with 95% CIs |
| `fig4_record_batching` | Record overhead and signing CPU against checkpoint batch size |
| `fig5_attribution_tradeoff` | Bytes per record against worst-case attribution latency |
| `fig6_links` | Handshake time on LTE-M- and NB-IoT-class links (netem-measured when available) |
| `fig7_availability` | Per-round handshake bytes against client availability, full vs resumed |
| `fig8_throughput` | Handshakes per second against worker processes |

Figures use a colour-vision-safe palette with hatches or markers, so they also
read in greyscale. Each figure has a table and a CSV with the same numbers.

## Repository layout

| Path | Contents |
|---|---|
| `pqsacp/` | The protocol: suites, encoding, PKI, handshake, resumption, record layer, verdicts, liboqs binding |
| `bench/run.py` | Orchestrator: presets, resume, raw records, environment capture |
| `bench/config.py` | Research questions, experiments, presets |
| `bench/exp_*.py` | The experiments |
| `bench/report.py`, `findings.py`, `style.py` | CSV, tables, figures, findings |
| `tests/` | Protocol, resumption, hedge and pipeline tests (SLH-DSA cases are marked `slow`) |
| `requirements.txt` | Exact package versions used for the published results |
| `scripts/setup.sh` | One-time setup: finds Python 3.12+, creates `.venv`, installs `requirements.txt`, builds liboqs |
| `scripts/build_liboqs.sh` | Builds the pinned liboqs into `.deps/` |
| `scripts/netem.sh` | Link emulation on loopback, used by the netem experiment |
| `DESIGN.md` | Threat model, design decisions, security-argument sketches |
| `RUNNING.md` | Step-by-step instructions |

## Citing

If you use this code, please cite it with the metadata in
[CITATION.cff](CITATION.cff) (GitHub's "Cite this repository" button), and
cite the original SACP paper.

## License

MIT; see [LICENSE](LICENSE). liboqs, built separately, is under its own MIT
license.
