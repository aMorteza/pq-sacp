# pq-sacp: what post-quantum migration costs a secure agent-communication protocol

[![CI](https://github.com/aMorteza/pq-sacp/actions/workflows/ci.yml/badge.svg)](https://github.com/aMorteza/pq-sacp/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue.svg)

An open, reproducible study of moving an authenticated agent-to-agent protocol
to post-quantum cryptography: an implementation, ten cipher suites, and a
one-command benchmark that produces every number, table and figure below.

> **Research code.** It is not audited and must not protect real data. See
> [SECURITY.md](SECURITY.md).

## Motivation

Multi-agent systems, such as security-analysis pipelines, federated learning
and tool-using AI agents, increasingly rely on authenticated channels between
autonomous components. Beyond confidentiality, many of them need
*provenance*: the ability to prove later which agent sent which message or
verdict. Protocols such as SACP [1] provide both by combining a TLS
1.3-style handshake [6] with a signature on every record.

Both properties are threatened by quantum computers: recorded traffic can be
decrypted later ("harvest now, decrypt later"), and signatures can be forged
once the underlying problems are broken. NIST has standardised ML-KEM,
ML-DSA and SLH-DSA [2–4] and plans to deprecate the classical algorithms
[11]. Post-quantum keys and signatures are, however, one to two orders of
magnitude larger than X25519 and Ed25519 keys and signatures. For agents that
reconnect often, run on constrained links, or sign every record, this changes
the cost of the protocol. In addition, recent quantum algorithms for module
lattices, though impractical at deployed parameters, lower long-term
confidence in the lattice assumptions behind ML-KEM and ML-DSA (see
[DESIGN.md](DESIGN.md), Section 0). A migration plan should therefore also
price fallbacks that do not depend on lattices.

**The question:** what does post-quantum migration cost an authenticated
agent-communication protocol, where does that cost come from, which protocol
mechanisms recover it, and what does it cost to hedge against a failure of
structured lattices?

| | Research question |
|---|---|
| RQ0 | Does the reimplementation reproduce the published SACP: its message format, sizes and primitive costs? |
| RQ1 | What does migration cost the handshake in bytes, CPU and latency, and where do the bytes go? |
| RQ2 | How much of that cost do cached certificates and session resumption recover? |
| RQ3 | Can per-record attribution survive post-quantum signatures, and what does batching cost in bytes, CPU and attribution latency? |
| RQ4 | What do hedges against a structured-lattice failure cost: external PSK, HQC, ML-DSA-87, SLH-DSA, FN-DSA, hash-based audit anchors? |
| RQ5 | How do the handshake forms behave on constrained links (LTE-M, NB-IoT)? |
| RQ6 | When clients are intermittently available, and availability is missing not at random, who pays for reconnecting, and does resumption change that? |
| RQ7 | What responder (orchestrator) capacity does each suite allow? |
| RQ8 | What does migration cost verdict provenance (signed verdicts) and capability attestation? |

## Approach

**Baseline: SACP as published.** We use SACP, the Secure Agent Communication
Protocol [1], as a representative design: a three-flow, TLS 1.3-style mutual
handshake with certificates from a common CA (Algorithm 1), sequence-bound
AEAD records with a signature on every record (Eqs. 5–9), signed verdicts
(Eq. 10) and the Capability Attestation Protocol (Algorithm 2). It is
reimplemented from its published description alone, with handshake, verdict
and CAP messages in the published JSON format (Appendix B). The `baseline`
experiment compares it with the paper's own measurements (RQ0); a compact
binary encoding of the same fields is measured alongside, to separate the cost
of the encoding from the cost of the cryptography.

**Extension: post-quantum SACP.** [DESIGN.md](DESIGN.md) gives the design and
the security-argument sketches. Its main elements:

* key establishment expressed as a KEM, so the same handshake runs X25519,
  ML-KEM or hybrids (as in TLS's `X25519MLKEM768` [7]), with the suite bound
  into every transcript hash;
* cached certificates, and ticket-based session resumption with or without a
  fresh KEM exchange;
* an external pre-shared key mixed into the key schedule (as in RFC 8773 [8]),
  as a hedge for confidentiality;
* batched record signing with Merkle checkpoints [10] instead of a signature
  per record, and hash-based audit anchors under a separate root.

**Suites.** These cover the migration path and the hedges:

| Suite | Key establishment | Signatures | Role |
|---|---|---|---|
| `C` | X25519 | Ed25519 | classical baseline |
| `HK` | X25519 + ML-KEM-768 | Ed25519 | confidentiality migrated first |
| `H` | X25519 + ML-KEM-768 | Ed25519 + ML-DSA-65 (composite) | full hybrid |
| `PQ` | ML-KEM-768 | ML-DSA-65 | post-quantum, category 3 |
| `PQ44` | ML-KEM-768 | ML-DSA-44 | smaller signatures, category 2 |
| `PQ87` | ML-KEM-1024 | ML-DSA-87 | highest lattice category |
| `HQ` | X25519 + ML-KEM-768 + HQC-3 [5] | ML-DSA-65 | code-based hedge in the KEM |
| `SLH` | X25519 + ML-KEM-768 | SLH-DSA-SHA2-192s | hash-based authentication |
| `SLHf` | X25519 + ML-KEM-768 | SLH-DSA-SHA2-192f | same, fast signing |
| `FN` | ML-KEM-768 | FN-DSA-512 (Falcon, padded) [12] | smallest lattice signatures |

**Measurement.** One command (`python -m bench.run --preset final`) runs ten
experiments and generates the report:

| Experiment | What it does | RQ | Kind |
|---|---|---|---|
| `tests` | Runs the full test suite (about 500 tests, including the paper's red-team attacks 14–17); the run stops if any fails | — | gate |
| `primitives` | Times every KEM, signature and symmetric operation | 1, 4 | measured |
| `handshake` | Bytes per flow and per component, CPU per party, every suite × 5 handshake forms | 1, 2, 4 | measured |
| `tcp` | Handshake latency over loopback TCP | 1, 2 | measured |
| `records` | Record overhead and sender CPU against checkpoint batch size, with anchors | 3, 4 | measured |
| `verdicts` | Signed verdict (Eq. 10): message size, sign and verify time, every suite | 0, 8 | measured |
| `cap` | One capability attestation (Algorithm 2) over SACP records, k = 16, 64, 256 samples | 8 | measured |
| `attribution` | Worst-case attribution latency and signing rate per core | 3 | derived |
| `links` | Handshake time on LAN, WAN, LTE-M and NB-IoT profiles (slow start, serialisation, RTT) | 5 | modelled |
| `netem` | The same on loopback shaped with `tc netem` (needs root) | 5 | measured |
| `availability` | Monte Carlo of intermittently available clients with inverse-propensity weights, MNAR and MCAR | 6 | simulated |
| `throughput` | Handshakes per second against worker processes | 7 | measured |
| `baseline` | Classical SACP against the paper's Tables 4 and 7 | 0 | derived |

Each timed experiment is repeated 5 times with fresh keys. The report gives
mean, median, p5/p95/p99 and a 95% confidence interval over the repetition
means, and records the machine, load, software versions and commits. Record
frames are binary in both encodings: the paper fixes their cryptographic
content but not a wire format.

## Results

> **Being regenerated.** The numbers below come from the previous reference
> run (v0.5), which used the binary encoding and did not include CAP or the
> baseline comparison. The reference run is being repeated with the published
> JSON format; ratios between suites change little, absolute byte counts
> roughly double.

From the reference run in [`docs/reference-run/`](docs/reference-run/): Intel
Xeon w7-3455 (24 cores, 48 threads), Python 3.12, `cryptography` 51.0.1
(OpenSSL 4.1.1), liboqs 0.18.0-dev. [FINDINGS.md](docs/reference-run/FINDINGS.md)
answers each research question; [tables.md](docs/reference-run/tables.md) and
the [CSV files](docs/reference-run/csv/) hold every number.

| Suite | Full handshake | Cached certificates | Resumed (fresh KEM) | CPU full / resumed (ms) | NB-IoT full / resumed (s, modelled) |
|---|---:|---:|---:|---:|---:|
| `C` (classical) | 592 B | 456 B | 274 B | 0.51 / 0.15 | 0.98 / 0.94 |
| `HK` | 2,872 B | 2,734 B | 2,552 B | 0.66 / 0.31 | 1.28 / 1.24 |
| `PQ` | 19,628 B | 9,160 B | 2,488 B | 0.76 / 0.20 | 3.52 / 1.23 |
| `PQ44` | 14,798 B | 7,384 B | 2,490 B | 0.55 / 0.20 | 2.87 / 1.23 |
| `PQ87` | 27,050 B | 12,662 B | 3,354 B | 0.93 / 0.27 | 4.51 / 1.35 |
| `HQ` | 33,184 B | 22,716 B | 16,044 B | 1.39 / 0.77 | 5.93 / 3.04 |
| `SLH` | 67,547 B | 35,055 B | 2,553 B | 1,221 / 0.31 | 12.93 / 1.24 |
| `FN` | 6,946 B | 3,874 B | 2,488 B | 0.65 / 0.21 | 1.83 / 1.23 |

* **RQ1. Signatures, not key exchange, make the handshake large.** A post-quantum
  handshake (`PQ`) is 33× the classical one, and 87% of its bytes are
  certificates and CertificateVerify; ML-KEM accounts for 12%. CPU grows far
  less (1.5×): on this processor ML-KEM-768 encapsulation (27 µs) is faster
  than an X25519 exchange (48 µs).
* **RQ2. Resumption makes the signature scheme a one-time cost.** Full handshakes
  vary 51× across the suites with an ML-KEM exchange; resumed ones vary only
  1.3× (2.5–3.4 KB). Even hash-based SLH-DSA authentication (67.5 KB, 1.2 s of
  CPU) is paid once per pair of agents.
* **RQ3. Per-record signatures need batching.** Signing every record with
  ML-DSA-65, as SACP does [1], adds 3,340 B and 164 µs to each
  1 KB record. Merkle checkpoints over 64 records cut this to 84 B and 6 µs,
  at a worst-case attribution delay of 0.63 s at 100 records/s.
* **RQ4. Hedges against a lattice failure have very different prices.** An
  external PSK costs nothing measurable; adding HQC-3 costs +69% bytes and
  keeps resumption large; ML-KEM-1024 + ML-DSA-87 costs +38%; hash-based
  audit anchors cost 39 B per record at B = 1024.
* **RQ5. Constrained links feel the bytes** (modelled). On a WAN link the
  migration adds about 3 ms; on an NB-IoT-class link (600 ms RTT, 60 kb/s) a
  full `PQ` handshake takes 3.5 s against 1.0 s classical, and resumption
  brings it back to 1.2 s.
* **RQ6. Intermittent clients pay the most** (simulation, missing-not-at-random
  availability). The least available decile, which carries the largest
  weights, pays 7.8× the median client per round. Resumption cuts its cost
  from 7.8 KB to 1.0 KB per round and narrows the spread across signature
  schemes from 9.7× to 1.4×.
* **RQ7. Capacity is not the bottleneck.** 48 workers complete 26,658 full and
  96,659 resumed `PQ` handshakes per second (classical: 37,272 full).

<p align="center">
  <img src="docs/reference-run/figures/fig2_handshake_forms.png" width="100%"
       alt="Handshake bytes of full, cached-certificate and resumed handshakes per suite, log scale"><br>
  <em>Handshake bytes by form. Resumption brings every suite with an ML-KEM exchange to 2.5–3.4 KB.</em>
</p>

<p align="center">
  <img src="docs/reference-run/figures/fig4_record_batching.png" width="100%"
       alt="Record overhead and sender CPU per record against checkpoint batch size"><br>
  <em>Record layer, 1 KB records: bytes and signing CPU per record against the checkpoint batch size B (B = 1 signs every record).</em>
</p>

<p align="center">
  <img src="docs/reference-run/figures/fig7_availability.png" width="55%"
       alt="Handshake bytes per round against client availability, full and resumed"><br>
  <em>Intermittent clients (simulation): handshake bytes per round against availability, full (solid) and resumed (dashed).</em>
</p>

Byte counts are exact and the same on any machine. CPU times are specific to
this processor and include Python's per-handshake overhead. Link times are
modelled from the measured costs (the netem measurement needs root and was not
run), and the availability results are a simulation driven by measured costs.

## Conclusion

Post-quantum migration of an authenticated agent protocol is affordable, but
not by swapping algorithms alone:

1. **The cost is in authentication.** Migrating key establishment (`HK`) is
   cheap; post-quantum signatures and certificates are what make the
   handshake 33× larger. Where size matters, FN-DSA cuts it by 65%.
2. **Resumption is the main lever.** It removes signatures from every
   handshake after the first, recovers 87% of the bytes with forward secrecy
   kept, and makes the choice of signature scheme, including hash-based
   ones, a one-time cost per pair of agents.
3. **Per-record attribution needs batching.** One signature per record is
   not viable with post-quantum signatures; Merkle checkpoints recover almost
   all of the cost, and the batch size becomes an explicit trade-off between
   overhead and the delay before a record can be attributed.
4. **Hedging against lattices has a price list.** An external PSK hedges
   confidentiality at no measurable cost where keys can be provisioned;
   hash-based signatures hedge authentication and become affordable with
   resumption; HQC is the most expensive hedge because it also enlarges
   resumption.
5. **The least available clients pay the most.** Under missing-not-at-random
   availability, the clients that carry the largest weights reconnect most
   and bear most of the handshake cost; resumption cuts their cost by about
   8× and makes it nearly independent of the signature scheme.

**Limitations.** CPU times come from one machine and include Python's
per-handshake overhead, which compresses the differences between suites; byte
counts are exact. Constrained-link results are modelled, and the availability
results are simulated from measured costs. Formal verification of the
extended protocol (for example in Tamarin or ProVerif) is future work.

## Reproducing the results

Linux (glibc 2.28 or newer) or macOS, Python 3.12 or newer, git and a C
compiler. No root needed. `requirements.txt` pins the exact package versions,
and `scripts/build_liboqs.sh` builds liboqs [9] at a pinned commit. A GPU is not
used: all cryptography runs on the CPU.

```bash
git clone https://github.com/aMorteza/pq-sacp.git
cd pq-sacp
bash scripts/setup.sh            # .venv, pinned packages, liboqs (about 2 minutes)
source .venv/bin/activate
make test-fast                   # about 30 seconds
make smoke                       # every experiment at tiny sizes, about 3 minutes
make final                       # the full study, about 1 hour, resumable
```

[RUNNING.md](RUNNING.md) is the step-by-step guide, including running on a
remote server over SSH, resuming an interrupted run and using the output in a
paper.

| Preset | Repeats | Purpose | 2-core VM | 24-core Xeon (estimate) |
|---|---|---|---|---|
| `smoke` | 1 | checks the setup and the pipeline | 3.5 min | 2.5 min |
| `quick` | 2 | a preview with the same experiments | 11 min | — |
| `final` | 5 | the numbers for a paper | about 1 hour | about 1 hour |

### Output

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
| `docs/reference-run/` | Findings, tables, CSV files and figures of the reference run |
| `DESIGN.md` | Threat model, design decisions, security-argument sketches |
| `RUNNING.md` | Step-by-step instructions |

## Citing

If you use this code or its results, please cite it with the metadata in
[CITATION.cff](CITATION.cff) (GitHub's "Cite this repository" button).

## References

1. V. M. González-Gorrín and J. Prieto-Blázquez, "A transport-layer
   cryptographic framework secures inter-agent communication and verdict
   provenance in multi-agent malware detection pipelines," *Scientific
   Reports*, 2026. [doi:10.1038/s41598-026-66312-8](https://doi.org/10.1038/s41598-026-66312-8)
2. NIST, *FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard*, 2024. [doi:10.6028/NIST.FIPS.203](https://doi.org/10.6028/NIST.FIPS.203)
3. NIST, *FIPS 204: Module-Lattice-Based Digital Signature Standard*, 2024. [doi:10.6028/NIST.FIPS.204](https://doi.org/10.6028/NIST.FIPS.204)
4. NIST, *FIPS 205: Stateless Hash-Based Digital Signature Standard*, 2024. [doi:10.6028/NIST.FIPS.205](https://doi.org/10.6028/NIST.FIPS.205)
5. NIST, *IR 8545: Status Report on the Fourth Round of the NIST Post-Quantum Cryptography Standardization Process* (selection of HQC), 2025. [doi:10.6028/NIST.IR.8545](https://doi.org/10.6028/NIST.IR.8545)
6. E. Rescorla, *RFC 8446: The Transport Layer Security (TLS) Protocol Version 1.3*, 2018. [rfc-editor.org/rfc/rfc8446](https://www.rfc-editor.org/rfc/rfc8446)
7. K. Kwiatkowski, P. Kampanakis, B. Westerbaan and D. Stebila, *RFC 10024: Post-quantum hybrid ECDHE-MLKEM Key Agreement for TLSv1.3*, 2026. [rfc-editor.org/rfc/rfc10024](https://www.rfc-editor.org/rfc/rfc10024)
8. R. Housley, *RFC 8773: TLS 1.3 Extension for Certificate-Based Authentication with an External Pre-Shared Key*, 2020. [rfc-editor.org/rfc/rfc8773](https://www.rfc-editor.org/rfc/rfc8773)
9. Open Quantum Safe, *liboqs*. [github.com/open-quantum-safe/liboqs](https://github.com/open-quantum-safe/liboqs)
10. B. Laurie, A. Langley and E. Kasper, *RFC 6962: Certificate Transparency* (Merkle tree hashing), 2013. [rfc-editor.org/rfc/rfc6962](https://www.rfc-editor.org/rfc/rfc6962)
11. NIST, *IR 8547 (Initial Public Draft): Transition to Post-Quantum Cryptography Standards*, 2024. [doi:10.6028/NIST.IR.8547.ipd](https://doi.org/10.6028/NIST.IR.8547.ipd)
12. P.-A. Fouque et al., *Falcon: Fast-Fourier Lattice-based Compact Signatures over NTRU*, NIST PQC submission (standardised as FN-DSA). [falcon-sign.info](https://falcon-sign.info/)

## License

MIT; see [LICENSE](LICENSE). liboqs, built separately, is under its own MIT
license.
