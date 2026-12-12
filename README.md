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

**Measurement.** One command (`python -m bench.run --preset final`) runs
thirteen experiments and generates the report:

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

From the reference run in [`docs/reference-run/`](docs/reference-run/): Intel
Xeon w7-3455 (24 cores, 48 threads), Python 3.12, `cryptography` 51.0.1
(OpenSSL 4.1.1), liboqs 0.18.0-dev, commit `877bb35`, 5 repetitions with fresh
keys. [FINDINGS.md](docs/reference-run/FINDINGS.md) answers each research
question; [tables.md](docs/reference-run/tables.md) and the
[CSV files](docs/reference-run/csv/) hold every number. Sizes are in the
published JSON format; a binary encoding of the same fields roughly halves
them.

**Baseline (RQ0).** The classical reimplementation matches the published
protocol and lands close to the paper's own measurements, on faster hardware
(the paper used an Intel Core i7-12700K):

| Classical SACP | Paper [1] | This run |
|---|---:|---:|
| Handshake bytes (JSON) | 1,284 B | 1,499 B |
| Handshake latency, loopback | 1.94 ms | 0.69 ms |
| Ed25519 sign / verify | 52.1 / 98.3 µs | 22.3 / 71.1 µs |
| X25519 shared secret | 47.8 µs | 24.5 µs |
| Signed verdict: sign / verify | 52.1 / 98.3 µs | 29.3 / 80.7 µs |

The paper does not specify how certificates and identifiers are encoded,
which explains the byte difference. AES-256-GCM on 1 KB is the outlier
(0.5 µs here, 12.4 µs published); the published description does not say what
that timing includes.

**Post-quantum migration (RQ1–RQ8).**

| Suite | Full handshake | Cached certificates | Resumed (fresh KEM) | CPU full / resumed (ms) | NB-IoT full / resumed (s, modelled) |
|---|---:|---:|---:|---:|---:|
| `C` (classical) | 1,499 B | 1,242 B | 697 B | 0.57 / 0.19 | 1.10 / 0.99 |
| `HK` | 6,059 B | 5,798 B | 5,247 B | 0.77 / 0.41 | 1.71 / 1.60 |
| `PQ` | 39,571 B | 18,650 B | 5,119 B | 1.19 / 0.30 | 6.78 / 1.58 |
| `PQ44` | 29,911 B | 15,098 B | 5,121 B | 0.90 / 0.30 | 5.49 / 1.58 |
| `PQ87` | 54,415 B | 25,654 B | 6,849 B | 1.54 / 0.38 | 9.36 / 1.81 |
| `HQ` | 66,683 B | 45,762 B | 32,231 B | 2.29 / 1.29 | 10.99 / 5.80 |
| `SLH` | 135,409 B | 70,440 B | 5,248 B | 1,191 / 0.41 | 22.55 / 1.60 |
| `FN` | 14,207 B | 8,078 B | 5,119 B | 0.87 / 0.30 | 2.80 / 1.58 |

* **RQ1. Signatures, not key exchange, make the handshake large.** A
  post-quantum handshake (`PQ`) is 26× the classical one; 87% of its bytes
  are certificates and CertificateVerify, 11% key exchange. CPU grows 2.1×.
  The encoding is a cost of its own: in binary the same handshake is 19.7 KB,
  and on a WAN link (60 ms RTT) the JSON version's second flight (19.7 KB)
  exceeds TCP's initial window and costs an extra round trip (157 ms against
  91 ms classical, modelled), while the binary one (9.8 KB) does not.
* **RQ2. Resumption makes the signature scheme a one-time cost.** It cuts a
  `PQ` handshake by 87% with forward secrecy kept, and 4× in CPU. Full
  handshakes vary 48× across the suites with an ML-KEM exchange; resumed
  ones only 1.3×.
* **RQ3. Per-record signatures need batching.** Signing every record with
  ML-DSA-65, as SACP does (Eq. 9), adds 3,340 B and 164 µs to each 1 KB
  record. Merkle checkpoints over 64 records cut this to 84 B and 6 µs, at a
  worst-case attribution delay of 0.63 s at 100 records/s.
* **RQ4. Hedges against a lattice failure have very different prices.** An
  external PSK costs nothing measurable; adding HQC-3 costs +69% and keeps
  resumption at 32 KB; ML-KEM-1024 + ML-DSA-87 costs +38%; hash-based
  SLH-DSA authentication costs 135 KB and 1.2 s once, then 5.2 KB per
  resumption; hash-based audit anchors cost 39 B per record at B = 1024.
  FN-DSA is the size fix (−64%), not a hedge.
* **RQ5. Constrained links feel the bytes** (modelled). On an NB-IoT-class
  link a full `PQ` handshake takes 6.8 s against 1.1 s classical; resumption
  brings it to 1.6 s.
* **RQ6. Intermittent clients pay the most** (simulation, missing-not-at-random
  availability). The least available decile, which carries the largest
  weights, pays 7.8× the median client per round. Resumption cuts its cost
  from 15.8 KB to 2.1 KB per round and narrows the spread across signature
  schemes from 9.5× to 1.4×.
* **RQ7. Capacity is not the bottleneck.** 48 workers complete 16,708 full
  and 65,435 resumed `PQ` handshakes per second (classical: 34,010 full).
* **RQ8. Verdict provenance migrates; capability attestation needs no
  change.** A signed verdict (Eq. 10) grows from 352 B to 6,842 B with
  ML-DSA-65 (1,556 B with FN-DSA). CAP's commitments are SHA-256, so its
  messages are the same in every suite (5.1 KB for 64 samples); carried over
  SACP records with a signature each, one run costs 5.5 KB classical and
  18.4 KB with ML-DSA-65.

<p align="center">
  <img src="docs/reference-run/figures/fig2_handshake_forms.png" width="100%"
       alt="Handshake bytes of full, cached-certificate and resumed handshakes per suite, log scale"><br>
  <em>Handshake bytes by form. Resumption brings every suite except HQ to 5–7 KB.</em>
</p>

<p align="center">
  <img src="docs/reference-run/figures/fig4_record_batching.png" width="100%"
       alt="Record overhead and sender CPU per record against checkpoint batch size"><br>
  <em>Record layer, 1 KB records: bytes and signing CPU per record against the checkpoint batch size B (B = 1 signs every record).</em>
</p>

<p align="center">
  <img src="docs/reference-run/figures/fig9_provenance.png" width="100%"
       alt="Signed verdict size and bytes of one CAP run per suite"><br>
  <em>Provenance: (a) one signed verdict; (b) one capability attestation over SACP records, against the CAP messages themselves (dotted).</em>
</p>

<p align="center">
  <img src="docs/reference-run/figures/fig7_availability.png" width="55%"
       alt="Handshake bytes per round against client availability, full and resumed"><br>
  <em>Intermittent clients (simulation): handshake bytes per round against availability, full (solid) and resumed (dashed).</em>
</p>

Byte counts are exact and the same on any machine. CPU times are specific to
this processor, include Python's per-message overhead (including JSON
encoding), and were taken with the `powersave` frequency governor (no root to
change it). Link times are modelled from the measured costs (the netem
measurement needs root and was not run), and the availability results are a
simulation driven by measured costs.

## Conclusion

Post-quantum migration of an authenticated agent protocol is affordable, but
not by swapping algorithms alone:

1. **The cost is in authentication.** Migrating key establishment (`HK`) is
   cheap; post-quantum signatures and certificates are what make the
   handshake 26× larger. Where size matters, FN-DSA cuts it by 64%, and a
   binary encoding halves it, which on a WAN also saves a round trip.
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
5. **Provenance survives.** Signed verdicts grow with the signature, but
   remain small next to the handshake; capability attestation is hash-based
   and needs no change.
6. **The least available clients pay the most.** Under missing-not-at-random
   availability, the clients that carry the largest weights reconnect most
   and bear most of the handshake cost; resumption cuts their cost by about
   8× and makes it nearly independent of the signature scheme.

**Limitations.** CPU times come from one machine, with a dynamic frequency
governor, and include Python's per-message overhead, which compresses the
differences between suites; byte counts are exact. Constrained-link results
are modelled, and the availability results are simulated from measured costs. Formal verification of the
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
| `fig9_provenance` | Signed-verdict size and one capability attestation per suite |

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
