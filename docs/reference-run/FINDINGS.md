# Findings

Computed from this run's data. Numbers come from the tables named in brackets (see REPORT.md). Simulated and modelled results are labelled as such.

## RQ1. What does post-quantum migration cost SACP's handshake (bytes, CPU, latency), and where do the bytes go?

* A full handshake grows from 592 B (classical) to 2,872 B with the hybrid KEM only (HK) and 19,628 B with ML-KEM-768 + ML-DSA-65 (PQ), 33.2× classical. [handshake]
* Signatures account for 87% of PQ handshake bytes (certificates 54%, CertificateVerify 34%); key exchange 12%. [breakdown]
* CPU for both parties: 0.51 ms (95% CI 0.50–0.51) classical vs 0.76 ms (95% CI 0.75–0.77) PQ (1.5×); for PQ the initiator spends 0.41 ms and the responder 0.35 ms. [handshake]
* Loopback TCP handshake latency: 0.60 ms (95% CI 0.57–0.62) classical vs 0.85 ms (95% CI 0.83–0.87) PQ. [handshake]

## RQ2. How much of that cost do cached certificates and session resumption recover?

* For PQ, cached certificates cut handshake bytes by 53% (9,160 B); resumption with a fresh ML-KEM exchange by 87% (2,488 B) with 3.7× less CPU; PSK-only resumption by 99% (216 B). [forms]
* Resumption makes the handshake size nearly independent of the signature scheme: across the suites with an ML-KEM exchange (HK, H, PQ, PQ44, PQ87, SLH, SLHf, FN), full handshakes range 2,872–145,310 B (51×) and resumed ones 2,488–3,354 B (1.3×). [forms]

## RQ3. Can per-record attribution (Eq. 9) survive post-quantum signatures, and what does batching cost in bytes, CPU and attribution latency?

* Per-record ML-DSA-65 signatures (Eq. 9) add 3,340 B and 164 µs of sender CPU to every 1 KB record; batched checkpoints at B = 64 add 84.1 B and 6.1 µs (40× fewer bytes, 27× less CPU). [records]
* The price is attribution latency: at 100 records/s a record becomes attributable within 0.15 s at B = 16, 0.63 s at B = 64, 2.55 s at B = 256, 10.23 s at B = 1024 (derived). [attribution]
* Hash-based anchors (SLH-DSA-SHA2-128s) at B = 1024 cost 38.8 B per record (ML-DSA-65 at B = 64: 84.1 B) and 333 µs of sender CPU per record; one core sustains about 2,992 records/s of checkpoint signing. [records, attribution]

## RQ4. What do hedges against a structured-lattice failure cost: external PSK, HQC in the hybrid, the highest lattice category, hash-based authentication and hash-based audit anchors?

* An external PSK adds 0 bytes; CPU 0.76 ms (95% CI 0.75–0.77) with PSK vs 0.76 ms (95% CI 0.75–0.77) without. [forms]
* Adding code-based HQC-3 to the hybrid (HQ) costs 13.6 KB more per full handshake (+69%, 33,184 B), and a forward-secret resumption still carries 16,044 B. [forms]
* The highest lattice category (ML-KEM-1024 + ML-DSA-87) costs +38% bytes (27,050 B) and 1.23× CPU relative to PQ. [handshake]
* Hash-based handshake authentication (SLH-DSA-SHA2-192s) costs 67,547 B and 1,221 ms CPU per full handshake; each resumption after it costs 2,553 B and 0.31 ms. [forms]
* FN-DSA-512 (lattice, category 1) is the size fix, not a hedge: 6,946 B (-65% vs PQ). [handshake]

## RQ5. How do the handshake forms behave on constrained links?

* Modelled on an NB-IoT-class link (600 ms RTT, 60 kb/s): classical 0.98 s, PQ full 3.52 s (3.6×), PQ resumed 1.23 s (1.3×). [links_modelled]
* Real link measurements were not taken in this run (skipped: needs root: run `sudo -v` just before starting (sudo caches the password) or run the netem step later with `python -m bench.run --resume --out <dir> --only netem`); the link results above are modelled.

## RQ6. For intermittently available clients, does resumption remove the dependence of reconnect cost on the signature scheme, and how is cost distributed when availability is missing-not-at-random?

* Simulation (MNAR population): with a full PQ handshake on every reconnect, clients spend 2,132 B of handshake per round online on average; resumption cuts this to 287 B (ticket lifetime 50 rounds) and 277 B (no expiry). [availability]
* The cost falls on the least available, highest-weight clients: the top weight decile pays 7.8× the median client per round (Spearman ρ between weight and cost 1.00) and accounts for 21% of all handshake bytes. Resumption keeps that ordering (ρ 1.00) but cuts the top decile's per-round cost from 7,815 B to 1,007 B. [availability]
* Across post-quantum signature schemes (PQ, PQ87, FN, SLH), the top decile's per-round handshake bytes span 9.7× with full handshakes but 1.4× with resumption: reconnect cost becomes nearly independent of the signature scheme. [availability]

## RQ7. What responder (orchestrator) capacity does each suite allow on a multi-core machine?

* With 48 worker processes on 48 CPUs: classical 37,272 full handshakes/s, PQ 26,658/s full and 96,659/s resumed (speed-up over one worker 19.8×). [throughput]
* Responder-only capacity per core (derived from responder CPU): 3,952 classical vs 2,877 PQ full handshakes/s. [throughput]

## Validation

* Test suite at the start of the run: 453 passed in 202.76s (0:03:22).

## Setup to report

* Intel(R) Xeon(R) w7-3455, 48 CPUs, Linux 5.14.0-687.54.1.el9_8.x86_64, CPU governor powersave; Python 3.12.16, cryptography 51.0.1 (OpenSSL 4.1.1 1 Dec 2026), liboqs 0.18.0-dev (43f2367590aa); pq-sacp 8b47b02 (modified).
* Preset `final`: 5 independent repetition(s) with fresh keys; 95% confidence intervals are t-intervals over repetition means.
