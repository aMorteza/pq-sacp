# Findings

Computed from this run's data. Numbers come from the tables named in brackets (see REPORT.md). Simulated and modelled results are labelled as such.

## RQ0. Does the reimplementation reproduce the published SACP: its message format, sizes and primitive costs?

* Handshake, verdict and CAP messages follow the published JSON format field by field (Appendix B). The classical handshake is 1,499 B against 1,284 B in the paper's Table 4 (+17%; the paper does not specify how certificates and identifiers are encoded). [baseline]
* Classical handshake latency over loopback: 0.69 ms (95% CI 0.68–0.70) against 1.94 ± 0.09 ms published. [baseline]
* Primitive costs (this run vs published, different processors): Ed25519 verify 71.1 vs 98.3 µs; X25519 shared secret 24.5 vs 47.8 µs; Ed25519 sign 22.3 vs 52.1 µs. AES-256-GCM on 1 KB takes 0.5 µs against 12.4 µs published (25× apart); the published description does not say what that timing includes. [baseline]
* Signing a verdict takes 29.3 µs and verifying it 80.7 µs, against 52.1 and 98.3 µs published. [baseline]

## RQ1. What does post-quantum migration cost SACP's handshake (bytes, CPU, latency), and where do the bytes go?

* A full handshake grows from 1,499 B (classical) to 6,059 B with the hybrid KEM only (HK) and 39,571 B with ML-KEM-768 + ML-DSA-65 (PQ), 26.4× classical. [handshake]
* Signatures account for 87% of PQ handshake bytes (certificates 53%, CertificateVerify 33%); key exchange 11%. [breakdown]
* Encoding matters: in the published JSON format (binary fields hex-encoded) the PQ handshake is 39,571 B; the same fields in binary take 19,715 B (-50%). PQ is 26.4× classical in JSON and 29.3× in binary. [handshake]
* CPU for both parties: 0.57 ms (95% CI 0.53–0.62) classical vs 1.19 ms (95% CI 1.18–1.20) PQ (2.1×); for PQ the initiator spends 0.63 ms and the responder 0.56 ms. [handshake]
* Loopback TCP handshake latency: 0.69 ms (95% CI 0.68–0.70) classical vs 1.32 ms (95% CI 1.29–1.35) PQ. [handshake]

## RQ2. How much of that cost do cached certificates and session resumption recover?

* For PQ, cached certificates cut handshake bytes by 53% (18,650 B); resumption with a fresh ML-KEM exchange by 87% (5,119 B) with 4.0× less CPU; PSK-only resumption by 99% (575 B). [forms]
* Resumption makes the handshake size nearly independent of the signature scheme: across the suites with an ML-KEM exchange (HK, H, PQ, PQ44, PQ87, SLH, SLHf, FN), full handshakes range 6,059–290,935 B (48×) and resumed ones 5,119–6,849 B (1.3×). [forms]

## RQ3. Can per-record attribution (Eq. 9) survive post-quantum signatures, and what does batching cost in bytes, CPU and attribution latency?

* Per-record ML-DSA-65 signatures (Eq. 9) add 3,340 B and 164 µs of sender CPU to every 1 KB record; batched checkpoints at B = 64 add 84.1 B and 6.3 µs (40× fewer bytes, 26× less CPU). [records]
* The price is attribution latency: at 100 records/s a record becomes attributable within 0.15 s at B = 16, 0.63 s at B = 64, 2.55 s at B = 256, 10.23 s at B = 1024 (derived). [attribution]
* Hash-based anchors (SLH-DSA-SHA2-128s) at B = 1024 cost 38.8 B per record (ML-DSA-65 at B = 64: 84.1 B) and 336 µs of sender CPU per record; one core sustains about 3,084 records/s of checkpoint signing. [records, attribution]

## RQ4. What do hedges against a structured-lattice failure cost: external PSK, HQC in the hybrid, the highest lattice category, hash-based authentication and hash-based audit anchors?

* An external PSK adds 0 bytes; CPU 1.20 ms (95% CI 1.19–1.21) with PSK vs 1.19 ms (95% CI 1.18–1.20) without. [forms]
* Adding code-based HQC-3 to the hybrid (HQ) costs 27.1 KB more per full handshake (+69%, 66,683 B), and a forward-secret resumption still carries 32,231 B. [forms]
* The highest lattice category (ML-KEM-1024 + ML-DSA-87) costs +38% bytes (54,415 B) and 1.29× CPU relative to PQ. [handshake]
* Hash-based handshake authentication (SLH-DSA-SHA2-192s) costs 135,409 B and 1,191 ms CPU per full handshake; each resumption after it costs 5,248 B and 0.41 ms. [forms]
* FN-DSA-512 (lattice, category 1) is the size fix, not a hedge: 14,207 B (-64% vs PQ). [handshake]

## RQ5. How do the handshake forms behave on constrained links?

* Modelled on an NB-IoT-class link (600 ms RTT, 60 kb/s): classical 1.10 s, PQ full 6.78 s (6.2×), PQ resumed 1.58 s (1.4×). [links_modelled]
* Real link measurements were not taken in this run (skipped: needs root: run `sudo -v` just before starting (sudo caches the password) or run the netem step later with `python -m bench.run --resume --out <dir> --only netem`); the link results above are modelled.

## RQ6. For intermittently available clients, does resumption remove the dependence of reconnect cost on the signature scheme, and how is cost distributed when availability is missing-not-at-random?

* Simulation (MNAR population): with a full PQ handshake on every reconnect, clients spend 4,297 B of handshake per round online on average; resumption cuts this to 589 B (ticket lifetime 50 rounds) and 570 B (no expiry). [availability]
* The cost falls on the least available, highest-weight clients: the top weight decile pays 7.8× the median client per round (Spearman ρ between weight and cost 1.00) and accounts for 21% of all handshake bytes. Resumption keeps that ordering (ρ 1.00) but cuts the top decile's per-round cost from 15,755 B to 2,072 B. [availability]
* Across post-quantum signature schemes (PQ, PQ87, FN, SLH), the top decile's per-round handshake bytes span 9.5× with full handshakes but 1.4× with resumption: reconnect cost becomes nearly independent of the signature scheme. [availability]

## RQ7. What responder (orchestrator) capacity does each suite allow on a multi-core machine?

* With 48 worker processes on 48 CPUs: classical 34,010 full handshakes/s, PQ 16,708/s full and 65,435/s resumed (speed-up over one worker 20.1×). [throughput]
* Responder-only capacity per core (derived from responder CPU): 3,466 classical vs 1,782 PQ full handshakes/s. [throughput]

## RQ8. What does post-quantum migration cost verdict provenance (Eq. 10) and capability attestation (Algorithm 2)?

* A signed verdict (Eq. 10) is 352 B classical and 6,842 B with ML-DSA-65 (19.4×), 1,556 B with FN-DSA-512 (padded), 32,672 B with SLH-DSA-SHA2-192s. [verdicts]
* Signing a verdict takes 29.3 µs (95% CI 28.9–29.7) classical vs 179.4 µs (95% CI 174.9–184.0) with ML-DSA-65; verifying 80.7 µs (95% CI 79.8–81.5) vs 89.0 µs (95% CI 84.7–93.2). [verdicts]
* CAP itself needs no migration: its commitments are SHA-256, and its four messages are 5,076 B for k = 64 samples in every suite. Carried over SACP with a signature per record (Eq. 9), one run costs 5,456 B classical and 18,436 B with ML-DSA-65 (3.4×), and 0.53 vs 0.94 ms of CPU. [cap]

## Validation

* Test suite at the start of the run: 494 passed in 198.55s (0:03:18).

## Setup to report

* Intel(R) Xeon(R) w7-3455, 48 CPUs, Linux 5.14.0-687.54.1.el9_8.x86_64, CPU governor powersave; Python 3.12.16, cryptography 51.0.1 (OpenSSL 4.1.1 1 Dec 2026), liboqs 0.18.0-dev (43f2367590aa); pq-sacp 877bb35.
* Messages in the published JSON format (Appendix B of the SACP paper); record frames binary.
* Preset `final`: 5 independent repetition(s) with fresh keys; 95% confidence intervals are t-intervals over repetition means.
