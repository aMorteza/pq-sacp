**Table `suites`. Cipher suites.**

| Suite | Key establishment | Signature |
|---|---|---|
| C | X25519 | Ed25519 |
| HK | X25519MLKEM768 | Ed25519 |
| H | X25519MLKEM768 | Ed25519+ML-DSA-65 |
| PQ | ML-KEM-768 | ML-DSA-65 |
| PQ44 | ML-KEM-768 | ML-DSA-44 |
| PQ87 | ML-KEM-1024 | ML-DSA-87 |
| HQ | X25519MLKEM768HQC3 | ML-DSA-65 |
| SLH | X25519MLKEM768 | SLH-DSA-SHA2-192s |
| SLHf | X25519MLKEM768 | SLH-DSA-SHA2-192f |
| FN | ML-KEM-768 | FN-DSA-512 (padded) |

**Table `primitives`. Per-operation time in µs: mean [95% CI], median and p95.**

| Operation | Mean [95% CI] | Median | p95 | n |
|---|---:|---:|---:|---:|
| X25519 keygen | 25.9 [21.1, 30.7] | 24.2 | 32.4 | 5000 |
| X25519 encapsulate | 48.1 [47.0, 49.3] | 49.1 | 50.6 | 5000 |
| X25519 decapsulate | 24.8 [24.0, 25.6] | 25.0 | 26.0 | 5000 |
| ML-KEM-768 keygen | 79.8 [78.3, 81.3] | 80.3 | 84.4 | 5000 |
| ML-KEM-768 encapsulate | 27.4 [26.7, 28.0] | 27.6 | 28.9 | 5000 |
| ML-KEM-768 decapsulate | 22.9 [22.1, 23.7] | 23.2 | 24.1 | 5000 |
| ML-KEM-1024 keygen | 112.6 [111.9, 113.3] | 114.3 | 118.8 | 5000 |
| ML-KEM-1024 encapsulate | 39.7 [37.8, 41.6] | 39.2 | 48.3 | 5000 |
| ML-KEM-1024 decapsulate | 30.2 [29.8, 30.6] | 30.6 | 31.6 | 5000 |
| HQC-3 keygen | 38.5 [38.4, 38.7] | 38.4 | 39.6 | 5000 |
| HQC-3 encapsulate | 76.3 [75.2, 77.3] | 75.0 | 80.8 | 5000 |
| HQC-3 decapsulate | 179.8 [179.0, 180.5] | 179.8 | 186.3 | 5000 |
| Ed25519 sign | 23.0 [22.0, 23.9] | 23.1 | 24.8 | 5000 |
| Ed25519 verify | 73.6 [71.6, 75.6] | 74.4 | 77.5 | 5000 |
| ML-DSA-44 sign | 92.1 [88.2, 95.9] | 72.6 | 210.4 | 5000 |
| ML-DSA-44 verify | 25.3 [24.8, 25.8] | 25.6 | 26.3 | 5000 |
| ML-DSA-65 sign | 164.5 [160.3, 168.7] | 130.0 | 400.7 | 5000 |
| ML-DSA-65 verify | 37.2 [36.4, 38.0] | 37.8 | 39.1 | 5000 |
| ML-DSA-87 sign | 185.4 [184.2, 186.5] | 149.7 | 409.9 | 5000 |
| ML-DSA-87 verify | 55.2 [54.2, 56.3] | 55.9 | 58.4 | 5000 |
| Ed25519+ML-DSA-65 sign | 186.5 [180.5, 192.5] | 152.3 | 416.8 | 5000 |
| Ed25519+ML-DSA-65 verify | 111.7 [109.9, 113.4] | 111.6 | 118.4 | 5000 |
| FN-DSA-512 (padded) sign | 157.9 [156.3, 159.6] | 159.2 | 168.1 | 5000 |
| FN-DSA-512 (padded) verify | 27.0 [26.7, 27.4] | 27.4 | 28.5 | 5000 |
| SLH-DSA-SHA2-128s sign | 342,275 [340,647, 343,902] | 342,132 | 348,629 | 55 |
| SLH-DSA-SHA2-128s verify | 332.5 [306.8, 358.2] | 330.8 | 374.2 | 5000 |
| SLH-DSA-SHA2-192s sign | 613,102 [608,921, 617,283] | 612,115 | 622,320 | 30 |
| SLH-DSA-SHA2-192s verify | 514.5 [494.9, 534.1] | 512.9 | 555.9 | 5000 |
| SLH-DSA-SHA2-192f sign | 26,582 [26,540, 26,625] | 26,532 | 27,501 | 695 |
| SLH-DSA-SHA2-192f verify | 1,450 [1,424, 1,476] | 1,447 | 1,552 | 5000 |
| AES-256-GCM encrypt 1 KB | 0.5 [0.5, 0.5] | 0.5 | 0.5 | 5000 |
| AES-256-GCM decrypt 1 KB | 0.5 [0.5, 0.5] | 0.5 | 0.5 | 5000 |
| HKDF-SHA256 derive | 2.2 [2.1, 2.2] | 2.1 | 2.2 | 5000 |
| SHA-256 1 KB | 0.8 [0.8, 0.8] | 0.8 | 0.8 | 5000 |

**Table `handshake`. Full handshake: bytes, CPU (ms, mean [95% CI]) split by party, and loopback TCP latency (ms).**

| Suite | Flow 1/2/3 (B) | Total (B) | CPU both | Initiator | Responder | TCP |
|---|---:|---:|---:|---:|---:|---:|
| C | 200/291/101 | 592 | 0.51 [0.50, 0.51] | 0.25 | 0.25 | 0.60 [0.57, 0.62] |
| HK | 1,391/1,380/101 | 2,872 | 0.66 [0.66, 0.67] | 0.37 | 0.29 | 0.77 [0.77, 0.78] |
| H | 6,650/9,949/3,410 | 20,009 | 1.23 [1.21, 1.24] | 0.65 | 0.57 | 1.37 [1.34, 1.39] |
| PQ | 6,524/9,758/3,346 | 19,628 | 0.76 [0.75, 0.77] | 0.41 | 0.35 | 0.85 [0.83, 0.87] |
| PQ44 | 4,999/7,342/2,457 | 14,798 | 0.55 [0.55, 0.56] | 0.31 | 0.24 | 0.66 [0.65, 0.67] |
| PQ87 | 8,870/13,516/4,664 | 27,050 | 0.93 [0.91, 0.94] | 0.51 | 0.41 | 1.07 [1.05, 1.09] |
| HQ | 11,070/18,768/3,346 | 33,184 | 1.39 [1.38, 1.40] | 0.81 | 0.58 | 1.48 [1.46, 1.51] |
| SLH | 17,569/33,717/16,261 | 67,547 | 1,221 [1,216, 1,225] | 611.2 | 609.4 | 1,224 [1,221, 1,227] |
| SLHf | 37,011/72,598/35,701 | 145,310 | 59.64 [59.56, 59.73] | 29.83 | 29.81 | 64.46 [63.75, 65.17] |
| FN | 2,826/3,417/703 | 6,946 | 0.65 [0.65, 0.66] | 0.36 | 0.29 | 0.78 [0.76, 0.80] |

**Table `breakdown`. Where the bytes of a full handshake go (bytes, share).**

| Suite | Certificates | CertificateVerify | Key exchange | Other |
|---|---:|---:|---:|---:|
| C | 192 (32%) | 128 (22%) | 64 (11%) | 208 (35%) |
| HK | 192 (7%) | 128 (4%) | 2,336 (81%) | 216 (8%) |
| H | 10,714 (54%) | 6,746 (34%) | 2,336 (12%) | 213 (1%) |
| PQ | 10,522 (54%) | 6,618 (34%) | 2,272 (12%) | 216 (1%) |
| PQ44 | 7,464 (50%) | 4,840 (33%) | 2,272 (15%) | 222 (2%) |
| PQ87 | 14,438 (53%) | 9,254 (34%) | 3,136 (12%) | 222 (1%) |
| HQ | 10,522 (32%) | 6,618 (20%) | 15,828 (48%) | 216 (1%) |
| SLH | 32,544 (48%) | 32,448 (48%) | 2,336 (3%) | 219 (0%) |
| SLHf | 71,424 (49%) | 71,328 (49%) | 2,336 (2%) | 222 (0%) |
| FN | 3,126 (45%) | 1,332 (19%) | 2,272 (33%) | 216 (3%) |

**Table `forms`. Handshake forms: bytes / CPU of both parties (ms, mean).**

| Suite | Full | Full + PSK | Cached certs | Resume + KEM | Resume, PSK only |
|---|---:|---:|---:|---:|---:|
| C | 592 / 0.51 | 592 / 0.50 | 456 / 0.35 | 274 / 0.15 | 210 / 0.05 |
| HK | 2,872 / 0.66 | 2,872 / 0.66 | 2,734 / 0.51 | 2,552 / 0.31 | 216 / 0.05 |
| H | 20,009 / 1.23 | 20,009 / 1.22 | 9,351 / 0.94 | 2,551 / 0.31 | 215 / 0.05 |
| PQ | 19,628 / 0.76 | 19,628 / 0.76 | 9,160 / 0.64 | 2,488 / 0.20 | 216 / 0.05 |
| PQ44 | 14,798 / 0.55 | 14,798 / 0.55 | 7,384 / 0.46 | 2,490 / 0.20 | 218 / 0.05 |
| PQ87 | 27,050 / 0.93 | 27,050 / 0.94 | 12,662 / 0.77 | 3,354 / 0.27 | 218 / 0.05 |
| HQ | 33,184 / 1.39 | 33,184 / 1.40 | 22,716 / 1.26 | 16,044 / 0.77 | 216 / 0.05 |
| SLH | 67,547 / 1,221 | 67,547 / 1,220 | 35,055 / 1,207 | 2,553 / 0.31 | 217 / 0.05 |
| SLHf | 145,310 / 59.64 | 145,310 / 59.63 | 73,936 / 55.58 | 2,554 / 0.31 | 218 / 0.05 |
| FN | 6,946 / 0.65 | 6,946 / 0.65 | 3,874 / 0.58 | 2,488 / 0.21 | 216 / 0.05 |

**Table `records`. Record layer, 1 KB payloads: overhead (B/record) / sender CPU (µs/record) by checkpoint batch size B; B = 1 is a signature on every record (Eq. 9).**

| Suite | Checkpoint signer | B = 1 | B = 16 | B = 64 | B = 256 | B = 1024 |
|---|---|---:|---:|---:|---:|---:|
| C | Ed25519 | 95.0 / 25.7 | 40.4 / 5.5 | 33.4 / 4.1 | 31.6 / 3.8 | 31.1 / 3.8 |
| H | Ed25519+ML-DSA-65 | 3,404 / 185.3 | 247.2 / 15.6 | 85.1 / 6.8 | 44.5 / 4.4 | 34.4 / 3.9 |
| PQ | ML-DSA-65 | 3,340 / 163.9 | 243.2 / 14.2 | 84.1 / 6.1 | 44.3 / 4.9 | 34.3 / 3.8 |
| PQ44 | ML-DSA-44 | 2,451 / 94.8 | 187.7 / 10.4 | 70.2 / 5.4 | 40.8 / 4.0 | 33.4 / 3.7 |
| PQ87 | ML-DSA-87 | 4,658 / 183.9 | 325.6 / 14.9 | 104.7 / 6.8 | 49.4 / 4.4 | 35.6 / 4.2 |
| SLH | SLH-DSA-SHA2-192s | 16,255 / 605,318 | — | 285.9 / 9,528 | 94.7 / 2,378 | 46.9 / 599.0 |
| SLHf | SLH-DSA-SHA2-192f | 35,695 / 26,531 | 2,265 / 1,657 | 589.6 / 417.9 | 170.7 / 107.1 | 65.9 / 29.8 |
| FN | FN-DSA-512 (padded) | 697.0 / 160.5 | 78.1 / 14.0 | 42.8 / 6.4 | 33.9 / 4.5 | 31.7 / 3.8 |
| PQ | SLH-DSA-SHA2-128s (anchor) | — | — | 155.1 / 5,307 | 62.0 / 1,320 | 38.8 / 333.4 |
| PQ | SLH-DSA-SHA2-192s (anchor) | — | — | 285.9 / 9,464 | 94.7 / 2,330 | 46.9 / 586.0 |

*Every record carries 31 B of fixed framing. — : not run (small batches with a signer slower than the time budget).*

**Table `attribution`. Attribution latency at λ = 100 records/s: bytes per record, worst-case seconds until a record is attributable, and records/s one core can checkpoint.**

| Suite | Checkpoint signer | B | B/record | Worst latency (s) | Max rate/core |
|---|---|---:|---:|---:|---:|
| C | Ed25519 | 1 | 95.0 | 0.000 | 43,572 |
| C | Ed25519 | 16 | 40.4 | 0.150 | 697,148 |
| C | Ed25519 | 64 | 33.4 | 0.630 | 2,788,590 |
| C | Ed25519 | 256 | 31.6 | 2.550 | 11,154,360 |
| C | Ed25519 | 1024 | 31.1 | 10.230 | 44,617,440 |
| H | Ed25519+ML-DSA-65 | 1 | 3,404 | 0.000 | 5,361 |
| H | Ed25519+ML-DSA-65 | 16 | 247.2 | 0.150 | 85,783 |
| H | Ed25519+ML-DSA-65 | 64 | 85.1 | 0.630 | 343,130 |
| H | Ed25519+ML-DSA-65 | 256 | 44.5 | 2.550 | 1,372,522 |
| H | Ed25519+ML-DSA-65 | 1024 | 34.4 | 10.230 | 5,490,086 |
| PQ | ML-DSA-65 | 1 | 3,340 | 0.000 | 6,080 |
| PQ | ML-DSA-65 | 16 | 243.2 | 0.150 | 97,273 |
| PQ | ML-DSA-65 | 64 | 84.1 | 0.630 | 389,092 |
| PQ | ML-DSA-65 | 256 | 44.3 | 2.550 | 1,556,368 |
| PQ | ML-DSA-65 | 1024 | 34.3 | 10.230 | 6,225,472 |
| PQ44 | ML-DSA-44 | 1 | 2,451 | 0.000 | 10,863 |
| PQ44 | ML-DSA-44 | 16 | 187.7 | 0.150 | 173,810 |
| PQ44 | ML-DSA-44 | 64 | 70.2 | 0.630 | 695,241 |
| PQ44 | ML-DSA-44 | 256 | 40.8 | 2.550 | 2,780,965 |
| PQ44 | ML-DSA-44 | 1024 | 33.4 | 10.230 | 11,123,859 |
| PQ87 | ML-DSA-87 | 1 | 4,658 | 0.000 | 5,395 |
| PQ87 | ML-DSA-87 | 16 | 325.6 | 0.150 | 86,320 |
| PQ87 | ML-DSA-87 | 64 | 104.7 | 0.630 | 345,279 |
| PQ87 | ML-DSA-87 | 256 | 49.4 | 2.550 | 1,381,114 |
| PQ87 | ML-DSA-87 | 1024 | 35.6 | 10.230 | 5,524,457 |
| SLH | SLH-DSA-SHA2-192s | 1 | 16,255 | 0.614 | 2 |
| SLH | SLH-DSA-SHA2-192s | 64 | 285.9 | 1.244 | 104 |
| SLH | SLH-DSA-SHA2-192s | 256 | 94.7 | 3.164 | 418 |
| SLH | SLH-DSA-SHA2-192s | 1024 | 46.9 | 10.844 | 1,670 |
| SLHf | SLH-DSA-SHA2-192f | 1 | 35,695 | 0.028 | 38 |
| SLHf | SLH-DSA-SHA2-192f | 16 | 2,265 | 0.178 | 602 |
| SLHf | SLH-DSA-SHA2-192f | 64 | 589.6 | 0.658 | 2,408 |
| SLHf | SLH-DSA-SHA2-192f | 256 | 170.7 | 2.578 | 9,630 |
| SLHf | SLH-DSA-SHA2-192f | 1024 | 65.9 | 10.258 | 38,522 |
| FN | FN-DSA-512 (padded) | 1 | 697.0 | 0.000 | 6,333 |
| FN | FN-DSA-512 (padded) | 16 | 78.1 | 0.150 | 101,324 |
| FN | FN-DSA-512 (padded) | 64 | 42.8 | 0.630 | 405,296 |
| FN | FN-DSA-512 (padded) | 256 | 33.9 | 2.550 | 1,621,184 |
| FN | FN-DSA-512 (padded) | 1024 | 31.7 | 10.230 | 6,484,738 |
| PQ | SLH-DSA-SHA2-128s (anchor) | 64 | 155.1 | 0.973 | 187 |
| PQ | SLH-DSA-SHA2-128s (anchor) | 256 | 62.0 | 2.893 | 748 |
| PQ | SLH-DSA-SHA2-128s (anchor) | 1024 | 38.8 | 10.573 | 2,992 |
| PQ | SLH-DSA-SHA2-192s (anchor) | 64 | 285.9 | 1.244 | 104 |
| PQ | SLH-DSA-SHA2-192s (anchor) | 256 | 94.7 | 3.164 | 418 |
| PQ | SLH-DSA-SHA2-192s (anchor) | 1024 | 46.9 | 10.844 | 1,670 |

*Derived: (B−1)/λ + signing + verification time, from measured times.*

**Table `links_modelled`. Modelled handshake completion time (ms).**

| Suite | Form | LAN | WAN | LTE-M | NB-IoT |
|---|---|---:|---:|---:|---:|
| C | Full | 2.0 | 90.6 | 305.2 | 979.4 |
| C | Cached certs | 1.9 | 90.4 | 304.0 | 961.1 |
| C | Resume + KEM | 1.6 | 90.2 | 302.3 | 936.7 |
| C | Resume, PSK only | 1.6 | 90.1 | 301.7 | 928.0 |
| HK | Full | 2.2 | 91.1 | 323.6 | 1,284 |
| HK | Cached certs | 2.0 | 90.9 | 322.4 | 1,265 |
| HK | Resume + KEM | 1.8 | 90.7 | 320.7 | 1,241 |
| HK | Resume, PSK only | 1.6 | 90.1 | 301.8 | 928.9 |
| H | Full | 2.9 | 94.4 | 461.3 | 3,569 |
| H | Cached certs | 2.5 | 92.4 | 375.7 | 2,148 |
| H | Resume + KEM | 1.8 | 90.7 | 320.7 | 1,240 |
| H | Resume, PSK only | 1.6 | 90.1 | 301.8 | 928.7 |
| PQ | Full | 2.4 | 93.9 | 457.8 | 3,518 |
| PQ | Cached certs | 2.2 | 92.1 | 373.9 | 2,122 |
| PQ | Resume + KEM | 1.7 | 90.6 | 320.1 | 1,232 |
| PQ | Resume, PSK only | 1.6 | 90.1 | 301.8 | 928.8 |
| PQ44 | Full | 2.2 | 92.9 | 418.9 | 2,874 |
| PQ44 | Cached certs | 2.0 | 91.6 | 359.5 | 1,885 |
| PQ44 | Resume + KEM | 1.7 | 90.6 | 320.1 | 1,232 |
| PQ44 | Resume, PSK only | 1.5 | 90.1 | 301.8 | 929.1 |
| PQ87 | Full | 2.6 | 95.3 | 517.3 | 4,508 |
| PQ87 | Cached certs | 2.4 | 92.8 | 402.1 | 2,589 |
| PQ87 | Resume + KEM | 1.8 | 90.8 | 327.1 | 1,347 |
| PQ87 | Resume, PSK only | 1.6 | 90.1 | 301.8 | 929.1 |
| HQ | Full | 4.2 | 156.7 | 766.9 | 5,926 |
| HQ | Cached certs | 2.9 | 94.9 | 483.0 | 3,930 |
| HQ | Resume + KEM | 2.4 | 93.3 | 429.1 | 3,040 |
| HQ | Resume, PSK only | 1.6 | 90.1 | 301.8 | 928.8 |
| SLH | Full | 1,226 | 1,501 | 2,661 | 12,927 |
| SLH | Cached certs | 1,211 | 1,422 | 2,187 | 7,981 |
| SLH | Resume + KEM | 1.8 | 90.7 | 320.7 | 1,241 |
| SLH | Resume, PSK only | 1.6 | 90.1 | 301.8 | 929.0 |
| SLHf | Full | 66.3 | 412.9 | 2,322 | 22,734 |
| SLHf | Cached certs | 59.7 | 277.4 | 1,347 | 12,014 |
| SLHf | Resume + KEM | 1.8 | 90.7 | 320.7 | 1,241 |
| SLHf | Resume, PSK only | 1.5 | 90.1 | 301.8 | 929.1 |
| FN | Full | 2.2 | 91.8 | 356.2 | 1,827 |
| FN | Cached certs | 2.1 | 91.2 | 331.6 | 1,417 |
| FN | Resume + KEM | 1.7 | 90.6 | 320.1 | 1,232 |
| FN | Resume, PSK only | 1.5 | 90.1 | 301.8 | 928.8 |

*Propagation, serialisation and slow start from a 10-segment initial window, plus measured CPU; no loss.*

**Table `availability`. Intermittent clients (simulation, 5,000 clients × 5,000 rounds): handshake bytes per round of participation.**

| Population | Suite | Full | Resume (L=50) | Resume (L=∞) | Top-decile weight, full | Top-decile weight, resume | Spearman(w, cost) |
|---|---|---:|---:|---:|---:|---:|---:|
| MNAR | C | 64 | 30 | 30 | 236 | 109 | 1.00 |
| MNAR | HK | 312 | 277 | 277 | 1,143 | 1,016 | 1.00 |
| MNAR | PQ | 2,132 | 287 | 277 | 7,815 | 1,007 | 1.00 |
| MNAR | PQ87 | 2,937 | 387 | 374 | 10,770 | 1,358 | 1.00 |
| MNAR | HQ | 3,604 | 1,759 | 1,749 | 13,212 | 6,405 | 1.00 |
| MNAR | FN | 754 | 275 | 272 | 2,766 | 995 | 1.00 |
| MNAR | SLH | 7,335 | 340 | 304 | 26,894 | 1,080 | 1.00 |
| MCAR | C | 30 | 14 | 14 | — | — | — |
| MCAR | HK | 145 | 129 | 129 | — | — | — |
| MCAR | PQ | 988 | 135 | 130 | — | — | — |
| MCAR | PQ87 | 1,362 | 182 | 176 | — | — | — |
| MCAR | HQ | 1,671 | 817 | 813 | — | — | — |
| MCAR | FN | 350 | 128 | 127 | — | — | — |
| MCAR | SLH | 3,401 | 165 | 148 | — | — | — |

*L: ticket lifetime in rounds. Weight w = 1/availability. Full: a full handshake on every reconnect; resume: resumption with a fresh KEM while the ticket is valid.*

**Table `throughput`. Complete handshakes per second (both parties in-process) on 48 CPUs, and responder-only capacity per core.**

| Suite | Form | 1 worker | Max (workers) | Speed-up | Responder/core |
|---|---|---:|---:|---:|---:|
| C | Full | 2,051 | 37,272 (48) | 18.2× | 3,952 |
| C | Resume + KEM | 6,601 | 131,416 (48) | 19.9× | 13,544 |
| HK | Full | 1,525 | 28,855 (48) | 18.9× | 3,404 |
| HK | Resume + KEM | 3,136 | 63,475 (48) | 20.2× | 8,400 |
| PQ | Full | 1,347 | 26,658 (48) | 19.8× | 2,877 |
| PQ | Resume + KEM | 4,834 | 96,659 (48) | 20.0× | 15,416 |
| PQ44 | Full | 1,806 | 35,836 (48) | 19.8× | 4,153 |
| PQ44 | Resume + KEM | 4,793 | 96,625 (48) | 20.2× | 15,784 |
| PQ87 | Full | 1,057 | 21,005 (48) | 19.9× | 2,418 |
| PQ87 | Resume + KEM | 3,820 | 74,805 (48) | 19.6× | 12,391 |
| HQ | Full | 712 | 16,093 (48) | 22.6× | 1,728 |
| HQ | Resume + KEM | 1,275 | 25,887 (48) | 20.3× | 3,694 |
| FN | Full | 1,531 | 32,436 (48) | 21.2× | 3,446 |
| FN | Resume + KEM | 4,914 | 96,988 (48) | 19.7× | 15,354 |
| SLHf | Full | 17 | 245 (48) | 14.3× | 34 |
| SLHf | Resume + KEM | 3,220 | 64,131 (48) | 19.9× | 8,606 |

**Table `tests`. Test suite run at the start of the experiment.**

| Command | Result |
|---|---|
| pytest -o addopts= -q -p no:cacheprovider | 453 passed in 202.76s (0:03:22) |
