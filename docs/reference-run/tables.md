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

**Table `primitives`. Per-operation time in µs: mean [95% CI], median and p95. Bold: the value discussed in the text.**

| Operation | Mean [95% CI] | Median | p95 | n |
|---|---:|---:|---:|---:|
| X25519 keygen | 25.8 [20.6, 30.9] | 24.1 | 32.4 | 5000 |
| X25519 encapsulate | 46.7 [46.0, 47.4] | 46.0 | 50.0 | 5000 |
| X25519 decapsulate | 24.5 [22.9, 26.2] | 23.6 | 33.1 | 5000 |
| ML-KEM-768 keygen | 78.2 [74.8, 81.6] | 75.8 | 88.3 | 5000 |
| ML-KEM-768 encapsulate | 26.4 [25.6, 27.1] | 25.8 | 28.2 | 5000 |
| ML-KEM-768 decapsulate | 22.3 [21.7, 22.8] | 21.9 | 24.0 | 5000 |
| ML-KEM-1024 keygen | 109.3 [108.8, 109.9] | 108.0 | 116.0 | 5000 |
| ML-KEM-1024 encapsulate | 37.5 [36.9, 38.1] | 36.8 | 40.0 | 5000 |
| ML-KEM-1024 decapsulate | 29.2 [28.5, 29.9] | 28.7 | 31.3 | 5000 |
| HQC-3 keygen | 38.5 [38.3, 38.7] | 38.3 | 39.6 | 5000 |
| HQC-3 encapsulate | 75.8 [75.6, 76.0] | 75.7 | 79.0 | 5000 |
| HQC-3 decapsulate | 178.9 [178.7, 179.2] | 177.8 | 184.9 | 5000 |
| Ed25519 sign | 22.3 [21.5, 23.1] | 21.7 | 24.6 | 5000 |
| Ed25519 verify | 71.1 [70.6, 71.6] | 70.4 | 75.4 | 5000 |
| ML-DSA-44 sign | 92.2 [88.1, 96.2] | 71.4 | 219.9 | 5000 |
| ML-DSA-44 verify | 24.6 [24.1, 25.2] | 24.0 | 26.2 | 5000 |
| ML-DSA-65 sign | **158.4 [155.9, 161.0]** | 128.9 | 371.5 | 5000 |
| ML-DSA-65 verify | 36.1 [35.4, 36.8] | 35.3 | 38.6 | 5000 |
| ML-DSA-87 sign | 179.4 [172.6, 186.2] | 148.3 | 395.0 | 5000 |
| ML-DSA-87 verify | 54.0 [52.6, 55.4] | 53.1 | 57.9 | 5000 |
| Ed25519+ML-DSA-65 sign | 179.6 [174.0, 185.2] | 151.3 | 396.8 | 5000 |
| Ed25519+ML-DSA-65 verify | 108.5 [107.2, 109.8] | 107.2 | 116.1 | 5000 |
| FN-DSA-512 (padded) sign | 152.5 [149.6, 155.3] | 149.9 | 162.8 | 5000 |
| FN-DSA-512 (padded) verify | 25.8 [25.6, 25.9] | 25.7 | 26.1 | 5000 |
| SLH-DSA-SHA2-128s sign | 332,062 [329,760, 334,365] | 332,506 | 338,355 | 60 |
| SLH-DSA-SHA2-128s verify | 326.2 [306.9, 345.5] | 325.1 | 356.8 | 5000 |
| SLH-DSA-SHA2-192s sign | 594,610 [592,277, 596,943] | 594,916 | 600,998 | 30 |
| SLH-DSA-SHA2-192s verify | 511.3 [491.3, 531.4] | 508.4 | 551.9 | 5000 |
| SLH-DSA-SHA2-192f sign | 25,913 [25,830, 25,997] | 25,814 | 26,776 | 715 |
| SLH-DSA-SHA2-192f verify | 1,419 [1,397, 1,441] | 1,414 | 1,517 | 5000 |
| AES-256-GCM encrypt 1 KB | 0.5 [0.5, 0.5] | 0.5 | 0.5 | 5000 |
| AES-256-GCM decrypt 1 KB | 0.5 [0.5, 0.5] | 0.5 | 0.5 | 5000 |
| HKDF-SHA256 derive | 2.2 [2.1, 2.3] | 2.1 | 2.3 | 5000 |
| SHA-256 1 KB | 0.8 [0.8, 0.8] | 0.8 | 0.8 | 5000 |

**Table `handshake`. Full handshake in the published JSON format: bytes per flow and in total, the same messages in binary encoding, CPU (ms, mean [95% CI]) split by party, and loopback TCP latency (ms). Bold: the value discussed in the text.**

| Suite | Flow 1/2/3 (B) | Total (B) | Binary (B) | CPU both | Initiator | Responder | TCP |
|---|---:|---:|---:|---:|---:|---:|---:|
| C | 514/737/248 | 1,499 | 673 | 0.57 [0.53, 0.62] | 0.29 | 0.29 | 0.69 [0.68, 0.70] |
| HK | 2,890/2,921/248 | 6,059 | 2,959 | 0.77 [0.76, 0.77] | 0.42 | 0.35 | 0.92 [0.91, 0.92] |
| H | 13,409/20,058/6,866 | 40,333 | 20,095 | 1.69 [1.67, 1.71] | 0.88 | 0.81 | 1.83 [1.79, 1.86] |
| PQ | 13,156/19,677/6,738 | **39,571** | 19,715 | 1.19 [1.18, 1.20] | 0.63 | 0.56 | 1.32 [1.29, 1.35] |
| PQ44 | 10,104/14,847/4,960 | 29,911 | 14,887 | 0.90 [0.89, 0.92] | 0.49 | 0.42 | 1.06 [1.05, 1.08] |
| PQ87 | 17,846/27,195/9,374 | 54,415 | 27,139 | 1.54 [1.52, 1.55] | 0.82 | 0.72 | 1.73 [1.71, 1.75] |
| HQ | 22,248/37,697/6,738 | 66,683 | 33,271 | 2.29 [2.29, 2.30] | 1.29 | 1.00 | 2.42 [2.39, 2.45] |
| SLH | 35,245/67,596/32,568 | 135,409 | 67,635 | 1,191 [1,187, 1,196] | 596.0 | 595.4 | 1,198 [1,191, 1,204] |
| SLHf | 74,128/145,359/71,448 | 290,935 | 145,399 | 61.89 [61.78, 62.00] | 30.80 | 31.09 | 67.54 [67.10, 67.98] |
| FN | 5,760/6,995/1,452 | 14,207 | 7,033 | 0.87 [0.85, 0.88] | 0.47 | 0.40 | 1.03 [1.02, 1.04] |

**Table `breakdown`. Where the bytes of a full handshake go (bytes, share). Bold: the value discussed in the text.**

| Suite | Certificates | CertificateVerify | Key exchange | Other |
|---|---:|---:|---:|---:|
| C | 384 (26%) | 256 (17%) | 128 (9%) | 731 (49%) |
| HK | 384 (6%) | 256 (4%) | 4,672 (77%) | 747 (12%) |
| H | 21,428 (53%) | 13,492 (33%) | 4,672 (12%) | 741 (2%) |
| PQ | **21,044 (53%)** | **13,236 (33%)** | 4,544 (11%) | 747 (2%) |
| PQ44 | 14,928 (50%) | 9,680 (32%) | 4,544 (15%) | 759 (3%) |
| PQ87 | 28,876 (53%) | 18,508 (34%) | 6,272 (12%) | 759 (1%) |
| HQ | 21,044 (32%) | 13,236 (20%) | 31,656 (47%) | 747 (1%) |
| SLH | 65,088 (48%) | 64,896 (48%) | 4,672 (3%) | 753 (1%) |
| SLHf | 142,848 (49%) | 142,656 (49%) | 4,672 (2%) | 759 (0%) |
| FN | 6,252 (44%) | 2,664 (19%) | 4,544 (32%) | 747 (5%) |

**Table `forms`. Handshake forms: bytes / CPU of both parties (ms, mean). Bold: the value discussed in the text.**

| Suite | Full | Full + PSK | Cached certs | Resume + KEM | Resume, PSK only |
|---|---:|---:|---:|---:|---:|
| C | 1,499 / 0.57 | 1,499 / 0.55 | 1,242 / 0.39 | 697 / 0.19 | 569 / 0.08 |
| HK | 6,059 / 0.77 | 6,059 / 0.77 | 5,798 / 0.61 | 5,247 / 0.41 | 575 / 0.09 |
| H | 40,333 / 1.69 | 40,333 / 1.69 | 19,032 / 1.17 | 5,246 / 0.41 | 574 / 0.08 |
| PQ | 39,571 / 1.19 | 39,571 / 1.20 | 18,650 / 0.83 | **5,119 / 0.30** | 575 / 0.09 |
| PQ44 | 29,911 / 0.90 | 29,911 / 0.90 | 15,098 / 0.64 | 5,121 / 0.30 | 577 / 0.09 |
| PQ87 | 54,415 / 1.54 | 54,415 / 1.54 | 25,654 / 1.06 | 6,849 / 0.38 | 577 / 0.09 |
| HQ | 66,683 / 2.29 | 66,683 / 2.29 | 45,762 / 1.88 | 32,231 / 1.29 | 575 / 0.09 |
| SLH | 135,409 / 1,191 | 135,409 / 1,194 | 70,440 / 1,195 | 5,248 / 0.41 | 576 / 0.08 |
| SLHf | 290,935 / 61.89 | 290,935 / 61.83 | 148,202 / 56.60 | 5,249 / 0.40 | 577 / 0.08 |
| FN | 14,207 / 0.87 | 14,207 / 0.86 | 8,078 / 0.71 | 5,119 / 0.30 | 575 / 0.08 |

**Table `records`. Record layer, 1 KB payloads: overhead (B/record) / sender CPU (µs/record) by checkpoint batch size B; B = 1 is a signature on every record (Eq. 9). Bold: the value discussed in the text.**

| Suite | Checkpoint signer | B = 1 | B = 16 | B = 64 | B = 256 | B = 1024 |
|---|---|---:|---:|---:|---:|---:|
| C | Ed25519 | 95.0 / 25.7 | 40.4 / 5.6 | 33.4 / 4.2 | 31.6 / 3.9 | 31.1 / 3.7 |
| H | Ed25519+ML-DSA-65 | 3,404 / 192.4 | 247.2 / 16.0 | 85.1 / 7.6 | 44.5 / 4.5 | 34.4 / 3.9 |
| PQ | ML-DSA-65 | **3,340 / 164.2** | 243.2 / 14.6 | **84.1 / 6.3** | 44.3 / 4.6 | 34.3 / 3.9 |
| PQ44 | ML-DSA-44 | 2,451 / 97.4 | 187.7 / 10.3 | 70.2 / 5.5 | 40.8 / 4.5 | 33.4 / 3.8 |
| PQ87 | ML-DSA-87 | 4,658 / 188.0 | 325.6 / 15.3 | 104.7 / 6.9 | 49.4 / 4.8 | 35.6 / 4.3 |
| SLH | SLH-DSA-SHA2-192s | 16,255 / 608,830 | — | 285.9 / 9,527 | 94.7 / 2,377 | 46.9 / 597.7 |
| SLHf | SLH-DSA-SHA2-192f | 35,695 / 26,547 | 2,265 / 1,666 | 589.6 / 418.5 | 170.7 / 106.6 | 65.9 / 30.0 |
| FN | FN-DSA-512 (padded) | 697.0 / 164.2 | 78.1 / 14.6 | 42.8 / 6.3 | 33.9 / 4.5 | 31.7 / 3.8 |
| PQ | SLH-DSA-SHA2-128s (anchor) | — | — | 155.1 / 5,295 | 62.0 / 1,315 | 38.8 / 336.1 |
| PQ | SLH-DSA-SHA2-192s (anchor) | — | — | 285.9 / 9,525 | 94.7 / 2,379 | 46.9 / 599.2 |

*Every record carries 31 B of fixed framing. — : not run (small batches with a signer slower than the time budget).*

**Table `attribution`. Attribution latency at λ = 100 records/s: bytes per record, worst-case seconds until a record is attributable, and records/s one core can checkpoint. Bold: the value discussed in the text.**

| Suite | Checkpoint signer | B | B/record | Worst latency (s) | Max rate/core |
|---|---|---:|---:|---:|---:|
| C | Ed25519 | 1 | 95.0 | 0.000 | 44,878 |
| C | Ed25519 | 16 | 40.4 | 0.150 | 718,052 |
| C | Ed25519 | 64 | 33.4 | 0.630 | 2,872,206 |
| C | Ed25519 | 256 | 31.6 | 2.550 | 11,488,825 |
| C | Ed25519 | 1024 | 31.1 | 10.230 | 45,955,300 |
| H | Ed25519+ML-DSA-65 | 1 | 3,404 | 0.000 | 5,569 |
| H | Ed25519+ML-DSA-65 | 16 | 247.2 | 0.150 | 89,097 |
| H | Ed25519+ML-DSA-65 | 64 | 85.1 | 0.630 | 356,387 |
| H | Ed25519+ML-DSA-65 | 256 | 44.5 | 2.550 | 1,425,548 |
| H | Ed25519+ML-DSA-65 | 1024 | 34.4 | 10.230 | 5,702,190 |
| PQ | ML-DSA-65 | 1 | 3,340 | 0.000 | 6,312 |
| PQ | ML-DSA-65 | 16 | 243.2 | 0.150 | 100,986 |
| PQ | ML-DSA-65 | 64 | **84.1** | **0.630** | 403,944 |
| PQ | ML-DSA-65 | 256 | 44.3 | 2.550 | 1,615,778 |
| PQ | ML-DSA-65 | 1024 | 34.3 | 10.230 | 6,463,111 |
| PQ44 | ML-DSA-44 | 1 | 2,451 | 0.000 | 10,851 |
| PQ44 | ML-DSA-44 | 16 | 187.7 | 0.150 | 173,617 |
| PQ44 | ML-DSA-44 | 64 | 70.2 | 0.630 | 694,470 |
| PQ44 | ML-DSA-44 | 256 | 40.8 | 2.550 | 2,777,879 |
| PQ44 | ML-DSA-44 | 1024 | 33.4 | 10.230 | 11,111,516 |
| PQ87 | ML-DSA-87 | 1 | 4,658 | 0.000 | 5,574 |
| PQ87 | ML-DSA-87 | 16 | 325.6 | 0.150 | 89,189 |
| PQ87 | ML-DSA-87 | 64 | 104.7 | 0.630 | 356,756 |
| PQ87 | ML-DSA-87 | 256 | 49.4 | 2.550 | 1,427,023 |
| PQ87 | ML-DSA-87 | 1024 | 35.6 | 10.230 | 5,708,093 |
| SLH | SLH-DSA-SHA2-192s | 1 | 16,255 | 0.595 | 2 |
| SLH | SLH-DSA-SHA2-192s | 64 | 285.9 | 1.225 | 108 |
| SLH | SLH-DSA-SHA2-192s | 256 | 94.7 | 3.145 | 431 |
| SLH | SLH-DSA-SHA2-192s | 1024 | 46.9 | 10.825 | 1,722 |
| SLHf | SLH-DSA-SHA2-192f | 1 | 35,695 | 0.027 | 39 |
| SLHf | SLH-DSA-SHA2-192f | 16 | 2,265 | 0.177 | 617 |
| SLHf | SLH-DSA-SHA2-192f | 64 | 589.6 | 0.657 | 2,470 |
| SLHf | SLH-DSA-SHA2-192f | 256 | 170.7 | 2.577 | 9,879 |
| SLHf | SLH-DSA-SHA2-192f | 1024 | 65.9 | 10.257 | 39,516 |
| FN | FN-DSA-512 (padded) | 1 | 697.0 | 0.000 | 6,559 |
| FN | FN-DSA-512 (padded) | 16 | 78.1 | 0.150 | 104,945 |
| FN | FN-DSA-512 (padded) | 64 | 42.8 | 0.630 | 419,781 |
| FN | FN-DSA-512 (padded) | 256 | 33.9 | 2.550 | 1,679,124 |
| FN | FN-DSA-512 (padded) | 1024 | 31.7 | 10.230 | 6,716,497 |
| PQ | SLH-DSA-SHA2-128s (anchor) | 64 | 155.1 | 0.962 | 193 |
| PQ | SLH-DSA-SHA2-128s (anchor) | 256 | 62.0 | 2.882 | 771 |
| PQ | SLH-DSA-SHA2-128s (anchor) | 1024 | 38.8 | 10.562 | 3,084 |
| PQ | SLH-DSA-SHA2-192s (anchor) | 64 | 285.9 | 1.225 | 108 |
| PQ | SLH-DSA-SHA2-192s (anchor) | 256 | 94.7 | 3.145 | 431 |
| PQ | SLH-DSA-SHA2-192s (anchor) | 1024 | 46.9 | 10.825 | 1,722 |

*Derived: (B−1)/λ + signing + verification time, from measured times.*

**Table `links_modelled`. Modelled handshake completion time (ms). Bold: the value discussed in the text.**

| Suite | Form | LAN | WAN | LTE-M | NB-IoT |
|---|---|---:|---:|---:|---:|
| C | Full | 2.1 | 90.8 | 312.6 | 1,100 |
| C | Cached certs | 1.9 | 90.6 | 310.3 | 1,066 |
| C | Resume + KEM | 1.7 | 90.3 | 305.8 | 993.1 |
| C | Resume, PSK only | 1.6 | 90.2 | 304.6 | 976.0 |
| HK | Full | 2.3 | 91.7 | 349.2 | 1,709 |
| HK | Cached certs | 2.2 | 91.5 | 347.0 | 1,674 |
| HK | Resume + KEM | 2.0 | 91.2 | 342.4 | 1,600 |
| HK | Resume, PSK only | 1.6 | 90.2 | 304.7 | 976.8 |
| H | Full | 4.5 | 158.1 | 824.4 | 6,879 |
| H | Cached certs | 2.8 | 94.2 | 453.4 | 3,439 |
| H | Resume + KEM | 1.9 | 91.2 | 342.4 | 1,600 |
| H | Resume, PSK only | 1.6 | 90.2 | 304.7 | 976.6 |
| PQ | Full | 4.0 | **157.5** | 817.8 | **6,777** |
| PQ | Cached certs | 2.5 | 93.8 | 450.0 | 3,388 |
| PQ | Resume + KEM | 1.8 | 91.1 | 341.3 | 1,583 |
| PQ | Resume, PSK only | 1.6 | 90.2 | 304.7 | 976.8 |
| PQ44 | Full | 3.6 | 155.7 | 740.2 | 5,489 |
| PQ44 | Cached certs | 2.3 | 93.1 | 421.4 | 2,914 |
| PQ44 | Resume + KEM | 1.8 | 91.1 | 341.3 | 1,583 |
| PQ44 | Resume, PSK only | 1.6 | 90.2 | 304.7 | 977.0 |
| PQ87 | Full | 5.5 | 220.2 | 1,137 | 9,357 |
| PQ87 | Cached certs | 2.8 | 95.2 | 506.3 | 4,322 |
| PQ87 | Resume + KEM | 1.9 | 91.5 | 355.2 | 1,814 |
| PQ87 | Resume, PSK only | 1.6 | 90.2 | 304.7 | 977.0 |
| HQ | Full | 6.3 | 223.0 | 1,236 | 10,993 |
| HQ | Cached certs | 4.7 | 159.2 | 868.0 | 7,603 |
| HQ | Resume + KEM | 4.0 | 156.4 | 759.1 | 5,799 |
| HQ | Resume, PSK only | 1.6 | 90.2 | 304.7 | 976.8 |
| SLH | Full | 1,198 | 1,543 | 3,375 | 22,546 |
| SLH | Cached certs | 1,199 | 1,416 | 2,458 | 12,687 |
| SLH | Resume + KEM | 1.9 | 91.2 | 342.4 | 1,600 |
| SLH | Resume, PSK only | 1.6 | 90.2 | 304.7 | 976.9 |
| SLHf | Full | 72.7 | 618.4 | 4,089 | 43,953 |
| SLHf | Cached certs | 63.3 | 410.3 | 2,342 | 23,117 |
| SLHf | Resume + KEM | 1.9 | 91.2 | 342.4 | 1,600 |
| SLHf | Resume, PSK only | 1.6 | 90.2 | 304.7 | 977.0 |
| FN | Full | 2.5 | 93.1 | 414.5 | 2,795 |
| FN | Cached certs | 2.3 | 92.0 | 365.3 | 1,978 |
| FN | Resume + KEM | 1.8 | 91.1 | 341.2 | 1,583 |
| FN | Resume, PSK only | 1.6 | 90.2 | 304.7 | 976.7 |

*Propagation, serialisation and slow start from a 10-segment initial window, plus measured CPU; no loss.*

**Table `availability`. Intermittent clients (simulation, 5,000 clients × 5,000 rounds): handshake bytes per round of participation. Bold: the value discussed in the text.**

| Population | Suite | Full | Resume (L=50) | Resume (L=∞) | Top-decile weight, full | Top-decile weight, resume | Spearman(w, cost) |
|---|---|---:|---:|---:|---:|---:|---:|
| MNAR | C | 163 | 76 | 76 | 597 | 278 | 1.00 |
| MNAR | HK | 658 | 571 | 570 | 2,412 | 2,090 | 1.00 |
| MNAR | PQ | 4,297 | 589 | 570 | **15,755** | **2,072** | 1.00 |
| MNAR | PQ87 | 5,909 | 790 | 764 | 21,665 | 2,773 | 1.00 |
| MNAR | HQ | 7,241 | 3,534 | 3,514 | 26,550 | 12,866 | 1.00 |
| MNAR | FN | 1,543 | 565 | 560 | 5,656 | 2,047 | 1.00 |
| MNAR | SLH | 14,705 | 696 | 624 | 53,913 | 2,217 | 1.00 |
| MCAR | C | 75 | 36 | 35 | — | — | — |
| MCAR | HK | 305 | 265 | 264 | — | — | — |
| MCAR | PQ | 1,992 | 277 | 268 | — | — | — |
| MCAR | PQ87 | 2,740 | 371 | 359 | — | — | — |
| MCAR | HQ | 3,357 | 1,642 | 1,633 | — | — | — |
| MCAR | FN | 715 | 263 | 260 | — | — | — |
| MCAR | SLH | 6,817 | 337 | 303 | — | — | — |

*L: ticket lifetime in rounds. Weight w = 1/availability. Full: a full handshake on every reconnect; resume: resumption with a fresh KEM while the ticket is valid.*

**Table `throughput`. Complete handshakes per second (both parties in-process) on 48 CPUs, and responder-only capacity per core. Bold: the value discussed in the text.**

| Suite | Form | 1 worker | Max (workers) | Speed-up | Responder/core |
|---|---|---:|---:|---:|---:|
| C | Full | 1,787 | 34,010 (48) | 19.0× | 3,466 |
| C | Resume + KEM | 5,298 | 103,730 (48) | 19.6× | 10,439 |
| HK | Full | 1,298 | 24,143 (48) | 18.6× | 2,862 |
| HK | Resume + KEM | 2,362 | 46,851 (48) | 19.8× | 5,869 |
| PQ | Full | 832 | **16,708 (48)** | 20.1× | 1,782 |
| PQ | Resume + KEM | 3,194 | 65,435 (48) | 20.5× | 8,631 |
| PQ44 | Full | 1,106 | 22,257 (48) | 20.1× | 2,398 |
| PQ44 | Resume + KEM | 3,215 | 65,739 (48) | 20.4× | 8,647 |
| PQ87 | Full | 644 | 12,854 (48) | 19.9× | 1,390 |
| PQ87 | Resume + KEM | 2,534 | 50,689 (48) | 20.0× | 7,027 |
| HQ | Full | 436 | 9,913 (48) | 22.7× | 1,000 |
| HQ | Resume + KEM | 772 | 15,265 (48) | 19.8× | 1,989 |
| FN | Full | 1,152 | 23,975 (48) | 20.8× | 2,504 |
| FN | Resume + KEM | 3,238 | 66,041 (48) | 20.4× | 8,766 |
| SLHf | Full | 16 | 236 (48) | 14.9× | 32 |
| SLHf | Resume + KEM | 2,397 | 47,771 (48) | 19.9× | 5,977 |

**Table `baseline`. Classical SACP (suite C, published JSON format) against the published measurements. Paper: Intel Core i7-12700K, OpenSSL 3.0.13, cryptography 42.0, mean ± sd; this run: mean [95% CI]. Bold: the value discussed in the text.**

| Source | Metric | Paper | This run | Unit |
|---|---|---:|---:|---|
| Table 4 | Handshake bytes (full, JSON) | 1,284 | **1,499** | B |
| Table 4 | Handshake bytes (same fields, binary) | — | 673 | B |
| Table 4 | Handshake latency, loopback | 1.94 ± 0.09 | 0.69 [0.68, 0.70] | ms |
| Table 4 | Record encryption, 1 KB | 12.4 ± 0.8 | 0.5 [0.5, 0.5] | µs |
| Table 4 | Verdict signature (sign + encode) | 52.1 ± 2.4 | 29.3 [28.9, 29.7] | µs |
| Table 4 | Verdict verification (decode + verify) | 98.3 ± 3.1 | 80.7 [79.8, 81.5] | µs |
| Table 7 | X25519 keypair generation | 48.2 ± 2.1 | 25.8 [20.6, 30.9] | µs |
| Table 7 | X25519 shared secret | 47.8 ± 1.9 | 24.5 [22.9, 26.2] | µs |
| Table 7 | Ed25519 sign (64 B msg) | 52.1 ± 2.4 | 22.3 [21.5, 23.1] | µs |
| Table 7 | Ed25519 verify (64 B msg) | 98.3 ± 3.1 | 71.1 [70.6, 71.6] | µs |
| Table 7 | AES-256-GCM enc (1 KB) | 12.4 ± 0.8 | 0.5 [0.5, 0.5] | µs |
| Table 7 | AES-256-GCM dec (1 KB) | 11.9 ± 0.7 | 0.5 [0.5, 0.5] | µs |
| Table 7 | HKDF-SHA256 derive | 8.2 ± 0.4 | 2.2 [2.1, 2.3] | µs |
| Table 7 | SHA-256 hash (1 KB) | 2.1 ± 0.1 | 0.8 [0.8, 0.8] | µs |

*Different processors and library versions: compare orders of magnitude, not decimals. The binary row has no published counterpart.*

**Table `verdicts`. Signed verdicts (Eq. 10): DETECTION_RESULT message size and time to sign and encode, and to decode and verify (µs, mean [95% CI]). Bold: the value discussed in the text.**

| Suite | Signature | JSON (B) | Binary (B) | Sign | Verify |
|---|---|---:|---:|---:|---:|
| C | Ed25519 | 352 | 154 | 29.3 [28.9, 29.7] | 80.7 [79.8, 81.5] |
| HK | Ed25519 | 352 | 154 | 29.8 [29.2, 30.5] | 81.8 [80.6, 82.9] |
| H | Ed25519+ML-DSA-65 | 6,970 | 3,463 | 203.5 [196.1, 210.9] | 164.5 [163.3, 165.7] |
| PQ | ML-DSA-65 | **6,842** | 3,399 | 179.4 [174.9, 184.0] | 89.0 [84.7, 93.2] |
| PQ44 | ML-DSA-44 | 5,064 | 2,510 | 106.9 [104.5, 109.3] | 61.9 [61.3, 62.4] |
| PQ87 | ML-DSA-87 | 9,478 | 4,717 | 206.3 [202.5, 210.1] | 125.2 [123.6, 126.9] |
| HQ | ML-DSA-65 | 6,842 | 3,399 | 182.5 [178.2, 186.8] | 88.6 [86.5, 90.7] |
| SLH | SLH-DSA-SHA2-192s | 32,672 | 16,314 | 608,261 [607,148, 609,374] | 767.5 [749.4, 785.5] |
| SLHf | SLH-DSA-SHA2-192f | 71,552 | 35,754 | 26,245 [25,765, 26,725] | 1,982 [1,922, 2,041] |
| FN | FN-DSA-512 (padded) | 1,556 | 756 | 166.4 [164.8, 168.0] | 40.0 [39.1, 40.8] |

**Table `cap`. Capability attestation (Algorithm 2) over SACP with per-record signatures (Eq. 9): bytes of the four CAP messages, bytes on the wire, and CPU of both parties per run (ms, mean [95% CI]), for k samples. Bold: the value discussed in the text.**

| Suite | Signature | k | CAP messages (B) | On the wire (B) | CPU per run |
|---|---|---:|---:|---:|---:|
| C | Ed25519 | 16 | 1,812 | 2,192 | 0.48 [0.46, 0.49] |
| C | Ed25519 | 64 | 5,076 | 5,456 | 0.53 [0.52, 0.53] |
| C | Ed25519 | 256 | 18,132 | 18,512 | 0.75 [0.74, 0.75] |
| HK | Ed25519 | 16 | 1,812 | 2,192 | 0.47 [0.47, 0.48] |
| HK | Ed25519 | 64 | 5,076 | 5,456 | 0.53 [0.53, 0.54] |
| HK | Ed25519 | 256 | 18,132 | 18,512 | 0.75 [0.75, 0.75] |
| H | Ed25519+ML-DSA-65 | 16 | 1,812 | 15,428 | 1.28 [1.27, 1.29] |
| H | Ed25519+ML-DSA-65 | 64 | 5,076 | 18,692 | 1.34 [1.32, 1.37] |
| H | Ed25519+ML-DSA-65 | 256 | 18,132 | 31,748 | 1.56 [1.53, 1.58] |
| PQ | ML-DSA-65 | 16 | 1,812 | 15,172 | 0.89 [0.87, 0.91] |
| PQ | ML-DSA-65 | 64 | 5,076 | **18,436** | 0.94 [0.93, 0.96] |
| PQ | ML-DSA-65 | 256 | 18,132 | 31,492 | 1.16 [1.14, 1.17] |
| PQ44 | ML-DSA-44 | 16 | 1,812 | 11,616 | 0.56 [0.55, 0.57] |
| PQ44 | ML-DSA-44 | 64 | 5,076 | 14,880 | 0.62 [0.61, 0.63] |
| PQ44 | ML-DSA-44 | 256 | 18,132 | 27,936 | 0.84 [0.83, 0.84] |
| PQ87 | ML-DSA-87 | 16 | 1,812 | 20,444 | 1.04 [1.02, 1.06] |
| PQ87 | ML-DSA-87 | 64 | 5,076 | 23,708 | 1.10 [1.07, 1.13] |
| PQ87 | ML-DSA-87 | 256 | 18,132 | 36,764 | 1.32 [1.30, 1.34] |
| HQ | ML-DSA-65 | 16 | 1,812 | 15,172 | 0.89 [0.87, 0.91] |
| HQ | ML-DSA-65 | 64 | 5,076 | 18,436 | 0.94 [0.92, 0.97] |
| HQ | ML-DSA-65 | 256 | 18,132 | 31,492 | 1.17 [1.15, 1.18] |
| SLH | SLH-DSA-SHA2-192s | 16 | 1,812 | 66,832 | 2,380 [2,373, 2,387] |
| SLH | SLH-DSA-SHA2-192s | 64 | 5,076 | 70,096 | 2,438 [2,432, 2,444] |
| SLH | SLH-DSA-SHA2-192s | 256 | 18,132 | 83,152 | 2,438 [2,432, 2,444] |
| SLHf | SLH-DSA-SHA2-192f | 16 | 1,812 | 144,592 | 112.0 [111.9, 112.2] |
| SLHf | SLH-DSA-SHA2-192f | 64 | 5,076 | 147,856 | 112.1 [111.8, 112.3] |
| SLHf | SLH-DSA-SHA2-192f | 256 | 18,132 | 160,912 | 112.3 [111.9, 112.7] |
| FN | FN-DSA-512 (padded) | 16 | 1,812 | 4,600 | 0.87 [0.86, 0.88] |
| FN | FN-DSA-512 (padded) | 64 | 5,076 | 7,864 | 0.93 [0.92, 0.94] |
| FN | FN-DSA-512 (padded) | 256 | 18,132 | 20,920 | 1.16 [1.14, 1.18] |

*CAP commitments are SHA-256 based, so the CAP messages are the same for every suite; the difference is the record layer's signatures.*

**Table `tests`. Test suite run at the start of the experiment.**

| Command | Result |
|---|---|
| pytest -o addopts= -q -p no:cacheprovider | 494 passed in 198.55s (0:03:18) |
