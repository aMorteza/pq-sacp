# PQ-SACP: design

Design of a post-quantum extension of SACP (González-Gorrín and
Prieto-Blázquez, *Scientific Reports*, 2026, doi:10.1038/s41598-026-66312-8).
The classical protocol was reimplemented from the published paper only
(Algorithm 1, Eqs. 3–10, Appendix B), without the reference implementation.

## 0. Threat model after November 2026

Anthropic's paper *Galactic quasi-polynomial quantum algorithms for integral
and module lattices* (November 2026) gives quantum algorithms that, for module
lattices of polylogarithmic rank over power-of-two cyclotomic rings, solve
random search Module-LWE instances in quasi-polynomial time. Its abstract states
that the algorithms are galactic and "not practical for the parameter sets of
ML-KEM and ML-DSA." The cost grows quasi-polynomially in the ring degree but
exponentially in the module rank (Aaronson's update, 30 November). ML-KEM and
ML-DSA fix the ring degree at 256 and raise the rank to reach higher
categories, so the result lowers long-term confidence in structured lattices
without breaking the deployed parameters. The UK NCSC and the joint
ONCD/NSA/CISA statement (2 December) both say there is no immediate threat to
standardised ML-KEM and ML-DSA, and urge faster migration.

The design response is to assume that any single family of assumptions may
fail, and to make each failure survivable at a known cost:

| If this fails | Hedge in PQ-SACP | Cost |
|---|---|---|
| X25519 (quantum) | ML-KEM in the hybrid (suites HK, H) | small |
| Structured lattices, confidentiality | external PSK (7); code-based HQC in the hybrid (8) | PSK: zero bytes; HQC: large |
| Structured lattices, authentication of the audit trail | hash-based anchors (9) | sender CPU, amortised by batching |
| Structured lattices, handshake authentication | SLH-DSA suites, made affordable by resumption (6) | one expensive full handshake |
| Lattice margin only (attack exponential in rank) | highest category, ML-KEM-1024 + ML-DSA-87 (suite PQ87) | about 38% more handshake bytes |

## 1. What changes and what does not

**Baseline.** The classical suite is SACP exactly as published: Algorithm 1,
Eqs. 3–10 and the Capability Attestation Protocol (Algorithm 2), with
handshake, verdict and CAP messages in the published JSON format
(Appendix B: `SESSION_INIT_V3` with `version`, `role`, `sender_id`, `cert`,
`kex_pk`, `nonce`, `timestamp`; flow 2 adds `cert_verify` and `finished`;
`DETECTION_RESULT` for verdicts). Binary fields are hex-encoded, as the
paper shows for signatures, and messages are serialised canonically so that
both parties hash identical transcript bytes. Each party also checks that
`sender_id` matches the identity in the certificate. A compact binary
encoding of the same fields is kept for measurement only.

**CAP needs no migration.** Its commitments are SHA-256 with 256-bit
blinding factors. Binding rests on collision resistance, which a quantum
adversary reduces to about 2^85 work (Brassard–Høyer–Tapp), and hiding on the
blinding factor, so the protocol is unchanged in every suite. What changes is
its transport: CAP messages are SACP records, so with a signature on every
record (Eq. 9) each run carries four post-quantum signatures (`cap`
experiment).

The three-flow structure, transcript hashing (Eq. 3), CertificateVerify over the
running transcript, HKDF binding (Eq. 4), directional keys, sequence-bound AEAD
(Eqs. 5–8), the 64-entry replay window and signed verdicts (Eq. 10) are kept as
published. Four things change, and five optional mechanisms are added (5–9).
Mechanisms 7–9 respond to the November 2026 lattice result (Section 0).

**1. Key establishment becomes a KEM.** X25519 is written as a "DH-KEM": the
responder's ephemeral public key is the ciphertext. For the classical suite this
is byte-for-byte the published exchange, and the same handshake code then runs
ML-KEM-768 or hybrid X25519 + ML-KEM-768 unchanged. Because a KEM is not
symmetric, the responder encapsulates to the initiator's key share; the
ciphertext is covered by `th2` and appears in the HKDF context in place of
`pk_kex_j`.

**2. Hybrid combiner.** The hybrid suites feed `ss_mlkem || ss_x25519` into HKDF
as input keying material, with both public keys and both ciphertexts in the
HKDF info via `ctx`. This mirrors the TLS `X25519MLKEM768` group.

**3. Suites are bound into the version string.** `ver` becomes
`sacp-v3-pq/<suite>`. Every transcript hash commits to the suite, so an
attacker cannot splice a flow from one suite into another. SACP has no suite
negotiation, so there is no negotiation to downgrade; a mismatch aborts.

**4. Optional batched record signing.** Eq. 9 signs every record. Under
ML-DSA-65 that costs 3,309 bytes and about 0.75 ms of signing per record (the
`records` experiment). The batched mode keeps AEAD on every record and replaces the
per-record signature with a signed checkpoint every `B` records:

```
leaf_k     = SHA256(0x00 || SHA256(c_k || ad_k))
checkpoint = Sign_sk_i("sacp-ckpt" || th3 || id_i || first_seq || last_seq || MerkleRoot(leaves))
```

The checkpoint travels as an ordinary AEAD-protected record. The receiver
recomputes the root over the records it holds, verifies the signature, and
stores each record with its Merkle audit path. A third party holding the audit
log and `Cert_i` can later verify any single record (`audit_verify`).

Verdicts (Eq. 10) are still signed one by one. There are few of them and each
must stand on its own.

**5. Cached certificates.** A certificate field may carry `SHA256(Cert)`
instead of the certificate. A full certificate is always longer than 32 bytes,
so the two forms are distinguished by length and the classical wire format is
unchanged when caching is not used. The initiator can append an optional sixth
field to flow 1 with the hash of the responder certificate it holds; the
responder then sends its own certificate by reference. Each agent caches only
certificates it has verified under the CA, so a reference can never point to
an unverified key. The key schedule still binds `H(Cert_i) || H(Cert_j)` of the
full certificates, so the derived keys are identical in both forms. An
unknown reference aborts; the initiator retries with full certificates, at the
cost of one extra round trip.

**6. Session resumption.** Both sides derive a resumption master secret `rms`
and a 16-byte ticket identifier from every completed handshake (labels
`sacp-v3 res` and `sacp-v3 tid`, over `ctx || th3`), so issuing a ticket costs
no message. Resumption is three flows, like the full handshake, but with no
certificates and no signatures:

```
r1 = ver, "I", ticket_id, N_i, kex_pk_i (empty in PSK-only mode), binder
     binder = HMAC(HKDF(rms, "binder"), "res-binder" || H(ver || r1 without binder))
r2 = "R", N_j, kex_ct_j (empty in PSK-only mode), Fin_R
r3 = Fin_I
keys = HKDF(rms || Z, N_i || N_j, label || th2 || id_i || id_j || ticket_id || kex material)
```

* **Binder.** The responder checks it before doing any KEM work, so forged
  tickets cost it one HMAC. It also covers the presence of the KEM share, so an
  attacker cannot strip it to force PSK-only mode.
* **Single use and rotation.** The responder deletes a ticket as soon as the
  binder verifies, and each resumption derives the next ticket. A replayed
  resumption request is rejected.
* **Forward secrecy.** With a fresh KEM exchange (`resume+KEM`), the new
  session is forward secret. In PSK-only mode it is not: anyone who later
  obtains the stored `rms` can derive that session's keys and every later
  PSK-only session in the chain, until the next KEM resumption or full
  handshake. A responder can refuse PSK-only mode (`require_fs`).
* **Expiry and revocation.** A resumed session skips the certificate check, so
  tickets expire (one hour by default). On revoking an agent, the responder must
  also purge that agent's tickets and cache entries.
* **Linkability.** Ticket identifiers are derived from session secrets and
  rotate every time, so a passive observer cannot link one resumption to the
  next.
* **Attribution is unchanged.** Records and verdicts are still signed with
  long-term keys, so a resumed session's audit log is as attributable as a full
  session's (tested). Only the handshake itself is authenticated
  symmetrically.

**7. External pre-shared keys.** An agent may hold a pre-shared key for a peer
(at least 128 bits). It is appended to the KEM output before HKDF in both the
full handshake and the resumption-secret derivation, so session keys stay
secret if *either* the KEM *or* the PSK holds. This is the construction of
RFC 9973 (TLS 1.3 certificates with an external PSK, Standards Track, July
2026) adapted to SACP, and we do not claim it as new. Three differences:

* **No PSK identity on the wire.** The PSK is selected by the authenticated
  peer identity, which both sides learn from the certificate before deriving
  keys. It costs zero bytes and avoids the tracking concern of RFC 9973 §8,
  although SACP already sends certificates in the clear.
* **Fails closed.** If only one side holds a PSK, or the PSKs differ, the keys
  differ and the Finished check aborts the handshake. Stripping the PSK is not
  a downgrade path.
* **Inherited by resumption.** Resumed sessions derive from KEM output and PSK
  together, so the whole resumption chain keeps the PSK's protection.

As RFC 9973 stresses, the PSK protects confidentiality only, never
authentication, and its value depends entirely on how it is provisioned. A PSK
shared by a group protects against outsiders but not against other members.

**8. Cross-family hybrid KEM.** Suite HQ combines ML-KEM-768, HQC-3
(code-based) and X25519. The combiner concatenates public keys, ciphertexts and
shared secrets, and binds every public key and ciphertext into the HKDF info
through `ctx`. The intended claim is IND-CCA if any one component is IND-CCA
(the KEM-combiner literature, e.g. Giacon, Heuer and Poettering, PKC 2018,
gives conditions; to be checked against this exact construction). HQC is the
specification version 5.1 as shipped in liboqs 0.18.0-dev (reported as
`v5.1.0`; key and ciphertext sizes match Table 9 of the specification). HQC is
selected by NIST but not yet a FIPS, so this suite is experimental.

**9. Hash-based audit anchors.** An agent may hold a second signing key, the
anchor key, certified by a separate anchor CA that signs with SLH-DSA. Batched
checkpoints are then signed with the anchor key instead of the handshake key.
The Merkle tree and SLH-DSA both rest on hash functions only, so attribution
of archived records survives a break of the lattice signature used in the
handshake. Keeping two roots of trust follows NIST CSWP 39 §3.2.4, which notes
that separate roots let one be retired without touching the other.

Merkle batching itself is not new: Merkle Tree Certificates
(draft-ietf-plants-merkle-tree-certs-09) batch certificates in a CA-operated
log to shrink certificates. Our use differs in object and goal. We batch
session records to give per-record, offline attribution (non-repudiation of
traffic) without a per-record signature, and the batch size trades sender CPU,
bytes per record and attribution latency against each other.

## 2. Suites implemented

| ID | Key establishment | Signatures | Protects against |
|---|---|---|---|
| C | X25519 | Ed25519 | Classical adversaries (published SACP) |
| HK | X25519 + ML-KEM-768 | Ed25519 | Harvest-now-decrypt-later (passive recording, quantum later) |
| H | X25519 + ML-KEM-768 | Ed25519 + ML-DSA-65 (composite) | Also active quantum adversaries and forgery of archived evidence; secure while either component holds |
| PQ | ML-KEM-768 | ML-DSA-65 | Same as H, without classical fallback |
| PQ44 | ML-KEM-768 | ML-DSA-44 | Same as PQ at NIST level 2 signatures, smaller |
| PQ87 | ML-KEM-1024 | ML-DSA-87 | Highest lattice category, largest rank (best margin against the Nov 2026 result) |
| HQ | X25519 + ML-KEM-768 + HQC-3 | ML-DSA-65 | Confidentiality survives a structured-lattice break (needs liboqs) |
| SLH | X25519 + ML-KEM-768 | SLH-DSA-SHA2-192s | Authentication rests on hash functions only; slow to sign (needs liboqs) |
| SLHf | X25519 + ML-KEM-768 | SLH-DSA-SHA2-192f | As SLH, faster signing, larger signatures (needs liboqs) |
| FN | ML-KEM-768 | FN-DSA-512 (Falcon, padded) | Smallest signatures; still lattice-based, so no hedge (needs liboqs) |

The composite signature verifies only if both components verify. Each component
signs `name || "|" || msg`, so neither can be lifted out and presented as a
stand-alone signature. We do not claim strong non-separability.

## 3. Security argument: what has to be redone

These are sketches to be written out properly, not proofs.

**Theorem 1 (mutual authentication).** The published reduction goes to EU-CMA
of Ed25519 under either the CA key or the impersonated agent's key. Nothing in
it depends on Ed25519 specifically, so it carries over to any EU-CMA scheme Σ.
For the composite scheme, a forgery against Σ yields a forgery against both
components, so Σ is EU-CMA if either component is. Against a quantum active
adversary the argument needs ML-DSA to be EU-CMA against quantum adversaries;
the classical suite gives no such guarantee.

**Lemma 1 (key secrecy and forward secrecy).** The published argument uses CDH
on X25519 with the salt `N_i || N_j` and the transcript-bound info. For the KEM
form, the natural statement is: keys are indistinguishable from random if the
KEM is IND-CCA (ML-KEM), or for the hybrid, if *either* ML-KEM is IND-CCA *or*
the X25519 assumption holds, with HKDF treated as a dual-PRF or random oracle
and the ciphertexts bound into the info. This is the standard
concatenation-combiner argument from the hybrid-KEM literature. Forward secrecy
is unchanged in shape: ephemeral KEM keys are erased after the handshake.

**Two adversaries, two requirements.** A passive adversary who records traffic
now and decrypts later is stopped by a post-quantum KEM alone (suite HK).
An active quantum adversary during the handshake, or one who wants to forge
records or verdicts in an archived audit log, needs post-quantum signatures
(suites H, PQ, PQ44). This is why HK is the cheap first step and H the full
migration.

**Batched attribution (new).** Claim: if SHA-256 is collision resistant and Σ is
EU-CMA, no adversary can produce an audit entry that `audit_verify` attributes
to `A_i` for a record `A_i` never sent in that session. The checkpoint binds the
session (`th3`), the sender identity and the exact sequence range, and each leaf
commits to `c || ad`, which already contains the sequence number and both
identities (Eq. 6). What batching gives up relative to Eq. 9:

* **Attribution latency.** A record becomes attributable only when its
  checkpoint arrives.
* **Tail loss.** Records after the last checkpoint are unattributed if the
  session dies. Mitigation: flush on session close and on an idle timer.
* **A sender that withholds checkpoints.** The receiver needs a policy, for
  example abort if no checkpoint arrives within `B` records or `T` seconds.
  This is not yet implemented.
* **Receiver memory.** The receiver holds up to `B` records until the
  checkpoint arrives. With `B = 64` and 1 KB records that is 64 KB.

## 4. Limitations and open problems

* Combiner security for the three-way KEM (Section 1, item 8), and a
  dual-PRF argument for KEM output plus PSK.
* PSK provisioning, rotation and compromise recovery for a CA-mediated agent
  fleet; this, not the key-schedule change, is where a contribution beyond
  RFC 9973 would lie.
* Checkpoint signer policy: choose the batch size from a sender CPU budget and
  a maximum attribution latency.
* Authenticated suite negotiation for a mixed fleet, integrity-protected at
  least as strongly as the strongest suite (CSWP 39 §3.2.3).
* Resumption security argument: key secrecy of resumed sessions reduces to the
  secrecy of `rms` (and, with a KEM, also to KEM security), with HKDF as a PRF.
  Authentication reduces to HMAC unforgeability under keys derived from `rms`.
* Stateless tickets (ticket encrypted under a responder key) to remove
  per-client responder state. Each stored ticket currently holds the peer's
  public key, about 2 KB for ML-DSA-65; storing only the certificate hash and
  reusing the cache would cut this.
* Checkpoint timer and withholding policy (Section 3).
* Mechanised verification (Tamarin or ProVerif), listed as future work in the
  published paper.
