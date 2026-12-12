"""Attribution latency of batched checkpoints, derived from measurements.

A record becomes attributable when the checkpoint covering it is signed and
verified. With records arriving at rate λ and a checkpoint every B records:

    worst-case latency = (B - 1)/λ + t_sign + t_verify
    mean latency       = (B - 1)/(2λ) + t_sign + t_verify

and one core can sign checkpoints for at most B / t_sign records per second.
Bytes per record come from the records experiment, signing and verification
times from the primitives experiment.
"""

from __future__ import annotations

RATES = (10, 100, 1000)  # records per second


def exp_attribution(P, ctx):
    prim = {r["op"]: r["time_us"]["mean"] / 1e6 for r in ctx["primitives"]["rows"]}
    rows = []
    for r in ctx["records"]["rows"]:
        signer = r["anchor"] or r["sig"]
        t_sign = prim.get(f"{signer} sign", r["sign_s"])
        t_verify = prim.get(f"{signer} verify", 0.0)
        B = r["batch"]
        for lam in RATES:
            rows.append(
                {
                    "suite": r["suite"],
                    "signer": signer,
                    "anchor": bool(r["anchor"]),
                    "batch": B,
                    "rate_per_s": lam,
                    "bytes_per_record": r["overhead_bytes"]["mean"],
                    "t_sign_s": t_sign,
                    "t_verify_s": t_verify,
                    "latency_worst_s": (B - 1) / lam + t_sign + t_verify,
                    "latency_mean_s": (B - 1) / (2 * lam) + t_sign + t_verify,
                    "max_rate_per_core": B / t_sign if t_sign > 0 else float("inf"),
                }
            )
    return {"rows": rows, "rates": list(RATES)}
