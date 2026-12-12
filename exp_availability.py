"""Intermittently available clients: who pays for reconnecting?

A Monte Carlo simulation driven by the measured handshake costs. It is a model
of availability, not a measurement of a deployment, and is reported as such.

Each client alternates between online and offline periods. While online it
drops out with probability h_i per round; while offline it returns with
probability g per round. Its long-run availability is pi_i = g / (g + h_i) and,
following the inverse-propensity weighting of the UbiFL setting, its weight is
w_i = 1 / pi_i: the least available clients carry the largest weights.

* MCAR population: every client has the same dropout hazard.
* MNAR population: hazards are log-uniform over two orders of magnitude, so
  availability and weight are tied to the client.

Every return from an offline period needs a handshake. Policies:

* full:   a full handshake on every reconnect;
* resume: resumption with a fresh KEM if the ticket is still valid (the offline
          period was at most L rounds), otherwise a full handshake;
* resume-psk: as resume, but PSK-only resumption (lower bound, no forward secrecy).

The quantity of interest is handshake bytes per round of participation, for
each client, and how it is distributed across weights.
"""

from __future__ import annotations

import numpy as np

G_RETURN = 0.1  # mean offline period: 10 rounds
H_RANGE = (0.005, 0.5)  # MNAR dropout hazards (log-uniform)
LIFETIMES = (10, 50, None)  # ticket lifetime in rounds; None = never expires
SUITES_SIM = ("C", "HK", "PQ", "PQ87", "HQ", "FN", "SLH")
FIGURE_SUITES = ("C", "PQ", "HQ", "SLH")


def _simulate(h: np.ndarray, rounds: int, rng) -> dict:
    """Per-client counts: rounds online, reconnects, and reconnects whose
    offline period was at most each ticket lifetime."""
    n = h.size
    online = np.ones(n, dtype=bool)  # every client starts online (one initial full handshake)
    off_len = np.zeros(n, dtype=np.int64)
    on_rounds = np.zeros(n, dtype=np.int64)
    reconnects = np.zeros(n, dtype=np.int64)
    within = {L: np.zeros(n, dtype=np.int64) for L in LIFETIMES if L is not None}
    for _ in range(rounds):
        u = rng.random(n)
        drop = online & (u < h)
        back = ~online & (u < G_RETURN)
        off_len[~online] += 1
        reconnects += back
        for L, arr in within.items():
            arr += back & (off_len <= L)
        off_len[back] = 0
        online = (online & ~drop) | back
        on_rounds += online
    return {"on_rounds": on_rounds, "reconnects": reconnects, "within": within}


def _rank(x):
    r = np.empty(x.size)
    r[np.argsort(x, kind="mergesort")] = np.arange(x.size)
    return r


def _spearman(x, y) -> float:
    rx, ry = _rank(x), _rank(y)
    if rx.std() == 0 or ry.std() == 0:
        return float("nan")
    return float(np.corrcoef(rx, ry)[0, 1])


def exp_availability(P, ctx):
    hs = {(r["suite"], r["mode"]): r for r in ctx["handshake"]["rows"]}
    links = {
        (r["suite"], r["mode"], r["profile"]): r["handshake_ms"]
        for r in ctx.get("links", {}).get("rows", [])
    }
    suites = [s for s in SUITES_SIM if (s, "full") in hs and (s, "resume+KEM") in hs]
    rng = np.random.default_rng(P.seed)
    n, T = P.sim_clients, P.sim_rounds

    lo, hi = np.log(H_RANGE[0]), np.log(H_RANGE[1])
    pops = {
        "MNAR": np.exp(rng.uniform(lo, hi, n)),
        "MCAR": np.full(n, float(np.exp((lo + hi) / 2))),
    }
    rows, curves, scatter = [], [], []
    for pop, h in pops.items():
        sim = _simulate(h, T, rng)
        on = np.maximum(sim["on_rounds"], 1)
        pi = G_RETURN / (G_RETURN + h)
        w = 1.0 / pi
        top = w >= np.quantile(w, 0.9) if pop == "MNAR" else np.zeros(n, dtype=bool)
        for L in LIFETIMES:
            n_res = sim["within"][L] if L is not None else sim["reconnects"]
            n_full_res = 1 + sim["reconnects"] - n_res  # initial + expired-ticket reconnects
            for s in suites:
                full = hs[(s, "full")]["bytes_total"]
                res_kem = hs[(s, "resume+KEM")]["bytes_total"]
                res_psk = hs.get((s, "resume PSK"), hs[(s, "resume+KEM")])["bytes_total"]
                policies = {
                    "full": (1 + sim["reconnects"]) * full,
                    "resume": n_full_res * full + n_res * res_kem,
                    "resume-psk": n_full_res * full + n_res * res_psk,
                }
                for pol, total_bytes in policies.items():
                    if pol == "full" and L != LIFETIMES[0]:
                        continue  # the full policy does not depend on the lifetime
                    per_round = total_bytes / on
                    row = {
                        "population": pop,
                        "lifetime": L if L is not None else "inf",
                        "suite": s,
                        "policy": pol,
                        "bytes_per_round_mean": float(per_round.mean()),
                        "bytes_per_round_median": float(np.median(per_round)),
                        "bytes_per_round_p90": float(np.percentile(per_round, 90)),
                        "bytes_per_round_max": float(per_round.max()),
                        "total_bytes_per_client": float(total_bytes.mean()),
                        "spearman_weight_vs_cost": _spearman(w, per_round),
                    }
                    if top.any():
                        row["top_decile_share_of_bytes"] = float(
                            total_bytes[top].sum() / total_bytes.sum()
                        )
                        row["top_decile_vs_median_per_round"] = float(
                            np.median(per_round[top]) / np.median(per_round)
                        )
                        row["top_decile_bytes_per_round"] = float(np.median(per_round[top]))
                    # Time spent handshaking per round of participation (modelled links).
                    for prof in ("LTE-M", "NB-IoT"):
                        tf = links.get((s, "full", prof))
                        tr = links.get(
                            (s, "resume+KEM" if pol != "resume-psk" else "resume PSK", prof)
                        )
                        if tf is None or tr is None:
                            continue
                        if pol == "full":
                            t = (1 + sim["reconnects"]) * tf
                        else:
                            t = n_full_res * tf + n_res * tr
                        row[f"handshake_s_per_round_{prof}"] = float((t / on).mean() / 1e3)
                    rows.append(row)
                # Binned curve for the figure (MNAR, no expiry).
                if pop == "MNAR" and L is None and s in FIGURE_SUITES:
                    edges = np.quantile(pi, np.linspace(0, 1, 11))
                    idx = np.clip(np.digitize(pi, edges[1:-1]), 0, 9)
                    for pol in ("full", "resume"):
                        per_round = policies[pol] / on
                        for b in range(10):
                            m = idx == b
                            curves.append(
                                {
                                    "suite": s,
                                    "policy": pol,
                                    "availability": float(pi[m].mean()),
                                    "weight": float(w[m].mean()),
                                    "bytes_per_round": float(np.median(per_round[m])),
                                }
                            )
        if pop == "MNAR" and "PQ" in suites:
            pick = rng.choice(n, size=min(400, n), replace=False)
            full = hs[("PQ", "full")]["bytes_total"]
            res = hs[("PQ", "resume+KEM")]["bytes_total"]
            for i in pick:
                scatter.append(
                    {
                        "availability": float(pi[i]),
                        "weight": float(w[i]),
                        "full": float((1 + sim["reconnects"][i]) * full / on[i]),
                        "resume": float((full + sim["reconnects"][i] * res) / on[i]),
                    }
                )
        ctx["log"](f"availability {pop}: {n} clients x {T} rounds")
    return {
        "rows": rows,
        "curves": curves,
        "scatter_pq": scatter,
        "params": {
            "clients": n,
            "rounds": T,
            "g_return": G_RETURN,
            "h_range": H_RANGE,
            "lifetimes": [x if x is not None else "inf" for x in LIFETIMES],
        },
    }
