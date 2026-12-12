"""Summary statistics for repeated timing measurements.

Every timed quantity is measured in R independent repetitions (fresh keys and
objects), each with n iterations. We report:

* pooled statistics over all R*n samples: mean, std, median, p5, p95, p99;
* a 95% confidence interval for the mean. With R >= 2 it is a t-interval over
  the R repetition means, which captures run-to-run variation (the honest
  error bar). With R = 1 it falls back to a percentile bootstrap over samples.
"""

from __future__ import annotations

import numpy as np

# Two-sided 97.5% quantiles of Student's t, df = 1..30.
_T975 = [
    12.706,
    4.303,
    3.182,
    2.776,
    2.571,
    2.447,
    2.365,
    2.306,
    2.262,
    2.228,
    2.201,
    2.179,
    2.160,
    2.145,
    2.131,
    2.120,
    2.110,
    2.101,
    2.093,
    2.086,
    2.080,
    2.074,
    2.069,
    2.064,
    2.060,
    2.056,
    2.052,
    2.048,
    2.045,
    2.042,
]


def t975(df: int) -> float:
    return _T975[df - 1] if 1 <= df <= 30 else 1.96


def summarize(repeats: list[list[float]], unit: str, seed: int = 0) -> dict:
    """Summarise samples given as one list per repetition."""
    reps = [np.asarray(r, dtype=float) for r in repeats if len(r)]
    if not reps:
        return {"unit": unit, "n": 0}
    allx = np.concatenate(reps)
    means = np.array([r.mean() for r in reps])
    out = {
        "unit": unit,
        "n": int(allx.size),
        "repeats": len(reps),
        "mean": float(allx.mean()),
        "std": float(allx.std(ddof=1)) if allx.size > 1 else 0.0,
        "median": float(np.median(allx)),
        "p5": float(np.percentile(allx, 5)),
        "p95": float(np.percentile(allx, 95)),
        "p99": float(np.percentile(allx, 99)),
        "min": float(allx.min()),
        "max": float(allx.max()),
        "repeat_means": [float(m) for m in means],
    }
    if len(reps) >= 2:
        half = t975(len(reps) - 1) * means.std(ddof=1) / np.sqrt(len(reps))
        out.update(
            ci95_lo=float(means.mean() - half),
            ci95_hi=float(means.mean() + half),
            ci_method=f"t over {len(reps)} repeat means",
        )
    elif allx.size >= 2:
        rng = np.random.default_rng(seed)
        boots = rng.choice(allx, size=(1000, allx.size), replace=True).mean(axis=1)
        out.update(
            ci95_lo=float(np.percentile(boots, 2.5)),
            ci95_hi=float(np.percentile(boots, 97.5)),
            ci_method="bootstrap (1 repeat)",
        )
    return out


def fmt_ci(s: dict, digits: int = 2) -> str:
    """'mean [lo, hi]' or 'mean' when no interval."""
    if not s or not s.get("n"):
        return "—"
    m = s["mean"]
    if "ci95_lo" in s:
        return f"{m:.{digits}f} [{s['ci95_lo']:.{digits}f}, {s['ci95_hi']:.{digits}f}]"
    return f"{m:.{digits}f}"
