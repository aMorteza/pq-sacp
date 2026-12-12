"""Run presets and the research questions each experiment answers.

Presets trade precision for time. `final` is the one to run once for the
paper; `quick` and `smoke` exercise exactly the same code with fewer
iterations.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

RESEARCH_QUESTIONS = {
    "RQ0": "Does the reimplementation reproduce the published SACP: its message format, "
    "sizes and primitive costs?",
    "RQ1": "What does post-quantum migration cost SACP's handshake (bytes, CPU, latency), "
    "and where do the bytes go?",
    "RQ2": "How much of that cost do cached certificates and session resumption recover?",
    "RQ3": "Can per-record attribution (Eq. 9) survive post-quantum signatures, and what "
    "does batching cost in bytes, CPU and attribution latency?",
    "RQ4": "What do hedges against a structured-lattice failure cost: external PSK, "
    "HQC in the hybrid, the highest lattice category, hash-based authentication and "
    "hash-based audit anchors?",
    "RQ5": "How do the handshake forms behave on constrained links?",
    "RQ6": "For intermittently available clients, does resumption remove the dependence of "
    "reconnect cost on the signature scheme, and how is cost distributed when "
    "availability is missing-not-at-random?",
    "RQ7": "What responder (orchestrator) capacity does each suite allow on a multi-core machine?",
    "RQ8": "What does post-quantum migration cost verdict provenance (Eq. 10) and capability "
    "attestation (Algorithm 2)?",
}

# Experiment name -> (research questions, one-line description). Order = run order.
EXPERIMENTS = {
    "tests": ((), "Run the test suite; abort the run if the implementation is broken"),
    "primitives": (("RQ1", "RQ4"), "Per-operation timing of every primitive"),
    "handshake": (("RQ1", "RQ2", "RQ4"), "Bytes and CPU of every suite x handshake form"),
    "tcp": (("RQ1", "RQ2"), "Handshake latency over loopback TCP"),
    "records": (("RQ3", "RQ4"), "Record overhead and CPU vs checkpoint batch size, anchors"),
    "verdicts": (("RQ0", "RQ8"), "Signed verdicts (Eq. 10): message size, sign and verify time"),
    "cap": (("RQ8",), "Capability attestation (Algorithm 2) over SACP records"),
    "attribution": (("RQ3",), "Attribution latency vs bytes (derived from measurements)"),
    "links": (("RQ5",), "Modelled handshake time on constrained link profiles"),
    "netem": (("RQ5",), "Measured handshake time under tc netem (needs root or sudo -n)"),
    "availability": (("RQ6",), "Monte Carlo of intermittent clients using measured costs"),
    "throughput": (("RQ7",), "Handshakes per second against number of worker processes"),
    "baseline": (("RQ0",), "Classical SACP against the published Tables 4 and 7 (derived)"),
}


@dataclass
class Preset:
    name: str
    repeats: int  # independent repetitions (fresh keys) for timed experiments
    n_op: int  # iterations per primitive per repeat
    n_hs: int  # handshakes per suite x form per repeat
    n_tcp: int  # loopback TCP handshakes per suite x form per repeat
    n_rec: int  # records per record-layer configuration
    budget_s: float  # time budget per slow measurement (caps iterations)
    tput_seconds: float  # duration of each throughput measurement
    tput_max_workers: int  # 0 = all CPUs
    sim_clients: int  # availability simulation
    sim_rounds: int
    netem_n: int  # handshakes per netem point
    netem: str  # "auto" (run if permitted), "on" (fail if not permitted), "off"
    slow_tests: bool  # include SLH-DSA test cases
    batches: tuple = (1, 16, 64, 256, 1024)
    anchor_batches: tuple = (64, 256, 1024)
    cap_ks: tuple = (16, 64, 256)  # CAP challenge sizes (samples per run)
    netem_profiles: tuple = (
        # name, one-way delay, rate, loss
        ("WAN", "30ms", "50mbit", "0%"),
        ("LTE-M", "100ms", "1mbit", "0%"),
        ("LTE-M, 1% loss", "100ms", "1mbit", "1%"),
        ("NB-IoT", "300ms", "60kbit", "0%"),
    )
    netem_suites: tuple = ("C", "HK", "PQ", "PQ87", "HQ", "FN")
    netem_modes: tuple = ("full", "cached", "resume+KEM")
    tput_suites: tuple = ("C", "HK", "PQ", "PQ44", "PQ87", "HQ", "FN", "SLHf")
    suites: list | None = None  # filter; None = all registered
    modes: list | None = None  # filter; None = all forms
    seed: int = 20261206
    extra: dict = field(default_factory=dict)

    def as_dict(self) -> dict:
        return asdict(self)


PRESETS = {
    "smoke": Preset(
        "smoke",
        repeats=1,
        n_op=10,
        n_hs=5,
        n_tcp=3,
        n_rec=64,
        budget_s=0.2,
        tput_seconds=0.3,
        tput_max_workers=2,
        sim_clients=200,
        sim_rounds=300,
        netem_n=2,
        netem="off",
        slow_tests=False,
        batches=(1, 16, 64),
        anchor_batches=(64,),
        cap_ks=(16,),
    ),
    "quick": Preset(
        "quick",
        repeats=2,
        n_op=200,
        n_hs=60,
        n_tcp=40,
        n_rec=256,
        budget_s=1.0,
        tput_seconds=1.0,
        tput_max_workers=0,
        sim_clients=1000,
        sim_rounds=1000,
        netem_n=5,
        netem="auto",
        slow_tests=False,
    ),
    "final": Preset(
        "final",
        repeats=5,
        n_op=1000,
        n_hs=300,
        n_tcp=200,
        n_rec=1024,
        budget_s=4.0,
        tput_seconds=5.0,
        tput_max_workers=0,
        sim_clients=5000,
        sim_rounds=5000,
        netem_n=20,
        netem="auto",
        slow_tests=True,
    ),
}
