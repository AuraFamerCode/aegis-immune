"""Reproducible detection benchmark for AegisAIS.

The corpus is generated at runtime inside temporary directories: no live malware is
stored in the repository. Run it with::

    python3 -m aegis_immune.bench
"""

from .corpus import ALL_CASES, CORPUS_VERSION, Case, EventContext, write_baseline
from .harness import BenchmarkReport, run_benchmark, run_case

__all__ = [
    "ALL_CASES",
    "CORPUS_VERSION",
    "BenchmarkReport",
    "Case",
    "EventContext",
    "run_benchmark",
    "run_case",
    "write_baseline",
]
