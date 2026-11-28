"""Attestation scale benchmark: one scan cycle over a large protected tree.

Compares incremental attestation (default) against the previous behaviour of hashing
every file every cycle, on an identical generated tree.

    python3 -m aegis_immune.bench.scale
    python3 -m aegis_immune.bench.scale --files 50000 --cycles 3
    python3 -m aegis_immune.bench.scale --mode full --files 50000
"""

from __future__ import annotations

import argparse
import json
import shutil
import statistics
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..config import ImmuneConfig, Posture
from ..engine import AegisImmuneSystem

_LINE = "INFO 2026-11-24 ledger_tx_verified status=OK amount=42.50 ref={:08d}\n"


def _record(index: int, body_bytes: int) -> str:
    base = _LINE.format(index)
    if body_bytes <= len(base):
        return base
    return base + "x" * (body_bytes - len(base))


def build_tree(root: Path, files: int, dirs: int = 50, body_bytes: int = 0) -> int:
    """Create ``files`` text files spread over ``dirs`` subdirectories."""
    root.mkdir(parents=True, exist_ok=True)
    dirs = max(1, min(dirs, files))
    per_dir = files // dirs
    written = 0
    for d in range(dirs):
        sub = root / f"dir_{d:03d}"
        sub.mkdir(parents=True, exist_ok=True)
        for i in range(per_dir):
            (sub / f"record_{i:05d}.log").write_text(
                _record(written, body_bytes), encoding="utf-8"
            )
            written += 1
    extra = 0
    while written < files:
        (root / f"extra_{extra:05d}.log").write_text(_record(written, body_bytes), encoding="utf-8")
        written += 1
        extra += 1
    return written


def run(
    files: int, cycles: int, incremental: bool, dirs: int = 50, body_bytes: int = 0
) -> Dict[str, Any]:
    workdir = Path(tempfile.mkdtemp(prefix="aegis_scale_"))
    root = workdir / "tree"
    try:
        started = time.perf_counter()
        build_tree(root, files, dirs, body_bytes)
        build_ms = (time.perf_counter() - started) * 1000.0

        cfg = ImmuneConfig(
            watch_paths=[str(root)],
            state_dir=str(workdir / "state"),
            posture=Posture.MONITOR,
            deploy_polymorphic_honeymesh=False,
            max_snapshot_file_bytes=0,  # isolate attestation cost from snapshot writes
            incremental_hashing=incremental,
            key_backend="file",
        )
        ais = AegisImmuneSystem(cfg)
        try:
            started = time.perf_counter()
            summary = ais.train(sample_rounds=1, sample_delay_sec=0.0)
            train_ms = (time.perf_counter() - started) * 1000.0

            timings: List[float] = []
            hashed: List[int] = []
            reused: List[int] = []
            for _ in range(cycles):
                started = time.perf_counter()
                ais.scan_once()
                timings.append((time.perf_counter() - started) * 1000.0)
                hashed.append(ais.fim.last_hashes_computed)
                reused.append(ais.fim.last_hashes_reused)
        finally:
            ais.close()

        warm = timings[1:] or timings
        return {
            "mode": "incremental" if incremental else "full",
            "files": summary["protected_files"],
            "body_bytes": body_bytes or len(_LINE.format(0)),
            "build_ms": round(build_ms, 1),
            "train_ms": round(train_ms, 1),
            "cycle_ms": [round(value, 1) for value in timings],
            "cold_ms": round(timings[0], 1),
            "steady_median_ms": round(statistics.median(warm), 1),
            "steady_min_ms": round(min(warm), 1),
            "hashes_per_cycle": hashed,
            "reused_per_cycle": reused,
        }
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def render(results: List[Dict[str, Any]]) -> str:
    lines = ["AegisAIS attestation scale benchmark"]
    first = results[0]
    lines.append(
        f"  tree: {first['files']:,} files x ~{first['body_bytes']} B | "
        f"{first['build_ms']:.0f} ms to generate | train {first['train_ms']:.0f} ms | same host"
    )
    lines.append("")
    header = f"{'mode':12} {'cold ms':>10} {'steady median':>15} {'steady min':>12} {'hashes/cycle':>14}"
    lines.append(header)
    lines.append("-" * len(header))
    for result in results:
        lines.append(
            f"{result['mode']:12} {result['cold_ms']:>10.1f} {result['steady_median_ms']:>15.1f} "
            f"{result['steady_min_ms']:>12.1f} {str(result['hashes_per_cycle']):>14}"
        )
    if len(results) == 2:
        full = next((r for r in results if r["mode"] == "full"), None)
        inc = next((r for r in results if r["mode"] == "incremental"), None)
        if full and inc and inc["steady_median_ms"] > 0:
            lines.append("")
            lines.append(
                f"steady-state speedup: {full['steady_median_ms'] / inc['steady_median_ms']:.1f}x "
                f"({full['steady_median_ms']:.0f} ms -> {inc['steady_median_ms']:.0f} ms per cycle)"
            )
            lines.append(f"cold-start cost is paid once: {inc['cold_ms']:.0f} ms")
    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python3 -m aegis_immune.bench.scale",
        description="Measure scan-cycle cost on a large tree, incremental vs full re-hash.",
    )
    parser.add_argument("--files", type=int, default=50000, help="Number of files to generate (default 50000).")
    parser.add_argument("--cycles", type=int, default=3, help="Scan cycles per mode (default 3).")
    parser.add_argument("--dirs", type=int, default=50, help="Subdirectories to spread files over (default 50).")
    parser.add_argument(
        "--body-bytes", type=int, default=0, help="Pad each file to this size (default: one log line)."
    )
    parser.add_argument(
        "--mode",
        choices=["both", "full", "incremental"],
        default="both",
        help="'full' reproduces the previous hash-everything behaviour (default: run both).",
    )
    parser.add_argument("--json", default=None, help="Write raw results to this path.")
    args = parser.parse_args(argv)

    modes: List[bool] = []
    if args.mode in ("both", "full"):
        modes.append(False)
    if args.mode in ("both", "incremental"):
        modes.append(True)

    results = [
        run(args.files, args.cycles, incremental=flag, dirs=args.dirs, body_bytes=args.body_bytes)
        for flag in modes
    ]
    print(render(results))
    if args.json:
        Path(args.json).write_text(json.dumps(results, indent=2), encoding="utf-8")
        print(f"\nJSON written to {args.json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
