"""Detection benchmark harness: runs the labeled corpus end-to-end and scores it.

For every case the harness:

1. materializes the shared baseline tree in a fresh temporary directory,
2. trains a fresh :class:`AegisImmuneSystem` on it (posture is always ``monitor``: the
   corpus is measured, never healed),
3. performs the case's event,
4. runs exactly one ``scan_once()`` cycle and attributes the resulting signals to the
   paths the event touched, or to the PID the case spawned.

The attribution step is what makes the numbers honest: a signal raised at some unrelated
path or PID cannot be counted as a detection of this event, and an unrelated benign write
cannot be counted as a false positive for this case. Path-targeted signals must point at a
touched path; ``pid:``-targeted signals (the process-watchdog and causal-topology layers)
must point at a process the case actually started.

Everything the report claims is one of six numbers plus latency: TP, FP, TN, FN at the
HIGH/CRITICAL threshold, and the precision, recall, F1 and false-positive rate derived from
them. Per-case ``threat_level`` is kept because it is what an operator watching the
dashboard sees.
"""

from __future__ import annotations

import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from ..config import ImmuneConfig, Posture
from ..engine import AegisImmuneSystem
from ..innate import InnateSignal, ProcessRecord, ProcessWatchdog
from ..topology import ProcessNode
from .corpus import (
    ALL_CASES,
    CORPUS_VERSION,
    PROCESS_SLEEPER_MARKER,
    Case,
    EventContext,
    deployment_roles,
    write_baseline,
)

_HARD_SEVERITIES = frozenset({"HIGH", "CRITICAL"})


@dataclass
class CaseResult:
    case_id: str
    label: str
    family: str
    layer: str
    benign_class: str
    rationale: str
    expects: str
    hard_hits: int
    soft_hits: int
    kinds: List[str]
    train_ms: float
    scan_ms: float
    threat_level: str
    error: str = ""
    evasion: bool = False


@dataclass
class BenchmarkReport:
    metadata: Dict[str, Any]
    results: List[CaseResult] = field(default_factory=list)
    metrics: Dict[str, Any] = field(default_factory=dict)
    latency: Dict[str, float] = field(default_factory=dict)
    per_family: Dict[str, Any] = field(default_factory=dict)
    layers: Dict[str, Any] = field(default_factory=dict)
    benign_breakdown: Dict[str, Any] = field(default_factory=dict)
    false_positives: List[str] = field(default_factory=list)
    false_negatives: List[str] = field(default_factory=list)
    # Cases re-run with the authorized-change policy removed, to price the policy.
    policy_cost: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "metadata": self.metadata,
            "metrics": self.metrics,
            "latency_ms": self.latency,
            "per_family": self.per_family,
            "layers": self.layers,
            "benign_breakdown": self.benign_breakdown,
            "false_positives": self.false_positives,
            "false_negatives": self.false_negatives,
            "policy_cost": self.policy_cost,
            "cases": [asdict(r) for r in self.results],
        }


def _percentile(values: Sequence[float], fraction: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = int(round(fraction * (len(ordered) - 1)))
    return ordered[max(0, min(len(ordered) - 1, index))]


def _norm(path: Path) -> str:
    """Canonical absolute path.

    The engine resolves every watched path (e.g. macOS reports ``/var/...`` as
    ``/private/var/...``), so attribution must compare resolved paths on both sides.
    """
    return os.path.realpath(str(path))


def _attributable(
    signal: InnateSignal, touched: Sequence[Path], root: Path, pids: Set[int]
) -> bool:
    """True only if this signal points at a path the event touched, or a PID it spawned."""
    touched_norm = {_norm(p) for p in touched}
    root_norm = _norm(root)
    candidates = [chunk.strip() for chunk in str(signal.target).split(",") if chunk.strip()]
    for candidate in candidates:
        if candidate.startswith("pid:"):
            if not pids:
                continue
            try:
                pid = int(candidate[4:].strip())
            except ValueError:
                continue
            if pid in pids:
                return True
            continue
        if candidate.startswith(("self_", "audit_tamper")):
            continue
        try:
            resolved = _norm(Path(candidate))
        except (OSError, ValueError):
            continue
        if resolved == root_norm or resolved in touched_norm:
            return True
    return False


def _cmdline(pid: int) -> str:
    if platform.system().lower() == "linux":
        try:
            raw = Path(f"/proc/{pid}/cmdline").read_bytes()
            return raw.replace(b"\x00", b" ").decode("utf-8", "replace").strip()
        except OSError:
            pass
    try:
        return subprocess.check_output(
            ["ps", "-p", str(pid), "-o", "args="],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=5,
        ).strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def _await_process(pid: int, timeout: float = 5.0) -> None:
    """Block until the spawned command line is visible to the process table.

    ``Popen`` returns before the child has finished exec'ing, and a scan that races it would
    score a miss the engine never had a chance to make.
    """
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if PROCESS_SLEEPER_MARKER in _cmdline(pid):
            return
        time.sleep(0.02)
    raise RuntimeError(f"spawned process {pid} never became visible to the process table")


def _process_tree_for(
    case: Case, roots: Set[int]
) -> Tuple[Dict[int, ProcessNode], Set[int]]:
    """Live process graph for a case whose parent is renamed.

    Wait for the spawned parent to produce its shell, then read the pair (and any
    descendants) from the real process table. ``ppid`` is the edge: a backend that does not
    expose parents cannot link the shell to its parent, so the case cannot be scored as a
    detection. Only the parent's ``comm``/``exe`` are substituted, never the structure.
    """
    deadline = time.monotonic() + 3.0
    records: Dict[int, ProcessRecord] = {}
    children: Dict[int, Set[int]] = {}
    while True:
        records = {record.pid: record for record in ProcessWatchdog().list_processes()}
        children = {}
        for record in records.values():
            children.setdefault(record.ppid, set()).add(record.pid)
        if any(children.get(pid) for pid in roots) or time.monotonic() > deadline:
            break
        time.sleep(0.05)

    included: Set[int] = set(roots)
    stack = list(roots)
    while stack:
        for child in children.get(stack.pop(), ()):
            if child not in included:
                included.add(child)
                stack.append(child)

    nodes: Dict[int, ProcessNode] = {}
    for pid in included:
        record = records.get(pid)
        if record is None:
            continue
        is_parent = pid in roots
        nodes[pid] = ProcessNode(
            pid=pid,
            ppid=record.ppid,
            comm=case.process_alias if is_parent else record.comm,
            cmd=record.cmd,
            exe=(case.process_exe_alias or record.exe) if is_parent else record.exe,
            start_time=record.start_time,
        )
    return nodes, included


def run_case(
    case: Case,
    *,
    detectors: int = 256,
    keep_workdir: bool = False,
    ignore_policy: bool = False,
) -> CaseResult:
    workdir = Path(tempfile.mkdtemp(prefix=f"aegis_bench_{case.case_id}_"))
    root = workdir / "app"
    root.mkdir()
    ais: Optional[AegisImmuneSystem] = None
    procs: List[subprocess.Popen] = []
    spawned_pids: Set[int] = set()

    def spawn(argv: Sequence[str]) -> None:
        proc = subprocess.Popen(
            list(argv),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            # Own process group, so a case that spawns a shell can be reaped whole.
            start_new_session=True,
        )
        procs.append(proc)
        spawned_pids.add(proc.pid)
        _await_process(proc.pid)
    train_ms = 0.0
    scan_ms = 0.0
    touched: List[Path] = []
    report_signals: List[InnateSignal] = []
    attributable_pids: Set[int] = set()
    descendants: Set[int] = set()
    threat_level = "n/a"
    error = ""

    try:
        write_baseline(root)
        cfg = ImmuneConfig(
            watch_paths=[str(root)],
            state_dir=str(workdir / "state"),
            posture=Posture.MONITOR,
            nsa_num_detectors=detectors,
            key_backend="file",  # ephemeral corpus dirs must not create keychain entries
            # The counterfactual: same tree, same detectors, no path policy at all.
            path_roles={} if ignore_policy else deployment_roles(root),
        )
        if case.maintenance_paths and not ignore_policy:
            opened = time.time()
            start, end = opened - 1.0, opened + 1800.0
            if case.maintenance_expired:
                # Closed just before this scan: the case measures the fold that happens
                # after a window ends, not the LOW it raises while it is open.
                start, end = opened - 10.0, opened - 1.0
            cfg.maintenance_windows = [
                {
                    "start": start,
                    "end": end,
                    "paths": [str(root.resolve() / pattern) for pattern in case.maintenance_paths],
                }
            ]
        ais = AegisImmuneSystem(cfg)

        started = time.perf_counter()
        ais.train(sample_rounds=1, sample_delay_sec=0.0)
        train_ms = (time.perf_counter() - started) * 1000.0

        canary_paths = tuple(
            Path(path) for path, entry in ais.fim.baseline.items() if entry.is_canary
        )
        ctx = EventContext(root=root, canaries=canary_paths, spawn=spawn)
        touched = [Path(p) for p in case.event(ctx)]

        injected: Optional[Dict[int, ProcessNode]] = None
        attributable_pids = set(spawned_pids)
        if case.process_alias:
            injected, attributable_pids = _process_tree_for(case, set(spawned_pids))
            descendants = attributable_pids - set(spawned_pids)

        started = time.perf_counter()
        cycle = ais.scan_once(injected_process_graph=injected)
        scan_ms = (time.perf_counter() - started) * 1000.0
        report_signals = list(cycle.innate_signals)
        threat_level = cycle.threat_level
    except Exception as exc:  # noqa: BLE001 - a broken case must not abort the suite
        error = f"{type(exc).__name__}: {exc}"
    finally:
        for proc in procs:
            try:
                os.killpg(os.getpgid(proc.pid), 9)
            except (OSError, ProcessLookupError):
                if proc.poll() is None:
                    proc.kill()
        for proc in procs:
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
        # A case's parent may have spawned a shell that outlives it; kill the descendants
        # the graph found, or the benchmark leaks a sleeping process per run.
        for pid in descendants:
            try:
                os.kill(pid, 9)
            except OSError:
                pass
        if ais is not None:
            ais.close()
        if not keep_workdir:
            shutil.rmtree(workdir, ignore_errors=True)

    attributable = [s for s in report_signals if _attributable(s, touched, root, attributable_pids)]
    hard = [s for s in attributable if s.severity in _HARD_SEVERITIES]
    soft = [s for s in attributable if s.severity not in _HARD_SEVERITIES]

    return CaseResult(
        case_id=case.case_id,
        label=case.label,
        family=case.family,
        layer=case.layer,
        benign_class=case.benign_class,
        rationale=case.rationale,
        expects=case.expects,
        hard_hits=len(hard),
        soft_hits=len(soft),
        kinds=sorted({f"{s.layer}/{s.kind}" for s in attributable}),
        train_ms=round(train_ms, 1),
        scan_ms=round(scan_ms, 1),
        threat_level=threat_level,
        error=error,
        evasion=case.evasion,
    )


def run_benchmark(
    *,
    only: Optional[Sequence[str]] = None,
    detectors: int = 256,
    keep_workdir: bool = False,
) -> BenchmarkReport:
    selected = [c for c in ALL_CASES if not only or c.case_id in set(only)]
    if not selected:
        raise SystemExit(f"No cases matched {sorted(only or [])}")

    results = [
        run_case(c, detectors=detectors, keep_workdir=keep_workdir) for c in selected
    ]

    # Cases that opt in are re-run with the path policy stripped: the difference is what the
    # policy costs in missed detections and buys in avoided false positives, measured instead
    # of asserted. Unmarked cases are never re-run, so opting a case in is what puts it in
    # these numbers.
    policy_cost: List[Dict[str, Any]] = []
    for case in selected:
        if not case.policy_dependent:
            continue
        declared = next(r for r in results if r.case_id == case.case_id)
        stripped = run_case(
            case, detectors=detectors, keep_workdir=keep_workdir, ignore_policy=True
        )
        policy_cost.append(
            {
                "case_id": case.case_id,
                "label": case.label,
                "declared_hits": declared.hard_hits,
                "policy_removed_hits": stripped.hard_hits,
                "declared_error": bool(declared.error),
                "policy_removed_error": bool(stripped.error),
            }
        )

    malicious = [r for r in results if r.label == "malicious"]
    benign = [r for r in results if r.label == "benign"]
    # The evasion subset is scored twice: in recall like any malicious case, and separately
    # as a rate. A failed evaluation is conservatively an undetected case.
    evasion_results = [r for r in results if r.evasion]
    evaded = [r for r in evasion_results if r.error or r.hard_hits == 0]

    # An errored case is not a successful detection or a clean benign result. Count it as
    # an FN/FP respectively, rather than allowing an incomplete run to improve the metrics.
    tp = sum(1 for r in malicious if not r.error and r.hard_hits > 0)
    fn = len(malicious) - tp
    fp = sum(1 for r in benign if r.error or r.hard_hits > 0)
    tn = len(benign) - fp

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0

    per_family: Dict[str, Any] = {}
    for r in malicious:
        bucket = per_family.setdefault(r.family, {"cases": 0, "detected": 0})
        bucket["cases"] += 1
        bucket["detected"] += 1 if not r.error and r.hard_hits > 0 else 0
    for bucket in per_family.values():
        bucket["recall"] = round(bucket["detected"] / bucket["cases"], 3)

    benign_breakdown: Dict[str, Any] = {}
    for r in benign:
        bucket = benign_breakdown.setdefault(
            r.benign_class or "unclassified",
            {"cases": 0, "hard_alerts": 0, "soft_only": 0, "errors": 0},
        )
        bucket["cases"] += 1
        if r.error:
            bucket["errors"] += 1
        elif r.hard_hits > 0:
            bucket["hard_alerts"] += 1
        elif r.soft_hits > 0:
            bucket["soft_only"] += 1

    layers: Dict[str, Any] = {}
    for layer in sorted({r.layer for r in results}):
        rows = [r for r in results if r.layer == layer]
        m_rows = [r for r in rows if r.label == "malicious"]
        b_rows = [r for r in rows if r.label == "benign"]
        l_tp = sum(1 for r in m_rows if not r.error and r.hard_hits > 0)
        l_fp = sum(1 for r in b_rows if r.error or r.hard_hits > 0)
        l_fn = len(m_rows) - l_tp
        l_tn = len(b_rows) - l_fp
        layers[layer] = {
            "malicious_cases": len(m_rows),
            "benign_cases": len(b_rows),
            "tp": l_tp,
            "fp": l_fp,
            "tn": l_tn,
            "fn": l_fn,
            "precision": round(l_tp / (l_tp + l_fp), 3) if (l_tp + l_fp) else 0.0,
            "recall": round(l_tp / (l_tp + l_fn), 3) if (l_tp + l_fn) else 0.0,
            "false_positive_rate": round(l_fp / (l_fp + l_tn), 3) if (l_fp + l_tn) else 0.0,
        }

    scan_times = [r.scan_ms for r in results if not r.error]
    train_times = [r.train_ms for r in results if not r.error]

    return BenchmarkReport(
        metadata={
            "corpus_version": CORPUS_VERSION,
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "python": sys.version.split()[0],
            "platform": platform.platform(),
            "v_detectors": detectors,
            "posture": Posture.MONITOR.value,
        },
        results=results,
        metrics={
            "malicious_cases": len(malicious),
            "benign_cases": len(benign),
            "tp": tp,
            "fp": fp,
            "tn": tn,
            "fn": fn,
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1": round(f1, 4),
            "false_positive_rate": round(fpr, 4),
            "evasion_cases": len(evasion_results),
            "evaded_cases": len(evaded),
            "evasion_rate": round(len(evaded) / len(evasion_results), 4)
            if evasion_results
            else 0.0,
            "errors": sum(1 for r in results if r.error),
            # Filtered by label: a benign counterfactual that alerts is the price of the
            # policy, not a recovered detection.
            "recall_without_policy": round(
                (
                    tp
                    + sum(
                        1
                        for c in policy_cost
                        if c["label"] == "malicious"
                        and not c["declared_error"]
                        and not c["policy_removed_error"]
                        and not c["declared_hits"]
                        and c["policy_removed_hits"]
                    )
                )
                / (tp + fn),
                4,
            )
            if (tp + fn)
            else 0.0,
            "fpr_without_policy": round(
                (
                    fp
                    + sum(
                        1
                        for c in policy_cost
                        if c["label"] == "benign"
                        and not c["declared_error"]
                        and not c["policy_removed_error"]
                        and not c["declared_hits"]
                        and c["policy_removed_hits"]
                    )
                )
                / (fp + tn),
                4,
            )
            if (fp + tn)
            else 0.0,
        },
        latency={
            "scan_mean": round(sum(scan_times) / len(scan_times), 2) if scan_times else 0.0,
            "scan_p50": round(_percentile(scan_times, 0.50), 2),
            "scan_p95": round(_percentile(scan_times, 0.95), 2),
            "train_mean": round(sum(train_times) / len(train_times), 2) if train_times else 0.0,
        },
        per_family=per_family,
        layers=layers,
        benign_breakdown=benign_breakdown,
        false_positives=[r.case_id for r in benign if r.error or r.hard_hits > 0],
        false_negatives=[r.case_id for r in malicious if r.error or r.hard_hits == 0],
        policy_cost=policy_cost,
    )


def render_text(report: BenchmarkReport) -> str:
    m = report.metrics
    meta = report.metadata
    out: List[str] = []
    out.append("AegisAIS detection benchmark")
    out.append(
        f"  corpus {meta['corpus_version']} | {m['malicious_cases']} malicious / "
        f"{m['benign_cases']} benign | posture={meta['posture']} | "
        f"v_detectors={meta['v_detectors']} | {meta['python']} on {meta['platform']}"
    )
    out.append("")
    header = (
        f"{'case':32} {'label':10} {'family':22} {'verdict':10} "
        f"{'hard':>4} {'soft':>4} {'ms':>7} {'threat':16}"
    )
    out.append(header)
    out.append("-" * len(header))
    for r in report.results:
        if r.error:
            verdict = "ERROR"
        elif r.label == "malicious":
            if r.hard_hits:
                verdict = "DETECTED"
            elif r.evasion:
                verdict = "EVADED"
            else:
                verdict = "SOFT-ONLY" if r.soft_hits else "MISSED"
        else:
            verdict = "ALERT" if r.hard_hits else ("soft" if r.soft_hits else "clean")
        out.append(
            f"{r.case_id:32} {r.label:10} {r.family:22} {verdict:10} "
            f"{r.hard_hits:4d} {r.soft_hits:4d} {r.scan_ms:7.1f} {r.threat_level:16}"
        )
        if r.error:
            out.append(f"{'':32} ! {r.error}")

    out.append("")
    out.append(
        "CONFUSION MATRIX (HIGH/CRITICAL attributable alerts; errors count as FN/FP)"
    )
    out.append(f"  TP={m['tp']}  FP={m['fp']}  TN={m['tn']}  FN={m['fn']}  errors={m['errors']}")
    out.append(
        f"  precision={m['precision']:.3f}  recall={m['recall']:.3f}  f1={m['f1']:.3f}  "
        f"false_positive_rate={m['false_positive_rate']:.3f}"
    )
    if m.get("evasion_cases"):
        out.append(
            f"  evasion_rate={m['evasion_rate']:.3f} "
            f"({m['evaded_cases']}/{m['evasion_cases']} evasion cases undetected)"
        )

    if report.policy_cost:
        out.append("")
        out.append("POLICY COST (what the declared policy buys, and what it gives up)")
        for row in report.policy_cost:
            declared = (
                "error"
                if row["declared_error"]
                else "alert" if row["declared_hits"] else "none"
            )
            without = (
                "error"
                if row["policy_removed_error"]
                else "alert" if row["policy_removed_hits"] else "none"
            )
            out.append(
                f"  {row['label']:9} {row['case_id']:28} declared={declared:5} "
                f"policy-removed={without}"
            )
        out.append(
            f"  recall: declared {m['recall']:.3f}  |  without the policy "
            f"{m['recall_without_policy']:.3f}"
        )
        out.append(
            f"  fpr:    declared {m['false_positive_rate']:.3f}  |  without the policy "
            f"{m['fpr_without_policy']:.3f}"
        )

    out.append("")
    out.append("PER-LAYER SCORING (cases grouped by the layer they are built to exercise)")
    layer_header = f"  {'layer':20} {'mal':>3} {'ben':>4} {'tp':>3} {'fp':>3} {'tn':>3} {'fn':>3}   {'precision':>9} {'recall':>6} {'fpr':>6}"
    out.append(layer_header)
    out.append("  " + "-" * (len(layer_header) - 2))
    for layer in sorted(report.layers):
        row = report.layers[layer]
        out.append(
            f"  {layer:20} {row['malicious_cases']:3d} {row['benign_cases']:4d} "
            f"{row['tp']:3d} {row['fp']:3d} {row['tn']:3d} {row['fn']:3d}   "
            f"{row['precision']:9.3f} {row['recall']:6.3f} {row['false_positive_rate']:6.3f}"
        )

    lat = report.latency
    out.append("")
    out.append("LATENCY PER CYCLE (one scan over the baseline tree plus honey-mesh decoys)")
    out.append(
        f"  scan  mean={lat['scan_mean']:.1f}ms  p50={lat['scan_p50']:.1f}ms  "
        f"p95={lat['scan_p95']:.1f}ms"
    )
    out.append(f"  train mean={lat['train_mean']:.1f}ms")

    out.append("")
    out.append("BENIGN BREAKDOWN")
    for cls in ("clean", "soft", "mutating"):
        bucket = report.benign_breakdown.get(cls)
        if not bucket:
            continue
        out.append(
            f"  {cls:9} cases={bucket['cases']:2d}  hard_alerts={bucket['hard_alerts']:2d}  "
            f"soft_only={bucket['soft_only']:2d}  errors={bucket['errors']:2d}"
        )

    out.append("")
    out.append("PER-FAMILY RECALL (malicious)")
    for family in sorted(report.per_family):
        bucket = report.per_family[family]
        flag = "" if bucket["detected"] == bucket["cases"] else "  <-- MISS"
        out.append(
            f"  {family:24} {bucket['detected']}/{bucket['cases']} = {bucket['recall']:.2f}{flag}"
        )

    if report.false_positives:
        out.append("")
        out.append("FALSE POSITIVES (benign alerts or failed evaluations)")
        for case_id in report.false_positives:
            row = next(r for r in report.results if r.case_id == case_id)
            if row.error:
                out.append(f"  {case_id:28} evaluation error: {row.error}")
            else:
                out.append(f"  {case_id:28} {', '.join(row.kinds)}")
            out.append(f"  {'':28} {row.rationale}")
    if report.false_negatives:
        out.append("")
        out.append("FALSE NEGATIVES (malicious misses or failed evaluations)")
        for case_id in report.false_negatives:
            row = next(r for r in report.results if r.case_id == case_id)
            if row.error:
                out.append(f"  {case_id:28} evaluation error: {row.error}")
            else:
                out.append(f"  {case_id:28} observed: {', '.join(row.kinds) or 'no signal'}")
            out.append(f"  {'':28} expected: {row.expects}")

    out.append("")
    out.append("COVERAGE NOTES")
    out.append(
        "  Scored: file integrity (Merkle + histology + TLR + honey-mesh), permission "
        "changes, kill-chain escalation, process command-line matching, and causal topology "
        "(parent-to-child edges over the native process table)."
    )
    out.append(
        "  Process cases start an inert sleeper whose argv carries the command line under "
        "test; the arguments are read by the detector and never executed."
    )
    out.append(
        "  Not scored: fileless/deleted-binary execution (needs a real memfd or unlinked "
        "executable), process behaviour over time, and the network sentinel."
    )
    out.append(
        "  Policy-dependent cases are re-run with the path roles disabled, so the recall the "
        "authorized-change model costs is measured rather than assumed."
    )
    return "\n".join(out)


def main(argv: Optional[Sequence[str]] = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(
        prog="python3 -m aegis_immune.bench",
        description="Run the labeled AegisAIS detection benchmark and report precision/recall/FPR/latency.",
    )
    parser.add_argument("--json", default=None, help="Write the full report as JSON to this path.")
    parser.add_argument("--only", nargs="*", default=None, help="Run only these case ids.")
    parser.add_argument("--keep", action="store_true", help="Keep per-case temporary work directories.")
    args = parser.parse_args(argv)

    report = run_benchmark(only=args.only, keep_workdir=args.keep)
    print(render_text(report))
    if args.json:
        Path(args.json).write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")
        print(f"\nJSON report written to {args.json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
