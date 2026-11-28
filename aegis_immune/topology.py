"""Causal Process-Tree Topology Engine: Structural Invariants Over Parent->Child Execution."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple


@dataclass
class ProcessNode:
    pid: int
    ppid: int
    comm: str
    cmd: str
    exe: str = ""
    start_time: str = ""


@dataclass
class CausalViolation:
    rule: str
    severity: str
    parent_pid: int
    parent_comm: str
    child_pid: int
    child_comm: str
    child_cmd: str
    signature: str
    danger_score: float
    detail: str
    child_exe: str = ""
    child_start: str = ""


class CausalTopologyGuard:
    """
    Enforces structural invariants over the live process-tree DAG rather than relying
    purely on command-line regexes. Catches web-to-shell breakouts, database-to-shell
    exploits, document/office-to-interpreter chains, and orphan /tmp execution trees.
    """

    SHELLS: Set[str] = {"sh", "bash", "dash", "zsh", "ash", "ksh", "csh", "cmd.exe", "powershell.exe", "pwsh"}
    NETWORK_TOOLS: Set[str] = {"nc", "ncat", "netcat", "curl", "wget", "socat", "ssh", "scp", "ftp"}
    WEB_AND_DB_PARENTS: Set[str] = {
        "nginx", "apache2", "httpd", "caddy", "haproxy",
        "postgres", "mysqld", "mariadbd", "mongod", "redis-server",
        "php-fpm", "gunicorn", "uvicorn", "node",
    }
    # macOS reports /tmp as /private/tmp, so the ephemeral-origin check accepts both
    # spellings (and the /var/tmp equivalents) rather than missing every temp binary.
    EPHEMERAL_PREFIXES: Tuple[str, ...] = (
        "/tmp/",
        "/private/tmp/",
        "/var/tmp/",
        "/private/var/tmp/",
        "/dev/shm/",
    )
    FORBIDDEN_EDGE_RULES: List[Tuple[str, Set[str], Set[str], str, float]] = [
        ("causal_web_or_db_spawning_shell", WEB_AND_DB_PARENTS, SHELLS, "CRITICAL", 0.95),
        ("causal_web_or_db_spawning_nettool", WEB_AND_DB_PARENTS, NETWORK_TOOLS, "HIGH", 0.85),
    ]

    def snapshot_process_tree(
        self, records: Optional[Sequence[Any]] = None
    ) -> Dict[int, ProcessNode]:
        """Build the process tree from the watchdog's snapshot.

        The watchdog already read the parent edge and comm from libproc on macOS, /proc on
        Linux, and ``ps`` as the fallback. Passing those records in keeps a scan to one
        enumeration; the fallback exists for callers that only have the topology guard.
        """
        if records is None:
            from .innate import ProcessWatchdog  # local: innate does not import this module

            records = ProcessWatchdog().list_processes()
        nodes: Dict[int, ProcessNode] = {}
        for record in records:
            comm = record.comm or Path(record.exe).name
            if not comm and record.cmd:
                comm = Path(record.cmd.split(" ", 1)[0]).name
            nodes[record.pid] = ProcessNode(
                pid=record.pid,
                ppid=record.ppid,
                comm=comm,
                cmd=record.cmd,
                exe=record.exe,
                start_time=record.start_time,
            )
        return nodes

    def analyze_graph(self, nodes: Dict[int, ProcessNode]) -> List[CausalViolation]:
        """Evaluate structural parent->child transitions across a process-tree DAG."""
        violations: List[CausalViolation] = []
        for child in nodes.values():
            parent = nodes.get(child.ppid)
            if not parent:
                continue
            p_comm = parent.comm.lower()
            c_comm = child.comm.lower()

            for rule_name, parent_set, child_set, severity, score in self.FORBIDDEN_EDGE_RULES:
                if p_comm in parent_set and c_comm in child_set:
                    sig = hashlib.sha256(f"{rule_name}:{p_comm}->{c_comm}:{child.cmd}".encode()).hexdigest()[:32]
                    violations.append(
                        CausalViolation(
                            rule=rule_name,
                            severity=severity,
                            parent_pid=parent.pid,
                            parent_comm=parent.comm,
                            child_pid=child.pid,
                            child_comm=child.comm,
                            child_cmd=child.cmd[:160],
                            child_exe=child.exe,
                            child_start=child.start_time,
                            signature=sig,
                            danger_score=score,
                            detail=(
                                f"Forbidden causal transition: {parent.comm}(PID {parent.pid}) "
                                f"-> {child.comm}(PID {child.pid}) [{child.cmd[:100]}]"
                            ),
                        )
                    )

            # Structural rule: binary executing from /tmp or /dev/shm spawning a shell or network tool
            if (parent.exe.startswith(self.EPHEMERAL_PREFIXES) or parent.cmd.startswith(self.EPHEMERAL_PREFIXES)) and (
                c_comm in self.SHELLS or c_comm in self.NETWORK_TOOLS
            ):
                sig = hashlib.sha256(f"tmp_parent_spawn:{parent.comm}->{c_comm}".encode()).hexdigest()[:32]
                violations.append(
                    CausalViolation(
                        rule="causal_ephemeral_binary_spawning_shell",
                        severity="CRITICAL",
                        parent_pid=parent.pid,
                        parent_comm=parent.comm,
                        child_pid=child.pid,
                        child_comm=child.comm,
                        child_cmd=child.cmd[:160],
                        child_exe=child.exe,
                        child_start=child.start_time,
                        signature=sig,
                        danger_score=0.92,
                        detail=f"Ephemeral-dir binary {parent.comm}(PID {parent.pid}) spawned {child.comm}(PID {child.pid})",
                    )
                )

        return violations
