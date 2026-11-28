"""Top Idea #3: Multi-Hop Kill-Chain Automaton — Stateful Cross-Layer Attack Progression Engine."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Dict, List, Tuple


STAGE_ORDER: Dict[str, int] = {
    "RECON": 1,
    "DELIVERY": 2,
    "EXECUTION": 3,
    "PERSISTENCE": 4,
    "C2_EXFIL": 5,
    "IMPACT": 6,
}

# Maps AegisAIS signal kinds / layers to Kill-Chain stages
KIND_TO_STAGE: Dict[str, str] = {
    "honeymesh_tampered": "RECON",
    "honeymesh_deleted": "RECON",
    "unknown_file_created": "DELIVERY",
    "rogue_executable_dropped": "DELIVERY",
    "tlr_php_webshell": "DELIVERY",
    "tlr_encoded_dropper": "DELIVERY",
    "tlr_python_reverse_shell": "EXECUTION",
    "tlr_bash_reverse_shell": "EXECUTION",
    "fileless_process_exec": "EXECUTION",
    "causal_web_or_db_spawning_shell": "EXECUTION",
    "causal_ephemeral_binary_spawning_shell": "EXECUTION",
    "permission_escalation": "PERSISTENCE",
    "permission_changed": "PERSISTENCE",
    "ownership_changed": "PERSISTENCE",
    "rogue_listener": "PERSISTENCE",
    "suspicious_outbound_c2": "C2_EXFIL",
    "periodic_c2_beacon": "C2_EXFIL",
    "cusum_stealth_drift": "C2_EXFIL",
    "file_modified": "IMPACT",
    "file_deleted": "IMPACT",
    "file_encrypted_tamper": "IMPACT",
    "partial_ransomware_histology": "IMPACT",
    "ransomware_burst": "IMPACT",
}


@dataclass
class KillChainAlert:
    active_stages: List[str]
    stage_count: int
    escalated: bool
    severity: str
    danger_bonus: float
    chain_summary: str


class KillChainAutomaton:
    """
    Stateful cross-layer attack progression tracker.
    Even if individual events look mild (e.g., unknown file drop -> permission change ->
    stealth drift), observing >= 3 distinct kill-chain stages within a rolling window
    triggers a systemic CRITICAL multi-hop kill-chain escalation.
    """

    def __init__(self, window_sec: float = 300.0, escalation_stage_count: int = 3) -> None:
        self.window_sec = window_sec
        self.escalation_stage_count = escalation_stage_count
        self._events: List[Tuple[float, str, str]] = []  # (ts, stage, kind)

    def record(self, kind: str, timestamp: float | None = None) -> None:
        stage = KIND_TO_STAGE.get(kind)
        if not stage:
            return
        now = timestamp if timestamp is not None else time.time()
        self._events.append((now, stage, kind))
        cutoff = now - self.window_sec
        self._events = [e for e in self._events if e[0] >= cutoff]

    def evaluate(self, now: float | None = None) -> KillChainAlert:
        ts = now if now is not None else time.time()
        cutoff = ts - self.window_sec
        self._events = [e for e in self._events if e[0] >= cutoff]

        unique_stages = sorted({e[1] for e in self._events}, key=lambda s: STAGE_ORDER.get(s, 99))
        count = len(unique_stages)
        escalated = count >= self.escalation_stage_count
        severity = "CRITICAL" if escalated else ("HIGH" if count == 2 else "INFO")
        bonus = min(1.0, 0.35 * count) if escalated else 0.0
        summary = " -> ".join(unique_stages) if unique_stages else "NONE"
        return KillChainAlert(
            active_stages=unique_stages,
            stage_count=count,
            escalated=escalated,
            severity=severity,
            danger_bonus=round(bonus, 3),
            chain_summary=summary,
        )

    def reset(self) -> None:
        self._events.clear()
