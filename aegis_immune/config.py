"""Configuration and posture definitions for AegisAIS v4.0."""

from __future__ import annotations

import fnmatch
import json
import os
import time
from dataclasses import asdict, dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple

ROLE_IMMUTABLE = "immutable"
ROLE_VOLATILE = "volatile"
ROLE_APPEND_ONLY = "append_only"
# Volatile content rules plus removal: for build output and caches an operator recreates.
# Deletion is the most destructive signal there is, so this is a separate, explicit role
# rather than something ``volatile`` quietly grants.
ROLE_PRUNABLE = "prunable"
PATH_ROLES = (ROLE_IMMUTABLE, ROLE_VOLATILE, ROLE_APPEND_ONLY, ROLE_PRUNABLE)
# A maintenance window is a bounded permission to change files, not a switch that turns
# detection off: eight hours is longer than any deploy and short enough to expire.
MAX_MAINTENANCE_WINDOW_SEC = 8 * 3600.0


def window_scope_matches(scopes: Sequence[str], path: str) -> bool:
    """True when a window's path scopes cover ``path``; ``*`` covers everything.

    An empty scope covers nothing. Every entry point rejects one, and treating it as
    "all paths" here would let a typo such as ``--maintenance-window 30:`` authorize the
    whole watched tree. The tree-wide spelling is an explicit ``*``.
    """
    return any(fnmatch.fnmatch(path, scope) for scope in scopes)


def normalize_window_scopes(
    windows: Sequence[Dict[str, Any]], watch_paths: Sequence[str]
) -> List[Dict[str, Any]]:
    """Anchor relative window globs at the watch roots (or cwd when there are none).

    ``--maintenance-window 30:docs/*`` is the documented spelling, but baseline paths are
    absolute; a relative glob would never match, turning a declared window into a silent
    no-op for both edits and removals. Each relative scope is expanded once per watch root.
    """
    roots = [Path(root).resolve() for root in watch_paths] or [Path.cwd()]
    normalized: List[Dict[str, Any]] = []
    for window in windows:
        entry = dict(window)
        scopes = [str(scope).strip() for scope in (entry.get("paths") or [])]
        scopes = [scope for scope in scopes if scope]
        if not scopes:
            raise ValueError(
                "maintenance window needs at least one path glob; use '*' for the whole tree"
            )
        resolved: List[str] = []
        for text in scopes:
            # ``*`` is the explicit whole-tree scope; anchoring it per root would make it
            # stop matching a watch root that is itself a file.
            if text == "*" or os.path.isabs(text):
                resolved.append(text)
            else:
                resolved.extend(
                    os.path.normpath(str(root / text)) for root in roots
                )
        entry["paths"] = sorted(dict.fromkeys(resolved))
        normalized.append(entry)
    return normalized


class PolicyIntegrityError(RuntimeError):
    """The authorized-change policy is missing or its MAC does not verify.

    Raised at startup, before any scan: a policy that cannot be trusted is not a policy,
    and guessing at it would be indistinguishable from obeying an attacker who edited it.
    """


class Posture(str, Enum):
    MONITOR = "monitor"
    CONTAIN = "contain"
    LOCKDOWN = "lockdown"


@dataclass
class ImmuneConfig:
    watch_paths: List[str] = field(default_factory=list)
    state_dir: str = field(default_factory=lambda: str(Path.home() / ".aegis_immune_v3"))
    posture: Posture = Posture.CONTAIN
    # Active containment is opt-in. With it off, CONTAIN and LOCKDOWN still detect and
    # audit, but leave the tree, permissions and process table alone: a legitimate edit
    # must not be quarantined and reverted by the monitor. ``--auto-heal`` turns the
    # response path on.
    auto_heal: bool = False
    scan_interval_sec: float = 1.5
    # Authorized-change model. ``path_roles`` maps a glob to ``immutable`` (the default),
    # ``volatile`` (content legitimately rewritten: source, assets, exports) or
    # ``append_only`` (may only grow with the existing bytes intact, e.g. a log) or
    # ``prunable`` (as ``volatile``, and the file may also be removed). The
    # first matching pattern wins. ``maintenance_windows`` are bounded epoch ranges that
    # tolerate *content* changes on the matching paths, and nothing else.
    path_roles: Dict[str, str] = field(default_factory=dict)
    maintenance_windows: List[Dict[str, Any]] = field(default_factory=list)
    # Roles whose removals are accepted without a maintenance window. Only ``prunable`` by
    # default: content tolerance must not quietly become deletion tolerance, because a
    # removal is the one change that cannot be undone from the file itself. Add e.g.
    # ``volatile`` only where the deployment genuinely deletes those files. Signed with
    # the rest of the policy, so widening it needs the master key.
    deletion_roles: List[str] = field(default_factory=lambda: [ROLE_PRUNABLE])
    exclude_patterns: List[str] = field(
        default_factory=lambda: [
            "*.pyc",
            "__pycache__",
            ".git",
            ".aegis_immune*",
            "*.swp",
            "*.tmp",
        ]
    )
    max_snapshot_file_bytes: int = 16 * 1024 * 1024
    max_tlr_scan_bytes: int = 2 * 1024 * 1024
    incremental_hashing: bool = True
    full_sweep_interval_sec: float = 900.0
    nsa_num_detectors: int = 256
    nsa_self_radius: float = 0.18
    nsa_seed: int = 1337
    ransomware_entropy_threshold: float = 7.4
    ransomware_burst_count: int = 4
    danger_window_sec: float = 30.0
    deploy_polymorphic_honeymesh: bool = True
    honeymesh_decoys_per_dir: int = 2
    cusum_slack: float = 0.04
    cusum_threshold: float = 0.45
    germinal_evolution_rounds: int = 3
    self_protect: bool = True
    key_backend: str = "auto"
    # One-time, explicit consent to anchor a chain that predates head anchoring (or whose
    # anchor file was removed). Required because re-anchoring silently would defeat the
    # truncation check it exists for.
    adopt_audit_anchor: bool = False
    webhook_url: Optional[str] = None
    siem_jsonl_path: Optional[str] = None

    def __post_init__(self) -> None:
        # A window declared with a relative glob (the CLI's documented form) must match the
        # absolute baseline paths, or it silently authorizes nothing.
        self.maintenance_windows = normalize_window_scopes(
            self.maintenance_windows, self.watch_paths
        )

    def path_role(self, path: str) -> str:
        for pattern, role in self.path_roles.items():
            if fnmatch.fnmatch(path, pattern):
                return role if role in PATH_ROLES else ROLE_IMMUTABLE
        return ROLE_IMMUTABLE

    def valid_windows(self) -> Iterator[Tuple[float, float, List[str]]]:
        """Yield ``(start, end, scopes)`` for every well-formed, bounded window.

        Malformed, inverted or over-long windows are ignored rather than trusted, so a typo
        cannot become a permanent bypass configured by accident. Both the per-cycle check
        and the acceptance after expiry read the policy through this one gate, so they can
        never disagree about which windows exist.
        """
        for window in self.maintenance_windows:
            try:
                start = float(window["start"])
                end = float(window["end"])
            except (KeyError, TypeError, ValueError):
                continue
            if end < start or (end - start) > MAX_MAINTENANCE_WINDOW_SEC:
                continue
            scopes = [
                str(scope).strip()
                for scope in (window.get("paths") or [])
                if str(scope).strip()
            ]
            if not scopes:
                # Defensive: post-init mutation can bypass validation, but an empty scope
                # must never fall back to "the whole tree".
                continue
            yield start, end, scopes

    def in_maintenance_window(self, path: str, now: Optional[float] = None) -> bool:
        """True if a declared, still-valid window covers ``path``."""
        moment = time.time() if now is None else now
        return any(
            start <= moment <= end and window_scope_matches(scopes, path)
            for start, end, scopes in self.valid_windows()
        )

    def ensure_dirs(self) -> None:
        base = Path(self.state_dir)
        existed = base.exists()
        (base / "snapshots").mkdir(parents=True, exist_ok=True)
        (base / "quarantine").mkdir(parents=True, exist_ok=True)
        (base / "vaccines").mkdir(parents=True, exist_ok=True)
        # Only set the mode on creation. Silently re-tightening an existing directory
        # would hide permission drift from the posture check instead of alerting on it.
        if not existed:
            try:
                os.chmod(base, 0o700)
            except OSError:
                pass

    @property
    def db_path(self) -> Path:
        return Path(self.state_dir) / "immune_memory.db"

    @property
    def key_path(self) -> Path:
        return Path(self.state_dir) / "master.key"

    @property
    def snapshot_dir(self) -> Path:
        return Path(self.state_dir) / "snapshots"

    @property
    def quarantine_dir(self) -> Path:
        return Path(self.state_dir) / "quarantine"

    @property
    def vaccine_dir(self) -> Path:
        return Path(self.state_dir) / "vaccines"

    @property
    def baseline_path(self) -> Path:
        return Path(self.state_dir) / "self_baseline.json"

    @property
    def baseline_sig_path(self) -> Path:
        return Path(self.state_dir) / "self_baseline.json.sig"

    @property
    def policy_path(self) -> Path:
        return Path(self.state_dir) / "authorized_policy.json"

    @property
    def policy_sig_path(self) -> Path:
        return Path(self.state_dir) / "authorized_policy.json.sig"

    def save(self, path: str | Path) -> None:
        data = asdict(self)
        data["posture"] = self.posture.value
        Path(path).write_text(json.dumps(data, indent=2), encoding="utf-8")

    @classmethod
    def load(cls, path: str | Path) -> "ImmuneConfig":
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        if "posture" in raw:
            raw["posture"] = Posture(raw["posture"])
        return cls(**raw)
