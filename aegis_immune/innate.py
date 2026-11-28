"""Innate Immunity v4.0: Merkle FIM, Polymorphic Honey-Mesh, Micro-Tissue Histology, TLR, Process & Network."""

from __future__ import annotations

import ctypes
import fnmatch
import hashlib
import json
import math
import os
import platform
import re
import shutil
import subprocess
import time
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from .config import (
    ROLE_APPEND_ONLY,
    ROLE_PRUNABLE,
    ROLE_VOLATILE,
    ImmuneConfig,
    window_scope_matches,
)
from .crypto import seal_bytes
from .deception import PolymorphicHoneyMesh
from .histology import analyze_file_histology
from .merkle import MerkleSnapshot, build_merkle_snapshot, diff_merkle_snapshots


def appended_without_rewrite(
    path: Path, baseline_size: int, baseline_sha256: str, chunk: int = 65536
) -> bool:
    """True when ``path`` still begins with exactly the bytes the baseline hashed.

    Append-only files may grow; anything that rewrites, truncates or reorders the existing
    prefix fails this and is treated as a normal modification.
    """
    if baseline_size <= 0:
        return True
    digest = hashlib.sha256()
    remaining = baseline_size
    try:
        with open(path, "rb") as handle:
            while remaining > 0:
                block = handle.read(min(chunk, remaining))
                if not block:
                    return False
                digest.update(block)
                remaining -= len(block)
    except OSError:
        return False
    return digest.hexdigest() == baseline_sha256


@dataclass
class InnateSignal:
    layer: str
    kind: str
    severity: str
    target: str
    detail: str
    signature: str
    danger_score: float
    metadata: Dict[str, object] = field(default_factory=dict)


def signal_signature(layer: str, kind: str, target: str) -> str:
    """Canonical, stable signal identity: ``layer:kind:path``.

    Signatures key T-Reg tolerances and Memory B-cell recall, so they must survive a
    second edit of the same file. The volatile content digest is still reported in the
    signal metadata (``new_sha256``) for forensics; it is no longer the identity.
    """
    return f"{layer}:{kind}:{target}"


@dataclass
class FileBaselineEntry:
    path: str
    sha256: str
    size: int
    mode: int
    mtime: float
    entropy: float
    snapshot_file: Optional[str] = None
    is_canary: bool = False
    dev: int = 0
    inode: int = 0
    mtime_ns: int = 0
    # -1 means "not recorded" (baselines written before ownership was tracked), so an
    # upgrade does not report every protected file as re-owned on the first scan.
    uid: int = -1
    gid: int = -1


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    length = len(data)
    entropy = 0.0
    for c in counts:
        if c:
            p = c / length
            entropy -= p * math.log2(p)
    return entropy


def file_entropy(path: Path, sample_bytes: int = 65536) -> float:
    with path.open("rb") as f:
        return shannon_entropy(f.read(sample_bytes))


class TollLikeReceptorScanner:
    RULES: List[Tuple[str, re.Pattern[bytes], str, float]] = [
        ("tlr_php_webshell", re.compile(rb"(eval|assert|system|shell_exec|passthru)\s*\(\s*(\$_(GET|POST|REQUEST|COOKIE)|base64_decode)", re.I), "CRITICAL", 0.95),
        ("tlr_python_reverse_shell", re.compile(rb"socket\.socket\(.*connect\(.*(pty\.spawn|subprocess\.call|os\.dup2)", re.I | re.S), "CRITICAL", 0.95),
        ("tlr_bash_reverse_shell", re.compile(rb"(/dev/tcp/\d+\.\d+\.\d+\.\d+/\d+|bash\s+-i\s+>&|nc\s+-e\s+/bin/)", re.I), "CRITICAL", 0.95),
        ("tlr_encoded_dropper", re.compile(rb"(base64\s+-d.*\|\s*(sh|bash)|powershell.*-enc(odedcommand)?\s+[A-Za-z0-9+/=]{24,})", re.I), "HIGH", 0.85),
        ("tlr_cred_harvester", re.compile(rb"(/etc/shadow|\.ssh/id_rsa|AWS_SECRET_ACCESS_KEY).{0,120}(curl|wget|requests\.post|urlopen|nc\b)", re.I | re.S), "CRITICAL", 0.92),
        ("tlr_ransom_note", re.compile(rb"(your files have been encrypted|send bitcoin|decryptor key|all your files are locked)", re.I), "CRITICAL", 0.95),
    ]

    def __init__(self, max_scan_bytes: int = 2 * 1024 * 1024) -> None:
        self.max_scan_bytes = max_scan_bytes

    def scan_file(self, path: Path) -> List[InnateSignal]:
        signals: List[InnateSignal] = []
        try:
            if not path.is_file() or path.stat().st_size > self.max_scan_bytes:
                return signals
            data = path.read_bytes()
        except OSError:
            return signals

        for rule_name, pattern, severity, score in self.RULES:
            if pattern.search(data):
                digest = hashlib.sha256(data).hexdigest()
                signals.append(
                    InnateSignal(
                        layer="tlr_payload",
                        kind=rule_name,
                        severity=severity,
                        target=str(path),
                        detail=f"TLR payload match ({rule_name}) inside {path.name}",
                        signature=signal_signature("tlr_payload", rule_name, str(path)),
                        danger_score=score,
                        metadata={"file_sha256": digest, "rule": rule_name},
                    )
                )
        return signals


class FileIntegrityBarrier:
    """Merkle-committed Epithelial Barrier + Polymorphic Honey-Mesh + Micro-Tissue Histology + TLR."""

    def __init__(self, config: ImmuneConfig, master_key: bytes) -> None:
        self.config = config
        self.master_key = master_key
        self.baseline: Dict[str, FileBaselineEntry] = {}
        self.merkle_baseline: MerkleSnapshot = build_merkle_snapshot({})
        self.tlr = TollLikeReceptorScanner(max_scan_bytes=config.max_tlr_scan_bytes)
        self.honeymesh = PolymorphicHoneyMesh(master_key, decoys_per_dir=config.honeymesh_decoys_per_dir)
        # fnmatch.fnmatch recompiles its pattern on every call; with ~6 patterns and a
        # deep path that dominated the scan cycle on large trees. Compile once, memoise
        # per file name.
        self._exclude_regexes = tuple(re.compile(fnmatch.translate(p)) for p in config.exclude_patterns)
        self._exclude_name_cache: Dict[str, bool] = {}
        # (dev, inode, mtime_ns, size) -> sha256 of the content last observed there
        self._hash_cache: Dict[str, Tuple[Tuple[int, int, int, int], str]] = {}
        # Window identities already folded into the baseline. Persisted inside the signed
        # baseline, not in memory: re-deciding a closed window after a restart would fold
        # whatever changed while the guard was down into the baseline.
        self.accepted_windows: Set[str] = set()
        # Files whose divergence from the baseline the policy tolerated in the last
        # inspect(), as {"path", "role", "change"}. Zero signals must not look like
        # zero activity, and a poller needs the paths, not just a count.
        self.last_tolerated_paths: List[Dict[str, str]] = []
        # Baseline entries whose removal the ``prunable`` role allowed in the last inspect().
        # The engine prunes them from the signed baseline and audits each one.
        self.last_accepted_deletions: List[Dict[str, str]] = []
        self._last_full_sweep: float = 0.0
        self.last_hashes_computed: int = 0
        self.last_hashes_reused: int = 0
        self.last_full_sweep: bool = True
        self._load_sweep_state()

    @property
    def _sweep_state_path(self) -> Path:
        return Path(self.config.state_dir) / "hash_sweep.json"

    def _load_sweep_state(self) -> None:
        try:
            data = json.loads(self._sweep_state_path.read_text(encoding="utf-8"))
            self._last_full_sweep = float(data.get("last_full_sweep", 0.0))
        except (OSError, ValueError, TypeError):
            self._last_full_sweep = 0.0

    def _save_sweep_state(self) -> None:
        try:
            self._sweep_state_path.parent.mkdir(parents=True, exist_ok=True)
            self._sweep_state_path.write_text(
                json.dumps({"last_full_sweep": self._last_full_sweep}), encoding="utf-8"
            )
        except OSError:
            pass

    @staticmethod
    def _stat_key(st: os.stat_result) -> Tuple[int, int, int, int]:
        return (st.st_dev, st.st_ino, st.st_mtime_ns, st.st_size)

    def _is_excluded(self, path: Path) -> bool:
        """Name-based exclusion, precompiled and memoised.

        Ancestor exclusion is handled structurally by the walk: an excluded directory is
        pruned before it is descended into, so its contents are never enumerated. Only
        explicitly watched single files need the ancestor check (``_has_excluded_part``).
        """
        name = path.name
        cached = self._exclude_name_cache.get(name)
        if cached is None:
            cached = any(regex.match(name) for regex in self._exclude_regexes)
            self._exclude_name_cache[name] = cached
        return cached

    def _has_excluded_part(self, path: Path) -> bool:
        return any(
            regex.match(part) for part in path.parts for regex in self._exclude_regexes
        )

    def _iter_watched_files(self) -> List[Path]:
        files: List[Path] = []
        for raw in self.config.watch_paths:
            p = Path(raw).resolve()
            if not p.exists():
                continue
            if p.is_file():
                if not self._is_excluded(p) and not self._has_excluded_part(p):
                    files.append(p)
            elif p.is_dir():
                for root, dirs, filenames in os.walk(p):
                    root_path = Path(root)
                    dirs[:] = [d for d in dirs if not self._is_excluded(root_path / d)]
                    for fn in filenames:
                        fp = root_path / fn
                        if not self._is_excluded(fp) and fp.is_file() and not fp.is_symlink():
                            files.append(fp)
        return files

    def _store_snapshot(self, fp: Path, digest: str) -> str:
        """Write or reuse the sealed, compressed snapshot for ``digest``.

        The name stays content-addressed (``<sha256>.zlib``), but the bytes are AEGIS3
        sealed zlib, so a copy of the snapshot directory is not readable without the
        master key. A plaintext snapshot left by a pre-encryption version is re-sealed
        the next time its digest is seen; restores also still read the old form.
        """
        snap_name = f"{digest}.zlib"
        snap_path = self.config.snapshot_dir / snap_name
        if snap_path.exists():
            try:
                with snap_path.open("rb") as handle:
                    if handle.read(6) == b"AEGIS3":
                        return snap_name
            except OSError:
                return snap_name
        snap_path.parent.mkdir(parents=True, exist_ok=True)
        sealed = seal_bytes(
            self.master_key, zlib.compress(fp.read_bytes(), level=6), context="snapshot"
        )
        snap_path.write_bytes(sealed)
        return snap_name

    def seal_legacy_snapshots(self) -> int:
        """Seal snapshots written before snapshots were encrypted, in place.

        The bytes are already zlib-compressed, so this wraps the existing blob as AEGIS3
        instead of rewriting the tree. Each file is replaced atomically: an interrupted
        migration leaves either the old readable snapshot or the sealed one.
        """
        sealed = 0
        for snap_path in tuple(self.config.snapshot_dir.glob("*.zlib")):
            try:
                with snap_path.open("rb") as handle:
                    if handle.read(6) == b"AEGIS3":
                        continue
                sealed_blob = seal_bytes(
                    self.master_key, snap_path.read_bytes(), context="snapshot"
                )
                tmp_path = snap_path.with_name(f".{snap_path.name}.sealing")
                tmp_path.write_bytes(sealed_blob)
                os.replace(tmp_path, snap_path)
                sealed += 1
            except OSError:
                continue
        return sealed

    def create_baseline(self, generation: int = 0) -> Dict[str, FileBaselineEntry]:
        self.config.ensure_dirs()
        canary_paths: Set[str] = set()
        if self.config.deploy_polymorphic_honeymesh:
            for raw in self.config.watch_paths:
                p = Path(raw).resolve()
                if p.is_dir():
                    for decoy in self.honeymesh.deploy_in_directory(p, generation=generation):
                        canary_paths.add(str(decoy.resolve()))

        self.baseline = {}
        for fp in self._iter_watched_files():
            try:
                st = fp.stat()
                digest = sha256_file(fp)
                ent = file_entropy(fp)
                snap_name: Optional[str] = None
                if st.st_size <= self.config.max_snapshot_file_bytes:
                    snap_name = self._store_snapshot(fp, digest)
                pstr = str(fp)
                self.baseline[pstr] = FileBaselineEntry(
                    path=pstr,
                    sha256=digest,
                    size=st.st_size,
                    mode=st.st_mode,
                    mtime=st.st_mtime,
                    entropy=ent,
                    snapshot_file=snap_name,
                    is_canary=(pstr in canary_paths),
                    dev=st.st_dev,
                    inode=st.st_ino,
                    mtime_ns=st.st_mtime_ns,
                    uid=st.st_uid,
                    gid=st.st_gid,
                )
                self._hash_cache[pstr] = (self._stat_key(st), digest)
            except OSError:
                continue

        self.merkle_baseline = build_merkle_snapshot({k: v.sha256 for k, v in self.baseline.items()})
        self._last_full_sweep = time.time()
        self._save_sweep_state()
        return self.baseline

    def load_baseline(self, entries: Dict[str, dict]) -> None:
        fields = set(FileBaselineEntry.__dataclass_fields__)
        loaded: Dict[str, FileBaselineEntry] = {}
        for path, raw in entries.items():
            try:
                loaded[path] = FileBaselineEntry(
                    **{key: value for key, value in raw.items() if key in fields}
                )
            except TypeError:
                continue
        self.baseline = loaded
        self.merkle_baseline = build_merkle_snapshot({k: v.sha256 for k, v in self.baseline.items()})

    def export_baseline(self) -> Dict[str, dict]:
        return {k: vars(v) for k, v in self.baseline.items()}

    def accept_expired_windows(self, now: Optional[float] = None) -> List[Dict[str, object]]:
        """Fold the state produced inside a finished maintenance window into the baseline.

        A window is the operator's word that changes made while it was open are legitimate.
        Letting it lapse without accepting them would only postpone the alert: the files
        would still differ from the baseline, so the next cycle would raise
        ``file_modified`` at HIGH. The first scan after ``end`` therefore re-baselines the
        scoped paths once, writing a fresh snapshot so rollback stays possible.

        Acceptance folds the *state a deploy produced*, never evidence of compromise: the
        gates in ``_window_accepts_state`` keep decoys, known payload bytes,
        ransomware-shaped rewrites, newly executable files and setuid escalation outside
        the baseline, so their signals keep firing after the window closes. A mode change
        on an accepted file is folded with its content (and named in the audit record):
        keeping the old mode would leave the file permanently divergent, re-signalling
        every cycle instead of accepting the state once.
        """
        moment = time.time() if now is None else now
        pending: List[Tuple[str, List[str]]] = []
        for start, end, scopes in self.config.valid_windows():
            if moment <= end:
                continue
            # Sorted scopes: the identity must not depend on the order the same policy
            # happens to list its globs, or a reordered config would re-open a spent window.
            key = f"{start:.6f}|{end:.6f}|{','.join(sorted(scopes))}"
            if key not in self.accepted_windows:
                pending.append((key, scopes))
        if not pending:
            # The common case: no window has closed, so do not walk the tree at all.
            return []

        accepted: List[Dict[str, object]] = []
        current = {str(path): path for path in self._iter_watched_files()}

        for key, scopes in pending:
            touched: List[str] = []
            permissions: List[Dict[str, str]] = []
            for pstr, fp in current.items():
                if not window_scope_matches(scopes, pstr):
                    continue
                try:
                    st = fp.stat()
                    digest = sha256_file(fp)
                    ent = file_entropy(fp)
                except OSError:
                    continue
                base = self.baseline.get(pstr)
                mode_changed = base is not None and (st.st_mode & 0o7777) != (base.mode & 0o7777)
                ownership_changed = base is not None and (
                    (base.uid >= 0 and base.uid != st.st_uid)
                    or (base.gid >= 0 and base.gid != st.st_gid)
                )
                if (
                    base is not None
                    and base.sha256 == digest
                    and base.mtime_ns == st.st_mtime_ns
                    and not mode_changed
                    and not ownership_changed
                ):
                    continue
                if not self._window_accepts_state(fp, st, base, ent):
                    continue
                if mode_changed:
                    permissions.append(
                        {
                            "path": pstr,
                            "from": oct(base.mode & 0o7777),
                            "to": oct(st.st_mode & 0o7777),
                        }
                    )
                snap_name = base.snapshot_file if base else None
                if st.st_size <= self.config.max_snapshot_file_bytes:
                    snap_name = f"{digest}.zlib"
                    try:
                        self._store_snapshot(fp, digest)
                    except OSError:
                        pass
                self.baseline[pstr] = FileBaselineEntry(
                    path=pstr,
                    sha256=digest,
                    size=st.st_size,
                    mode=st.st_mode,
                    mtime=st.st_mtime,
                    entropy=ent,
                    snapshot_file=snap_name,
                    is_canary=base.is_canary if base else False,
                    dev=st.st_dev,
                    inode=st.st_ino,
                    mtime_ns=st.st_mtime_ns,
                    uid=st.st_uid,
                    gid=st.st_gid,
                )
                self._hash_cache[pstr] = (self._stat_key(st), digest)
                touched.append(pstr)

            # A window that closed also accepts files removed inside it. Otherwise the
            # removal re-alerts as file_deleted every cycle forever, which is the deferral
            # bug the content acceptance already fixed.
            deleted: List[Dict[str, str]] = []
            for pstr, base in list(self.baseline.items()):
                if pstr in current or not window_scope_matches(scopes, pstr):
                    continue
                if base.is_canary:
                    # A decoy is never tolerated: its removal stays the CRITICAL tripwire it
                    # is, instead of being explained away by a deploy window.
                    continue
                self.baseline.pop(pstr, None)
                self._hash_cache.pop(pstr, None)
                # The snapshot is deliberately kept: the audit entry names it, so the bytes
                # of a removed file remain recoverable after the baseline forgets the path.
                deleted.append(
                    {
                        "path": pstr,
                        "snapshot_file": base.snapshot_file or "",
                        # Enough to restore it later, like a role-accepted removal.
                        "sha256": base.sha256,
                        "mode": base.mode & 0o7777,
                    }
                )

            self.accepted_windows.add(key)
            # Recorded even when nothing changed: the acceptance itself is the decision that
            # has to survive a restart, and the engine persists the baseline when this list
            # is non-empty. Returning only windows with paths would leave a quiet one to be
            # re-decided later, when it could swallow an edit made after it closed.
            accepted.append(
                {
                    "window": key,
                    "paths": touched,
                    "permissions": permissions,
                    "deleted": deleted,
                }
            )

        if accepted:
            self.merkle_baseline = build_merkle_snapshot(
                {k: v.sha256 for k, v in self.baseline.items()}
            )
        return accepted

    def _window_accepts_state(
        self,
        fp: Path,
        st: os.stat_result,
        base: Optional[FileBaselineEntry],
        ent: float,
    ) -> bool:
        """Whether acceptance may move the baseline onto this file's current state.

        Used by a closing maintenance window and by explicit ``accept``: accepting is
        irreversible, so it errs towards keeping the signal. A decoy, payload bytes, a
        ransomware-shaped rewrite, a setuid/setgid bit the baseline did not grant, or an
        ownership change stays outside the baseline and keeps alerting. A clean new file
        is folded even if it is executable — a build inside the window is a deploy, and
        ``ben_build_executable`` is the corpus case that says so.
        """
        if base is not None:
            if base.is_canary:
                return False
            # 0o7000 is setuid/setgid/sticky only. Masking execute bits here (or in
            # inspect) makes an executable baseline match its own mask, so a real
            # setuid addition never compares as new.
            if bool((st.st_mode & 0o7000) and not (base.mode & 0o7000)):
                return False
            if (
                (base.uid >= 0 and base.uid != st.st_uid)
                or (base.gid >= 0 and base.gid != st.st_gid)
            ):
                # Ownership is evidence, like a decoy or a payload: a window folds the
                # state a deploy produced, not a change of who controls the file.
                return False
            if ent >= self.config.ransomware_entropy_threshold and (ent - base.entropy) >= 1.0:
                return False
            try:
                if analyze_file_histology(fp, baseline_entropy=base.entropy).is_partial_encryption:
                    return False
            except OSError:
                return False
        return not self.tlr.scan_file(fp)

    def _tolerated_fold_candidates(self) -> List[Dict[str, Any]]:
        """Tolerated changes that pass the acceptance gates and would be folded."""
        candidates: List[Dict[str, Any]] = []
        for entry in self.last_tolerated_paths:
            pstr = entry.get("path", "")
            allowed_by = entry.get("allowed_by", "")
            if not pstr or allowed_by == "maintenance_window":
                continue
            fp = Path(pstr)
            base = self.baseline.get(pstr)
            try:
                st = fp.stat()
                digest = sha256_file(fp)
                ent = file_entropy(fp)
            except OSError:
                # Gone between the scan and the acceptance: the next cycle reports it.
                continue
            if base is not None and base.sha256 == digest:
                continue
            if not self._window_accepts_state(fp, st, base, ent):
                # Tolerated by a role is not the same as safe to bless: a volatile path
                # can hold encrypted bytes or a known payload. Leave it diverged so the
                # next inspect keeps its CRITICAL signal.
                continue
            snap_name = base.snapshot_file if base else None
            stores_snapshot = st.st_size <= self.config.max_snapshot_file_bytes
            if stores_snapshot:
                snap_name = f"{digest}.zlib"
            candidates.append(
                {
                    "fp": fp,
                    "st": st,
                    "digest": digest,
                    "stores_snapshot": stores_snapshot,
                    "entry": FileBaselineEntry(
                        path=pstr,
                        sha256=digest,
                        size=st.st_size,
                        mode=base.mode if base else st.st_mode,
                        mtime=st.st_mtime,
                        entropy=ent,
                        snapshot_file=snap_name,
                        is_canary=base.is_canary if base else False,
                        dev=st.st_dev,
                        inode=st.st_ino,
                        mtime_ns=st.st_mtime_ns,
                        # Like mode: accepting tolerated drift folds content, not ownership.
                        uid=base.uid if base else st.st_uid,
                        gid=base.gid if base else st.st_gid,
                    ),
                    "record": {
                        "path": pstr,
                        "role": allowed_by,
                        "change": str(entry.get("change", "modified")),
                        "previous_sha256": base.sha256 if base else "",
                        "sha256": digest,
                        "snapshot_file": snap_name or "",
                    },
                }
            )
        return candidates

    def plan_tolerated_drift(self) -> Tuple[List[Dict[str, str]], str]:
        """The diff ``accept`` would fold, and the Merkle root that would result.

        Read-only: candidates are computed in memory. No snapshot is written and no
        baseline entry or audit record is changed; ``accept_tolerated_drift`` applies the
        same candidates for real.
        """
        candidates = self._tolerated_fold_candidates()
        proposed = dict(self.baseline)
        for candidate in candidates:
            proposed[candidate["entry"].path] = candidate["entry"]
        root = build_merkle_snapshot(
            {path: entry.sha256 for path, entry in proposed.items()}
        ).root
        return [candidate["record"] for candidate in candidates], root

    def accept_tolerated_drift(self) -> List[Dict[str, str]]:
        """Fold the tolerated drift that passes the acceptance gates into the baseline.

        Only role-authorized changes move. Entries whose ``allowed_by`` is a maintenance
        window are skipped: the window accepts its own state when it closes, and folding a
        running deploy early would bless changes the operator has not finished making.
        Permission bits keep their baseline value here too — a chmod is a finding, not
        drift — while a new file carries its own mode.
        """
        folded: List[Dict[str, str]] = []
        for candidate in self._tolerated_fold_candidates():
            if candidate["stores_snapshot"]:
                try:
                    self._store_snapshot(candidate["fp"], candidate["digest"])
                except OSError:
                    pass
            entry = candidate["entry"]
            self.baseline[entry.path] = entry
            self._hash_cache[entry.path] = (
                self._stat_key(candidate["st"]),
                candidate["digest"],
            )
            folded.append(candidate["record"])
        if folded:
            self.merkle_baseline = build_merkle_snapshot(
                {k: v.sha256 for k, v in self.baseline.items()}
            )
        return folded

    def register_entry(self, entry: FileBaselineEntry) -> None:
        """Re-attach a restored file to the baseline so the next scan sees it tracked."""
        self.baseline[entry.path] = entry
        self._hash_cache.pop(entry.path, None)
        self.merkle_baseline = build_merkle_snapshot(
            {k: v.sha256 for k, v in self.baseline.items()}
        )

    def prune_accepted_deletions(self) -> List[Dict[str, Any]]:
        """Drop baseline entries whose removal the ``prunable`` role allowed.

        Called by the engine right after ``inspect()``: the entry leaves the signed baseline
        (so the next cycle is quiet) while its snapshot and the audit entry keep the content
        recoverable, including what is needed to restore it later. Returns what was pruned,
        for that audit entry.
        """
        pruned = self.last_accepted_deletions
        for entry in pruned:
            self.baseline.pop(entry["path"], None)
            self._hash_cache.pop(entry["path"], None)
        self.last_accepted_deletions = []
        if pruned:
            self.merkle_baseline = build_merkle_snapshot(
                {k: v.sha256 for k, v in self.baseline.items()}
            )
        return pruned

    def inspect(self, persist: bool = True) -> Tuple[List[InnateSignal], Dict[str, float], str]:
        signals: List[InnateSignal] = []
        current_files = {str(p): p for p in self._iter_watched_files()}
        current_hashes: Dict[str, str] = {}
        current_stats: Dict[str, os.stat_result] = {}

        # Incremental attestation: trust a file's last hash while (dev, inode, mtime_ns,
        # size) is unchanged, and re-hash everything on a periodic full sweep so an
        # attacker who rewrites content and restores mtime/size is still caught.
        now = time.time()
        # An empty in-process cache is *not* a reason to sweep: a fresh process (the
        # one-shot ``scan`` command) still reuses the stat identity recorded in the
        # signed baseline. A missing/stale sweep marker does force one.
        force_full = (
            not self.config.incremental_hashing
            or (now - self._last_full_sweep) >= self.config.full_sweep_interval_sec
        )
        hashed = 0
        reused = 0

        for pstr, fp in current_files.items():
            try:
                st = fp.stat()
            except OSError:
                continue
            current_stats[pstr] = st
            key = self._stat_key(st)

            if not force_full:
                base = self.baseline.get(pstr)
                if (
                    base is not None
                    and base.dev == key[0]
                    and base.inode == key[1]
                    and base.mtime_ns == key[2]
                    and base.size == key[3]
                ):
                    current_hashes[pstr] = base.sha256
                    self._hash_cache[pstr] = (key, base.sha256)
                    reused += 1
                    continue
                cached = self._hash_cache.get(pstr)
                if cached is not None and cached[0] == key:
                    current_hashes[pstr] = cached[1]
                    reused += 1
                    continue

            try:
                digest = sha256_file(fp)
            except OSError:
                continue
            current_hashes[pstr] = digest
            self._hash_cache[pstr] = (key, digest)
            hashed += 1

        if force_full and persist:
            self._last_full_sweep = now
            self._save_sweep_state()
        if len(self._hash_cache) > len(current_files) * 2 + 1024:
            self._hash_cache = {
                key: value for key, value in self._hash_cache.items() if key in current_files
            }
        self.last_hashes_computed = hashed
        self.last_hashes_reused = reused
        self.last_full_sweep = force_full

        current_merkle = build_merkle_snapshot(current_hashes)
        roots_match, modified_paths, deleted_paths, added_paths = diff_merkle_snapshots(
            self.merkle_baseline, current_merkle
        )

        modified_count = len(modified_paths) + len(deleted_paths)
        high_entropy_mods = 0
        max_entropy_delta = 0.0
        exec_drops = 0
        canary_tripped = 0
        # The list is the single record of what was tolerated; the count is its length.
        self.last_tolerated_paths = []
        self.last_accepted_deletions = []

        for pstr, base in self.baseline.items():
            if pstr not in current_files or pstr in modified_paths or pstr in deleted_paths:
                continue
            st = current_stats.get(pstr)
            if st is None:
                continue
            if (st.st_mode & 0o7777) != (base.mode & 0o7777):
                escalated = bool((st.st_mode & 0o7000) and not (base.mode & 0o7000))
                perm_kind = "permission_escalation" if escalated else "permission_changed"
                signals.append(
                    InnateSignal(
                        layer="file_integrity",
                        kind=perm_kind,
                        severity="CRITICAL" if escalated else "MEDIUM",
                        target=pstr,
                        detail=f"Mode changed {oct(base.mode & 0o7777)} -> {oct(st.st_mode & 0o7777)}",
                        signature=signal_signature("file_integrity", perm_kind, pstr),
                        danger_score=0.70 if escalated else 0.30,
                        metadata={"baseline_mode": base.mode, "new_mode": st.st_mode},
                    )
                )
            if (base.uid >= 0 and base.uid != st.st_uid) or (
                base.gid >= 0 and base.gid != st.st_gid
            ):
                # A protected file changing hands is persistence, not housekeeping: the
                # new owner can rewrite it without touching its bytes or mode.
                signals.append(
                    InnateSignal(
                        layer="file_integrity",
                        kind="ownership_changed",
                        severity="HIGH",
                        target=pstr,
                        detail=(
                            f"Ownership changed {base.uid}:{base.gid} -> "
                            f"{st.st_uid}:{st.st_gid}"
                        ),
                        signature=signal_signature("file_integrity", "ownership_changed", pstr),
                        danger_score=0.55,
                        metadata={
                            "baseline_uid": base.uid,
                            "baseline_gid": base.gid,
                            "uid": st.st_uid,
                            "gid": st.st_gid,
                        },
                    )
                )

        if not roots_match:
            for pstr in deleted_paths:
                base = self.baseline[pstr]
                role = self.config.path_role(pstr)
                if base.is_canary:
                    # First, before any role or window: a decoy is a tripwire, and no
                    # policy may explain its removal away.
                    canary_tripped += 1
                    signals.append(
                        InnateSignal(
                            layer="polymorphic_honeymesh",
                            kind="honeymesh_deleted",
                            severity="CRITICAL",
                            target=pstr,
                            detail=f"POLYMORPHIC HONEY-MESH DECOY DELETED: {Path(pstr).name}",
                            signature=signal_signature("polymorphic_honeymesh", "honeymesh_deleted", pstr),
                            danger_score=1.0,
                            metadata={"baseline_sha256": base.sha256, "snapshot_file": base.snapshot_file},
                        )
                    )
                elif role in self.config.deletion_roles:
                    # Standing authorization wins over a temporary window: the removal is
                    # accepted now (and audited) instead of being deferred to the window's
                    # close, which would only repeat the same decision later.
                    self.last_accepted_deletions.append(
                        {
                            "path": pstr,
                            "role": role,
                            "snapshot_file": base.snapshot_file or "",
                            # Carried into the audit entry so the removal stays restorable
                            # after the baseline entry that held them is gone.
                            "sha256": base.sha256,
                            "mode": base.mode & 0o7777,
                        }
                    )
                elif self.config.in_maintenance_window(pstr, now):
                    # A window tolerates the removal while it is open, but it is still shown:
                    # deletion is the one change that should never be silent.
                    signals.append(
                        InnateSignal(
                            layer="file_integrity",
                            kind="file_deleted_during_maintenance",
                            severity="LOW",
                            target=pstr,
                            detail=f"File removed inside a declared maintenance window: {pstr}",
                            signature=signal_signature(
                                "file_integrity", "file_deleted_during_maintenance", pstr
                            ),
                            danger_score=0.30,
                            metadata={"baseline_sha256": base.sha256, "snapshot_file": base.snapshot_file},
                        )
                    )
                else:
                    signals.append(
                        InnateSignal(
                            layer="file_integrity",
                            kind="file_deleted",
                            severity="HIGH",
                            target=pstr,
                            detail=f"Protected file deleted: {pstr}",
                            signature=signal_signature("file_integrity", "file_deleted", pstr),
                            danger_score=0.55,
                            metadata={"baseline_sha256": base.sha256, "snapshot_file": base.snapshot_file},
                        )
                    )

            for pstr in modified_paths:
                base = self.baseline[pstr]
                fp = Path(pstr)
                digest = current_hashes[pstr]
                try:
                    ent = file_entropy(fp)
                except OSError:
                    ent = 0.0
                ent_delta = max(0.0, ent - base.entropy)
                max_entropy_delta = max(max_entropy_delta, ent_delta)

                if base.is_canary:
                    canary_tripped += 1
                    signals.append(
                        InnateSignal(
                            layer="polymorphic_honeymesh",
                            kind="honeymesh_tampered",
                            severity="CRITICAL",
                            target=pstr,
                            detail=f"POLYMORPHIC HONEY-MESH DECOY MODIFIED: {fp.name} (zero-FP intruder trap)",
                            signature=signal_signature("polymorphic_honeymesh", "honeymesh_tampered", pstr),
                            danger_score=1.0,
                            metadata={"new_sha256": digest, "baseline_sha256": base.sha256, "snapshot_file": base.snapshot_file},
                        )
                    )
                    continue

                is_high_ent = ent >= self.config.ransomware_entropy_threshold and ent_delta >= 1.0
                hist = analyze_file_histology(fp, baseline_entropy=base.entropy)

                if is_high_ent:
                    high_entropy_mods += 1
                    signals.append(
                        InnateSignal(
                            layer="file_integrity",
                            kind="file_encrypted_tamper",
                            severity="CRITICAL",
                            target=pstr,
                            detail=f"Full high-entropy encryption on {pstr} ({base.entropy:.2f} -> {ent:.2f})",
                            signature=signal_signature("file_integrity", "file_encrypted_tamper", pstr),
                            danger_score=0.85,
                            metadata={"new_sha256": digest, "baseline_sha256": base.sha256, "snapshot_file": base.snapshot_file},
                        )
                    )
                elif hist.is_partial_encryption:
                    high_entropy_mods += 1
                    signals.append(
                        InnateSignal(
                            layer="micro_histology",
                            kind="partial_ransomware_histology",
                            severity="CRITICAL",
                            target=pstr,
                            detail=hist.reason,
                            signature=signal_signature("micro_histology", "partial_ransomware_histology", pstr),
                            danger_score=0.90,
                            metadata={
                                "new_sha256": digest,
                                "baseline_sha256": base.sha256,
                                "snapshot_file": base.snapshot_file,
                                "encrypted_block_ratio": hist.encrypted_block_ratio,
                                "min_block_chi2": hist.min_block_chi2,
                                "header_magic_corrupted": hist.header_magic_corrupted,
                            },
                        )
                    )
                else:
                    role = self.config.path_role(pstr)
                    if role in (ROLE_VOLATILE, ROLE_PRUNABLE) or (
                        role == ROLE_APPEND_ONLY
                        and appended_without_rewrite(fp, base.size, base.sha256)
                    ):
                        # Authorized content change: the path was declared mutable, or it is
                        # append-only and only grew. The entropy and histology gates already
                        # ran above and TLR still scans the bytes below, so a volatile path
                        # cannot be used to hide encryption or a known payload.
                        self.last_tolerated_paths.append(
                            {"path": pstr, "allowed_by": role, "change": "modified"}
                        )
                    elif self.config.in_maintenance_window(pstr, now):
                        self.last_tolerated_paths.append(
                            {
                                "path": pstr,
                                "allowed_by": "maintenance_window",
                                "change": "modified",
                            }
                        )
                        signals.append(
                            InnateSignal(
                                layer="file_integrity",
                                kind="file_modified_during_maintenance",
                                severity="LOW",
                                target=pstr,
                                detail=f"Content changed inside a declared maintenance window: {pstr}",
                                signature=signal_signature(
                                    "file_integrity", "file_modified_during_maintenance", pstr
                                ),
                                danger_score=0.15,
                                metadata={"new_sha256": digest, "baseline_sha256": base.sha256, "snapshot_file": base.snapshot_file},
                            )
                        )
                    else:
                        signals.append(
                            InnateSignal(
                                layer="file_integrity",
                                kind="file_modified",
                                severity="HIGH",
                                target=pstr,
                                detail=f"Merkle-flagged tampering on {pstr} (entropy {base.entropy:.2f} -> {ent:.2f})",
                                signature=signal_signature("file_integrity", "file_modified", pstr),
                                danger_score=0.60,
                                metadata={"new_sha256": digest, "baseline_sha256": base.sha256, "snapshot_file": base.snapshot_file},
                            )
                        )
                signals.extend(self.tlr.scan_file(fp))

            for pstr in added_paths:
                fp = Path(pstr)
                digest = current_hashes[pstr]
                try:
                    st = fp.stat()
                    ent = file_entropy(fp)
                except OSError:
                    continue
                tlr_hits = self.tlr.scan_file(fp)
                is_exec = bool(st.st_mode & 0o111) or fp.suffix.lower() in {
                    ".sh", ".py", ".php", ".exe", ".dll", ".so", ".elf", ".bat", ".ps1", ".jsp"
                }
                # A creation is authorized when the operator declared the directory mutable
                # (and the new file is not itself executable) or a maintenance window covers
                # it. A TLR hit always overrides that: known payload bytes are never
                # authorized, whichever path they land in.
                authorized_drop = not tlr_hits and (
                    (
                        self.config.path_role(pstr) in (ROLE_VOLATILE, ROLE_PRUNABLE)
                        and not (st.st_mode & 0o111)
                    )
                    or self.config.in_maintenance_window(pstr, now)
                )
                if authorized_drop:
                    # The operator declared this directory mutable, so a new non-executable
                    # file with clean bytes is expected operator activity, not a signal.
                    role_now = self.config.path_role(pstr)
                    # Name what actually authorized the drop. ``append_only`` does not
                    # allow creation, so a window covering an append-only path is the
                    # reason; reporting the role there would credit a rule that refuses
                    # the very change it is said to allow.
                    allowed_by = (
                        role_now
                        if role_now in (ROLE_VOLATILE, ROLE_PRUNABLE)
                        and not (st.st_mode & 0o111)
                        else "maintenance_window"
                    )
                    self.last_tolerated_paths.append(
                        {"path": pstr, "allowed_by": allowed_by, "change": "created"}
                    )
                    continue
                if is_exec or tlr_hits:
                    exec_drops += 1
                    drop_kind = "rogue_executable_dropped"
                    severity = "CRITICAL" if tlr_hits else "HIGH"
                    score = 0.90 if tlr_hits else 0.65
                else:
                    drop_kind, severity, score = "unknown_file_created", "MEDIUM", 0.30
                detail = (
                    f"New file in an authorized mutable path: {pstr}"
                    if authorized_drop
                    else f"Unexpected file created in protected zone: {pstr}"
                )
                signals.append(
                    InnateSignal(
                        layer="file_integrity",
                        kind=drop_kind,
                        severity=severity,
                        target=pstr,
                        detail=detail,
                        signature=signal_signature("file_integrity", drop_kind, pstr),
                        danger_score=score,
                        metadata={"new_sha256": digest, "is_executable": is_exec, "entropy": ent},
                    )
                )
                signals.extend(tlr_hits)

        if high_entropy_mods >= self.config.ransomware_burst_count:
            signals.append(
                InnateSignal(
                    layer="file_integrity",
                    kind="ransomware_burst",
                    severity="CRITICAL",
                    target=",".join(self.config.watch_paths),
                    detail=f"Ransomware high-entropy burst: {high_entropy_mods} files encrypted simultaneously",
                    signature=f"ransomware_burst:{high_entropy_mods}",
                    danger_score=1.0,
                    metadata={"encrypted_count": high_entropy_mods},
                )
            )

        metrics = {
            "file_mod_rate": min(1.0, modified_count / max(1, len(self.baseline) or 1)),
            "file_entropy_delta": min(1.0, max_entropy_delta / 8.0),
            "exec_drop_rate": min(1.0, exec_drops / 5.0),
            "canary_alert": 1.0 if canary_tripped > 0 else 0.0,
            # A gauge of files whose current state the policy tolerates, not a per-cycle
            # delta: the baseline is not rewritten for them until the next train().
            "tolerated_files": float(len(self.last_tolerated_paths)),
            "hashes_computed": float(hashed),
            "hash_cache_hits": float(reused),
            "full_sweep": 1.0 if force_full else 0.0,
        }
        return signals, metrics, current_merkle.root


@dataclass(frozen=True)
class ProcessRecord:
    """One process as observed by a snapshot, with the identity needed for containment."""

    pid: int
    cmd: str
    exe: str = ""
    comm: str = ""
    start_time: str = ""
    # The causal-topology rules need the process tree, not just a command line. Every
    # backend fills the parent edge from the same kernel field.
    ppid: int = 0


@dataclass(frozen=True)
class ProcessIdentity:
    """Identity of a live process, re-read immediately before signalling it."""

    pid: int
    comm: str = ""
    exe: str = ""
    start_time: str = ""


class _MacProcessTable:
    """macOS process enumeration through libproc and sysctl, without spawning ``ps``.

    ``ps -eo`` costs ~20 ms of process start-up and argument formatting every cycle.
    ``proc_listpids``/``proc_pidinfo`` return the pid set, parent, comm and exact start
    time in well under a millisecond, and ``KERN_PROCARGS2`` returns argv. macOS refuses
    both calls for processes owned by another user (EPERM), so those pids are handed back
    to the caller and resolved with a single ``ps -p`` for exactly them. The pid set and
    the argv are the same kernel data ``ps`` reads, so no process is dropped.
    """

    PROC_ALL_PIDS = 1
    PROC_PIDTBSDINFO = 3
    CTL_KERN = 1
    KERN_PROCARGS2 = 49

    class _BsdInfo(ctypes.Structure):
        _fields_ = [
            ("pbi_flags", ctypes.c_uint32),
            ("pbi_status", ctypes.c_uint32),
            ("pbi_xstatus", ctypes.c_uint32),
            ("pbi_pid", ctypes.c_uint32),
            ("pbi_ppid", ctypes.c_uint32),
            ("pbi_uid", ctypes.c_uint32),
            ("pbi_gid", ctypes.c_uint32),
            ("pbi_ruid", ctypes.c_uint32),
            ("pbi_rgid", ctypes.c_uint32),
            ("pbi_svuid", ctypes.c_uint32),
            ("pbi_svgid", ctypes.c_uint32),
            ("rfu_1", ctypes.c_uint32),
            ("pbi_comm", ctypes.c_char * 16),
            ("pbi_name", ctypes.c_char * 32),
            ("pbi_nfiles", ctypes.c_uint32),
            ("pbi_pgid", ctypes.c_uint32),
            ("pbi_pjobc", ctypes.c_uint32),
            ("e_tdev", ctypes.c_uint32),
            ("e_tpgid", ctypes.c_uint32),
            ("pbi_nice", ctypes.c_int32),
            ("pbi_start_tvsec", ctypes.c_uint64),
            ("pbi_start_tvusec", ctypes.c_uint64),
        ]

    def __init__(self) -> None:
        self._libproc = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
        self._libc = ctypes.CDLL("/usr/lib/libc.dylib", use_errno=True)
        self._libproc.proc_pidinfo.argtypes = [
            ctypes.c_int, ctypes.c_int, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_int
        ]
        self._libproc.proc_pidinfo.restype = ctypes.c_int
        self._libproc.proc_pidpath.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
        self._libproc.proc_pidpath.restype = ctypes.c_int
        self._libc.sysctl.argtypes = [
            ctypes.POINTER(ctypes.c_int),
            ctypes.c_uint,
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_size_t),
            ctypes.c_void_p,
            ctypes.c_size_t,
        ]
        self._libc.sysctl.restype = ctypes.c_int
        self._info_size = ctypes.sizeof(self._BsdInfo)

    def pids(self) -> List[int]:
        needed = self._libproc.proc_listpids(self.PROC_ALL_PIDS, 0, None, 0)
        if needed <= 0:
            return []
        buffer = (ctypes.c_int * (needed // ctypes.sizeof(ctypes.c_int) + 64))()
        used = self._libproc.proc_listpids(
            self.PROC_ALL_PIDS, 0, buffer, ctypes.sizeof(buffer)
        )
        return [pid for pid in buffer[: max(0, used // ctypes.sizeof(ctypes.c_int))] if pid > 0]

    def _info(self, pid: int) -> Optional["_MacProcessTable._BsdInfo"]:
        info = self._BsdInfo()
        if self._libproc.proc_pidinfo(
            pid, self.PROC_PIDTBSDINFO, 0, ctypes.byref(info), self._info_size
        ) != self._info_size:
            return None
        return info

    def _exe(self, pid: int) -> str:
        """Executable path, so the /tmp-origin rule has the same input as on Linux."""
        buffer = ctypes.create_string_buffer(4096)
        if self._libproc.proc_pidpath(pid, buffer, len(buffer)) <= 0:
            return ""
        return buffer.value.decode("utf-8", errors="replace")

    def _argv(self, pid: int) -> Optional[str]:
        mib = (ctypes.c_int * 3)(self.CTL_KERN, self.KERN_PROCARGS2, pid)
        size = ctypes.c_size_t(0)
        if self._libc.sysctl(mib, 3, None, ctypes.byref(size), None, 0) != 0 or size.value <= 4:
            return None
        buffer = ctypes.create_string_buffer(size.value)
        if self._libc.sysctl(mib, 3, buffer, ctypes.byref(size), None, 0) != 0:
            return None
        raw = buffer.raw[: size.value]
        argc = int.from_bytes(raw[:4], "little")
        if argc <= 0:
            return ""
        # Layout: argc, exec path, NUL padding, then argc NUL-terminated arguments,
        # then the environment. Stop after exactly argc arguments: filtering empty
        # fields instead would walk into the environment and match regexes against it.
        body = raw[4:]
        end = body.find(b"\x00")
        if end == -1:
            return ""
        rest = body[end:].lstrip(b"\x00")
        args: List[bytes] = []
        for _ in range(argc):
            end = rest.find(b"\x00")
            if end == -1:
                args.append(rest)
                break
            args.append(rest[:end])
            rest = rest[end + 1 :]
        return b" ".join(args).decode("utf-8", errors="replace").strip()

    def identity(self, pid: int) -> Optional[Tuple[str, str]]:
        """(comm, start epoch) for a readable pid, or None if libproc refuses."""
        info = self._info(pid)
        if info is None:
            return None
        comm = bytes(info.pbi_comm).split(b"\x00", 1)[0].decode("utf-8", errors="replace")
        return comm, str(int(info.pbi_start_tvsec))

    def snapshot(self) -> Tuple[List["ProcessRecord"], List[int]]:
        records: List[ProcessRecord] = []
        unresolved: List[int] = []
        for pid in self.pids():
            info = self._info(pid)
            if info is None:
                unresolved.append(pid)
                continue
            cmd = self._argv(pid)
            if cmd is None:
                unresolved.append(pid)
                continue
            comm = bytes(info.pbi_comm).split(b"\x00", 1)[0].decode("utf-8", errors="replace")
            exe = self._exe(pid)
            if not cmd:
                # argv is empty while the kernel finishes exec (argc has not been published
                # yet) or for a process exec'd with argc 0. Either way it is a live process:
                # fall back to the executable path rather than handing the scan a record with
                # no evidence, which `inspect` would skip.
                if not exe:
                    # No argv and no executable path (another user's process): hand it to the
                    # ps fallback, which at least has the comm name.
                    unresolved.append(pid)
                    continue
                cmd = exe
            records.append(
                ProcessRecord(
                    pid=pid,
                    cmd=cmd,
                    comm=comm,
                    start_time=str(int(info.pbi_start_tvsec)),
                    ppid=int(info.pbi_ppid),
                    exe=exe,
                )
            )
        return records, unresolved


_MAC_TABLE: Optional[_MacProcessTable] = None
_MAC_TABLE_FAILED = False


def _mac_table() -> Optional[_MacProcessTable]:
    """Lazily build the native table; None means the portable ``ps`` path must be used."""
    global _MAC_TABLE, _MAC_TABLE_FAILED
    if _MAC_TABLE is not None or _MAC_TABLE_FAILED:
        return _MAC_TABLE
    if platform.system() != "Darwin":
        _MAC_TABLE_FAILED = True
        return None
    try:
        _MAC_TABLE = _MacProcessTable()
    except (OSError, AttributeError):
        _MAC_TABLE_FAILED = True
        return None
    return _MAC_TABLE


def _lstart_to_epoch(tokens: Sequence[str]) -> str:
    """Canonicalise ``ps -o lstart`` into an epoch string.

    The native table reports ``pbi_start_tvsec``; both paths must produce the same value
    because containment compares a recorded start time against a freshly read one.
    """
    try:
        parsed = time.strptime(" ".join(tokens), "%a %b %d %H:%M:%S %Y")
        return str(int(time.mktime(parsed)))
    except (ValueError, OverflowError):
        return " ".join(tokens)


def _ps_records(pids: Optional[Sequence[int]] = None) -> Optional[List["ProcessRecord"]]:
    """Read the process table with ``ps``, optionally restricted to ``pids``.

    Returns None when ``ps`` could not be run at all, so the caller can tell a failed
    fallback apart from a successful one that happened to match no live process.
    """
    if not shutil.which("ps"):
        return None
    if pids is None:
        argv = ["ps", "-eo", "pid=,ppid=,lstart=,args="]
    else:
        argv = [
            "ps",
            "-p",
            ",".join(str(pid) for pid in pids),
            "-o",
            "pid=,ppid=,lstart=,args=",
        ]
    try:
        out = subprocess.check_output(
            argv,
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=5,
        )
    except (OSError, subprocess.SubprocessError):
        return None

    records: List[ProcessRecord] = []
    for line in out.splitlines():
        # pid, ppid, five lstart tokens, then the full command line. `comm` is derived
        # from argv[0]: macOS truncates a `comm=` column to make room for `args=`, and a
        # truncated executable name would silently break the causal-topology rules.
        fields = line.strip().split(None, 7)
        if len(fields) < 7 or not fields[0].isdigit():
            continue
        try:
            ppid = int(fields[1])
        except ValueError:
            continue
        cmd = fields[7].strip() if len(fields) > 7 else ""
        # `ps` renders a process with no argv as "(comm)" in the args column. That is an
        # executable name, not a command line: unwrap it, or the record carries a
        # placeholder and `comm` gets the parentheses too.
        if cmd.startswith("(") and cmd.endswith(")") and len(cmd) > 2 and " " not in cmd:
            cmd = cmd[1:-1]
        records.append(
            ProcessRecord(
                pid=int(fields[0]),
                cmd=cmd,
                comm=os.path.basename(cmd.split(" ", 1)[0]) if cmd else "",
                start_time=_lstart_to_epoch(fields[2:7]),
                ppid=ppid,
            )
        )
    return records


def _parse_proc_stat(stat_txt: str) -> Optional[Tuple[str, int, str]]:
    """Return ``(comm, ppid, starttime)`` from one ``/proc/<pid>/stat`` line.

    ``comm`` sits in parentheses and may contain spaces or ``)``, so the last ``)`` is
    the delimiter; naive whitespace splitting would corrupt both the name and every field
    after it. Field 22 (starttime) is index 19 after the state field.
    """
    lparen = stat_txt.find("(")
    rparen = stat_txt.rfind(")")
    if lparen == -1 or rparen <= lparen:
        return None
    comm = stat_txt[lparen + 1 : rparen]
    rest = stat_txt[rparen + 1 :].split()
    if not rest:
        return None
    # rest[0] is the state; ppid is field 4, starttime is field 22.
    ppid = int(rest[1]) if len(rest) > 1 and rest[1].isdigit() else 0
    start_time = rest[19] if len(rest) > 19 else ""
    return comm, ppid, start_time


def _read_linux_processes(proc_root: Path) -> List[ProcessRecord]:
    """Read a procfs table; ``proc_root`` is injectable so the Linux path is testable."""
    records: List[ProcessRecord] = []
    try:
        entries = os.listdir(proc_root)
    except OSError:
        return records
    for entry in entries:
        if not entry.isdigit():
            continue
        pid = int(entry)
        pdir = proc_root / entry
        try:
            stat_txt = (pdir / "stat").read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        parsed = _parse_proc_stat(stat_txt)
        if parsed is None:
            continue
        comm, ppid, start_time = parsed
        try:
            cmd = (
                (pdir / "cmdline")
                .read_bytes()
                .replace(b"\x00", b" ")
                .decode("utf-8", errors="replace")
                .strip()
            )
        except OSError:
            # hidepid or a kernel thread: the stat and comm fields still identify it.
            cmd = ""
        if not comm:
            try:
                comm = (pdir / "comm").read_text(encoding="utf-8", errors="replace").strip()
            except OSError:
                comm = ""
        try:
            exe = os.readlink(pdir / "exe")
        except OSError:
            exe = ""
        if not cmd:
            cmd = comm or exe
        comm = comm or os.path.basename(exe)
        if not cmd and not comm:
            continue
        records.append(
            ProcessRecord(
                pid=pid,
                cmd=cmd,
                exe=exe,
                comm=comm,
                start_time=start_time,
                ppid=ppid,
            )
        )
    return records


def read_process_identity(pid: int) -> Optional[ProcessIdentity]:
    """Read the current identity of ``pid``, or None if it no longer exists.

    ``start_time`` is the key discriminator: the kernel never reuses a pid with the same
    start time, so a mismatch proves the pid now belongs to a different process.
    """
    if pid <= 0:
        return None

    if platform.system().lower() == "linux" and Path(f"/proc/{pid}").is_dir():
        pdir = Path("/proc") / str(pid)
        try:
            stat_txt = (pdir / "stat").read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None
        parsed = _parse_proc_stat(stat_txt)
        if parsed is None:
            return None
        comm, _ppid, start_time = parsed
        try:
            exe = os.readlink(pdir / "exe")
        except OSError:
            exe = ""
        return ProcessIdentity(pid=pid, comm=comm, exe=exe, start_time=start_time)

    table = _mac_table()
    if table is not None:
        native = table.identity(pid)
        if native is not None:
            comm, start_time = native
            return ProcessIdentity(pid=pid, comm=comm, exe="", start_time=start_time)

    if not shutil.which("ps"):
        return None
    try:
        out = subprocess.check_output(
            ["ps", "-p", str(pid), "-o", "lstart=,comm="],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=5,
        ).strip()
    except (OSError, subprocess.SubprocessError):
        return None
    tokens = out.split()
    if len(tokens) < 6:
        return None
    return ProcessIdentity(
        pid=pid,
        comm=os.path.basename(" ".join(tokens[5:])),
        exe="",
        start_time=_lstart_to_epoch(tokens[:5]),
    )


_DOWNLOAD_TTL_SEC = 300.0
_MAX_TRACKED_DOWNLOADS = 64
_DOWNLOAD_FLAG_RE = re.compile(
    r"(?:^|\s)(?:-o|--output|-O|--output-document)(?:=|\s+)([^\s;&|]+)", re.I
)
_EXEC_INTERPRETERS = {
    "sh", "bash", "dash", "zsh", "ksh", "csh",
    "python", "python3", "perl", "ruby", "node",
}


def normalize_shell_command(command: str) -> str:
    """Expand the shell substitutions used to hide a command from string rules.

    ``$IFS`` becomes whitespace and undefined variables expand to nothing, matching what
    a shell would do. Single-quoted text is left literal. The result is only used for
    matching; the original command is retained in signal metadata.
    """
    if "$" not in command:
        return command
    out: List[str] = []
    quote = ""
    i = 0
    while i < len(command):
        ch = command[i]
        if quote == "'":
            out.append(ch)
            if ch == "'":
                quote = ""
            i += 1
            continue
        if ch == "\\":
            out.append(ch)
            if i + 1 < len(command):
                out.append(command[i + 1])
                i += 2
            else:
                i += 1
            continue
        if ch == "'" and quote != '"':
            quote = "'"
            out.append(ch)
            i += 1
            continue
        if ch == '"':
            quote = "" if quote == '"' else '"'
            out.append(ch)
            i += 1
            continue
        if ch != "$":
            out.append(ch)
            i += 1
            continue

        if command.startswith("${", i):
            end = command.find("}", i + 2)
            if end == -1:
                out.append(ch)
                i += 1
                continue
            name = command[i + 2 : end]
            if name == "IFS":
                out.append(" ")
            elif re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
                pass  # undefined in this command: a shell expands it to nothing
            else:
                out.append(command[i : end + 1])
            i = end + 1
            continue

        match = re.match(r"\$([A-Za-z_][A-Za-z0-9_]*)", command[i:])
        if match:
            out.append(" " if match.group(1) == "IFS" else "")
            i += len(match.group(0))
            continue
        out.append(ch)
        i += 1

    return " ".join("".join(out).split())


def _download_targets(command: str) -> Set[str]:
    """Files a curl/wget command writes, from its output option."""
    if not re.search(r"\b(?:curl|wget)\b", command, re.I):
        return set()
    targets: Set[str] = set()
    for match in _DOWNLOAD_FLAG_RE.finditer(command):
        target = match.group(1).strip("'\"")
        if target and target != "-":
            targets.add(os.path.normpath(target))
    return targets


def _executes_download(command: str, target: str) -> bool:
    """True when a shell segment starts the downloaded file, directly or via an interpreter."""
    expected = os.path.normpath(target)
    for segment in re.split(r"&&|\|\||[;|]", command):
        tokens = [token.strip("'\"") for token in segment.split()]
        while tokens and tokens[0] in ("exec", "sudo", "nohup", "command"):
            tokens.pop(0)
        if not tokens:
            continue
        if os.path.normpath(tokens[0]) == expected:
            return True
        if (
            tokens[0] in _EXEC_INTERPRETERS
            and len(tokens) > 1
            and os.path.normpath(tokens[1]) == expected
        ):
            return True
    return False


class ProcessWatchdog:
    MALICIOUS_PATTERNS: List[Tuple[str, re.Pattern[str], str, float]] = [
        ("reverse_shell_devtcp", re.compile(r"/dev/tcp/|/dev/udp/", re.I), "CRITICAL", 0.95),
        ("reverse_shell_nc", re.compile(r"\b(nc|ncat|netcat)\b.*(-e\s+/bin/|mkfifo)", re.I), "CRITICAL", 0.95),
        ("encoded_pipe_shell", re.compile(r"base64\s+(-d|--decode).*(\||\|\s*)(sh|bash|zsh)", re.I), "CRITICAL", 0.90),
        ("curl_pipe_shell", re.compile(r"\b(curl|wget)\b.*\|\s*(sh|bash|python)", re.I), "HIGH", 0.80),
        ("python_pty_shell", re.compile(r"pty\.spawn\(['\"]/(bin/sh|bin/bash)", re.I), "CRITICAL", 0.90),
        ("cryptominer_sig", re.compile(r"\b(xmrig|minerd|cpuminer|stratum\+tcp://)", re.I), "HIGH", 0.85),
        ("tmp_executable", re.compile(r"^(/tmp/|/dev/shm/)\S+", re.I), "MEDIUM", 0.45),
    ]

    def __init__(self) -> None:
        self._own_pid = os.getpid()
        self._seen_pids: Set[int] = set()
        self._downloaded_paths: Dict[str, Tuple[int, float]] = {}

    def list_processes(self) -> List[ProcessRecord]:
        if platform.system().lower() == "linux" and Path("/proc").is_dir():
            records = _read_linux_processes(Path("/proc"))
            # An empty procfs read means it was unreadable, not that the host has no
            # processes; give ps a chance rather than reporting an empty table.
            return records or (_ps_records() or [])

        # On macOS, enumerate natively (libproc) and use ps only for the processes the
        # kernel refuses to describe to a non-owner (other users' processes), which is a
        # small, explicit set. Running as root leaves nothing for ps to do at all.
        table = _mac_table()
        if table is not None:
            records, unresolved = table.snapshot()
            if records:
                if unresolved:
                    extra = _ps_records(unresolved)
                    if extra is None:
                        # ps failed outright: take the full table rather than silently
                        # dropping every process libproc would not describe.
                        return _ps_records() or records
                    records.extend(extra)
                return records

        return _ps_records() or []

    def inspect(
        self, procs: Optional[List[ProcessRecord]] = None
    ) -> Tuple[List[InnateSignal], Dict[str, float]]:
        """Score the process table, reusing a snapshot the caller already enumerated."""
        procs = self.list_processes() if procs is None else procs
        signals: List[InnateSignal] = []
        current_pids = {record.pid for record in procs}
        spawned = len(current_pids - self._seen_pids) if self._seen_pids else 0
        self._seen_pids = current_pids
        now = time.monotonic()
        self._downloaded_paths = {
            path: seen
            for path, seen in self._downloaded_paths.items()
            if now - seen[1] <= _DOWNLOAD_TTL_SEC
        }
        scanned: List[Tuple[ProcessRecord, str, str]] = []

        for record in procs:
            pid, cmd, exe_target = record.pid, record.cmd, record.exe
            if pid in (1, self._own_pid):
                continue
            # A process caught mid-exec has an empty argv, not no identity. The executable
            # path is still evidence, and skipping the record would make the process
            # invisible to every rule exactly when it is most interesting.
            normalized = normalize_shell_command(cmd)
            evidence = normalized or cmd or exe_target
            if not evidence:
                continue
            if "aegis_immune" in evidence and any(k in evidence for k in ("guard", "scan", "simulate", "dashboard")):
                continue
            for target in _download_targets(normalized):
                self._downloaded_paths[target] = (pid, now)
            scanned.append((record, normalized, evidence))
            if exe_target and ("memfd:" in exe_target or exe_target.endswith(" (deleted)")):
                sig = hashlib.sha256(f"fileless:{exe_target}:{evidence}".encode()).hexdigest()[:32]
                signals.append(
                    InnateSignal(
                        layer="process_watchdog",
                        kind="fileless_process_exec",
                        severity="CRITICAL",
                        target=f"pid:{pid}",
                        detail=f"Fileless/deleted binary executing (PID {pid}): exe={exe_target}",
                        signature=sig,
                        danger_score=0.92,
                        metadata={
                            "pid": pid,
                            "cmd": evidence[:256],
                            "raw_cmd": cmd[:256],
                            "exe": exe_target,
                            "comm": record.comm,
                            "start_time": record.start_time,
                        },
                    )
                )
                continue
            for kind, regex, severity, score in self.MALICIOUS_PATTERNS:
                if regex.search(evidence):
                    sig = hashlib.sha256(f"{kind}:{evidence}".encode()).hexdigest()[:32]
                    signals.append(
                        InnateSignal(
                            layer="process_watchdog",
                            kind=kind,
                            severity=severity,
                            target=f"pid:{pid}",
                            detail=f"Suspicious process (PID {pid}): {evidence[:140]}",
                            signature=sig,
                            danger_score=score,
                            metadata={
                                "pid": pid,
                                "cmd": evidence[:256],
                                "raw_cmd": cmd[:256],
                                "comm": record.comm,
                                "start_time": record.start_time,
                            },
                        )
                    )
                    break

        if len(self._downloaded_paths) > _MAX_TRACKED_DOWNLOADS:
            for path in list(self._downloaded_paths)[:-_MAX_TRACKED_DOWNLOADS]:
                del self._downloaded_paths[path]

        for record, normalized, evidence in scanned:
            if not normalized:
                continue
            for target, (download_pid, _seen_at) in self._downloaded_paths.items():
                if not _executes_download(normalized, target):
                    continue
                sig = hashlib.sha256(
                    f"download_then_execute:{target}".encode()
                ).hexdigest()[:32]
                signals.append(
                    InnateSignal(
                        layer="process_watchdog",
                        kind="download_then_execute",
                        severity="HIGH",
                        target=f"pid:{record.pid}",
                        detail=(
                            f"Downloaded file executed (PID {record.pid}): {target} "
                            f"(fetched by PID {download_pid})"
                        ),
                        signature=sig,
                        danger_score=0.90,
                        metadata={
                            "pid": record.pid,
                            "path": target,
                            "download_pid": download_pid,
                            "cmd": evidence[:256],
                            "raw_cmd": record.cmd[:256],
                            "start_time": record.start_time,
                        },
                    )
                )
                break

        return signals, {"proc_count": min(1.0, len(procs) / 500.0), "proc_spawn_rate": min(1.0, spawned / 50.0)}


class NetworkSentinel:
    SUSPICIOUS_REMOTE_PORTS: Set[int] = {4444, 1337, 31337, 9001, 9050, 6667, 5555}

    def __init__(self) -> None:
        self.baseline_listeners: Set[int] = set()

    def _read_linux_proc_tcp(self) -> Tuple[Set[int], int, Set[int]]:
        listeners: Set[int] = set()
        established = 0
        suspicious_outbound: Set[int] = set()
        for path in ("/proc/net/tcp", "/proc/net/tcp6"):
            p = Path(path)
            if not p.exists():
                continue
            try:
                lines = p.read_text(encoding="utf-8").splitlines()[1:]
            except OSError:
                continue
            for line in lines:
                cols = line.split()
                if len(cols) < 4:
                    continue
                try:
                    lport = int(cols[1].split(":")[1], 16)
                    rport = int(cols[2].split(":")[1], 16)
                except (IndexError, ValueError):
                    continue
                if cols[3] == "0A":
                    listeners.add(lport)
                elif cols[3] == "01":
                    established += 1
                    if rport in self.SUSPICIOUS_REMOTE_PORTS:
                        suspicious_outbound.add(rport)
        return listeners, established, suspicious_outbound

    def snapshot_network(self) -> Tuple[Set[int], int, Set[int]]:
        if platform.system().lower() == "linux" and Path("/proc/net/tcp").exists():
            return self._read_linux_proc_tcp()
        return set(), 0, set()

    def capture_baseline(self) -> List[int]:
        listeners, _, _ = self.snapshot_network()
        self.baseline_listeners = set(listeners)
        return sorted(self.baseline_listeners)

    def load_baseline(self, ports: List[int]) -> None:
        self.baseline_listeners = set(ports)

    def inspect(self) -> Tuple[List[InnateSignal], Dict[str, float]]:
        listeners, established, susp_out = self.snapshot_network()
        signals: List[InnateSignal] = []
        for port in sorted(listeners - self.baseline_listeners):
            signals.append(
                InnateSignal(
                    layer="network_sentinel",
                    kind="rogue_listener",
                    severity="HIGH",
                    target=f"tcp:{port}",
                    detail=f"Unexpected TCP listening port opened outside baseline: {port}",
                    signature=f"rogue_port:tcp:{port}",
                    danger_score=0.65,
                    metadata={"port": port, "proto": "tcp"},
                )
            )
        for rport in sorted(susp_out):
            signals.append(
                InnateSignal(
                    layer="network_sentinel",
                    kind="suspicious_outbound_c2",
                    severity="CRITICAL",
                    target=f"remote_tcp:{rport}",
                    detail=f"Active outbound connection to high-risk C2/reverse-shell port {rport}",
                    signature=f"c2_port:tcp:{rport}",
                    danger_score=0.88,
                    metadata={"remote_port": rport},
                )
            )
        return signals, {
            "net_listeners": min(1.0, len(listeners) / 64.0),
            "net_established": min(1.0, established / 200.0),
            "net_suspicious": min(1.0, len(susp_out) / 3.0),
        }
