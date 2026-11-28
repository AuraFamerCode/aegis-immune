"""Active Containment & Atomic Self-Healing v4.0: Encrypted Quarantine & Crash-Safe Write-Sync-Replace Rollback."""

from __future__ import annotations

import json
import os
import signal
import tempfile
import time
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

from .config import ImmuneConfig, Posture
from .crypto import seal_bytes, unseal_bytes
from .innate import FileBaselineEntry, InnateSignal, read_process_identity, sha256_file


def _fsync_directory(directory: Path) -> None:
    """Flush a directory entry so an atomic rename survives power loss.

    ``os.replace`` is atomic with respect to readers, but the new directory entry can
    still be lost unless the containing directory is fsynced. Unsupported platforms are
    ignored rather than failing the restore.
    """
    if os.name != "posix":
        return
    try:
        fd = os.open(str(directory), os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


@dataclass
class HealingAction:
    action: str
    target: str
    success: bool
    detail: str
    # Vault file holding the pre-image this action replaced, when one was sealed. The
    # audit entry names it so the removed bytes can be recovered after the restore.
    vault_file: Optional[str] = None


class ImmuneHealer:
    def __init__(self, config: ImmuneConfig, master_key: bytes) -> None:
        self.config = config
        self.master_key = master_key
        self._own_pid = os.getpid()

    def quarantine_file(self, target_path: Path, reason: str) -> HealingAction:
        self.config.ensure_dirs()
        if not target_path.exists():
            return HealingAction("quarantined_encrypted", str(target_path), False, "File no longer exists")
        try:
            raw = target_path.read_bytes()
            digest = sha256_file(target_path)
            sealed = seal_bytes(self.master_key, raw, context="quarantine")
            stamp = int(time.time() * 1000)
            q_name = f"{stamp}_{digest[:12]}_{target_path.name}.aegisvault"
            q_path = self.config.quarantine_dir / q_name
            q_path.write_bytes(sealed)
            try:
                os.chmod(q_path, 0o400)
            except OSError:
                pass

            meta_path = self.config.quarantine_dir / f"{q_name}.meta.json"
            meta_path.write_text(
                json.dumps(
                    {
                        "original_path": str(target_path),
                        "vault_file": q_name,
                        "sha256": digest,
                        "size_bytes": len(raw),
                        "encrypted": True,
                        "reason": reason,
                        "timestamp": time.time(),
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )
            target_path.unlink()
            return HealingAction(
                "quarantined_encrypted",
                str(target_path),
                True,
                f"Sealed into {q_name}",
                vault_file=q_name,
            )
        except OSError as exc:
            return HealingAction("quarantined_encrypted", str(target_path), False, f"Quarantine failed: {exc}")

    def list_quarantine(self) -> List[Dict[str, Any]]:
        if not self.config.quarantine_dir.exists():
            return []
        items: List[Dict[str, Any]] = []
        for meta in sorted(self.config.quarantine_dir.glob("*.meta.json"), reverse=True):
            try:
                items.append(json.loads(meta.read_text(encoding="utf-8")))
            except (OSError, json.JSONDecodeError):
                continue
        return items

    def unseal_quarantined(self, vault_file: str) -> bytes:
        return unseal_bytes(self.master_key, (self.config.quarantine_dir / vault_file).read_bytes(), context="quarantine")

    def _read_snapshot(self, snap_path: Path) -> bytes:
        """Unseal then decompress a snapshot, accepting the pre-encryption plain form."""
        blob = snap_path.read_bytes()
        if blob.startswith(b"AEGIS3"):
            blob = unseal_bytes(self.master_key, blob, context="snapshot")
        return zlib.decompress(blob)

    def restore_from_snapshot(self, entry: FileBaselineEntry) -> HealingAction:
        """
        Crash-safe atomic tissue regeneration:
        Decompress -> write to hidden temp file in target directory -> flush + fsync ->
        chmod -> atomic os.replace() -> verify SHA-256 matches baseline.
        """
        if not entry.snapshot_file:
            return HealingAction("restored_snapshot_atomic", entry.path, False, "No snapshot stored")
        snap_path = self.config.snapshot_dir / entry.snapshot_file
        if not snap_path.exists():
            return HealingAction("restored_snapshot_atomic", entry.path, False, f"Snapshot missing: {snap_path.name}")
        tmp_path: Path | None = None
        try:
            raw = self._read_snapshot(snap_path)
            target = Path(entry.path)
            target.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(dir=str(target.parent), prefix=".aegis_heal_", delete=False) as tf:
                tmp_path = Path(tf.name)
                tf.write(raw)
                tf.flush()
                os.fsync(tf.fileno())
            try:
                os.chmod(tmp_path, entry.mode & 0o7777)
            except OSError:
                pass
            os.replace(str(tmp_path), str(target))
            tmp_path = None
            _fsync_directory(target.parent)
            restored_hash = sha256_file(target)
            if restored_hash != entry.sha256:
                return HealingAction("restored_snapshot_atomic", entry.path, False, "Restored hash mismatch")
            return HealingAction("restored_snapshot_atomic", entry.path, True, f"Atomically restored SHA-256 {restored_hash[:12]}")
        except (OSError, ValueError, zlib.error) as exc:
            if tmp_path and tmp_path.exists():
                try:
                    tmp_path.unlink()
                except OSError:
                    pass
            return HealingAction("restored_snapshot_atomic", entry.path, False, f"Atomic restore failed: {exc}")

    def restore_permissions(self, entry: FileBaselineEntry) -> HealingAction:
        try:
            os.chmod(entry.path, entry.mode & 0o7777)
            return HealingAction("restored_permissions", entry.path, True, f"Reset mode to {oct(entry.mode & 0o7777)}")
        except OSError as exc:
            return HealingAction("restored_permissions", entry.path, False, f"chmod failed: {exc}")

    def neutralize_process(
        self, pid: int, reason: str, expected_start: Optional[str] = None
    ) -> HealingAction:
        """Signal a PID only if it is still the process detection looked at.

        Detection snapshots a PID, but containment runs afterwards, so the PID may have
        been recycled. ``start_time`` is the whole identity check: the kernel fixes it at
        fork, so a reused PID has a different one, while a legitimate exec keeps it
        (comm and exe may legitimately change). Comparing comm/exe instead only proves
        "same kind of process", so without a start time containment is refused.
        """
        if pid <= 1 or pid == self._own_pid:
            return HealingAction("protected_pid", f"pid:{pid}", False, "Refused to signal protected PID")

        current = read_process_identity(pid)
        if current is None:
            return HealingAction(
                "refused_pid_gone",
                f"pid:{pid}",
                False,
                f"PID no longer exists; refusing to signal ({reason})",
            )

        if not expected_start:
            return HealingAction(
                "refused_no_identity",
                f"pid:{pid}",
                False,
                f"No recorded start time for PID {pid}; refusing to signal an "
                f"unverifiable target ({reason})",
            )
        if expected_start != current.start_time:
            return HealingAction(
                "refused_pid_reuse",
                f"pid:{pid}",
                False,
                f"PID identity changed: recorded start={expected_start!r}, now "
                f"start={current.start_time!r} comm={current.comm!r} ({reason})",
            )

        sig = signal.SIGKILL if self.config.posture == Posture.LOCKDOWN else signal.SIGSTOP
        action_name = "killed_pid" if sig == signal.SIGKILL else "suspended_pid"
        try:
            os.kill(pid, sig)
            return HealingAction(action_name, f"pid:{pid}", True, f"Sent {sig.name} ({reason})")
        except OSError as exc:
            return HealingAction(action_name, f"pid:{pid}", False, f"Signal failed: {exc}")

    def respond(self, signal_item: InnateSignal, baseline: Dict[str, FileBaselineEntry]) -> List[HealingAction]:
        if self.config.posture == Posture.MONITOR:
            return [HealingAction("monitored_only", signal_item.target, True, f"Posture=monitor; logged {signal_item.kind}")]

        actions: List[HealingAction] = []
        target_path = Path(signal_item.target)
        entry = baseline.get(signal_item.target)

        if signal_item.layer in ("file_integrity", "polymorphic_honeymesh", "micro_histology"):
            if signal_item.kind in ("file_modified", "file_encrypted_tamper", "partial_ransomware_histology", "honeymesh_tampered"):
                actions.append(self.quarantine_file(target_path, signal_item.detail))
                if entry:
                    actions.append(self.restore_from_snapshot(entry))
            elif signal_item.kind in ("file_deleted", "honeymesh_deleted") and entry:
                actions.append(self.restore_from_snapshot(entry))
            elif signal_item.kind in ("permission_escalation", "permission_changed") and entry:
                actions.append(self.restore_permissions(entry))
            elif signal_item.kind == "rogue_executable_dropped":
                actions.append(self.quarantine_file(target_path, signal_item.detail))

        elif signal_item.layer == "tlr_payload":
            if target_path.exists():
                actions.append(self.quarantine_file(target_path, signal_item.detail))
                if entry:
                    actions.append(self.restore_from_snapshot(entry))

        elif signal_item.layer in ("process_watchdog", "causal_topology") and signal_item.severity in ("HIGH", "CRITICAL"):
            pid = signal_item.metadata.get("pid")
            if isinstance(pid, int):
                start = signal_item.metadata.get("start_time")
                actions.append(
                    self.neutralize_process(
                        pid,
                        signal_item.kind,
                        expected_start=str(start) if start else None,
                    )
                )

        return actions
