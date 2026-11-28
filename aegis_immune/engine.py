"""AegisImmuneSystem v4.0: Unified Orchestrator with Histology, Circadian C2 Sentinel, Kill-Chain & Atomic Healing."""

from __future__ import annotations

import hashlib
import json
import signal
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from .adaptive import (
    FEATURE_NAMES,
    AdaptiveAssessment,
    CytokineCorrelator,
    VariableRadiusThymus,
    build_feature_vector,
    sample_host_vitals,
)
from .alerting import AlertDispatcher
from .circadian import BeaconAssessment, CircadianBeaconSentinel
from .config import ImmuneConfig, PolicyIntegrityError, normalize_window_scopes
from .crypto import derive_subkey, sign_bytes, verify_signature
from .germinal import EvolutionSummary, GerminalCenter
from .healing import HealingAction, ImmuneHealer
from .homeostasis import AllostasisReport, PredictiveAllostasis
from .innate import (
    FileBaselineEntry,
    FileIntegrityBarrier,
    InnateSignal,
    NetworkSentinel,
    ProcessWatchdog,
    file_entropy,
    sha256_file,
    signal_signature,
)
from .killchain import KillChainAlert, KillChainAutomaton
from .memory import ImmuneMemory
from .swarm import export_vaccine_bundle, import_vaccine_bundle
from .topology import CausalTopologyGuard, ProcessNode


# How many tolerated paths `status` carries. A rewritten asset tree can be huge; the count
# stays exact while the list is capped, and `tolerated_paths_truncated` is derived from the
# two rather than stored, so they cannot disagree.
TOLERATED_PATHS_LIMIT = 100
# How many recent tolerated-set changes `status` carries. The audit chain is the full
# record; status is a poll surface, so it shows the latest few rather than growing forever.
TOLERATED_DRIFT_HISTORY_LIMIT = 5
# Same reasoning as tolerated paths: the count is exact, the list is bounded so a long
# history of authorized removals does not grow every poll and every dashboard render.
ACCEPTED_DELETIONS_LIMIT = 100
TOLERATED_EMPTY = {"files": 0, "paths": []}
# Bumped with the entry shape: a row from the previous shape would otherwise be served
# without its `allowed_by`, which reads as a role that does not exist.
TOLERATED_STATE_KEY = "tolerated_v2"
# Healing actions that change the watched tree rather than the process table. Only these
# are reported as "the engine modified the tree".
TREE_MODIFYING_ACTIONS = frozenset(
    {"quarantined_encrypted", "restored_snapshot_atomic", "restored_permissions"}
)


@dataclass
class ImmuneCycleReport:
    timestamp: float
    threat_level: str
    cytokine_score: float
    merkle_root: str
    merkle_intact: bool
    innate_signals: List[InnateSignal] = field(default_factory=list)
    memory_hits: List[str] = field(default_factory=list)
    adaptive: Optional[AdaptiveAssessment] = None
    allostasis: Optional[AllostasisReport] = None
    killchain: Optional[KillChainAlert] = None
    beacons: List[BeaconAssessment] = field(default_factory=list)
    healing_actions: List[HealingAction] = field(default_factory=list)
    # Whether the response path ran at all, and which watched paths it changed. With
    # auto-heal off both stay empty/False even when signals are present.
    auto_heal: bool = False
    tree_modified: List[str] = field(default_factory=list)
    self_integrity_ok: bool = True
    baseline_signature_ok: bool = True
    # Files whose current state the path policy accepts instead of flagging. This is a
    # gauge, not a delta: a volatile edit keeps counting until the baseline is retrained
    # (or a window closes and accepts it), and train() clears it. Zero signals must not
    # mean zero activity.
    tolerated_files: int = 0
    tolerated_paths: List[Dict[str, str]] = field(default_factory=list)
    # Removals the prunable role accepted this cycle, each with the snapshot that holds
    # the content it removed from the baseline.
    accepted_deletions: List[Dict[str, str]] = field(default_factory=list)


class AegisImmuneSystem:
    """
            AegisAIS v4.0 Orchestrator (benchmarked edition):
      - Baseline neuro-morphic layers (Merkle, Polymorphic Honey-Mesh, Topology, V-Detector, Germinal, CUSUM, Swarm)
      - Micro-Tissue Histology (chi-square + block entropy + header magic partial-ransomware defense)
      - Circadian Rhythm Sentinel (inter-arrival CV periodic C2 beacon detection)
      - Multi-Hop Kill-Chain Automaton + crash-safe atomic write-sync-replace healing
    """

    def __init__(self, config: ImmuneConfig, enforce_policy: bool = True) -> None:
        self.config = config
        self.config.ensure_dirs()
        self.memory = ImmuneMemory(
            config.db_path,
            config.key_path,
            key_backend=config.key_backend,
            adopt_unanchored=config.adopt_audit_anchor,
        )
        self.key_store = self.memory.key_store
        self._reported_key_findings: Set[str] = set()
        self._baseline_key = derive_subkey(self.memory.master_key, "baseline_sig")
        # Separate subkey: a policy MAC and a baseline MAC must never be interchangeable.
        self._policy_key = derive_subkey(self.memory.master_key, "policy_sig")
        # SHA-256 of the signed policy document in force. Every acceptance entry names it,
        # so an allowed change can be traced to the policy that allowed it.
        self.policy_sha256 = ""
        self.fim = FileIntegrityBarrier(config, self.memory.master_key)
        self.proc_watchdog = ProcessWatchdog()
        self.topology = CausalTopologyGuard()
        self.net_sentinel = NetworkSentinel()
        self.circadian = CircadianBeaconSentinel()
        self.killchain = KillChainAutomaton()
        self.thymus = VariableRadiusThymus(config)
        self.germinal = GerminalCenter()
        self.allostasis = PredictiveAllostasis(
            FEATURE_NAMES, slack=config.cusum_slack, threshold=config.cusum_threshold
        )
        self.cytokines = CytokineCorrelator(window_sec=config.danger_window_sec)
        self.healer = ImmuneHealer(config, self.memory.master_key)
        self.alerter = AlertDispatcher(
            self.memory.master_key,
            siem_jsonl_path=config.siem_jsonl_path,
            webhook_url=config.webhook_url,
        )
        self._self_hashes: Dict[str, str] = {}
        self._last_evolution: Optional[EvolutionSummary] = None
        self._running = False

        if enforce_policy:
            self._load_signed_policy()
        if config.baseline_path.exists():
            self._load_baseline()
        # Snapshots written before encryption are plaintext zlib on disk. Seal them now
        # rather than waiting for each file to change, so a state-dir copy stops exposing
        # their contents on the first start after the upgrade.
        self.fim.seal_legacy_snapshots()

    def close(self) -> None:
        self.memory.close()

    def _compute_self_code_hashes(self) -> Dict[str, str]:
        pkg_dir = Path(__file__).resolve().parent
        hashes: Dict[str, str] = {}
        for py_file in sorted(pkg_dir.glob("*.py")):
            try:
                hashes[str(py_file)] = sha256_file(py_file)
            except OSError:
                continue
        return hashes

    def _load_signed_policy(self) -> None:
        """Load roles and windows from the MAC'd policy document, refusing it if unverifiable.

        Signed values win over runtime flags, so `--role` cannot declare the attack surface
        volatile on a host whose policy says otherwise. Changing the policy means re-signing
        it with the master key (`policy-sign`), which is the point: the flags are a request,
        the signature is the authorization.
        """
        policy_path = self.config.policy_path
        sig_path = self.config.policy_sig_path
        if not policy_path.exists():
            if self.config.baseline_path.exists():
                raise PolicyIntegrityError(
                    "the baseline exists but authorized_policy.json is missing; "
                    "run `policy-sign` to restore the signed policy"
                )
            return
        if not sig_path.exists():
            raise PolicyIntegrityError(
                "authorized_policy.json has no signature; run `policy-sign` to sign it"
            )
        raw = policy_path.read_bytes()
        if not verify_signature(
            self._policy_key, raw, sig_path.read_text(encoding="utf-8")
        ):
            raise PolicyIntegrityError(
                "authorized_policy.json does not verify against this host's master key; "
                "refusing to start with an edited policy"
            )
        self.policy_sha256 = hashlib.sha256(raw).hexdigest()
        try:
            document = json.loads(raw)
        except ValueError as exc:
            raise PolicyIntegrityError(f"unreadable signed policy: {exc}") from exc
        signed_roles = document.get("path_roles")
        signed_windows = document.get("maintenance_windows")
        # Policies signed before deletion roles existed keep the safe default.
        signed_deletions = document.get("deletion_roles", ["prunable"])
        if (
            not isinstance(signed_roles, dict)
            or not isinstance(signed_windows, list)
            or not isinstance(signed_deletions, list)
        ):
            raise PolicyIntegrityError("signed policy is missing its role or window section")
        signed_deletions = [str(role) for role in signed_deletions]
        # Anchor relative scopes before comparing: a policy signed with ``docs/*`` and a
        # config carrying the same glob must compare equal, and both must match absolute
        # baseline paths once loaded.
        try:
            signed_windows = normalize_window_scopes(
                [dict(window) for window in signed_windows], self.config.watch_paths
            )
        except ValueError as exc:
            raise PolicyIntegrityError(
                f"signed policy has an invalid maintenance window: {exc}"
            ) from exc

        requested_roles = dict(self.config.path_roles)
        requested_windows = [dict(window) for window in self.config.maintenance_windows]
        requested_deletions = list(self.config.deletion_roles)
        if (
            requested_roles != signed_roles
            or requested_windows != signed_windows
            or requested_deletions != signed_deletions
        ):
            if requested_roles or requested_windows:
                # Only worth a trail when flags actually asked for something different;
                # an unadorned `status` must not append an event on every invocation.
                self.memory.log_event(
                    "policy_request_ignored",
                    "LOW",
                    {
                        "requested_roles": sorted(str(k) for k in requested_roles),
                        "requested_windows": len(requested_windows),
                        "signed_roles": sorted(str(k) for k in signed_roles),
                        "signed_windows": len(signed_windows),
                        "requested_deletion_roles": requested_deletions,
                        "signed_deletion_roles": signed_deletions,
                        "policy_sha256": self.policy_sha256,
                    },
                )
        self.config.path_roles = {str(k): str(v) for k, v in signed_roles.items()}
        self.config.maintenance_windows = [dict(window) for window in signed_windows]
        self.config.deletion_roles = list(signed_deletions)

    def sign_policy(self) -> Dict[str, Any]:
        """Sign the current roles and windows, replacing any previous policy.

        Called by `train` and by the `policy-sign` command. The document contains exactly
        the authorization model in force, so what gets signed is what gets obeyed: no roles
        and no windows means everything immutable.
        """
        # Validate before signing too: an empty scope must fail here rather than create a
        # policy that the next start refuses.
        self.config.maintenance_windows = normalize_window_scopes(
            [dict(window) for window in self.config.maintenance_windows],
            self.config.watch_paths,
        )
        document = {
            "version": "1",
            "path_roles": dict(sorted(self.config.path_roles.items())),
            "maintenance_windows": [dict(window) for window in self.config.maintenance_windows],
            "deletion_roles": sorted(self.config.deletion_roles),
            "signed_at": time.time(),
        }
        raw = json.dumps(document, indent=2, sort_keys=True).encode("utf-8")
        self.config.policy_path.write_bytes(raw)
        self.config.policy_sig_path.write_text(
            sign_bytes(self._policy_key, raw), encoding="utf-8"
        )
        digest = hashlib.sha256(raw).hexdigest()
        self.policy_sha256 = digest
        self.memory.log_event(
            "policy_signed",
            "LOW",
            {
                "roles": len(document["path_roles"]),
                "windows": len(document["maintenance_windows"]),
                "deletion_roles": document["deletion_roles"],
                "sha256": digest,
            },
        )
        return {
            "path": str(self.config.policy_path),
            "roles": len(document["path_roles"]),
            "windows": len(document["maintenance_windows"]),
            "deletion_roles": document["deletion_roles"],
            "sha256": digest,
        }

    def _save_baseline(self) -> None:
        payload = {
            "version": "4.0.0",
            "created_at": time.time(),
            "watch_paths": self.config.watch_paths,
            "merkle_root": self.fim.merkle_baseline.root,
            "files": self.fim.export_baseline(),
            "network_listeners": sorted(self.net_sentinel.baseline_listeners),
            "thymus": self.thymus.export_state(),
            "self_hashes": self._self_hashes,
            # Inside the signed payload: a window that has been accepted must stay accepted,
            # and an edit to this list breaks the signature like any other baseline change.
            "accepted_windows": sorted(self.fim.accepted_windows),
        }
        raw = json.dumps(payload, indent=2, sort_keys=True).encode("utf-8")
        self.config.baseline_path.write_bytes(raw)
        self.config.baseline_sig_path.write_text(sign_bytes(self._baseline_key, raw), encoding="utf-8")

    def verify_baseline_signature(self) -> bool:
        if not self.config.baseline_path.exists():
            return True
        if not self.config.baseline_sig_path.exists():
            return False
        return verify_signature(
            self._baseline_key,
            self.config.baseline_path.read_bytes(),
            self.config.baseline_sig_path.read_text(encoding="utf-8"),
        )

    def _load_baseline(self) -> None:
        data = json.loads(self.config.baseline_path.read_text(encoding="utf-8"))
        self.fim.load_baseline(data.get("files", {}))
        self.net_sentinel.load_baseline(data.get("network_listeners", []))
        if "thymus" in data:
            self.thymus.load_state(data["thymus"])
            self.allostasis.calibrate(self.thymus.self_centroid)
        self._self_hashes = data.get("self_hashes", {})
        accepted_windows = set(data.get("accepted_windows") or ())
        if "accepted_windows" not in data:
            # Pre-field baselines recover what was spent from the acceptance audit.
            accepted_windows |= self._legacy_accepted_windows(data)
        self.fim.accepted_windows = accepted_windows

    def _legacy_accepted_windows(self, data: Dict[str, Any]) -> set:
        """Windows a pre-field baseline already accepted, recovered from the audit chain.

        Every acceptance logs ``maintenance_window_closed`` with the same identity the
        barrier uses, and the baseline is saved after that log. So an entry for a window
        whose timestamp is not newer than the baseline's ``created_at`` proves its state
        was already folded then: marking it spent keeps later edits visible instead of
        folding them. A window with no such entry was never accepted (or the audit was
        lost), and is left unspent so the first scan still accepts its state rather than
        alerting on changes it legitimately produced.
        """
        created_at = float(data.get("created_at") or 0.0)
        recovered = set()
        for event in self.memory.events_by_type("maintenance_window_closed"):
            if float(event["timestamp"]) > created_at:
                continue
            window = event.get("payload", {}).get("window")
            if isinstance(window, str) and window:
                recovered.add(window)
        return recovered

    def train(self, sample_rounds: int = 3, sample_delay_sec: float = 0.08) -> Dict[str, Any]:
        baseline_files = self.fim.create_baseline(generation=0)
        baseline_ports = self.net_sentinel.capture_baseline()
        self._self_hashes = self._compute_self_code_hashes()

        self_vectors: List[List[float]] = []
        for idx in range(max(1, sample_rounds)):
            _, proc_m = self.proc_watchdog.inspect()
            _, net_m = self.net_sentinel.inspect()
            vitals = sample_host_vitals()
            merged = {
                **vitals,
                **proc_m,
                **net_m,
                "file_mod_rate": 0.0,
                "file_entropy_delta": 0.0,
                "exec_drop_rate": 0.0,
                "canary_alert": 0.0,
                "cytokine_velocity": 0.0,
            }
            self_vectors.append(build_feature_vector(merged))
            if idx + 1 < sample_rounds and sample_delay_sec > 0:
                time.sleep(sample_delay_sec)

        mature_detectors = self.thymus.train(self_vectors)
        self.allostasis.calibrate(self.thymus.self_centroid)
        evo = self.germinal.evolve(self.thymus, rounds=self.config.germinal_evolution_rounds)
        self._last_evolution = evo
        # A fresh baseline tolerates nothing. Without this, `status` would keep reporting the
        # drift of the previous baseline and name files that now match it exactly. Discarding
        # drift is itself an event, or the trail would simply stop at the retrain.
        previous = self._stored_tolerated()
        if previous and previous != TOLERATED_EMPTY:
            self._log_tolerated_change(previous, TOLERATED_EMPTY, reason="retrained")
        self.memory.set_state(TOLERATED_STATE_KEY, json.dumps(TOLERATED_EMPTY))
        self._save_baseline()
        # The policy in force at training time is the one the host will keep using; sign it
        # now, so a later `--role` cannot widen it without `policy-sign`.
        self.sign_policy()

        decoys = sum(1 for e in baseline_files.values() if e.is_canary)
        summary = {
            "version": "4.0.0",
            "merkle_root": self.fim.merkle_baseline.root,
            "protected_files": len(baseline_files),
            "polymorphic_honeymesh_decoys": decoys,
            "baseline_ports": baseline_ports,
            "mature_v_detectors": len(self.thymus.detectors),
            "initial_v_detectors": mature_detectors,
            "germinal_clones_evolved": evo.new_affinity_clones_matured,
            "germinal_evasions_remaining": evo.evasions_after_evolution,
            "baseline_signed": True,
            "policy_sha256": self.policy_sha256,
            "posture": self.config.posture.value,
        }
        self.memory.log_event("thymus_trained_v4", "INFO", summary)
        self.alerter.emit("thymus_trained_v4", "INFO", summary)
        return summary

    def record_network_contact(self, endpoint: str, timestamp: Optional[float] = None) -> BeaconAssessment:
        """Feed outbound connection timestamps into the Circadian Rhythm C2 Beacon Sentinel."""
        return self.circadian.record_contact(endpoint, timestamp if timestamp is not None else time.time())

    def evolve_germinal_center(self, rounds: int = 3) -> EvolutionSummary:
        evo = self.germinal.evolve(self.thymus, rounds=rounds)
        self._last_evolution = evo
        self._save_baseline()
        self.memory.log_event("germinal_evolution", "INFO", vars(evo))
        return evo

    def export_vaccine(self, out_path: Path, swarm_secret: bytes, host_name: str = "host-alpha") -> Dict[str, Any]:
        return export_vaccine_bundle(self.memory, self.thymus, swarm_secret, out_path, source_host=host_name)

    def import_vaccine(self, bundle_path: Path, swarm_secret: bytes) -> Tuple[bool, Dict[str, Any]]:
        ok, info = import_vaccine_bundle(self.memory, self.thymus, swarm_secret, bundle_path)
        if ok:
            self._save_baseline()
        return ok, info

    def verify_self_integrity(self) -> Tuple[bool, bool, List[InnateSignal]]:
        signals: List[InnateSignal] = []
        baseline_sig_ok = True
        if not self.config.self_protect:
            return True, True, signals

        chain_ok, _, err = self.memory.verify_audit_chain()
        if not chain_ok:
            signals.append(
                InnateSignal(
                    layer="self_defense",
                    kind="audit_chain_tampered",
                    severity="CRITICAL",
                    target=str(self.config.db_path),
                    detail=f"Audit chain integrity failure: {err}",
                    signature=f"audit_tamper:{err}",
                    danger_score=1.0,
                )
            )

        baseline_sig_ok = self.verify_baseline_signature()
        if not baseline_sig_ok:
            signals.append(
                InnateSignal(
                    layer="self_defense",
                    kind="baseline_signature_tampered",
                    severity="CRITICAL",
                    target=str(self.config.baseline_path),
                    detail="Signed Self baseline HMAC verification failed — baseline was altered!",
                    signature="self_baseline_tampered",
                    danger_score=1.0,
                )
            )

        if self._self_hashes:
            current = self._compute_self_code_hashes()
            for mod_path, expected_hash in self._self_hashes.items():
                if current.get(mod_path) != expected_hash:
                    signals.append(
                        InnateSignal(
                            layer="self_defense",
                            kind="immune_code_tampered",
                            severity="CRITICAL",
                            target=mod_path,
                            detail=f"AegisAIS module modified outside training: {mod_path}",
                            signature=f"self_mod:{mod_path}",
                            danger_score=1.0,
                        )
                    )

        # Key-custody and permission posture. Alerts fire on transition (a finding appears
        # after having been absent), so a permanently degraded host does not storm, while a
        # chmod or a vanished keychain entry is reported on the next cycle.
        current_findings = {
            signal_signature("self_defense", finding.kind, finding.target): finding
            for finding in self.key_store.posture_findings()
        }
        for signature, finding in current_findings.items():
            if signature in self._reported_key_findings:
                continue
            self._reported_key_findings.add(signature)
            signals.append(
                InnateSignal(
                    layer="self_defense",
                    kind=finding.kind,
                    severity=finding.severity,
                    target=finding.target,
                    detail=finding.detail,
                    signature=signature,
                    danger_score=0.95 if finding.severity == "CRITICAL" else 0.8,
                )
            )
        self._reported_key_findings &= set(current_findings)

        return len(signals) == 0, baseline_sig_ok, signals

    def restore_all(self) -> List[HealingAction]:
        return [self.healer.restore_from_snapshot(entry) for entry in self.fim.baseline.values()]

    def accepted_deletions(self, limit: Optional[int] = 50) -> List[Dict[str, Any]]:
        """Deletions the policy accepted (role or window), newest first, with recoverability.

        The baseline entry is pruned on acceptance, so the audit entry is the only record
        of which snapshot holds the removed content. Reading it back is what makes the
        promise "the snapshot is kept" actionable.
        """
        records: List[Dict[str, Any]] = []
        for event in self.memory.events_by_type("deletion_accepted", limit=limit):
            payload = dict(event["payload"])
            snapshot = str(payload.get("snapshot_file") or "")
            recoverable = (
                bool(snapshot)
                and Path(snapshot).name == snapshot
                and (self.config.snapshot_dir / snapshot).exists()
            )
            records.append(
                {**payload, "deleted_at": event["timestamp"], "recoverable": recoverable}
            )
        return records

    def _accepted_deletions_view(self) -> Dict[str, Any]:
        """What an authorized removal took, for `status`; count exact, list capped."""
        total = self.memory.count_events("deletion_accepted")
        items = [
            {
                "path": record.get("path", ""),
                "role": record.get("role", ""),
                "snapshot_file": record.get("snapshot_file", ""),
                "deleted_at": record.get("deleted_at"),
                "recoverable": bool(record.get("recoverable")),
            }
            for record in self.accepted_deletions(limit=ACCEPTED_DELETIONS_LIMIT)
        ]
        return {"count": total, "items": items, "truncated": total > len(items)}

    def restore_accepted_deletion(self, path: str) -> HealingAction:
        """Restore a file whose removal a role accepted, from its retained snapshot.

        The restored bytes are verified against the SHA-256 the audit entry recorded, then
        the path is put back into the signed baseline. Without that step the next scan
        would report the restored file as an unknown (or, if executable, rogue) drop.
        """
        wanted = str(Path(path).resolve())
        for record in self.accepted_deletions(limit=None):
            if str(Path(str(record.get("path", ""))).resolve()) != wanted:
                continue
            snapshot = str(record.get("snapshot_file") or "")
            sha256 = str(record.get("sha256") or "")
            if not sha256 and snapshot.endswith(".zlib"):
                # The snapshot is named by the content digest; older entries did not
                # repeat it in the payload.
                sha256 = snapshot[: -len(".zlib")]
            if not snapshot or Path(snapshot).name != snapshot or not sha256:
                continue
            entry = FileBaselineEntry(
                path=str(record["path"]),
                sha256=sha256,
                size=0,
                mode=int(record.get("mode") or 0o600),
                mtime=0.0,
                entropy=0.0,
                snapshot_file=snapshot,
            )
            action = self.healer.restore_from_snapshot(entry)
            if not action.success:
                return action
            target = Path(entry.path)
            st = target.stat()
            self.fim.register_entry(
                FileBaselineEntry(
                    path=entry.path,
                    sha256=sha256,
                    size=st.st_size,
                    mode=st.st_mode,
                    mtime=st.st_mtime,
                    entropy=file_entropy(target),
                    snapshot_file=snapshot,
                    dev=st.st_dev,
                    inode=st.st_ino,
                    mtime_ns=st.st_mtime_ns,
                    uid=st.st_uid,
                    gid=st.st_gid,
                )
            )
            self._save_baseline()
            self.memory.log_event(
                "deletion_restored",
                "LOW",
                {
                    "path": entry.path,
                    "role": record.get("role"),
                    "snapshot_file": snapshot,
                    "sha256": sha256,
                    "policy_sha256": self.policy_sha256,
                },
            )
            return HealingAction(
                "restored_accepted_deletion",
                entry.path,
                True,
                f"Restored {snapshot} into the signed baseline",
            )
        return HealingAction(
            "restored_accepted_deletion",
            wanted,
            False,
            "No accepted deletion with a retained snapshot for this path",
        )

    def scan_once(
        self,
        injected_vector: Optional[List[float]] = None,
        injected_process_graph: Optional[Dict[int, ProcessNode]] = None,
    ) -> ImmuneCycleReport:
        all_signals: List[InnateSignal] = []
        memory_hits: List[str] = []
        healing_actions: List[HealingAction] = []

        # 0. A maintenance window that has closed accepts the state it produced, once.
        # Without this the window would only postpone the alert: the files would still
        # differ from the baseline and the next cycle would raise file_modified at HIGH.
        accepted = self.fim.accept_expired_windows()
        window_deletions: List[Dict[str, Any]] = []
        for record in accepted:
            self.memory.log_event(
                "maintenance_window_closed",
                "LOW",
                {
                    "window": record["window"],
                    "accepted_count": len(record["paths"]),
                    "accepted_paths": list(record["paths"])[:50],
                    "permission_count": len(record.get("permissions") or ()),
                    "permission_changes": list(record.get("permissions") or ())[:50],
                    "deleted_count": len(record["deleted"]),
                    "deleted_paths": list(record["deleted"])[:50],
                    "policy_sha256": self.policy_sha256,
                },
            )
            # The window entry is the narrative; each removal also gets the standard
            # accepted-deletion record, so status and `restore-deleted` see it exactly
            # like a removal a role accepted.
            for removed in record["deleted"]:
                window_deletions.append({**removed, "role": "maintenance_window"})
                self.memory.log_event(
                    "deletion_accepted",
                    "LOW",
                    {
                        "path": removed["path"],
                        "role": "maintenance_window",
                        "snapshot_file": removed.get("snapshot_file", ""),
                        "sha256": removed.get("sha256", ""),
                        "mode": removed.get("mode", 0),
                        "source": "maintenance_window",
                        "window": record["window"],
                        "policy_sha256": self.policy_sha256,
                    },
                )
        if accepted:
            self._save_baseline()

        # 1. Self-defense integrity check
        self_ok, baseline_sig_ok, self_signals = self.verify_self_integrity()
        all_signals.extend(self_signals)

        # 2. Innate Immunity (Merkle FIM + Micro-Tissue Histology + Honey-Mesh + TLR + Process + Network)
        fim_signals, fim_metrics, cur_merkle_root = self.fim.inspect()
        tolerated_paths = self.fim.last_tolerated_paths
        tolerated_now = len(tolerated_paths)
        # Count, paths and truncation are one row, so a reader can never see this cycle's
        # count beside another cycle's paths. Written only when the reading changes.
        snapshot = self._tolerated_snapshot(tolerated_paths)
        stored = self._stored_tolerated()
        if stored != snapshot:
            # Log before persisting. A crash between the two repeats the entry next cycle
            # (at-least-once) instead of losing the only record that the write was allowed.
            self._log_tolerated_change(stored, snapshot, reason="scan")
            self.memory.set_state(TOLERATED_STATE_KEY, json.dumps(snapshot))
        # The prunable role accepts removals; pruning before the Merkle comparison keeps
        # this cycle consistent instead of reporting drift the engine just authorised.
        pruned = self.fim.prune_accepted_deletions()
        for entry in pruned:
            self.memory.log_event(
                "deletion_accepted",
                "LOW",
                {
                    "path": entry["path"],
                    "role": entry["role"],
                    "snapshot_file": entry["snapshot_file"],
                    "sha256": entry.get("sha256", ""),
                    "mode": entry.get("mode", 0),
                    "source": "deletion_roles",
                    "policy_sha256": self.policy_sha256,
                },
            )
        if pruned:
            self._save_baseline()
        merkle_intact = (cur_merkle_root == self.fim.merkle_baseline.root)
        # One process-table read per cycle: the watchdog and the topology guard score the
        # same snapshot rather than each enumerating it.
        processes = self.proc_watchdog.list_processes()
        proc_signals, proc_metrics = self.proc_watchdog.inspect(processes)
        net_signals, net_metrics = self.net_sentinel.inspect()

        # 3. Causal Process-Tree Topology Invariants
        graph = (
            injected_process_graph
            if injected_process_graph is not None
            else self.topology.snapshot_process_tree(processes)
        )
        topo_signals: List[InnateSignal] = []
        for v in self.topology.analyze_graph(graph):
            topo_signals.append(
                InnateSignal(
                    layer="causal_topology",
                    kind=v.rule,
                    severity=v.severity,
                    target=f"pid:{v.child_pid}",
                    detail=v.detail,
                    signature=v.signature,
                    danger_score=v.danger_score,
                    metadata={
                        "pid": v.child_pid,
                        "ppid": v.parent_pid,
                        "parent": v.parent_comm,
                        "child": v.child_comm,
                        "exe": v.child_exe,
                        "start_time": v.child_start,
                    },
                )
            )

        # 4. Circadian Rhythm C2 Beacon Sentinel
        beacons = [b for b in self.circadian.inspect_all() if b.is_beacon]
        beacon_signals: List[InnateSignal] = []
        for b in beacons:
            beacon_signals.append(
                InnateSignal(
                    layer="circadian_beacon",
                    kind="periodic_c2_beacon",
                    severity="CRITICAL",
                    target=b.endpoint,
                    detail=b.detail,
                    signature=f"c2_beacon:{b.endpoint}",
                    danger_score=0.90,
                    metadata={"cv": b.cv, "mean_interval_sec": b.mean_interval_sec, "regularity": b.regularity_score},
                )
            )

        # Filter through Regulatory T-Cells (T-Reg tolerance allowlist)
        for sig in (fim_signals + proc_signals + net_signals + topo_signals + beacon_signals):
            if not self.memory.is_tolerated(sig.signature, sig.target):
                all_signals.append(sig)
                self.killchain.record(sig.kind)

        # 5. Memory B-Cell O(1) recall & reinforcement
        for sig in all_signals:
            prior = self.memory.recall_antigen(sig.signature)
            danger = sig.danger_score
            if prior is not None:
                memory_hits.append(f"{prior.antigen_id} ({sig.kind}, encounters={prior.encounters + 1})")
                danger = min(1.0, danger * 1.4)
            self.cytokines.record(danger, sig.layer)
            self.memory.remember_antigen(
                antigen_type=sig.layer,
                signature=sig.signature,
                severity=sig.severity,
                description=sig.detail,
                recommended_action=self.config.posture.value,
            )

        # 6. Adaptive V-Detector + Predictive CUSUM Allostasis
        if injected_vector is not None:
            vec = list(injected_vector)
        else:
            vitals = sample_host_vitals()
            merged = {
                **vitals,
                **proc_metrics,
                **net_metrics,
                **fim_metrics,
                "cytokine_velocity": self.cytokines.velocity(),
            }
            vec = build_feature_vector(merged)

        adaptive_res = self.thymus.evaluate(vec)
        allostasis_res = self.allostasis.update(vec)

        if adaptive_res.is_non_self and adaptive_res.anomaly_score >= 0.35:
            self.cytokines.record(adaptive_res.anomaly_score, "adaptive_vdetector")
            if adaptive_res.anomaly_score >= 0.65:
                self.thymus.clonal_expansion(vec, clones=3)

        if allostasis_res.stealth_alert:
            self.cytokines.record(min(1.0, allostasis_res.max_cusum), "predictive_allostasis_cusum")
            self.killchain.record("cusum_stealth_drift")

        # 7. Multi-Hop Kill-Chain Automaton Evaluation
        kc_alert = self.killchain.evaluate()
        if kc_alert.escalated:
            self.cytokines.record(kc_alert.danger_bonus, "killchain_automaton")

        # 8. Active Containment & Crash-Safe Atomic Self-Healing -- opt-in.
        # Detection and audit are unconditional; quarantine, restore and process signalling
        # only run when the operator asked, because reverting a legitimate edit is how a
        # monitor gets uninstalled. The pre-image is kept either way: untouched on disk when
        # this is off, sealed in the vault before a restore when it is on.
        tree_modified: List[str] = []
        if self.config.auto_heal:
            for sig in all_signals:
                healing_actions.extend(self.healer.respond(sig, self.fim.baseline))
            tree_modified = sorted(
                {
                    a.target
                    for a in healing_actions
                    if a.success and a.action in TREE_MODIFYING_ACTIONS
                }
            )
            if healing_actions:
                self.memory.log_event(
                    "auto_heal_applied",
                    "WARNING",
                    {
                        "posture": self.config.posture.value,
                        "actions": [
                            {
                                "action": a.action,
                                "target": a.target,
                                "success": a.success,
                                "vault_file": a.vault_file,
                            }
                            for a in healing_actions
                        ],
                        "tree_modified": tree_modified,
                        "restored": [
                            {
                                "path": a.target,
                                "sha256": self.fim.baseline[a.target].sha256,
                                "snapshot_file": self.fim.baseline[a.target].snapshot_file,
                            }
                            for a in healing_actions
                            if a.success
                            and a.action == "restored_snapshot_atomic"
                            and a.target in self.fim.baseline
                        ],
                    },
                )

        threat_level, cytokine_score = self.cytokines.current_level()

        if all_signals or allostasis_res.stealth_alert or kc_alert.escalated or (adaptive_res.is_non_self and adaptive_res.anomaly_score >= 0.35):
            event_payload = {
                "threat_level": threat_level,
                "cytokine_score": cytokine_score,
                "merkle_root": cur_merkle_root[:16],
                "merkle_intact": merkle_intact,
                "killchain": kc_alert.chain_summary,
                "killchain_escalated": kc_alert.escalated,
                "beacons_active": len(beacons),
                "signals": [{"layer": s.layer, "kind": s.kind, "severity": s.severity, "target": s.target} for s in all_signals],
                "memory_hits": memory_hits,
                "adaptive_anomaly": adaptive_res.anomaly_score,
                "activated_t_cells": adaptive_res.activated_detectors,
                "cusum_stealth_alert": allostasis_res.stealth_alert,
                "auto_heal": self.config.auto_heal,
                "tree_modified": tree_modified,
                "actions": [
                    {
                        "action": a.action,
                        "target": a.target,
                        "success": a.success,
                        "vault_file": a.vault_file,
                    }
                    for a in healing_actions
                ],
            }
            sev = "CRITICAL" if threat_level == "CYTOKINE_STORM" or kc_alert.escalated else "WARNING"
            self.memory.log_event("immune_cycle_response", sev, event_payload)
            self.alerter.emit("immune_cycle_response", sev, event_payload)

        return ImmuneCycleReport(
            timestamp=time.time(),
            threat_level=threat_level,
            cytokine_score=cytokine_score,
            merkle_root=cur_merkle_root,
            merkle_intact=merkle_intact,
            innate_signals=all_signals,
            memory_hits=memory_hits,
            adaptive=adaptive_res,
            allostasis=allostasis_res,
            killchain=kc_alert,
            beacons=beacons,
            healing_actions=healing_actions,
            auto_heal=self.config.auto_heal,
            tree_modified=tree_modified,
            self_integrity_ok=self_ok,
            baseline_signature_ok=baseline_sig_ok,
            tolerated_files=tolerated_now,
            tolerated_paths=list(self.fim.last_tolerated_paths),
            accepted_deletions=list(pruned) + window_deletions,
        )

    def guard(self, max_cycles: Optional[int] = None, on_cycle=None) -> None:
        self._running = True

        def _stop_handler(_signum, _frame):
            self._running = False

        try:
            signal.signal(signal.SIGINT, _stop_handler)
            signal.signal(signal.SIGTERM, _stop_handler)
        except ValueError:
            pass

        cycles = 0
        while self._running:
            report = self.scan_once()
            if on_cycle:
                on_cycle(report)
            cycles += 1
            if max_cycles is not None and cycles >= max_cycles:
                break
            time.sleep(self.config.scan_interval_sec)

    def _tolerated_snapshot(self, entries: List[Dict[str, str]]) -> Dict[str, Any]:
        """The persisted reading: exact count, capped list. Truncation is derived."""
        return {"files": len(entries), "paths": entries[:TOLERATED_PATHS_LIMIT]}

    def _stored_tolerated(self) -> Optional[Dict[str, Any]]:
        """The last recorded reading, or None when nothing valid is stored."""
        try:
            parsed = json.loads(self.memory.get_state(TOLERATED_STATE_KEY) or "null")
        except ValueError:
            return None
        return parsed if isinstance(parsed, dict) else None

    def preview_accept_drift(self) -> Dict[str, Any]:
        """The diff ``accept_drift`` would fold, with no writes at all.

        Runs the protected-tree inspection (what ``accept`` folds is drift, not process or
        network state), then plans the same gate-filtered fold and Merkle root. It does not
        write the baseline, a snapshot, the tolerated-state row or the audit chain.
        """
        previous_root = self.fim.merkle_baseline.root
        self.fim.inspect(persist=False)
        entries, new_root = self.fim.plan_tolerated_drift()
        accepted = {entry["path"] for entry in entries}
        remaining = [e for e in self.fim.last_tolerated_paths if e["path"] not in accepted]
        return {
            "dry_run": True,
            "accepted": len(entries),
            "added": [e["path"] for e in entries if not e["previous_sha256"]],
            "modified": [e["path"] for e in entries if e["previous_sha256"]],
            "paths": entries,
            "deferred": [
                e["path"] for e in remaining if e.get("allowed_by") == "maintenance_window"
            ],
            "refused": [
                e["path"] for e in remaining if e.get("allowed_by") != "maintenance_window"
            ],
            "previous_merkle_root": previous_root,
            "merkle_root": new_root,
        }

    def accept_drift(self) -> Dict[str, Any]:
        """Fold tolerated drift into the signed baseline, with the diff in the audit chain.

        Explicit by design: the gauge says what the policy currently tolerates, and this
        is the operator saying that state is the new reference. Uses the tolerated set from
        the most recent scan in this process, so the ``accept`` command scans first.
        """
        previous_root = self.fim.merkle_baseline.root
        entries = self.fim.accept_tolerated_drift()
        accepted = {entry["path"] for entry in entries}
        remaining = [e for e in self.fim.last_tolerated_paths if e["path"] not in accepted]
        # Open-window changes wait for the window; anything else left over was refused by
        # the acceptance gates (payload, entropy, setuid, ownership) or vanished mid-command.
        deferred = [e["path"] for e in remaining if e.get("allowed_by") == "maintenance_window"]
        refused = [e["path"] for e in remaining if e.get("allowed_by") != "maintenance_window"]
        if not entries:
            return {
                "accepted": 0,
                "added": [],
                "modified": [],
                "paths": [],
                "deferred": deferred,
                "refused": refused,
                "previous_merkle_root": previous_root,
                "merkle_root": previous_root,
            }

        self.fim.last_tolerated_paths = remaining
        added = [e["path"] for e in entries if not e["previous_sha256"]]
        modified = [e["path"] for e in entries if e["previous_sha256"]]
        new_root = self.fim.merkle_baseline.root
        self.memory.log_event(
            "drift_accepted",
            "LOW",
            {
                "accepted": len(entries),
                "added_count": len(added),
                "modified_count": len(modified),
                "added": added[:50],
                "modified": modified[:50],
                "previous_merkle_root": previous_root,
                "merkle_root": new_root,
                "paths": entries[:50],
                "policy_sha256": self.policy_sha256,
            },
        )

        snapshot = self._tolerated_snapshot(remaining)
        stored = self._stored_tolerated()
        if stored != snapshot:
            self._log_tolerated_change(stored, snapshot, reason="accepted")
            self.memory.set_state(TOLERATED_STATE_KEY, json.dumps(snapshot))
        self._save_baseline()
        return {
            "accepted": len(entries),
            "added": added,
            "modified": modified,
            "paths": entries,
            "deferred": deferred,
            "refused": refused,
            "previous_merkle_root": previous_root,
            "merkle_root": new_root,
        }

    def _log_tolerated_change(
        self, previous: Optional[Dict[str, Any]], current: Dict[str, Any], reason: str
    ) -> None:
        """Record a change in what the policy tolerates, with the paths and what allowed each.

        One entry per *change*, not per cycle: the gauge repeats every scan, but only a new
        tolerated set is news. This is what makes an authorized write auditable after a
        restart instead of merely visible while the process is alive.
        """
        before = {
            str(item.get("path")): item
            for item in (previous or {}).get("paths") or []
            if isinstance(item, dict)
        }
        after = {
            str(item.get("path")): item
            for item in current.get("paths") or []
            if isinstance(item, dict)
        }
        self.memory.log_event(
            "tolerated_drift_changed",
            "LOW",
            {
                "reason": reason,
                "files": int(current.get("files", 0)),
                "previous_files": int(previous["files"]) if previous else None,
                # The entry carries the capped list; say so when the count is larger.
                "truncated": int(current.get("files", 0)) > len(after),
                "paths": [after[path] for path in sorted(after)],
                "added": sorted(set(after) - set(before))[:50],
                "removed": sorted(set(before) - set(after))[:50],
                "policy_sha256": self.policy_sha256,
            },
        )

    def _tolerated_view(self) -> Dict[str, Any]:
        """Recorded drift for `status`, with `known` separating 'zero' from 'never scanned'.

        A missing or unreadable row must not read as "nothing is tolerated": that is the
        one way this gauge could go stale without anyone noticing.
        """
        stored = self._stored_tolerated()
        if stored is None:
            return {"files": 0, "paths": [], "truncated": False, "known": False}
        paths = stored.get("paths")
        paths = list(paths) if isinstance(paths, list) else []
        files = int(stored.get("files", 0))
        return {
            "files": files,
            "paths": paths,
            "truncated": files > len(paths),
            "known": True,
        }

    def _tolerated_drift_history(self) -> List[Dict[str, Any]]:
        """Recent `tolerated_drift_changed` entries, newest first, for `status`.

        The gauge says what is tolerated now; this says when that set last changed and
        which paths did it. It is read from the audit chain rather than process memory, so
        a restarted operator can answer without having watched the write happen.
        """
        history: List[Dict[str, Any]] = []
        for event in self.memory.events_by_type(
            "tolerated_drift_changed", limit=TOLERATED_DRIFT_HISTORY_LIMIT
        ):
            payload = event.get("payload") or {}
            history.append(
                {
                    "at": time.strftime(
                        "%Y-%m-%dT%H:%M:%SZ", time.gmtime(float(event["timestamp"]))
                    ),
                    "timestamp": event["timestamp"],
                    "reason": payload.get("reason"),
                    "files": payload.get("files"),
                    "previous_files": payload.get("previous_files"),
                    "truncated": payload.get("truncated", False),
                    "paths": payload.get("paths", []),
                    "added": payload.get("added", []),
                    "removed": payload.get("removed", []),
                }
            )
        return history

    def status(self) -> Dict[str, Any]:
        chain_ok, chain_count, chain_err = self.memory.verify_audit_chain()
        threat_level, cytokine_score = self.cytokines.current_level()
        kc = self.killchain.evaluate()
        tolerated = self._tolerated_view()
        deletions = self._accepted_deletions_view()
        return {
            "version": "4.0.0",
            "posture": self.config.posture.value,
            "state_dir": self.config.state_dir,
            "watch_paths": self.config.watch_paths,
            "merkle_root": self.fim.merkle_baseline.root,
            "protected_files": len(self.fim.baseline),
            "polymorphic_decoys": sum(1 for e in self.fim.baseline.values() if e.is_canary),
            "mature_v_detectors": len(self.thymus.detectors),
            "remembered_antigens": len(self.memory.list_antigens(limit=1000)),
            "treg_tolerances": self.memory.active_tolerance_count(),
            "treg_suppressed_signals": self.memory.suppressed_total(),
            "tolerated_files": tolerated["files"],
            "tolerated_paths": tolerated["paths"],
            "tolerated_paths_truncated": tolerated["truncated"],
            "tolerated_known": tolerated["known"],
            "tolerated_drift_recent": self._tolerated_drift_history(),
            "accepted_deletions": deletions["items"],
            "accepted_deletions_count": deletions["count"],
            "accepted_deletions_truncated": deletions["truncated"],
            "policy_sha256": self.policy_sha256,
            "quarantined_items": len(self.healer.list_quarantine()),
            "active_killchain": kc.chain_summary,
            "killchain_escalated": kc.escalated,
            "beacons_detected": sum(1 for b in self.circadian.inspect_all() if b.is_beacon),
            "key_backend": self.key_store.backend,
            "key_store_degraded": self.key_store.degraded,
            "key_posture_findings": [f.kind for f in self.key_store.posture_findings()],
            "baseline_signature_valid": self.verify_baseline_signature(),
            "audit_chain_valid": chain_ok,
            "audit_chain_entries": chain_count,
            "audit_chain_error": chain_err,
            "threat_level": threat_level,
            "cytokine_score": cytokine_score,
        }
