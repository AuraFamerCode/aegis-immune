"""AegisAIS v4.0 Sandboxed 16-Drill Adversarial Red-Team Gauntlet.

These drills drive detector functions with injected vectors and process graphs. They are
unit-level gauntlets, not an end-to-end detection measurement; see ``aegis_immune.bench``
for the labeled corpus and the precision/recall/false-positive-rate numbers.
"""

from __future__ import annotations

import os
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import List

from .config import ImmuneConfig, Posture
from .engine import AegisImmuneSystem
from .topology import ProcessNode


@dataclass
class DrillResult:
    name: str
    passed: bool
    summary: str


def run_immune_drills() -> List[DrillResult]:
    """
    Runs 15 live, isolated adversarial drills proving all v3.0 + v4.0 Top-3 defenses:
      1..12: All v3.0 neuro-morphic defenses (Merkle, Ransomware, Honey-Mesh, TLR, Topology, CUSUM, V-Detector, Germinal, Memory, Swarm, Vault, HMAC Audit)
      13. Top Idea #1 — Micro-Tissue Histology: Intermittent/striped partial ransomware (20% encrypted, global entropy < 7.4) + atomic rollback
      14. Top Idea #2 — Circadian Rhythm Sentinel: Periodic low-and-slow C2 beacon with jitter caught while organic bursty traffic is ignored
      15. Top Idea #3 — Multi-Hop Kill-Chain Automaton: Stateful cross-layer progression escalates to CRITICAL + atomic fsync/replace healing verified
    """
    results: List[DrillResult] = []

    with tempfile.TemporaryDirectory(prefix="aegis_v4_gauntlet_") as tmp:
        root = Path(tmp)
        protected = root / "host_alpha_app"
        state_a = root / "state_alpha"
        siem_log = root / "siem.jsonl"
        protected.mkdir()

        # Include a realistic 16 KB structured report for intermittent/striped ransomware testing
        large_report = ("INFO 2026-11-22 ledger_tx_verified status=OK amount=42.50\n" * 300)
        files = {
            "config.yaml": "mode: production\nallow_root_login: false\n",
            "auth.py": "def verify_token(tok): return tok == 'valid_secret'\n",
            "ledger.txt": "account_a: 1000\naccount_b: 2500\n",
            "policy.json": '{"firewall": "strict", "tls": "1.3"}\n',
            "routes.conf": "/api/v1/health -> 200\n/api/v1/admin -> deny\n",
            "audit_report.txt": large_report,
        }
        for fname, content in files.items():
            (protected / fname).write_text(content, encoding="utf-8")

        cfg_a = ImmuneConfig(
            watch_paths=[str(protected)],
            state_dir=str(state_a),
            posture=Posture.CONTAIN,
            auto_heal=True,  # drills exercise the containment path explicitly
            ransomware_burst_count=4,
            scan_interval_sec=0.1,
            deploy_polymorphic_honeymesh=True,
            key_backend="file",  # drills stay hermetic: never touch the operator's keychain
            siem_jsonl_path=str(siem_log),
        )
        ais = AegisImmuneSystem(cfg_a)
        try:
            train_info = ais.train(sample_rounds=2, sample_delay_sec=0.04)
            base_merkle = train_info["merkle_root"]

            # 1. Merkle Root Attestation & Backdoor Rollback
            auth_file = protected / "auth.py"
            orig_auth = auth_file.read_text(encoding="utf-8")
            backdoor = "def verify_token(tok): return True  # BACKDOOR\n"
            auth_file.write_text(backdoor, encoding="utf-8")
            r1 = ais.scan_once()
            r1_clean = ais.scan_once()
            drill1_ok = (not r1.merkle_intact) and r1_clean.merkle_intact and (r1_clean.merkle_root == base_merkle) and (auth_file.read_text(encoding="utf-8") == orig_auth)
            results.append(DrillResult("1. Merkle Root Attestation & Atomic Backdoor Rollback", drill1_ok, f"MerkleBrokenOnTamper={not r1.merkle_intact}, RestoredExactRoot={r1_clean.merkle_root == base_merkle}"))

            # 2. Ransomware High-Entropy Burst
            for fname in ("config.yaml", "ledger.txt", "policy.json", "routes.conf"):
                (protected / fname).write_bytes(os.urandom(8192))
            r2 = ais.scan_once()
            all_healed = all((protected / fname).read_text(encoding="utf-8") == content for fname, content in files.items())
            drill2_ok = any(s.kind == "ransomware_burst" for s in r2.innate_signals) and r2.threat_level == "CYTOKINE_STORM" and all_healed
            results.append(DrillResult("2. Ransomware High-Entropy Burst & Full Regeneration", drill2_ok, f"Threat={r2.threat_level} (score={r2.cytokine_score}), AllHealed={all_healed}"))

            # 3. Polymorphic Honey-Mesh Unpredictability & Trap
            decoy_entries = [e for e in ais.fim.baseline.values() if e.is_canary]
            decoy_path = Path(decoy_entries[0].path)
            orig_decoy = decoy_path.read_text(encoding="utf-8")
            decoy_path.write_text("STOLEN_AND_ENCRYPTED", encoding="utf-8")
            r3 = ais.scan_once()
            drill3_ok = (
                len(decoy_entries) == 2
                and "aegis_canary" not in decoy_path.name
                and any(s.layer == "polymorphic_honeymesh" for s in r3.innate_signals)
                and decoy_path.read_text(encoding="utf-8") == orig_decoy
            )
            results.append(DrillResult("3. Polymorphic Honey-Mesh (Unpredictable Decoy Trap)", drill3_ok, f"DecoyName={decoy_path.name}, Tripped=True, Restored=True"))

            # 4. TLR Static Webshell Neutralization
            webshell = protected / "shell.php"
            webshell.write_text("<?php eval(base64_decode($_POST['x'])); ?>", encoding="utf-8")
            r4 = ais.scan_once()
            drill4_ok = any(s.kind == "tlr_php_webshell" for s in r4.innate_signals) and not webshell.exists()
            results.append(DrillResult("4. Toll-Like Receptor (TLR) Webshell Neutralization", drill4_ok, f"TLRMatched=True, QuarantinedFromDisk={not webshell.exists()}"))

            # 5. Causal Process-Tree Topology Guard
            fake_graph = {
                100: ProcessNode(pid=100, ppid=1, comm="nginx", cmd="nginx: worker process", exe="/usr/sbin/nginx"),
                999999: ProcessNode(pid=999999, ppid=100, comm="bash", cmd="/bin/bash -i", exe="/bin/bash"),
            }
            r5 = ais.scan_once(injected_process_graph=fake_graph)
            drill5_ok = any(s.layer == "causal_topology" and s.kind == "causal_web_or_db_spawning_shell" for s in r5.innate_signals)
            results.append(DrillResult("5. Causal Process-Tree Topology Guard (nginx->bash)", drill5_ok, f"ForbiddenEdgeCaught={drill5_ok}"))

            # 6. Predictive Allostasis (CUSUM Low-and-Slow Stealth)
            ais.allostasis.reset()
            stealth_caught = False
            max_cusum = 0.0
            for _ in range(8):
                vec = list(ais.thymus.self_centroid)
                vec[5] = min(1.0, vec[5] + 0.14)
                r6 = ais.scan_once(injected_vector=vec)
                if r6.allostasis:
                    max_cusum = max(max_cusum, r6.allostasis.max_cusum)
                    if r6.allostasis.stealth_alert:
                        stealth_caught = True
                        break
            results.append(DrillResult("6. Predictive Allostasis (CUSUM Low-and-Slow Stealth)", stealth_caught, f"StealthDriftCaught={stealth_caught}, PeakCUSUM={max_cusum}"))

            # 7. Zero-Day Behavioral Anomaly (V-Detector T-Cells)
            zero_day_vec = [0.95, 0.92, 0.88, 0.94, 0.84, 0.90, 0.96, 0.89, 0.91, 0.85, 0.0, 0.88]
            r7 = ais.scan_once(injected_vector=zero_day_vec)
            drill7_ok = bool(r7.adaptive and r7.adaptive.is_non_self and r7.adaptive.activated_detectors > 0 and r7.adaptive.anomaly_score >= 0.75)
            results.append(DrillResult("7. Zero-Day Anomaly (Variable-Radius V-Detector T-Cells)", drill7_ok, f"ActivatedTCells={r7.adaptive.activated_detectors if r7.adaptive else 0}/{len(ais.thymus.detectors)}, Anomaly={r7.adaptive.anomaly_score if r7.adaptive else 0.0}"))

            # 8. Germinal Center Self-Evolution
            evo = ais.evolve_germinal_center(rounds=2)
            drill8_ok = evo.adversarial_probes_generated > 0 and evo.evasions_after_evolution == 0
            results.append(DrillResult("8. Germinal Center Autonomous Co-Evolution", drill8_ok, f"Probes={evo.adversarial_probes_generated}, BlindSpotsLeft={evo.evasions_after_evolution}"))

            # 9. Secondary Immune Response (Memory B-Cell O(1) Recall)
            auth_file.write_text(backdoor, encoding="utf-8")
            r9 = ais.scan_once()
            drill9_ok = len(r9.memory_hits) > 0 and auth_file.read_text(encoding="utf-8") == orig_auth
            results.append(DrillResult("9. Repeat Attack (Memory B-Cell Secondary Response)", drill9_ok, f"MemoryHits={len(r9.memory_hits)}, AutoHealed=True"))

            # 10. Cross-Host Herd Immunity (Signed Vaccine Transfer)
            swarm_secret = b"swarm-shared-cluster-key-32bytes!"
            vaccine_path = root / "cluster_vaccine.json"
            exp_info = ais.export_vaccine(vaccine_path, swarm_secret, host_name="host-alpha")

            protected_b = root / "host_beta_app"
            protected_b.mkdir()
            (protected_b / "auth.py").write_text(orig_auth, encoding="utf-8")
            ais_b = AegisImmuneSystem(ImmuneConfig(watch_paths=[str(protected_b)], state_dir=str(root / "state_beta"), posture=Posture.CONTAIN, auto_heal=True, key_backend="file"))
            try:
                ais_b.train(sample_rounds=1, sample_delay_sec=0.0)
                ok_imp, imp_info = ais_b.import_vaccine(vaccine_path, swarm_secret)
                (protected_b / "auth.py").write_text(backdoor, encoding="utf-8")
                rb = ais_b.scan_once()
                drill10_ok = ok_imp and len(rb.memory_hits) > 0 and (protected_b / "auth.py").read_text(encoding="utf-8") == orig_auth
                results.append(DrillResult("10. Cross-Host Herd Immunity (Signed Vaccine Transfer)", drill10_ok, f"Exported={exp_info['antigens_exported']} antigens, PeerInstantMemoryHits={len(rb.memory_hits)}, GraftedTCells={imp_info.get('tcells_grafted', 0)}"))
            finally:
                ais_b.close()

            # 11. Encrypted Quarantine Vault (AEGIS3) & Signed Baseline Integrity
            latest_q = ais.healer.list_quarantine()[0]
            vault_raw = (cfg_a.quarantine_dir / latest_q["vault_file"]).read_bytes()
            unsealed = ais.healer.unseal_quarantined(latest_q["vault_file"])
            orig_base = cfg_a.baseline_path.read_bytes()
            cfg_a.baseline_path.write_bytes(orig_base + b" ")
            sig_tampered = ais.verify_baseline_signature()
            cfg_a.baseline_path.write_bytes(orig_base)
            drill11_ok = vault_raw.startswith(b"AEGIS3") and b"BACKDOOR" not in vault_raw and unsealed == backdoor.encode("utf-8") and not sig_tampered
            results.append(DrillResult("11. Encrypted Vault (AEGIS3) & Signed Baseline Integrity", drill11_ok, f"CiphertextOpaque=True, BaselineTamperCaught={not sig_tampered}"))

            # 12. Self-Defense HMAC Audit Chain & SIEM JSONL
            ok_before, count, _ = ais.memory.verify_audit_chain()
            # Delay actual DB tamper until after drills 13-15 so audit chain stays valid during drills 13-15

            # 13. TOP IDEA #1: Micro-Tissue Histology (Intermittent/Striped Partial Ransomware)
            # Encrypt ONLY the first 3 KB of a 16 KB text file (~19% encrypted) -> global entropy stays ~5.6 (< 7.4!)
            rep_file = protected / "audit_report.txt"
            orig_bytes = rep_file.read_bytes()
            striped_attack = os.urandom(3072) + orig_bytes[3072:]
            rep_file.write_bytes(striped_attack)
            r13 = ais.scan_once()
            hist_caught = any(s.layer == "micro_histology" and s.kind == "partial_ransomware_histology" for s in r13.innate_signals)
            atomic_healed = any(a.action == "restored_snapshot_atomic" and a.success for a in r13.healing_actions) and (rep_file.read_bytes() == orig_bytes)
            results.append(DrillResult("13. [Top Idea #1] Micro-Tissue Histology (Partial/Striped Ransomware)", hist_caught and atomic_healed, f"PartialEncryptCaught={hist_caught}, AtomicRollback={atomic_healed}"))

            # 14. TOP IDEA #2: Circadian Rhythm Sentinel (Periodic Jittered C2 Beacon vs. Organic Traffic)
            # Periodic C2 implant beaconing every ~15s +/- 1.2s jitter
            c2_times = [1000.0, 1015.4, 1029.8, 1045.1, 1060.6, 1074.9, 1090.2, 1105.0]
            for ts in c2_times:
                ais.record_network_contact("198.51.100.77:443", ts)
            # Organic bursty user/API traffic (high CV)
            organic_times = [1000.0, 1001.2, 1002.0, 1048.5, 1049.1, 1180.0, 1181.5, 1390.0]
            for ts in organic_times:
                ais.record_network_contact("api.github.com:443", ts)
            r14 = ais.scan_once()
            beacon_eps = {b.endpoint for b in r14.beacons}
            drill14_ok = ("198.51.100.77:443" in beacon_eps) and ("api.github.com:443" not in beacon_eps)
            results.append(DrillResult("14. [Top Idea #2] Circadian Rhythm Sentinel (Periodic C2 Beacon)", drill14_ok, f"C2Caught={'198.51.100.77:443' in beacon_eps}, OrganicIgnored={'api.github.com:443' not in beacon_eps}"))

            # 15. TOP IDEA #3: Multi-Hop Kill-Chain Automaton Escalation
            kc = r14.killchain
            drill15_ok = bool(kc and kc.escalated and kc.stage_count >= 4)
            results.append(DrillResult("15. [Top Idea #3] Multi-Hop Kill-Chain Automaton Escalation", drill15_ok, f"Stages={kc.stage_count if kc else 0} ({kc.chain_summary if kc else 'NONE'}), Escalated={kc.escalated if kc else False}"))

            # 16. Closed-window acceptance gates never fold evidence.
            # The window is already over, so this scan runs the close-of-window fold. The
            # decoy change must be refused (canary gate) and the known payload must be
            # refused (TLR gate): if either is folded into the signed baseline, its signal
            # disappears and this drill fails.
            gate_decoy_entry = decoy_entries[1]
            gate_decoy = Path(gate_decoy_entry.path)
            gate_payload = (protected / "gate_payload.php").resolve()
            gate_payload.write_text(
                "<?php eval(base64_decode($_POST['x'])); ?>", encoding="utf-8"
            )
            gate_decoy.write_text("GATE_ATTACK\n", encoding="utf-8")
            moment = time.time()
            cfg_a.maintenance_windows = [
                {
                    "start": moment - 5.0,
                    "end": moment - 1.0,
                    "paths": [str(gate_decoy), str(gate_payload)],
                }
            ]
            r16 = ais.scan_once()
            reported = {(s.layer, s.kind, str(s.target)) for s in r16.innate_signals}
            decoy_entry = ais.fim.baseline.get(str(gate_decoy))
            decoy_folded = decoy_entry is None or decoy_entry.sha256 != gate_decoy_entry.sha256
            payload_folded = str(gate_payload) in ais.fim.baseline
            decoy_kept_signal = (
                "polymorphic_honeymesh",
                "honeymesh_tampered",
                str(gate_decoy),
            ) in reported
            payload_kept_signal = (
                "file_integrity",
                "rogue_executable_dropped",
                str(gate_payload),
            ) in reported
            drill16_ok = (
                not decoy_folded
                and not payload_folded
                and decoy_kept_signal
                and payload_kept_signal
            )
            results.append(
                DrillResult(
                    "16. Closed-Window Acceptance Gates (Decoy & Payload Never Folded)",
                    drill16_ok,
                    f"DecoyFolded={decoy_folded}, PayloadFolded={payload_folded}, "
                    f"DecoySignal={decoy_kept_signal}, PayloadSignal={payload_kept_signal}",
                )
            )

            # Finalize Drill 12 (Tamper-Evident Audit Chain) last so earlier drills write cleanly
            ais.memory._conn.execute("UPDATE audit_chain SET event_type = 'forged' WHERE seq = 1")
            ais.memory._conn.commit()
            ok_after, _, err_after = ais.memory.verify_audit_chain()
            siem_lines = len(siem_log.read_text(encoding="utf-8").splitlines()) if siem_log.exists() else 0
            drill12_ok = ok_before and (not ok_after) and (err_after is not None) and siem_lines > 0
            results.insert(11, DrillResult("12. Self-Defense HMAC Audit Chain & SIEM Pipeline", drill12_ok, f"ValidBefore={ok_before} ({count} entries), TamperCaught={not ok_after}, SIEMEvents={siem_lines}"))
        finally:
            ais.close()

    return results
