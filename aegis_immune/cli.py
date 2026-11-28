"""Command-line interface for AegisAIS v4.0."""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import __version__
from .config import (
    MAX_MAINTENANCE_WINDOW_SEC,
    PATH_ROLES,
    ROLE_PRUNABLE,
    ImmuneConfig,
    PolicyIntegrityError,
    Posture,
)
from .dashboard import create_dashboard_server
from .deploy import generate_dockerfile, generate_launchd_plist, generate_systemd_unit
from .engine import AegisImmuneSystem, ImmuneCycleReport
from .simulator import run_immune_drills


def _print_report(report: ImmuneCycleReport) -> None:
    t_hits = report.adaptive.activated_detectors if report.adaptive else 0
    a_score = report.adaptive.anomaly_score if report.adaptive else 0.0
    cusum = report.allostasis.max_cusum if report.allostasis else 0.0
    print(
        f"[AegisAIS v{__version__}] Threat={report.threat_level} (cytokine={report.cytokine_score}) | "
        f"Merkle={'OK' if report.merkle_intact else 'DRIFT'} ({report.merkle_root[:12]}) | "
        f"Signals={len(report.innate_signals)} | MemoryHits={len(report.memory_hits)} | "
        f"VDet={t_hits} ({a_score}) | CUSUM={cusum} | ToleratedFiles={report.tolerated_files}"
    )
    for sig in report.innate_signals:
        print(f"  ! [{sig.severity}] ({sig.layer}/{sig.kind}) {sig.detail}")
    for tolerated in report.tolerated_paths:
        suffix = ", new file" if tolerated.get("change") == "created" else ""
        print(f"  ~ [AUTH] {tolerated.get('path')} ({tolerated.get('allowed_by')}{suffix})")
    for entry in report.accepted_deletions:
        snapshot = entry.get("snapshot_file") or "no snapshot"
        print(f"  - [AUTH] removed: {entry.get('path')} ({entry.get('role')}, {snapshot})")
    for act in report.healing_actions:
        mark = "OK" if act.success else "FAIL"
        print(f"  + [{mark}] {act.action} -> {act.target} ({act.detail})")
    if report.tree_modified:
        shown = ", ".join(report.tree_modified[:5])
        hidden = len(report.tree_modified) - 5
        suffix = f" (+{hidden} more)" if hidden > 0 else ""
        print(f"  = [TREE] engine modified {len(report.tree_modified)} path(s): {shown}{suffix}")


def _print_accept_result(result: Dict[str, Any], dry_run: bool = False) -> None:
    prefix = "[DRY RUN] " if dry_run else ""
    if not result["accepted"]:
        if not result["deferred"] and not result["refused"]:
            print(
                f"{prefix}Nothing tolerated to accept; the baseline already matches the policy."
            )
        if result["refused"]:
            print(
                f"[WARN] Refused {len(result['refused'])} tolerated change(s) that still "
                "trip an acceptance gate; they remain outside the baseline and keep alerting."
            )
        if result["deferred"]:
            print(
                f"  {len(result['deferred'])} change(s) are inside an open maintenance "
                "window and are accepted when it closes."
            )
        return
    verb = "Would accept" if dry_run else "Accepted"
    suffix = " (nothing written)." if dry_run else " into the signed baseline."
    print(f"{prefix}{verb} {result['accepted']} tolerated change(s){suffix}")
    print(
        f"  merkle {result['previous_merkle_root'][:12]} -> "
        f"{result['merkle_root'][:12]}"
    )
    for entry in result["paths"]:
        mark = "+" if not entry["previous_sha256"] else "~"
        before = entry["previous_sha256"][:12] or "(new)"
        print(f"  {mark} {entry['path']} ({entry['role']}) {before} -> {entry['sha256'][:12]}")
    if result["deferred"]:
        label = "would remain" if dry_run else "left"
        print(f"  {len(result['deferred'])} change(s) {label} in an open maintenance window.")
    if result["refused"]:
        label = "would be refused" if dry_run else "refused"
        print(
            f"  {len(result['refused'])} change(s) {label} by an acceptance gate; "
            "they remain outside the baseline and keep alerting."
        )


def _parse_roles(items: List[str]) -> Dict[str, str]:
    roles: Dict[str, str] = {}
    for item in items:
        pattern, _, role = item.partition("=")
        role = role.strip()
        if pattern.strip() and role in ("volatile", "append_only", "prunable"):
            roles[pattern.strip()] = role
        else:
            raise SystemExit(
                f"--role expects GLOB=volatile|append_only|prunable, got {item!r}"
            )
    return roles


def _parse_maintenance_window(spec: Optional[str]) -> List[Dict[str, Any]]:
    if not spec:
        return []
    minutes, _, scope = spec.partition(":")
    try:
        duration = float(minutes)
    except ValueError:
        raise SystemExit(f"--maintenance-window expects MINUTES[:GLOB,...], got {spec!r}")
    if duration <= 0:
        raise SystemExit("--maintenance-window duration must be positive")
    if duration * 60.0 > MAX_MAINTENANCE_WINDOW_SEC:
        # Reject here rather than let the config silently ignore an over-long window.
        raise SystemExit(
            f"--maintenance-window is capped at {MAX_MAINTENANCE_WINDOW_SEC / 60:.0f} minutes"
        )
    scopes = [glob.strip() for glob in scope.split(",") if glob.strip()]
    if not scopes:
        raise SystemExit(
            "--maintenance-window needs at least one GLOB; use `MINUTES:*` for the whole tree"
        )
    opened = time.time()
    return [
        {
            "start": opened,
            "end": opened + duration * 60.0,
            "paths": scopes,
        }
    ]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aegis-immune",
        description="AegisAIS v4.0: Neuro-Morphic Bio-Inspired Artificial Immune System.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--state-dir", default=str(Path.home() / ".aegis_immune_v3"))
    parser.add_argument("--posture", choices=[p.value for p in Posture], default=Posture.CONTAIN.value)
    parser.add_argument(
        "--auto-heal",
        action="store_true",
        help="Actively quarantine, restore and reset files, and suspend matching processes. "
        "Off by default: detection is logged and the tree is left untouched.",
    )
    parser.add_argument(
        "--key-backend",
        choices=["auto", "keychain", "passphrase", "file"],
        default="auto",
        help="Master key custody: 'auto' prefers the OS keychain, then a passphrase, then a key file.",
    )
    parser.add_argument("--siem-jsonl", default=None)
    parser.add_argument("--webhook", default=None)
    parser.add_argument(
        "--role",
        action="append",
        default=[],
        metavar="GLOB=ROLE",
        help="Authorized-change role for a path glob: 'volatile' (rewritten routinely) or "
        "'append_only' (may only grow). Repeatable; unmatched paths stay 'immutable'.",
    )
    parser.add_argument(
        "--maintenance-window",
        default=None,
        metavar="MINUTES[:GLOB[,GLOB]]",
        help="Tolerate content changes from now for MINUTES, optionally only on the given globs.",
    )
    parser.add_argument(
        "--deletion-role",
        action="append",
        choices=list(PATH_ROLES),
        default=None,
        help="Role whose removals are accepted without a window (repeatable; default "
        f"'{ROLE_PRUNABLE}'). Signed with the policy, so a guard run cannot widen it.",
    )

    sub = parser.add_subparsers(dest="command", required=True)

    p_train = sub.add_parser("train", help="Thymus training: Merkle root, Polymorphic Honey-Mesh, V-Detectors & Germinal Center.")
    p_train.add_argument("--watch", nargs="+", required=True)
    p_train.add_argument("--rounds", type=int, default=3)
    p_train.add_argument("--no-honeymesh", action="store_true")

    p_scan = sub.add_parser("scan", help="Run a single deep neuro-morphic immune scan.")
    p_scan.add_argument("--watch", nargs="*", default=None)

    sub.add_parser(
        "policy-sign",
        help="Sign (or re-sign) the authorized-change roles/windows with the master key. "
        "Signed values replace the flags; passing none means everything immutable.",
    )

    p_accept = sub.add_parser(
        "accept",
        help="Fold the tolerated drift into the signed baseline (explicit re-baseline).",
    )
    p_accept.add_argument("--watch", nargs="*", default=None)
    p_accept.add_argument("--json", action="store_true", help="Print the accepted diff as JSON.")
    p_accept.add_argument(
        "--dry-run",
        action="store_true",
        help="Scan and print the diff without writing the baseline or audit chain.",
    )

    p_guard = sub.add_parser("guard", help="Run continuous real-time immune protection daemon.")
    p_guard.add_argument("--watch", nargs="*", default=None)
    p_guard.add_argument("--interval", type=float, default=1.5)
    p_guard.add_argument("--max-cycles", type=int, default=None)

    p_dash = sub.add_parser("dashboard", help="Launch live local Command Center web dashboard.")
    p_dash.add_argument("--host", default="127.0.0.1")
    p_dash.add_argument("--port", type=int, default=8765)

    p_evo = sub.add_parser("evolve", help="Run Germinal Center adversarial co-evolution to seal blind spots.")
    p_evo.add_argument("--rounds", type=int, default=3)

    p_exp = sub.add_parser("export-vaccine", help="Export a signed Herd-Immunity Vaccine Bundle for peer hosts.")
    p_exp.add_argument("--out", required=True, help="Output JSON path for signed vaccine bundle.")
    p_exp.add_argument("--swarm-key", required=True, help="Shared cluster secret for HMAC signing.")
    p_exp.add_argument("--host-name", default="host-alpha")

    p_imp = sub.add_parser("import-vaccine", help="Verify and import a peer Herd-Immunity Vaccine Bundle.")
    p_imp.add_argument("--bundle", required=True, help="Path to signed vaccine JSON bundle.")
    p_imp.add_argument("--swarm-key", required=True, help="Shared cluster secret for HMAC verification.")

    p_treg = sub.add_parser(
        "allowlist",
        help="Add, list or revoke T-Reg tolerance. Signature format: layer:kind:path",
    )
    p_treg.add_argument(
        "signature",
        nargs="?",
        help="Canonical signal identity, e.g. file_integrity:file_modified:/srv/app/config.yaml",
    )
    p_treg.add_argument("--reason", default="operator allowlisted")
    p_treg.add_argument("--ttl", type=float, default=None, help="Lifetime in seconds (default: no expiry).")
    p_treg.add_argument(
        "--path",
        dest="path_scope",
        default=None,
        help="Scope the tolerance to a file, directory prefix or glob (use signature '*' for any kind).",
    )
    p_treg.add_argument("--list", action="store_true", help="List tolerances with TTL, scope and suppression counts.")
    p_treg.add_argument("--revoke", action="store_true", help="Remove the tolerance instead of adding it.")

    p_deploy = sub.add_parser("install-service", help="Generate hardened systemd, launchd, or Docker config.")
    p_deploy.add_argument("--format", choices=["systemd", "launchd", "docker"], required=True)
    p_deploy.add_argument("--watch", nargs="*", default=None)

    sub.add_parser("restore", help="Restore all protected files from verified cryptographic snapshots.")
    p_restore_deleted = sub.add_parser(
        "restore-deleted",
        help="List accepted deletions, or restore one from the snapshot its audit entry names.",
    )
    p_restore_deleted.add_argument(
        "path", nargs="?", default=None, help="Path to restore; omit to list accepted deletions."
    )
    p_restore_deleted.add_argument("--json", action="store_true")
    sub.add_parser("status", help="Show Merkle root, Honey-Mesh, V-Detectors, and integrity status.")
    sub.add_parser("memory", help="List remembered threat antigens (Memory B-Cells).")
    sub.add_parser("quarantine", help="List sealed items in the encrypted quarantine vault.")
    p_verify = sub.add_parser("verify-audit", help="Verify HMAC-SHA256 audit chain and baseline signature.")
    p_verify.add_argument(
        "--adopt-anchor",
        action="store_true",
        help="Vouch for the current chain head once, when the state predates head anchoring.",
    )
    sub.add_parser("simulate", help="Run all 16 neuro-morphic adversarial red-team drills.")

    return parser


def _load_watch_paths(state_dir: str, explicit_watch: Optional[List[str]]) -> List[str]:
    if explicit_watch:
        return explicit_watch
    baseline_file = Path(state_dir) / "self_baseline.json"
    if baseline_file.exists():
        data = json.loads(baseline_file.read_text(encoding="utf-8"))
        return list(data.get("watch_paths", []))
    return []


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "simulate":
        drills = run_immune_drills()
        all_ok = True
        for d in drills:
            mark = "PASS" if d.passed else "FAIL"
            print(f"[{mark}] {d.name}\n       {d.summary}")
            all_ok = all_ok and d.passed
        return 0 if all_ok else 1

    watch_paths = (
        args.watch if args.command == "train" else _load_watch_paths(args.state_dir, getattr(args, "watch", None))
    )
    cfg = ImmuneConfig(
        watch_paths=watch_paths,
        state_dir=args.state_dir,
        posture=Posture(args.posture),
        auto_heal=args.auto_heal,
        scan_interval_sec=getattr(args, "interval", 1.5),
        deploy_polymorphic_honeymesh=not getattr(args, "no_honeymesh", False),
        key_backend=args.key_backend,
        siem_jsonl_path=args.siem_jsonl,
        webhook_url=args.webhook,
        adopt_audit_anchor=getattr(args, "adopt_anchor", False),
        path_roles=_parse_roles(args.role),
        maintenance_windows=_parse_maintenance_window(args.maintenance_window),
        deletion_roles=list(args.deletion_role or [ROLE_PRUNABLE]),
    )

    if args.command == "install-service":
        # A unit carries no policy flags: a restart must not be able to widen the roles by
        # editing the unit file. Persist the policy in the state directory the unit points
        # at, signed, so the guard loads exactly this authorization model at startup.
        if args.format == "docker":
            print(generate_dockerfile())
            return 0
        try:
            signer = AegisImmuneSystem(cfg, enforce_policy=False)
        except PolicyIntegrityError as exc:
            print(f"[ALERT] {exc}", file=sys.stderr)
            return 2
        try:
            signed = signer.sign_policy()
        finally:
            signer.close()
        print(
            f"[OK] Signed authorized-change policy: {signed['roles']} role(s), "
            f"{signed['windows']} window(s) | {signed['sha256'][:12]} ({signed['path']})",
            file=sys.stderr,
        )
        if args.format == "systemd":
            print(generate_systemd_unit(cfg.watch_paths, args.state_dir, args.posture))
        else:
            print(generate_launchd_plist(cfg.watch_paths, args.state_dir, args.posture))
        return 0

    try:
        # Only the signing command may start against a policy it is about to replace.
        ais = AegisImmuneSystem(cfg, enforce_policy=args.command != "policy-sign")
    except PolicyIntegrityError as exc:
        print(f"[ALERT] {exc}")
        return 2
    try:
        if args.command == "policy-sign":
            result = ais.sign_policy()
            print(
                f"[OK] Signed authorized-change policy: {result['roles']} role(s), "
                f"{result['windows']} window(s) | {result['sha256'][:12]}"
            )
            print(f"  wrote {result['path']} and {result['path']}.sig")
            return 0
        if args.command == "train":
            print(json.dumps(ais.train(sample_rounds=args.rounds), indent=2))
            return 0
        if args.command == "scan":
            report = ais.scan_once()
            _print_report(report)
            return 0 if report.threat_level == "HOMEOSTASIS" else 2
        if args.command == "accept":
            if not ais.fim.baseline:
                print("[ERR] No baseline yet: run `train` before accepting drift.")
                return 2
            if args.dry_run:
                # A read-only inspection: no baseline, snapshot, tolerated row or audit
                # entry is written, so the operator can review before committing.
                result = ais.preview_accept_drift()
            else:
                # A scan first: acceptance folds the drift this cycle actually tolerates,
                # not a possibly stale reading from an earlier process.
                ais.scan_once()
                result = ais.accept_drift()
            if args.json:
                print(json.dumps(result, indent=2))
                return 0
            _print_accept_result(result, dry_run=args.dry_run)
            return 0
        if args.command == "guard":
            print(
                f"[AegisAIS v{__version__}] Guard active | posture={cfg.posture.value} | "
                f"policy={ais.policy_sha256[:12] or 'UNSIGNED'} | "
                f"heal={'on' if cfg.auto_heal else 'off'} | watch={cfg.watch_paths}"
            )
            ais.guard(max_cycles=args.max_cycles, on_cycle=_print_report)
            return 0
        if args.command == "dashboard":
            srv = create_dashboard_server(ais, host=args.host, port=args.port)
            print(f"[AegisAIS v{__version__}] Command Center live at http://{args.host}:{args.port}")
            try:
                srv.serve_forever()
            except KeyboardInterrupt:
                pass
            finally:
                srv.server_close()
            return 0
        if args.command == "evolve":
            print(json.dumps(vars(ais.evolve_germinal_center(rounds=args.rounds)), indent=2))
            return 0
        if args.command == "export-vaccine":
            print(json.dumps(ais.export_vaccine(Path(args.out), args.swarm_key.encode("utf-8"), args.host_name), indent=2))
            return 0
        if args.command == "import-vaccine":
            ok, info = ais.import_vaccine(Path(args.bundle), args.swarm_key.encode("utf-8"))
            print(json.dumps({"verified": ok, **info}, indent=2))
            return 0 if ok else 2
        if args.command == "allowlist":
            if args.list:
                print(json.dumps(ais.memory.list_tolerances(), indent=2))
                return 0
            if not args.signature:
                print("[ERR] A signature is required (or use --list).")
                return 2
            if args.revoke:
                ais.memory.remove_tolerance(args.signature, args.path_scope)
                print(f"[OK] Revoked T-Reg tolerance for signature: {args.signature}")
                return 0
            ais.memory.add_tolerance(
                args.signature,
                args.reason,
                ttl_sec=args.ttl,
                path_scope=args.path_scope,
            )
            ttl = f"expires in {args.ttl:g}s" if args.ttl is not None else "no expiry"
            scope = f", scope={args.path_scope}" if args.path_scope else ""
            print(f"[OK] Added T-Reg tolerance for signature: {args.signature} ({ttl}{scope})")
            return 0
        if args.command == "restore-deleted":
            if not args.path:
                records = ais.accepted_deletions()
                if args.json:
                    print(json.dumps(records, indent=2))
                elif not records:
                    print("[OK] No accepted deletions recorded.")
                else:
                    for record in records:
                        state = "recoverable" if record["recoverable"] else "snapshot missing"
                        print(
                            f"- {record.get('path')} ({record.get('role', '?')}, "
                            f"{record.get('snapshot_file') or 'no snapshot'}, {state})"
                        )
                return 0
            action = ais.restore_accepted_deletion(args.path)
            if args.json:
                print(json.dumps(vars(action), indent=2))
            elif action.success:
                print(f"[OK] Restored {action.target} ({action.detail}).")
            else:
                print(f"[ALERT] {action.detail}")
            return 0 if action.success else 2
        if args.command == "restore":
            actions = ais.restore_all()
            ok = sum(1 for a in actions if a.success)
            print(f"[OK] Restored {ok}/{len(actions)} protected files from verified snapshots.")
            return 0 if ok == len(actions) else 1
        if args.command == "status":
            print(json.dumps(ais.status(), indent=2))
            return 0
        if args.command == "memory":
            antigens = ais.memory.list_antigens(limit=50)
            if not antigens:
                print("No threat antigens recorded yet.")
                return 0
            for a in antigens:
                print(f"- [{a.severity}] {a.antigen_id} ({a.antigen_type}) encounters={a.encounters} | {a.description}")
            return 0
        if args.command == "quarantine":
            print(json.dumps(ais.healer.list_quarantine(), indent=2))
            return 0
        if args.command == "verify-audit":
            valid, count, err = ais.memory.verify_audit_chain()
            base_ok = ais.verify_baseline_signature()
            if valid and base_ok:
                print(f"[OK] Audit chain verified ({count} entries) & baseline HMAC signature intact.")
                return 0
            print(f"[ALERT] AuditOK={valid} ({err}) | BaselineSigOK={base_ok}")
            return 2
    finally:
        ais.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
