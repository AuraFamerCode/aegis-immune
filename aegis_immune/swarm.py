"""Swarm Herd-Immunity Protocol: Signed Portable Antibody & Vaccine Exchange Between Hosts."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any, Dict, List, Tuple

from .adaptive import VDetectorTCell, VariableRadiusThymus
from .crypto import sign_bytes, verify_signature
from .memory import ImmuneMemory


def export_vaccine_bundle(
    memory: ImmuneMemory,
    thymus: VariableRadiusThymus,
    swarm_shared_secret: bytes,
    out_path: Path,
    source_host: str = "host-alpha",
) -> Dict[str, Any]:
    """
    Synthesize a cryptographically signed Vaccine Bundle containing learned Memory B-cell
    antigens and high-affinity T-cell detectors so peer machines gain instant immunity
    before they ever encounter the threat.
    """
    antigens = [
        {
            "antigen_type": a.antigen_type,
            "signature": a.signature,
            "severity": a.severity,
            "description": a.description,
            "recommended_action": a.recommended_action,
        }
        for a in memory.list_antigens(limit=200)
    ]
    # Export highest-affinity T-cells (detectors that actually caught real/evolved threats)
    active_tcells = sorted(thymus.detectors, key=lambda d: d.affinity_hits, reverse=True)[:32]
    tcell_payload = [
        {"center": d.center, "radius": d.radius, "affinity_hits": d.affinity_hits}
        for d in active_tcells
    ]

    body = {
        "schema": "aegis-vaccine-v3",
        "source_host": source_host,
        "issued_at": time.time(),
        "antigens": antigens,
        "affinity_tcells": tcell_payload,
    }
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    signature = sign_bytes(swarm_shared_secret, canonical)
    envelope = {"payload": body, "hmac_sha256": signature}
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(envelope, indent=2), encoding="utf-8")
    return {
        "vaccine_file": str(out_path),
        "antigens_exported": len(antigens),
        "tcells_exported": len(tcell_payload),
        "signature": signature[:16],
    }


def import_vaccine_bundle(
    memory: ImmuneMemory,
    thymus: VariableRadiusThymus,
    swarm_shared_secret: bytes,
    bundle_path: Path,
) -> Tuple[bool, Dict[str, Any]]:
    """
    Verify HMAC signature of a peer Vaccine Bundle and vaccinate this host's Memory B-cells
    and V-Detector T-cells (re-censored against THIS host's own Self samples to prevent autoimmunity!).
    """
    envelope = json.loads(bundle_path.read_text(encoding="utf-8"))
    body = envelope.get("payload", {})
    sig = envelope.get("hmac_sha256", "")
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")

    if not verify_signature(swarm_shared_secret, canonical, sig):
        return False, {"error": "Vaccine HMAC signature verification failed (rejected untrusted bundle)"}

    antigens_imported = 0
    for item in body.get("antigens", []):
        memory.remember_antigen(
            antigen_type=item["antigen_type"],
            signature=item["signature"],
            severity=item["severity"],
            description=f"[Swarm Vaccine from {body.get('source_host', 'peer')}] {item['description']}",
            recommended_action=item["recommended_action"],
        )
        antigens_imported += 1

    # Safely graft peer T-cells ONLY if they do not react to THIS host's Self baseline!
    tcells_grafted = 0
    tcells_censored = 0
    for d in body.get("affinity_tcells", []):
        center: List[float] = d["center"]
        radius = float(d["radius"])
        if thymus.self_samples:
            min_self = min(thymus._euclidean(center, s) for s in thymus.self_samples)
            if min_self <= thymus.config.nsa_self_radius + 0.05:
                tcells_censored += 1
                continue
            radius = min(radius, max(0.15, min_self - thymus.config.nsa_self_radius))
        thymus.detectors.append(VDetectorTCell(center=center, radius=round(radius, 4), affinity_hits=1))
        tcells_grafted += 1

    summary = {
        "source_host": body.get("source_host", "unknown"),
        "antigens_imported": antigens_imported,
        "tcells_grafted": tcells_grafted,
        "tcells_censored_for_self_safety": tcells_censored,
    }
    memory.log_event("swarm_vaccine_imported", "INFO", summary)
    return True, summary
