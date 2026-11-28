"""Polymorphic Honey-Mesh: Host-Unique, Unpredictable, Context-Mimicking Decoy Tripwires."""

from __future__ import annotations

import hashlib
import hmac
from pathlib import Path
from typing import List, Tuple

from .crypto import derive_subkey


class PolymorphicHoneyMesh:
    """
    Replaces static, predictable canary filenames with host-unique, HMAC-seeded decoys
    that blend into the directory's context. Even an attacker with full access to
    AegisAIS source code cannot identify which files are decoys without the host master.key.
    """

    TEMPLATES: List[Tuple[str, str, str]] = [
        (".env.backup.{tag}", "API_SECRET=sk_live_{tok}\nDB_PASSWORD={tok2}\n", "env_secret"),
        ("id_ed25519_{tag}.key", "-----BEGIN OPENSSH PRIVATE KEY-----\n{tok}{tok2}\n-----END OPENSSH PRIVATE KEY-----\n", "ssh_key"),
        ("wallet_seed_{tag}.dat", "SEED_PHRASE_HASH={tok}\nRECOVERY_TOKEN={tok2}\n", "wallet_decoy"),
        ("pg_dump_{tag}.sql", "-- PostgreSQL credential snapshot\n-- token={tok}\nSELECT '{tok2}';\n", "sql_dump"),
    ]

    def __init__(self, master_key: bytes, decoys_per_dir: int = 2) -> None:
        self._mesh_key = derive_subkey(master_key, "polymorphic_honeymesh")
        self.decoys_per_dir = max(1, min(len(self.TEMPLATES), decoys_per_dir))

    def _derive_hex(self, label: str, length: int = 8) -> str:
        return hmac.new(self._mesh_key, label.encode("utf-8"), hashlib.sha256).hexdigest()[:length]

    def deploy_in_directory(self, directory: Path, generation: int = 0) -> List[Path]:
        """Plant deterministic-per-host polymorphic decoy files in a watched directory."""
        planted: List[Path] = []
        if not directory.is_dir():
            return planted

        dir_id = str(directory.resolve())
        for idx in range(self.decoys_per_dir):
            tmpl_idx = int(self._derive_hex(f"pick:{dir_id}:{generation}:{idx}", 4), 16) % len(self.TEMPLATES)
            name_fmt, body_fmt, _kind = self.TEMPLATES[(tmpl_idx + idx) % len(self.TEMPLATES)]
            tag = self._derive_hex(f"tag:{dir_id}:{generation}:{idx}", 6)
            tok = self._derive_hex(f"tok1:{dir_id}:{generation}:{idx}", 24)
            tok2 = self._derive_hex(f"tok2:{dir_id}:{generation}:{idx}", 24)
            decoy_path = directory / name_fmt.format(tag=tag)
            if not decoy_path.exists():
                decoy_path.write_text(body_fmt.format(tok=tok, tok2=tok2), encoding="utf-8")
            planted.append(decoy_path)
        return planted
