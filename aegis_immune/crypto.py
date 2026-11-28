"""Zero-dependency authenticated cryptography and master-key custody.

The master key is the root of every guarantee in AegisAIS: quarantine encryption
(AEGIS3), the audit-chain HMAC, the baseline signature and the webhook signature all
derive from it. It must therefore not live next to the data it protects, where a single
read would let an attacker decrypt the vault, forge the chain and re-sign the baseline.

Backends:

``keychain``    OS keychain through the platform CLI (macOS ``security``,
                Linux ``secret-tool``). Nothing key-shaped is written to disk.
``passphrase``  scrypt-derived key from ``AEGIS_MASTER_PASSPHRASE`` or a TTY prompt.
``file``        Legacy ``<state_dir>/master.key`` at 0600. Works everywhere, but is
                explicitly a degraded posture and is reported as such.
``auto``        keychain if usable, otherwise passphrase if configured, otherwise file
                with a recorded degradation reason so the engine can alert.

An existing file-mode key is migrated into the keychain in place (the key bytes are
preserved, so all previously derived data stays valid) and only then removed.
"""

from __future__ import annotations

import getpass
import hashlib
import hmac
import json
import os
import secrets
import shutil
import stat
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional

KEY_SERVICE = "aegis-immune"
STATE_DIR_MODE = 0o700
KEY_FILE_MODE = 0o600
_KDF_FILE = "key_kdf.json"
_PASSPHRASE_VERIFIER_FILE = "key_check"
_PBKDF2_ITERATIONS = 600_000
_MIGRATION_MARKER = "master.key.migrated.json"


# --------------------------------------------------------------------------------------
# Primitives (unchanged wire formats: AEGIS3 vaults must stay readable)
# --------------------------------------------------------------------------------------


def load_or_create_master_key(key_path: Path) -> bytes:
    key_path.parent.mkdir(parents=True, exist_ok=True)
    if key_path.exists():
        data = key_path.read_bytes()
        if len(data) >= 32:
            return data[:32]
    key = secrets.token_bytes(32)
    key_path.write_bytes(key)
    try:
        os.chmod(key_path, KEY_FILE_MODE)
    except OSError:
        pass
    return key


def derive_subkey(master_key: bytes, context: str) -> bytes:
    return hmac.new(master_key, f"aegis-v3:{context}".encode("utf-8"), hashlib.sha256).digest()


def sign_bytes(key: bytes, data: bytes) -> str:
    return hmac.new(key, data, hashlib.sha256).hexdigest()


def verify_signature(key: bytes, data: bytes, expected_hex: str) -> bool:
    return hmac.compare_digest(sign_bytes(key, data), expected_hex.strip())


def _keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        block = hmac.new(enc_key, nonce + counter.to_bytes(8, "big"), hashlib.sha256).digest()
        out.extend(block)
        counter += 1
    return bytes(out[:length])


def seal_bytes(master_key: bytes, plaintext: bytes, context: str = "quarantine") -> bytes:
    enc_key = derive_subkey(master_key, f"{context}:enc")
    mac_key = derive_subkey(master_key, f"{context}:mac")
    nonce = secrets.token_bytes(16)
    stream = _keystream(enc_key, nonce, len(plaintext))
    ciphertext = bytes(a ^ b for a, b in zip(plaintext, stream))
    tag = hmac.new(mac_key, b"AEGIS3" + nonce + ciphertext, hashlib.sha256).digest()
    return b"AEGIS3" + nonce + tag + ciphertext


def unseal_bytes(master_key: bytes, blob: bytes, context: str = "quarantine") -> bytes:
    if len(blob) < 54 or not blob.startswith(b"AEGIS3"):
        raise ValueError("Invalid sealed AegisAIS v3 vault header")
    nonce = blob[6:22]
    tag = blob[22:54]
    ciphertext = blob[54:]
    enc_key = derive_subkey(master_key, f"{context}:enc")
    mac_key = derive_subkey(master_key, f"{context}:mac")
    expected_tag = hmac.new(mac_key, b"AEGIS3" + nonce + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected_tag):
        raise ValueError("Vault payload authentication failed (tampered)")
    stream = _keystream(enc_key, nonce, len(ciphertext))
    return bytes(a ^ b for a, b in zip(ciphertext, stream))


# --------------------------------------------------------------------------------------
# Posture reporting
# --------------------------------------------------------------------------------------


@dataclass(frozen=True)
class KeyFinding:
    kind: str
    severity: str
    detail: str
    target: str = ""


class KeychainBackend:
    """OS keychain access through the platform CLI, so the project stays dependency-free."""

    def __init__(self, account: str, service: str = KEY_SERVICE, label: str = "") -> None:
        self.account = account
        self.service = service
        self.label = label or f"AegisAIS master key ({account})"

    @staticmethod
    def platform_name() -> str:
        if sys.platform == "darwin":
            return "macos"
        if sys.platform.startswith("linux"):
            return "linux"
        return "unsupported"

    @staticmethod
    def _run(args: List[str], stdin: Optional[str] = None) -> "tuple[int, str]":
        try:
            proc = subprocess.run(
                args, input=stdin, capture_output=True, text=True, timeout=10
            )
            return proc.returncode, proc.stdout.strip()
        except (OSError, subprocess.SubprocessError):
            return 127, ""

    def available(self) -> bool:
        platform_name = self.platform_name()
        if platform_name == "macos":
            if not shutil.which("security"):
                return False
            code, _ = self._run(
                [
                    "security",
                    "find-generic-password",
                    "-s",
                    self.service,
                    "-a",
                    "__aegis_probe__",
                    "-w",
                ]
            )
            return code in (0, 44)  # 44 == item not found, which proves the tool works
        if platform_name == "linux":
            if not shutil.which("secret-tool"):
                return False
            code, _ = self._run(
                ["secret-tool", "lookup", "service", self.service, "account", "__aegis_probe__"]
            )
            return code in (0, 1)
        return False

    def load(self) -> Optional[bytes]:
        platform_name = self.platform_name()
        if platform_name == "macos":
            code, out = self._run(
                ["security", "find-generic-password", "-s", self.service, "-a", self.account, "-w"]
            )
        elif platform_name == "linux":
            code, out = self._run(
                ["secret-tool", "lookup", "service", self.service, "account", self.account]
            )
        else:
            return None
        if code != 0 or not out:
            return None
        try:
            key = bytes.fromhex(out.strip())
        except ValueError:
            return None
        return key if len(key) >= 32 else None

    def store(self, key: bytes) -> bool:
        platform_name = self.platform_name()
        if platform_name == "macos":
            # The secret is passed in argv for the lifetime of this short-lived call;
            # the alternative would be writing it to disk, which is strictly worse.
            code, _ = self._run(
                [
                    "security",
                    "add-generic-password",
                    "-s",
                    self.service,
                    "-a",
                    self.account,
                    "-l",
                    self.label,
                    "-w",
                    key.hex(),
                    "-U",
                ]
            )
            return code == 0
        if platform_name == "linux":
            code, _ = self._run(
                [
                    "secret-tool",
                    "store",
                    "--label",
                    self.label,
                    "service",
                    self.service,
                    "account",
                    self.account,
                ],
                stdin=key.hex(),
            )
            return code == 0
        return False

    def delete(self) -> bool:
        platform_name = self.platform_name()
        if platform_name == "macos":
            code, _ = self._run(
                ["security", "delete-generic-password", "-s", self.service, "-a", self.account]
            )
            return code == 0
        if platform_name == "linux":
            code, _ = self._run(
                ["secret-tool", "clear", "service", self.service, "account", self.account]
            )
            return code == 0
        return False


class MasterKeyStore:
    """Resolves the master key from the strongest configured backend."""

    def __init__(
        self,
        state_dir: Path,
        key_path: Path,
        backend: str = "auto",
        keychain: Optional[KeychainBackend] = None,
        passphrase: Optional[str] = None,
        posture_cache_sec: float = 30.0,
    ) -> None:
        self.state_dir = Path(state_dir)
        self.key_path = Path(key_path)
        self.requested = backend
        self.backend = backend
        self.degraded_reason = ""
        self.migrated_from_file = False
        self._keychain = keychain
        self._passphrase = passphrase
        self._key: Optional[bytes] = None
        self._findings: List[KeyFinding] = []
        self._findings_ts = 0.0
        self._posture_cache_sec = posture_cache_sec
        # Keychain entries are scoped per state directory. A moved state directory can point
        # at the original entry with AEGIS_KEYCHAIN_ACCOUNT instead of rotating its root key.
        override = os.environ.get("AEGIS_KEYCHAIN_ACCOUNT", "").strip()
        self.account = override or hashlib.sha256(
            str(self.state_dir.resolve()).encode("utf-8")
        ).hexdigest()[:16]

    # -- backends ----------------------------------------------------------------------

    def keychain(self) -> KeychainBackend:
        if self._keychain is None:
            self._keychain = KeychainBackend(
                self.account, label=f"AegisAIS master key ({self.state_dir})"
            )
        return self._keychain

    def _passphrase_value(self) -> Optional[str]:
        return self._passphrase or os.environ.get("AEGIS_MASTER_PASSPHRASE") or None

    def _kdf_metadata(self) -> "dict[str, object]":
        """Salt and KDF parameters, recorded so derivation is identical on every host.

        ``hashlib.scrypt`` is absent from some Python builds (macOS system Python among
        them), so the chosen KDF is persisted rather than re-detected on each start.
        """
        kdf_path = self.state_dir / _KDF_FILE
        verifier_path = self.state_dir / _PASSPHRASE_VERIFIER_FILE
        if kdf_path.exists():
            try:
                meta = json.loads(kdf_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                raise RuntimeError("passphrase KDF metadata is unreadable; refusing to derive a key")
            if not isinstance(meta, dict) or "kdf" not in meta or "salt" not in meta:
                raise RuntimeError("passphrase KDF metadata is malformed")
            return meta
        if verifier_path.exists():
            raise RuntimeError("KDF metadata is missing but a verifier exists; state is inconsistent")

        salt = secrets.token_bytes(16)
        if hasattr(hashlib, "scrypt"):
            meta = {"kdf": "scrypt", "salt": salt.hex(), "n": 1 << 14, "r": 8, "p": 1, "dklen": 32}
        else:
            meta = {
                "kdf": "pbkdf2-sha256",
                "salt": salt.hex(),
                "iterations": _PBKDF2_ITERATIONS,
                "dklen": 32,
            }
        self.state_dir.mkdir(parents=True, exist_ok=True)
        kdf_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
        _chmod_quiet(kdf_path, KEY_FILE_MODE)
        return meta

    def _derive_passphrase_key(self, passphrase: str, meta: "dict[str, object]") -> bytes:
        salt = bytes.fromhex(str(meta["salt"]))
        dklen = int(meta.get("dklen", 32))
        kdf = str(meta["kdf"])
        if kdf == "scrypt" and hasattr(hashlib, "scrypt"):
            return hashlib.scrypt(
                passphrase.encode("utf-8"),
                salt=salt,
                n=int(meta.get("n", 1 << 14)),
                r=int(meta.get("r", 8)),
                p=int(meta.get("p", 1)),
                dklen=dklen,
                maxmem=64 * 1024 * 1024,
            )
        if kdf == "scrypt":
            raise RuntimeError(
                "this state directory was created with scrypt, which this Python build lacks; "
                "use a Python with scrypt support or a keychain backend"
            )
        if kdf == "pbkdf2-sha256":
            return hashlib.pbkdf2_hmac(
                "sha256", passphrase.encode("utf-8"), salt, int(meta.get("iterations", _PBKDF2_ITERATIONS)), dklen
            )
        raise RuntimeError(f"unsupported passphrase KDF: {kdf!r}")

    def _passphrase_key(self, passphrase: str) -> bytes:
        verifier_path = self.state_dir / _PASSPHRASE_VERIFIER_FILE
        meta = self._kdf_metadata()
        key = self._derive_passphrase_key(passphrase, meta)
        verifier = hmac.new(key, b"aegis-key-check", hashlib.sha256).hexdigest()

        if verifier_path.exists():
            stored = verifier_path.read_text(encoding="utf-8").strip()
            if not hmac.compare_digest(stored, verifier):
                raise RuntimeError("master passphrase does not match this state directory")
        else:
            verifier_path.write_text(verifier, encoding="utf-8")
            _chmod_quiet(verifier_path, KEY_FILE_MODE)
        return key

    _DATA_MARKERS = ("immune_memory.db", "self_baseline.json")

    def _state_has_data(self) -> bool:
        return any((self.state_dir / marker).exists() for marker in self._DATA_MARKERS)

    def _keychain_key(self) -> bytes:
        keychain = self.keychain()
        existing = keychain.load()
        if existing is not None:
            return existing

        if self.key_path.exists():
            legacy = self.key_path.read_bytes()
            if len(legacy) < 32:
                raise RuntimeError("legacy master.key is truncated; refusing to migrate it")
            key = legacy[:32]
            if not keychain.store(key) or keychain.load() != key:
                raise RuntimeError("could not store the master key in the OS keychain")
            self._retire_legacy_key(key)
            return key

        if self._state_has_data():
            raise RuntimeError(
                "this state directory already holds AegisAIS data but no master key was found in "
                "the OS keychain; refusing to generate a new root key, which would render existing "
                "quarantine and audit data unreadable. Restore the keychain entry, set "
                "AEGIS_KEYCHAIN_ACCOUNT to the account the state was created under, or migrate "
                "the state explicitly."
            )

        key = secrets.token_bytes(32)
        if not keychain.store(key) or keychain.load() != key:
            raise RuntimeError("could not create the master key in the OS keychain")
        return key

    def _retire_legacy_key(self, key: bytes) -> None:
        marker = self.state_dir / _MIGRATION_MARKER
        marker.write_text(
            json.dumps(
                {
                    "migrated_at": time.time(),
                    "from": str(self.key_path),
                    "to": "keychain",
                    "service": self.keychain().service,
                    "account": self.keychain().account,
                    "fingerprint": hashlib.sha256(key).hexdigest()[:16],
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        _chmod_quiet(marker, KEY_FILE_MODE)
        self.key_path.unlink()
        self.migrated_from_file = True

    # -- resolution --------------------------------------------------------------------

    def get(self) -> bytes:
        if self._key is not None:
            return self._key

        passphrase = self._passphrase_value()
        mode = self.requested
        if mode == "auto":
            if passphrase:
                mode = "passphrase"
            elif self.keychain().available():
                mode = "keychain"
            else:
                mode = "file"
        if mode not in ("keychain", "passphrase", "file"):
            raise ValueError(f"unknown key backend: {self.requested!r}")

        if mode == "keychain":
            try:
                self._key = self._keychain_key()
                self.backend = "keychain"
            except RuntimeError as exc:
                # Never fall back to a brand-new file key over existing data: that would
                # silently rotate the root of trust. A surviving legacy key file is safe.
                if self.requested != "auto" or (self._state_has_data() and not self.key_path.exists()):
                    raise
                self.degraded_reason = str(exc)
                self._key = load_or_create_master_key(self.key_path)
                self.backend = "file"
        elif mode == "passphrase":
            if self.key_path.exists():
                raise RuntimeError(
                    "a passphrase key was requested but this state directory still holds a random "
                    "master.key; deriving a new key would invalidate the audit chain and every "
                    "quarantine blob. Migrate to the 'keychain' backend, or keep using 'file'."
                )
            if not passphrase:
                if sys.stdin.isatty():
                    passphrase = getpass.getpass("AegisAIS master passphrase: ")
                else:
                    raise RuntimeError(
                        "passphrase backend requires AEGIS_MASTER_PASSPHRASE or an interactive terminal"
                    )
            self._key = self._passphrase_key(passphrase)
            self.backend = "passphrase"
        else:
            self._key = load_or_create_master_key(self.key_path)
            self.backend = "file"
            if self.requested in ("keychain", "passphrase"):
                self.degraded_reason = (
                    f"{self.requested} backend unavailable on this host; fell back to a key file "
                    "inside the state directory"
                )
        return self._key

    # -- posture -----------------------------------------------------------------------

    def posture_findings(self, force: bool = False) -> List[KeyFinding]:
        now = time.time()
        if not force and self._findings_ts and now - self._findings_ts < self._posture_cache_sec:
            return list(self._findings)
        self._findings = self._compute_findings()
        self._findings_ts = now
        return list(self._findings)

    def _compute_findings(self) -> List[KeyFinding]:
        findings: List[KeyFinding] = []
        if self.degraded_reason:
            findings.append(
                KeyFinding("key_store_degraded", "HIGH", self.degraded_reason, str(self.state_dir))
            )

        try:
            dir_stat = os.stat(self.state_dir)
        except OSError:
            return findings

        mode = stat.S_IMODE(dir_stat.st_mode)
        if hasattr(os, "getuid") and dir_stat.st_uid != os.getuid():
            findings.append(
                KeyFinding(
                    "state_dir_owner_drift",
                    "CRITICAL",
                    f"state dir is owned by uid {dir_stat.st_uid}, expected {os.getuid()}",
                    str(self.state_dir),
                )
            )
        if mode & 0o002:
            findings.append(
                KeyFinding(
                    "state_dir_world_writable",
                    "CRITICAL",
                    f"state dir mode {oct(mode)} is world-writable",
                    str(self.state_dir),
                )
            )
        elif mode != STATE_DIR_MODE:
            findings.append(
                KeyFinding(
                    "state_dir_permissions_drift",
                    "HIGH",
                    f"state dir mode {oct(mode)} != {oct(STATE_DIR_MODE)}",
                    str(self.state_dir),
                )
            )

        if self.backend == "file":
            try:
                key_stat = os.stat(self.key_path)
            except OSError:
                findings.append(
                    KeyFinding(
                        "master_key_missing",
                        "CRITICAL",
                        "master key file is missing; quarantine and audit data cannot be opened",
                        str(self.key_path),
                    )
                )
            else:
                key_mode = stat.S_IMODE(key_stat.st_mode)
                if key_mode & 0o077:
                    findings.append(
                        KeyFinding(
                            "master_key_permissions_drift",
                            "CRITICAL",
                            f"master key mode {oct(key_mode)} exposes it to group/other",
                            str(self.key_path),
                        )
                    )
                elif key_mode != KEY_FILE_MODE:
                    findings.append(
                        KeyFinding(
                            "master_key_permissions_drift",
                            "HIGH",
                            f"master key mode {oct(key_mode)} != {oct(KEY_FILE_MODE)}",
                            str(self.key_path),
                        )
                    )
        elif self.backend == "keychain":
            if self.keychain().load() is None:
                findings.append(
                    KeyFinding(
                        "keychain_entry_missing",
                        "CRITICAL",
                        "master key is no longer readable from the OS keychain",
                        str(self.state_dir),
                    )
                )
        return findings

    @property
    def degraded(self) -> bool:
        return bool(self.degraded_reason)


def _chmod_quiet(path: Path, mode: int) -> None:
    try:
        os.chmod(path, mode)
    except OSError:
        pass
