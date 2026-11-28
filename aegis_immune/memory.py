"""Immunological Memory (Memory B-Cells), T-Reg Tolerance Allowlist, and HMAC Audit Chain."""

from __future__ import annotations

import fnmatch
import hashlib
import hmac
import json
import os
import sqlite3
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .crypto import MasterKeyStore, derive_subkey

_ANCHOR_FILE = "audit_head.json"
_GENESIS = "GENESIS"


def _fsync_dir(directory: Path) -> None:
    """Flush a directory entry so an atomic rename survives power loss.

    Mirrors the helper in ``healing``; an anchor that is visible but not durable would
    report a truncated tail after a clean reboot.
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
class AntigenRecord:
    antigen_id: str
    antigen_type: str
    signature: str
    severity: str
    description: str
    recommended_action: str
    encounters: int
    first_seen: float
    last_seen: float
    portable_signature: str = ""


def portable_signature(signature: str) -> str:
    """Host-independent identity for antigen recognition.

    A canonical signature embeds an absolute path, which is exactly what T-Reg
    suppression needs and exactly what breaks across hosts or renames. Memory B-cells
    and imported vaccines recognize the *antigen class* instead: layer, kind and the
    file name. Suppression never uses this form.
    """
    parts = signature.split(":", 2)
    if len(parts) != 3:
        return signature
    layer, kind, target = parts
    base = os.path.basename(target.rstrip("/\\")) or target
    return f"{layer}:{kind}:{base}"


def _canonical_path(path: str) -> str:
    try:
        return os.path.realpath(str(path))
    except OSError:
        return os.path.normpath(str(path))


def _path_in_scope(signal_path: str, scope: str) -> bool:
    """Match a signal target against a file, directory prefix, or glob scope."""
    candidate = _canonical_path(signal_path)
    root = _canonical_path(scope)
    if candidate == root:
        return True
    prefix = root.rstrip("/\\")
    if candidate.startswith(prefix + os.sep) or candidate.startswith(prefix + "/"):
        return True
    return fnmatch.fnmatch(candidate, root)


class ImmuneMemory:
    def __init__(
        self,
        db_path: Path,
        key_path: Path,
        key_backend: str = "file",
        adopt_unanchored: bool = False,
    ) -> None:
        """``key_backend`` defaults to 'file' to preserve library behaviour; the engine
        passes the configured value, which defaults to 'auto' (OS keychain).

        ``adopt_unanchored`` is the explicit, one-time consent needed to vouch for a chain
        that predates head anchoring (or whose anchor was removed). It is never implied,
        because silently re-anchoring is exactly what would hide a truncated tail.
        """
        self.db_path = Path(db_path)
        self.key_path = Path(key_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.key_store = MasterKeyStore(self.key_path.parent, self.key_path, backend=key_backend)
        self.master_key = self.key_store.get()
        self._audit_key = derive_subkey(self.master_key, "audit_chain")
        self._anchor_key = derive_subkey(self.master_key, "audit_anchor")
        self._anchor_path = self.db_path.parent / _ANCHOR_FILE
        self._adopt_unanchored = adopt_unanchored
        # isolation_level=None puts the connection in autocommit mode so that log_event can
        # open an explicit BEGIN IMMEDIATE and hold the write lock across "read head, append".
        self._conn = sqlite3.connect(
            str(self.db_path),
            check_same_thread=False,
            timeout=10.0,
            isolation_level=None,
        )
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=FULL")
        # One connection is shared across threads, and a transaction is connection state,
        # so writers must be serialised in-process before BEGIN IMMEDIATE (timeout=10.0
        # above is the busy wait used to serialise writers across processes).
        self._write_mutex = threading.RLock()
        self._init_schema()
        self._ensure_anchor()

    def _init_schema(self) -> None:
        cur = self._conn.cursor()
        cur.executescript(
            """
            CREATE TABLE IF NOT EXISTS antigens (
                antigen_id TEXT PRIMARY KEY,
                antigen_type TEXT NOT NULL,
                signature TEXT NOT NULL UNIQUE,
                portable_signature TEXT,
                severity TEXT NOT NULL,
                description TEXT NOT NULL,
                recommended_action TEXT NOT NULL,
                encounters INTEGER NOT NULL DEFAULT 1,
                first_seen REAL NOT NULL,
                last_seen REAL NOT NULL
            );

            CREATE TABLE IF NOT EXISTS treg_tolerances (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                signature TEXT NOT NULL,
                path_scope TEXT,
                reason TEXT NOT NULL,
                created_at REAL NOT NULL,
                expires_at REAL,
                suppressed_count INTEGER NOT NULL DEFAULT 0,
                last_suppressed_at REAL
            );

            CREATE INDEX IF NOT EXISTS idx_treg_signature ON treg_tolerances (signature);

            CREATE TABLE IF NOT EXISTS engine_state (
                name TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS audit_chain (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp REAL NOT NULL,
                event_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                entry_hmac TEXT NOT NULL
            );
            """
        )
        self._conn.commit()
        self._migrate_legacy_tolerance_table()
        self._migrate_antigen_portable_signatures()

    def close(self) -> None:
        self._conn.close()

    def set_state(self, name: str, value: str) -> None:
        """Persist a small text view (e.g. the tolerated snapshot) for other processes."""
        with self._write_mutex:
            self._conn.execute(
                "INSERT OR REPLACE INTO engine_state (name, value) VALUES (?, ?)",
                (name, value),
            )
            self._conn.commit()

    def get_state(self, name: str, default: str = "") -> str:
        row = self._conn.execute(
            "SELECT value FROM engine_state WHERE name = ?", (name,)
        ).fetchone()
        return str(row[0]) if row else default

    def _migrate_antigen_portable_signatures(self) -> None:
        cur = self._conn.cursor()
        columns = {row[1] for row in cur.execute("PRAGMA table_info(antigens)")}
        if "portable_signature" not in columns:
            cur.execute("ALTER TABLE antigens ADD COLUMN portable_signature TEXT")
            self._conn.commit()
        cur.execute(
            "CREATE INDEX IF NOT EXISTS idx_antigen_portable ON antigens (portable_signature)"
        )
        self._conn.commit()
        rows = cur.execute(
            "SELECT antigen_id, signature FROM antigens WHERE portable_signature IS NULL"
        ).fetchall()
        for row in rows:
            cur.execute(
                "UPDATE antigens SET portable_signature = ? WHERE antigen_id = ?",
                (portable_signature(row["signature"]), row["antigen_id"]),
            )
        if rows:
            self._conn.commit()

    def _migrate_legacy_tolerance_table(self) -> None:
        """Lift rows from the v4 ``treg_tolerance`` table into the scoped table.

        The old table keyed tolerances by signature alone and had no expiry or
        suppression counters, so it cannot express a path-scoped wildcard. Rows are
        copied and the legacy table dropped once the copy is committed.
        """
        cur = self._conn.cursor()
        legacy = cur.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='treg_tolerance'"
        ).fetchone()
        if not legacy:
            return
        try:
            cur.execute(
                "INSERT INTO treg_tolerances (signature, reason, created_at) "
                "SELECT signature, reason, created_at FROM treg_tolerance"
            )
            cur.execute("DROP TABLE treg_tolerance")
            self._conn.commit()
        except sqlite3.Error:
            self._conn.rollback()

    def add_tolerance(
        self,
        signature: str,
        reason: str = "operator allowlisted",
        ttl_sec: Optional[float] = None,
        path_scope: Optional[str] = None,
    ) -> None:
        """Create a tolerance, replacing an identical active one.

        ``signature`` is the canonical ``layer:kind:path`` identity (``"*"`` matches any
        kind when ``path_scope`` is set). ``ttl_sec`` bounds how long the tolerance may
        suppress; ``None`` means it does not expire.
        """
        now = time.time()
        expires_at = (now + float(ttl_sec)) if ttl_sec is not None else None
        self._conn.execute(
            "DELETE FROM treg_tolerances "
            "WHERE signature = ? AND IFNULL(path_scope, '') = IFNULL(?, '') "
            "AND (expires_at IS NULL OR expires_at > ?)",
            (signature, path_scope, now),
        )
        self._conn.execute(
            "INSERT INTO treg_tolerances "
            "(signature, path_scope, reason, created_at, expires_at) VALUES (?, ?, ?, ?, ?)",
            (signature, path_scope, reason, now, expires_at),
        )
        self._conn.commit()
        self.log_event(
            "treg_tolerance_added",
            "INFO",
            {
                "signature": signature,
                "path_scope": path_scope,
                "reason": reason,
                "expires_at": expires_at,
            },
        )

    def remove_tolerance(self, signature: str, path_scope: Optional[str] = None) -> None:
        if path_scope is None:
            self._conn.execute("DELETE FROM treg_tolerances WHERE signature = ?", (signature,))
        else:
            self._conn.execute(
                "DELETE FROM treg_tolerances WHERE signature = ? AND IFNULL(path_scope, '') = IFNULL(?, '')",
                (signature, path_scope),
            )
        self._conn.commit()

    def is_tolerated(
        self,
        signature: str,
        path: Optional[str] = None,
        now: Optional[float] = None,
    ) -> bool:
        """Return True if a live tolerance covers this signal, and count the suppression.

        A tolerance with a ``path_scope`` matches only signals whose target falls inside
        that scope (exact path, directory prefix, or glob). Expired tolerances are kept
        for audit but never suppress.
        """
        current = time.time() if now is None else now
        rows = self._conn.execute(
            "SELECT id, signature, path_scope, expires_at FROM treg_tolerances"
        ).fetchall()
        matched_id: Optional[int] = None
        for row in rows:
            expires_at = row["expires_at"]
            if expires_at is not None and float(expires_at) <= current:
                continue
            scope = row["path_scope"]
            if scope:
                if path is None or not _path_in_scope(path, str(scope)):
                    continue
                if row["signature"] not in ("*", signature):
                    continue
            elif row["signature"] != signature:
                continue
            matched_id = int(row["id"])
            break

        if matched_id is None:
            return False

        self._conn.execute(
            "UPDATE treg_tolerances "
            "SET suppressed_count = suppressed_count + 1, last_suppressed_at = ? "
            "WHERE id = ?",
            (current, matched_id),
        )
        self._conn.commit()
        return True

    def list_tolerances(self, now: Optional[float] = None) -> List[Dict[str, Any]]:
        current = time.time() if now is None else now
        rows = self._conn.execute(
            "SELECT signature, path_scope, reason, created_at, expires_at, "
            "suppressed_count, last_suppressed_at FROM treg_tolerances "
            "ORDER BY created_at DESC"
        ).fetchall()
        items: List[Dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            expires_at = item.get("expires_at")
            item["expired"] = bool(expires_at is not None and float(expires_at) <= current)
            items.append(item)
        return items

    def active_tolerance_count(self, now: Optional[float] = None) -> int:
        current = time.time() if now is None else now
        row = self._conn.execute(
            "SELECT COUNT(*) FROM treg_tolerances "
            "WHERE expires_at IS NULL OR expires_at > ?",
            (current,),
        ).fetchone()
        return int(row[0]) if row else 0

    def suppressed_total(self) -> int:
        row = self._conn.execute(
            "SELECT COALESCE(SUM(suppressed_count), 0) FROM treg_tolerances"
        ).fetchone()
        return int(row[0]) if row else 0

    def remember_antigen(
        self,
        antigen_type: str,
        signature: str,
        severity: str,
        description: str,
        recommended_action: str,
    ) -> AntigenRecord:
        now = time.time()
        cur = self._conn.cursor()
        row = cur.execute("SELECT * FROM antigens WHERE signature = ?", (signature,)).fetchone()
        if row:
            encounters = int(row["encounters"]) + 1
            portable = row["portable_signature"] or portable_signature(signature)
            cur.execute(
                """
                UPDATE antigens
                SET encounters = ?, last_seen = ?, severity = ?, description = ?,
                    recommended_action = ?, portable_signature = ?
                WHERE signature = ?
                """,
                (encounters, now, severity, description, recommended_action, portable, signature),
            )
            self._conn.commit()
            return AntigenRecord(
                antigen_id=row["antigen_id"],
                antigen_type=row["antigen_type"],
                signature=row["signature"],
                severity=severity,
                portable_signature=portable,
                description=description,
                recommended_action=recommended_action,
                encounters=encounters,
                first_seen=row["first_seen"],
                last_seen=now,
            )

        antigen_id = hashlib.sha256(f"{antigen_type}:{signature}".encode()).hexdigest()[:16]
        portable = portable_signature(signature)
        cur.execute(
            """
            INSERT INTO antigens (
                antigen_id, antigen_type, signature, portable_signature, severity,
                description, recommended_action, encounters, first_seen, last_seen
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
            """,
            (
                antigen_id,
                antigen_type,
                signature,
                portable,
                severity,
                description,
                recommended_action,
                now,
                now,
            ),
        )
        self._conn.commit()
        return AntigenRecord(
            antigen_id=antigen_id,
            antigen_type=antigen_type,
            signature=signature,
            severity=severity,
            portable_signature=portable,
            description=description,
            recommended_action=recommended_action,
            encounters=1,
            first_seen=now,
            last_seen=now,
        )

    def recall_antigen(self, signature: str) -> Optional[AntigenRecord]:
        """Exact path recall first, then host-independent antigen-class recall."""
        row = self._conn.execute("SELECT * FROM antigens WHERE signature = ?", (signature,)).fetchone()
        if row is None:
            portable = portable_signature(signature)
            if portable != signature:
                row = self._conn.execute(
                    "SELECT * FROM antigens WHERE portable_signature = ? "
                    "ORDER BY last_seen DESC LIMIT 1",
                    (portable,),
                ).fetchone()
        return AntigenRecord(**dict(row)) if row else None

    def list_antigens(self, limit: int = 50) -> List[AntigenRecord]:
        rows = self._conn.execute(
            "SELECT * FROM antigens ORDER BY last_seen DESC LIMIT ?", (limit,)
        ).fetchall()
        return [AntigenRecord(**dict(r)) for r in rows]

    # -- audit head anchor -------------------------------------------------------------
    # The chain alone cannot prove its own length: deleting the newest rows leaves a
    # shorter chain that still verifies from GENESIS. The anchor is a keyed record of the
    # head kept *outside* the database, so removing rows without the key shows up.

    def _anchor_mac(self, seq: int, head: str) -> str:
        return hmac.new(
            self._anchor_key, f"{seq}|{head}".encode("utf-8"), hashlib.sha256
        ).hexdigest()

    def _read_anchor(self) -> Optional[Dict[str, Any]]:
        try:
            raw = self._anchor_path.read_bytes()
        except OSError:
            return None
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return {}
        return data if isinstance(data, dict) else {}

    def _write_anchor(self, seq: int, head: str) -> None:
        payload = {
            "seq": seq,
            "head": head,
            "mac": self._anchor_mac(seq, head),
            "written_at": time.time(),
        }
        # A unique temp name per writer: several processes may anchor concurrently, and a
        # shared name would make them rename each other's file away.
        fd, tmp_name = tempfile.mkstemp(
            prefix=self._anchor_path.name + ".", dir=str(self._anchor_path.parent)
        )
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(json.dumps(payload).encode("utf-8"))
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_name, self._anchor_path)
        except OSError:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise
        _fsync_dir(self._anchor_path.parent)

    def _ensure_anchor(self) -> None:
        if self._anchor_path.exists():
            return
        head = self._conn.execute(
            "SELECT seq, entry_hmac FROM audit_chain ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        if head is None:
            self._write_anchor(0, _GENESIS)
        elif self._adopt_unanchored:
            self._write_anchor(int(head["seq"]), head["entry_hmac"])

    def _anchor_mismatch(self, rows: List[sqlite3.Row]) -> Optional[str]:
        anchor = self._read_anchor()
        if anchor is None:
            return (
                f"audit anchor {self._anchor_path.name} is missing: a truncated tail cannot be "
                "ruled out (use 'verify-audit --adopt-anchor' to vouch for the current head)"
            )
        try:
            seq = int(anchor["seq"])
            head = str(anchor["head"])
            mac = str(anchor["mac"])
        except (KeyError, TypeError, ValueError):
            return "audit anchor is malformed"
        if not hmac.compare_digest(self._anchor_mac(seq, head), mac):
            return "audit anchor MAC mismatch: the anchor was rewritten"

        tail_seq = int(rows[-1]["seq"]) if rows else 0
        tail_head = rows[-1]["entry_hmac"] if rows else _GENESIS
        if seq > tail_seq:
            return (
                f"audit chain tail truncated: anchor records {seq} entries, "
                f"database has {tail_seq}"
            )
        if seq == tail_seq:
            if not hmac.compare_digest(head, tail_head):
                return "audit anchor head does not match the newest entry"
            return None

        # A stale anchor means a concurrent writer lost the race, or the process died
        # between COMMIT and the anchor write. Advance it only when the anchored entry is
        # genuinely part of this chain; otherwise entries were removed or replaced.
        for row in rows:
            if int(row["seq"]) == seq and hmac.compare_digest(row["entry_hmac"], head):
                try:
                    self._write_anchor(tail_seq, tail_head)
                except OSError:
                    pass
                return None
        return "audit anchor does not match the chain: entries were removed or replaced"

    def _compute_hmac(
        self, timestamp: float, event_type: str, severity: str, payload_json: str, prev_hash: str
    ) -> str:
        msg = f"{timestamp:.6f}|{event_type}|{severity}|{payload_json}|{prev_hash}".encode("utf-8")
        return hmac.new(self._audit_key, msg, hashlib.sha256).hexdigest()

    def log_event(self, event_type: str, severity: str, payload: Dict[str, Any]) -> str:
        """Append one audit entry, transactionally.

        BEGIN IMMEDIATE takes the write lock *before* the chain head is read, so two
        writers -- in this process or another -- can never both link to the same
        ``prev_hash`` (which would fork the chain and make ``verify_audit_chain`` report
        tampering against our own tooling). The RLock only serialises threads sharing
        this connection; it is held for the transaction and nothing more.
        """
        with self._write_mutex:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                cur = self._conn.cursor()
                last = cur.execute(
                    "SELECT entry_hmac FROM audit_chain ORDER BY seq DESC LIMIT 1"
                ).fetchone()
                prev_hash = last["entry_hmac"] if last else "GENESIS"
                ts = time.time()
                payload_json = json.dumps(payload, sort_keys=True, separators=(",", ":"))
                entry_hmac = self._compute_hmac(ts, event_type, severity, payload_json, prev_hash)
                cur.execute(
                    """
                    INSERT INTO audit_chain
                        (timestamp, event_type, severity, payload_json, prev_hash, entry_hmac)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (ts, event_type, severity, payload_json, prev_hash, entry_hmac),
                )
                appended_seq = int(cur.lastrowid or 0)
                self._conn.execute("COMMIT")
            except sqlite3.Error:
                try:
                    self._conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
            # Outside the transaction (it cannot join one) but inside the same
            # serialisation, so the anchor follows the committed head.
            self._write_anchor(appended_seq, entry_hmac)
        return entry_hmac

    def verify_audit_chain(self) -> Tuple[bool, int, Optional[str]]:
        rows = self._conn.execute("SELECT * FROM audit_chain ORDER BY seq ASC").fetchall()
        expected_prev = "GENESIS"
        for row in rows:
            if row["prev_hash"] != expected_prev:
                return False, len(rows), f"Broken hash chain at seq={row['seq']}"
            expected_hmac = self._compute_hmac(
                float(row["timestamp"]),
                row["event_type"],
                row["severity"],
                row["payload_json"],
                row["prev_hash"],
            )
            if not hmac.compare_digest(expected_hmac, row["entry_hmac"]):
                return False, len(rows), f"HMAC tampering detected at seq={row['seq']}"
            expected_prev = row["entry_hmac"]
        anchor_error = self._anchor_mismatch(rows)
        if anchor_error:
            return False, len(rows), anchor_error
        return True, len(rows), None

    @staticmethod
    def _event_row(row: sqlite3.Row) -> Dict[str, Any]:
        return {
            "seq": row["seq"],
            "timestamp": row["timestamp"],
            "event_type": row["event_type"],
            "severity": row["severity"],
            "payload": json.loads(row["payload_json"]),
        }

    def recent_events(self, limit: int = 30) -> List[Dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT seq, timestamp, event_type, severity, payload_json FROM audit_chain ORDER BY seq DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [self._event_row(r) for r in rows]

    def count_events(self, event_type: str) -> int:
        row = self._conn.execute(
            "SELECT COUNT(*) AS n FROM audit_chain WHERE event_type = ?", (event_type,)
        ).fetchone()
        return int(row["n"]) if row else 0

    def events_by_type(
        self, event_type: str, limit: Optional[int] = None
    ) -> List[Dict[str, Any]]:
        """Audit entries of one type, newest first. No limit reads the whole chain."""
        sql = (
            "SELECT seq, timestamp, event_type, severity, payload_json "
            "FROM audit_chain WHERE event_type = ? ORDER BY seq DESC"
        )
        params: List[Any] = [event_type]
        if limit is not None:
            sql += " LIMIT ?"
            params.append(limit)
        return [self._event_row(r) for r in self._conn.execute(sql, params).fetchall()]
