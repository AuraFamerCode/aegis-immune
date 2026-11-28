"""SIEM JSONL Exporter and HMAC-Signed Webhook Alerting."""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, Optional

from .crypto import derive_subkey, sign_bytes


class AlertDispatcher:
    def __init__(
        self,
        master_key: bytes,
        siem_jsonl_path: Optional[str] = None,
        webhook_url: Optional[str] = None,
    ) -> None:
        self._webhook_key = derive_subkey(master_key, "webhook")
        self.siem_jsonl_path = Path(siem_jsonl_path) if siem_jsonl_path else None
        self.webhook_url = webhook_url

    def emit(self, event_type: str, severity: str, payload: Dict[str, Any]) -> None:
        record = {
            "timestamp": time.time(),
            "source": "aegis_immune_v3",
            "event_type": event_type,
            "severity": severity,
            "payload": payload,
        }
        line = json.dumps(record, sort_keys=True)
        if self.siem_jsonl_path:
            try:
                self.siem_jsonl_path.parent.mkdir(parents=True, exist_ok=True)
                with self.siem_jsonl_path.open("a", encoding="utf-8") as f:
                    f.write(line + "\n")
            except OSError:
                pass
        if self.webhook_url:
            body = line.encode("utf-8")
            sig = sign_bytes(self._webhook_key, body)
            req = urllib.request.Request(
                self.webhook_url,
                data=body,
                headers={"Content-Type": "application/json", "X-Aegis-Signature-256": sig},
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=3):
                    pass
            except (urllib.error.URLError, OSError):
                pass
