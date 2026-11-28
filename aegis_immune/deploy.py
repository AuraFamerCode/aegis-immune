"""Deployment manifest generators for Linux systemd, macOS launchd, and Docker."""

from __future__ import annotations

import sys
from typing import List


def generate_systemd_unit(watch_paths: List[str], state_dir: str, posture: str = "contain") -> str:
    watch_arg = " ".join(watch_paths) if watch_paths else "/etc /srv"
    py = sys.executable or "/usr/bin/python3"
    return f"""[Unit]
Description=AegisAIS v4.0 Neuro-Morphic Host Immune System
After=network.target

[Service]
Type=simple
ExecStart={py} -m aegis_immune --state-dir {state_dir} --posture {posture} guard --watch {watch_arg} --interval 1.5
Restart=always
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true
ProtectControlGroups=true
ProtectKernelModules=true
ProtectKernelTunables=true

[Install]
WantedBy=multi-user.target
"""


def generate_launchd_plist(watch_paths: List[str], state_dir: str, posture: str = "contain") -> str:
    py = sys.executable or "/usr/bin/python3"
    args = [py, "-m", "aegis_immune", "--state-dir", state_dir, "--posture", posture, "guard", "--watch"]
    args.extend(watch_paths or ["/etc"])
    arg_xml = "\n".join(f"        <string>{a}</string>" for a in args)
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>io.aegis.immune.v4</string>
    <key>ProgramArguments</key>
    <array>
{arg_xml}
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
</dict>
</plist>
"""


def generate_dockerfile() -> str:
    return """FROM python:3.11-slim
WORKDIR /opt/aegis_immune
COPY . /opt/aegis_immune
RUN pip install --no-cache-dir .
EXPOSE 8765
ENTRYPOINT ["aegis-immune"]
CMD ["simulate"]
"""
