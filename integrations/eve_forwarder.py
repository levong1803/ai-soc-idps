#!/usr/bin/env python3
"""
Lightweight real-time Suricata eve.json tailer.
Watches /var/log/suricata/eve.json (handling file creation and log rotation)
and forwards live event_type == 'alert' entries to AI-SOC-IDPS /webhook/suricata.
"""

import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

EVE_PATH = Path(os.getenv("SURICATA_EVE_PATH", "/var/log/suricata/eve.json"))
TARGET_URL = os.getenv("TRIAGE_SURICATA_URL", "http://ai-triage:8000/webhook/suricata")
WEBHOOK_TOKEN = os.getenv("WEBHOOK_TOKEN", "").strip()
POLL_INTERVAL = float(os.getenv("EVE_POLL_INTERVAL", "0.5"))


def forward_event(event: dict) -> None:
    payload = json.dumps(event).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if WEBHOOK_TOKEN:
        headers["X-Webhook-Token"] = WEBHOOK_TOKEN

    req = urllib.request.Request(TARGET_URL, data=payload, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            body = resp.read().decode("utf-8", errors="ignore")
            sig = event.get("alert", {}).get("signature", "unknown")
            print(f"[eve-forwarder] forwarded '{sig}' -> HTTP {resp.status} ({body[:120]})", flush=True)
    except urllib.error.URLError as exc:
        print(f"[eve-forwarder] delivery error to {TARGET_URL}: {exc}", file=sys.stderr, flush=True)


def tail_eve() -> None:
    print(f"[eve-forwarder] watching {EVE_PATH} -> {TARGET_URL}", flush=True)
    while not EVE_PATH.exists():
        time.sleep(1.0)

    current_inode = EVE_PATH.stat().st_ino
    fh = EVE_PATH.open("r", encoding="utf-8", errors="replace")
    fh.seek(0, os.SEEK_END)

    while True:
        line = fh.readline()
        if not line:
            try:
                if EVE_PATH.exists() and EVE_PATH.stat().st_ino != current_inode:
                    fh.close()
                    current_inode = EVE_PATH.stat().st_ino
                    fh = EVE_PATH.open("r", encoding="utf-8", errors="replace")
            except OSError:
                pass
            time.sleep(POLL_INTERVAL)
            continue

        line = line.strip()
        if not line:
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue

        if event.get("event_type") == "alert":
            forward_event(event)


if __name__ == "__main__":
    tail_eve()
