#!/usr/bin/env python3
"""
Wazuh Custom Integrator: custom-ai-triage
Place this script in /var/ossec/integrations/custom-ai-triage (chmod 750, chown root:wazuh)
and configure <integration> in /var/ossec/etc/ossec.conf on the Wazuh Manager.

Wazuh passes arguments:
  sys.argv[1] = path to alert JSON file
  sys.argv[2] = API key (optional)
  sys.argv[3] = hook URL (e.g. http://ai-triage:8000/webhook/wazuh)
"""

import json
import sys
import urllib.request
import urllib.error


def main() -> int:
    if len(sys.argv) < 4:
        print("Usage: custom-ai-triage <alert_file> <api_key> <hook_url>", file=sys.stderr)
        return 1

    alert_file = sys.argv[1]
    api_key = sys.argv[2]
    hook_url = sys.argv[3]

    try:
        with open(alert_file, "r", encoding="utf-8") as f:
            alert_data = json.load(f)
    except Exception as exc:
        print(f"[custom-ai-triage] Failed to read alert file: {exc}", file=sys.stderr)
        return 1

    payload = json.dumps(alert_data).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["X-Webhook-Token"] = api_key

    req = urllib.request.Request(hook_url, data=payload, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            if resp.status >= 400:
                print(f"[custom-ai-triage] Hook returned HTTP {resp.status}", file=sys.stderr)
                return 1
    except urllib.error.URLError as exc:
        print(f"[custom-ai-triage] Failed to send alert to {hook_url}: {exc}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
