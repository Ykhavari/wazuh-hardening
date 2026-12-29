#!/var/ossec/framework/python/bin/python3
import json, sys, time
import requests
DAY = 86400
REPEAT = {"100110": 3600, "40112": 3600, "100112": 300}
STATE = "/tmp/custom-ntfy.json"
NAMES = {
    "100110": "SSH login from an unexpected address",
    "100111": "A critical device stopped reporting",
    "100112": "Wazuh has started and is running again",
    "40112": "Login succeeded after repeated failures",
}
alert = json.load(open(sys.argv[1]))
url = next(a for a in sys.argv[2:] if a.startswith("http"))
rule = alert["rule"]
if "vulnerability-detector" in rule.get("groups", []):
    sys.exit(0)
rid, level = str(rule["id"]), int(rule["level"])
key = rid + "|" + alert.get("agent", {}).get("id", "")
now = time.time()
try:
    seen = json.load(open(STATE))
except (OSError, ValueError):
    seen = {}
if now - seen.get(key, 0) < REPEAT.get(rid, DAY):
    sys.exit(0)
# Generic text only: rule descriptions can contain addresses and usernames.
what = NAMES.get(rid) or ", ".join(rule.get("groups", [])[:3]) or "alert"
requests.post(
    url,
    data=f"{what} (level {level}, rule {rid}). Check the dashboard.".encode(),
    headers={"Title": "SIEM alert", "Priority": "3" if rid == "100112" else "5"},
    timeout=10,
).raise_for_status()
seen = {k: t for k, t in seen.items() if now - t < DAY}
seen[key] = now
try:
    json.dump(seen, open(STATE, "w"))
except OSError:
    pass
