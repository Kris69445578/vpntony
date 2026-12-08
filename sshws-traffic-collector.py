#!/usr/bin/env python3
"""Root traffic collector for ssh-ws managed accounts.

Samples nethogs and attributes SSH child-process traffic to Linux usernames.
The state file keeps lifetime, current-day, current-week, and current-month
counters so the dashboard can show useful periods without external databases.
"""
from __future__ import annotations
import json, os, re, socket, subprocess, time
from datetime import datetime, timezone
from pathlib import Path

DB = Path("/var/lib/ssh-ws/accounts.sqlite3")
STATE_DIR = Path("/var/lib/ssh-ws/traffic")
STATE_FILE = STATE_DIR / "usage.json"
INTERVAL = int(os.environ.get("SSHWS_TRAFFIC_INTERVAL", "60"))
SSH_GROUP = "sshws-users"

def managed_users() -> set[str]:
    try:
        line = subprocess.check_output(["getent", "group", SSH_GROUP], text=True).strip()
        return {x for x in line.split(":")[-1].split(",") if x}
    except (OSError, subprocess.CalledProcessError): return set()

def process_user(pid: int) -> str | None:
    try: return subprocess.check_output(["ps", "-o", "user=", "-p", str(pid)], text=True).strip() or None
    except (OSError, subprocess.CalledProcessError): return None

def remote_for_pid(pid: int) -> tuple[str, str]:
    try: output = subprocess.check_output(["ss", "-tnp"], text=True, stderr=subprocess.DEVNULL)
    except (OSError, subprocess.CalledProcessError): return "unknown", "Unknown device"
    for line in output.splitlines():
        if f"pid={pid}," not in line: continue
        fields = line.split()
        if len(fields) < 5: continue
        peer = fields[4].rsplit(":", 1)[0].strip("[]")
        if peer in {"127.0.0.1", "::1", "0.0.0.0", "*"}: continue
        name = "Client-" + re.sub(r"[^A-Za-z0-9]+", "-", peer).strip("-")
        try: name = socket.gethostbyaddr(peer)[0][:48] or name
        except (OSError, socket.herror): pass
        return peer, name
    return "unknown", "Unknown device"

def read_state() -> dict:
    try: state = json.loads(STATE_FILE.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError): state = {}
    state.setdefault("version", 2); state.setdefault("updated_at", None); state.setdefault("total_gb", 0.0); state.setdefault("accounts", {})
    state.setdefault("periods", {"total_gb": 0.0, "today_gb": 0.0, "week_gb": 0.0, "month_gb": 0.0})
    return state

def save_state(state: dict) -> None:
    STATE_DIR.mkdir(mode=0o750, parents=True, exist_ok=True)
    temp = STATE_FILE.with_suffix(".tmp")
    temp.write_text(json.dumps(state, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.chmod(temp, 0o640); os.replace(temp, STATE_FILE)

def sample_nethogs() -> list[tuple[int, float]]:
    try: output = subprocess.check_output(["timeout", "8", "nethogs", "-t", "-c", "1", "-d", "1"], text=True, stderr=subprocess.DEVNULL)
    except (OSError, subprocess.CalledProcessError): return []
    rows = []
    for line in output.splitlines():
        fields = line.split(); pid = next((int(v) for v in fields if v.isdigit() and int(v) > 1), None)
        if pid is None or len(fields) < 3: continue
        nums = []
        for value in reversed(fields):
            try: nums.append(float(value.replace(",", ".")))
            except ValueError:
                if len(nums) >= 2: break
        if len(nums) >= 2: rows.append((pid, sum(nums[:2]) * 1024.0))
    return rows

def period_keys(now: datetime) -> tuple[str, str, str]:
    iso = now.isocalendar()
    return now.strftime("%Y-%m-%d"), f"{iso.year}-W{iso.week:02d}", now.strftime("%Y-%m")

def reset_periods_if_needed(state: dict, day: str, week: str, month: str) -> None:
    keys = state.setdefault("period_keys", {})
    periods = state.setdefault("periods", {})
    if keys.get("day") != day: periods["today_gb"] = 0.0; keys["day"] = day
    if keys.get("week") != week: periods["week_gb"] = 0.0; keys["week"] = week
    if keys.get("month") != month: periods["month_gb"] = 0.0; keys["month"] = month

def collect_once(state: dict, users: set[str]) -> None:
    now = datetime.now(timezone.utc); stamp = now.isoformat(); day, week, month = period_keys(now)
    reset_periods_if_needed(state, day, week, month)
    amounts: dict[str, float] = {}; devices: dict[tuple[str, str, str], float] = {}
    for pid, rate in sample_nethogs():
        user = process_user(pid)
        if user not in users: continue
        ip, device = remote_for_pid(pid); gb = rate * max(INTERVAL, 1) / (1024 ** 3)
        amounts[user] = amounts.get(user, 0.0) + gb; devices[(user, device, ip)] = devices.get((user, device, ip), 0.0) + gb
    total_gb = sum(amounts.values())
    periods = state["periods"]; periods["total_gb"] = float(state.get("total_gb", 0.0)) + total_gb; periods["today_gb"] = float(periods.get("today_gb", 0.0)) + total_gb; periods["week_gb"] = float(periods.get("week_gb", 0.0)) + total_gb; periods["month_gb"] = float(periods.get("month_gb", 0.0)) + total_gb
    for user, gb in amounts.items():
        account = state["accounts"].setdefault(user, {"total_gb": 0.0, "today_gb": 0.0, "week_gb": 0.0, "month_gb": 0.0, "period_keys": {}, "devices": {}})
        akeys = account.setdefault("period_keys", {})
        if akeys.get("day") != day: account["today_gb"] = 0.0; akeys["day"] = day
        if akeys.get("week") != week: account["week_gb"] = 0.0; akeys["week"] = week
        if akeys.get("month") != month: account["month_gb"] = 0.0; akeys["month"] = month
        account["total_gb"] = float(account.get("total_gb", 0.0)) + gb; account["today_gb"] += gb; account["week_gb"] += gb; account["month_gb"] += gb
    for (user, device, ip), gb in devices.items():
        account = state["accounts"][user]; key = f"{device}|{ip}"; item = account.setdefault("devices", {}).setdefault(key, {"name": device, "ip": ip, "gb_used": 0.0, "last_seen": None})
        item["gb_used"] = float(item.get("gb_used", 0.0)) + gb; item["last_seen"] = stamp
    state["total_gb"] = float(state.get("total_gb", 0.0)) + total_gb; state["updated_at"] = stamp; save_state(state)

def main() -> None:
    if os.geteuid() != 0: raise SystemExit("Run as root.")
    state = read_state()
    while True:
        collect_once(state, managed_users()); time.sleep(max(INTERVAL, 10))

if __name__ == "__main__": main()
