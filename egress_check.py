#!/usr/bin/env python3
"""Monthly egress across your servers. Run from your own machine (stdlib only).

    python egress_check.py                    # reads hosts.json next to this script
    python egress_check.py --hosts FILE

Exit code: 0 ok, 1 warn/alert, 2 soft/hard/stale/unreadable.

hosts.json maps a name to the command that runs a shell command on that server:
    {"web-1": ["ssh", "-o", "BatchMode=yes", "user@server.example.com"]}

A box that cannot be read, or whose status is older than STALE_SECS, is a FAILURE, not "quiet":
the guard being dead is the case that matters most.
"""
import argparse, json, os, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
STATUS = "sudo cat /var/lib/egress-guard/status.json"
STALE_SECS = 300
TB = 1e12


def read(cmd):
    try:
        r = subprocess.run(cmd + [STATUS], capture_output=True, text=True, timeout=45)
        if r.returncode != 0:
            return None, "rc=%d %s" % (r.returncode, r.stderr.strip()[:80])
        return json.loads(r.stdout), None
    except Exception as e:
        return None, str(e)[:80]


def main(argv=None):
    ap = argparse.ArgumentParser(description="Show monthly egress for each server in the hosts file.")
    ap.add_argument("--hosts", default=os.path.join(HERE, "hosts.json"))
    a = ap.parse_args(argv)
    try:
        with open(a.hosts) as f:
            hosts = json.load(f)
    except (OSError, ValueError) as e:
        print("cannot read %s: %s (start from hosts.example.json)" % (a.hosts, e), file=sys.stderr)
        return 2
    if not hosts:
        print("no hosts in %s: nothing was checked" % a.hosts, file=sys.stderr)
        return 2

    worst = 0
    print("%-14s %-8s %7s %9s %9s %-6s %s" % ("host", "level", "pct", "used TB", "proj TB", "block", "notes"))
    for name, cmd in hosts.items():
        s, err = read(cmd)
        if s is None:
            print("%-14s %-8s %s" % (name, "UNREAD", err))
            worst = 2
            continue
        age = int(time.time()) - s.get("ts", 0)
        notes = []
        lvl = s.get("level", "?")
        rc = {"ok": 0, "warn": 1, "alert": 1, "soft": 2, "hard": 2}.get(lvl, 2)
        if age > STALE_SECS:
            notes.append("STALE %ds" % age)
            rc = 2
        if lvl == "unknown":
            notes.append(s.get("error", ""))
            rc = 2
        if s.get("meter_disagreement"):
            notes.append("own vs vnstat disagree")
        cap = s.get("cap_bytes", 1e13)
        proj = s.get("projected_month_bytes", 0)
        if proj > cap and rc < 1:
            notes.append("projected over cap")
            rc = 1
        print("%-14s %-8s %6.2f%% %9.3f %9.2f %-6s %s" % (
            name, lvl, s.get("pct", 0), s.get("used_bytes", 0) / TB, proj / TB,
            "BLOCK" if s.get("blocked") else "-", "; ".join(n for n in notes if n)))
        worst = max(worst, rc)
    return worst


if __name__ == "__main__":
    sys.exit(main())
