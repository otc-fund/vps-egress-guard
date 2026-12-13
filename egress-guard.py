#!/usr/bin/env python3
"""Monthly egress budget guard for a VPS with a capped outbound allowance.

Runs every minute from a systemd timer. Stdlib only.

  * Counts outbound bytes itself from /sys/class/net/<iface>/statistics/tx_bytes, keeping a
    per-month total in a state file (survives restarts; a reboot resets the kernel counter, which
    is detected and handled). vnStat, if present, is read as a CROSS-CHECK and the LARGER of the two
    is used -- the guard never trusts a single meter to be low.
  * Months are UTC calendar months. Check that your provider's meter resets the same way.
  * Writes status.json (read by egress_check.py from the operator's machine).
  * Acts at two thresholds:
      soft_pct  -> reject NEW inbound connections on the listed ports (existing sessions drain)
      hard_pct  -> as soft, AND run hard_cmd (stop the service) -- egress must stop, not just slow.
                   hard_cmd runs again on every pass while at this level, so a service that a
                   reboot brought back is stopped again. It must be safe to repeat.
    Both are undone automatically when the month rolls over (or --reset).
  * FAIL SAFE: if the NIC counter cannot be read, the guard changes NOTHING, marks status
    "unknown", and the checker alarms on stale/unknown. It never "assumes zero" and never
    releases a block because a read failed.
"""
import argparse, configparser, json, os, subprocess, sys, time, datetime, tempfile

CONF = "/etc/egress-guard.conf"
CHAIN = "EGRESS_GUARD"


def now_utc():
    return datetime.datetime.now(datetime.timezone.utc)


def month_key(t):
    return "%04d-%02d" % (t.year, t.month)


def load_conf(path):
    c = configparser.ConfigParser()
    if not c.read(path):
        sys.exit("cannot read config %s" % path)
    s = c["egress"]
    for k in ("ports_tcp", "ports_udp"):  # these are interpolated into iptables commands
        for p in s.get(k, "").replace(" ", "").split(","):
            if p and not p.isdigit():
                sys.exit("bad port %r in %s" % (p, k))
    return {
        "iface": s.get("iface", "eth0"),
        "cap": int(s.get("cap_bytes", "10000000000000")),
        "warn": float(s.get("warn_pct", "70")),
        "alert": float(s.get("alert_pct", "85")),
        "soft": float(s.get("soft_pct", "93")),
        "hard": float(s.get("hard_pct", "97")),
        "tcp": [p for p in s.get("ports_tcp", "443").replace(" ", "").split(",") if p],
        "udp": [p for p in s.get("ports_udp", "443").replace(" ", "").split(",") if p],
        "hard_cmd": s.get("hard_cmd", "").strip(),
        "restore_cmd": s.get("restore_cmd", "").strip(),
        "state": s.get("state", "/var/lib/egress-guard/state.json"),
        "status": s.get("status", "/var/lib/egress-guard/status.json"),
    }


def atomic_write(path, obj):
    d = os.path.dirname(path)
    os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".tmp-")
    with os.fdopen(fd, "w") as f:
        json.dump(obj, f, indent=1, sort_keys=True)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def read_json(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def read_tx(iface):
    with open("/sys/class/net/%s/statistics/tx_bytes" % iface) as f:
        return int(f.read().strip())


def vnstat_month_tx(iface, key):
    """Cross-check only; None if vnstat is missing or has no row for this month."""
    try:
        out = subprocess.run(["vnstat", "--json", "m", "-i", iface], capture_output=True,
                             text=True, timeout=10).stdout
        for m in json.loads(out)["interfaces"][0]["traffic"]["month"]:
            if "%04d-%02d" % (m["date"]["year"], m["date"]["month"]) == key:
                return int(m["tx"])
    except Exception:
        pass
    return None


def run(cmd, dry):
    print("EXEC", cmd, flush=True)
    if dry:
        return 0
    return subprocess.run(cmd, shell=True).returncode


def ipt(args, dry):
    return run("iptables " + args, dry)


def ipt_ok(args):
    return subprocess.run("iptables " + args, shell=True, capture_output=True).returncode == 0


def apply_block(conf, on, dry):
    """Idempotent: EGRESS_GUARD holds the reject rules; INPUT jumps to it first."""
    if on:
        if not ipt_ok("-n -L %s" % CHAIN):
            ipt("-N %s" % CHAIN, dry)
        ipt("-F %s" % CHAIN, dry)
        for p in conf["tcp"]:
            ipt("-A %s -p tcp --dport %s -m conntrack --ctstate NEW -j REJECT --reject-with tcp-reset" % (CHAIN, p), dry)
        for p in conf["udp"]:
            ipt("-A %s -p udp --dport %s -m conntrack --ctstate NEW -j REJECT --reject-with icmp-port-unreachable" % (CHAIN, p), dry)
        if not ipt_ok("-C INPUT -j %s" % CHAIN):
            ipt("-I INPUT 1 -j %s" % CHAIN, dry)
    else:
        while ipt_ok("-C INPUT -j %s" % CHAIN):
            ipt("-D INPUT -j %s" % CHAIN, dry)
        if ipt_ok("-n -L %s" % CHAIN):
            ipt("-F %s" % CHAIN, dry)
            ipt("-X %s" % CHAIN, dry)


def level_for(pct, conf):
    if pct >= conf["hard"]:
        return "hard"
    if pct >= conf["soft"]:
        return "soft"
    if pct >= conf["alert"]:
        return "alert"
    if pct >= conf["warn"]:
        return "warn"
    return "ok"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--conf", default=CONF)
    ap.add_argument("--dry-run", action="store_true", help="print actions, change nothing")
    ap.add_argument("--fake-used", type=int, help="TEST ONLY: pretend this many bytes were used")
    ap.add_argument("--reset", action="store_true", help="clear blocks and this month's tally")
    a = ap.parse_args()
    conf = load_conf(a.conf)
    t = now_utc()
    key = month_key(t)
    st = read_json(conf["state"], {})

    if a.reset:
        apply_block(conf, False, a.dry_run)
        if not a.dry_run:
            atomic_write(conf["state"], {})
        print("reset done")
        return 0

    # ---- measure -------------------------------------------------------------------------
    try:
        tx = read_tx(conf["iface"])
    except Exception as e:
        # FAIL SAFE: change nothing, say so.
        status = read_json(conf["status"], {})
        status.update({"ts": int(t.timestamp()), "level": "unknown", "error": "tx read failed: %s" % e})
        if not a.dry_run:
            atomic_write(conf["status"], status)
        print("UNKNOWN: cannot read tx counter: %s -- leaving all blocks as they are" % e, file=sys.stderr)
        return 2

    if st.get("month") != key:  # new month (or first run): everything resets, blocks come off
        if st.get("blocked") or st.get("hard_stopped"):
            print("month rollover %s -> %s: releasing blocks" % (st.get("month"), key))
        was_hard = st.get("hard_stopped")
        apply_block(conf, False, a.dry_run)
        if was_hard and conf["restore_cmd"]:
            run(conf["restore_cmd"], a.dry_run)
        st = {"month": key, "total": 0, "last_tx": tx, "blocked": False, "hard_stopped": False,
              "first_seen": int(t.timestamp())}
    else:
        last = st.get("last_tx", tx)
        # a reboot resets the kernel counter: tx < last means everything since boot is new
        delta = tx - last if tx >= last else tx
        st["total"] = int(st.get("total", 0)) + delta
        st["last_tx"] = tx

    own = st["total"]
    vn = vnstat_month_tx(conf["iface"], key)
    used = max(own, vn or 0)
    if a.fake_used is not None:
        used = a.fake_used
    pct = used * 100.0 / conf["cap"]
    level = level_for(pct, conf)

    # ---- act -----------------------------------------------------------------------------
    if level in ("soft", "hard") and not st.get("blocked"):
        print("LEVEL %s at %.2f%% (%d B): blocking new connections" % (level, pct, used))
        apply_block(conf, True, a.dry_run)
        st["blocked"] = True
    if level == "hard":  # every pass, not once: a reboot can bring the service back
        if not st.get("hard_stopped"):
            print("LEVEL hard at %.2f%%: running hard_cmd" % pct)
        if conf["hard_cmd"]:
            run(conf["hard_cmd"], a.dry_run)
        st["hard_stopped"] = True
    # self-heal: state says blocked but the chain vanished (iptables flushed / reboot w/o persist)
    if st.get("blocked") and not a.dry_run and not ipt_ok("-C INPUT -j %s" % CHAIN):
        print("block was missing from iptables; re-applying")
        apply_block(conf, True, False)

    day = max(t.day - 1 + (t.hour * 3600 + t.minute * 60) / 86400.0, 0.01)
    dim = (datetime.date(t.year + (t.month == 12), t.month % 12 + 1, 1) - datetime.date(t.year, t.month, 1)).days
    status = {
        "ts": int(t.timestamp()), "month": key, "level": level, "pct": round(pct, 3),
        "used_bytes": used, "own_bytes": own, "vnstat_bytes": vn, "cap_bytes": conf["cap"],
        "projected_month_bytes": int(used / day * dim),
        "blocked": bool(st.get("blocked")), "hard_stopped": bool(st.get("hard_stopped")),
        "iface": conf["iface"], "tracking_since": st.get("first_seen"),
    }
    if vn is not None and own and abs(vn - own) > 0.05 * max(vn, own) + 50_000_000:
        status["meter_disagreement"] = True  # >5% + 50 MB apart: look at it
    if not a.dry_run and a.fake_used is None:
        atomic_write(conf["state"], st)
        atomic_write(conf["status"], status)
    else:
        print(json.dumps(status, indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
