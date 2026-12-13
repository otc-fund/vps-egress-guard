"""Tests for egress-guard.py. Stdlib only:  python -m unittest discover -s tests

The NIC counter, vnStat, iptables and the hard/restore commands are faked, so these run anywhere
(no root, no Linux). GUARD_PATH points the tests at another copy of the script.
"""
import contextlib, datetime, importlib.util, io, json, os, sys, tempfile, unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PATH = os.environ.get("GUARD_PATH", os.path.join(ROOT, "egress-guard.py"))

spec = importlib.util.spec_from_file_location("guard", PATH)
guard = importlib.util.module_from_spec(spec)
sys.dont_write_bytecode = True
spec.loader.exec_module(guard)

CAP = 1000000


class Box:
    """A fake VPS: one config, one NIC counter, one iptables, a clock."""

    def __init__(self, d):
        self.dir = d
        self.conf = os.path.join(d, "guard.conf")
        self.state = os.path.join(d, "state.json")
        self.status_path = os.path.join(d, "status.json")
        self.tx = 0
        self.vnstat = None
        self.blocked = False
        self.commands = []
        self.now = datetime.datetime(2026, 3, 10, 12, 0, tzinfo=datetime.timezone.utc)
        self.write_conf()

    def write_conf(self, **extra):
        values = {"iface": "eth9", "cap_bytes": CAP, "hard_cmd": "stop-app", "restore_cmd": "start-app",
                  "ports_tcp": "443", "ports_udp": "443",
                  "state": self.state, "status": self.status_path}
        values.update(extra)
        with open(self.conf, "w") as f:
            f.write("[egress]\n" + "".join("%s = %s\n" % kv for kv in values.items()))

    def run(self, *args):
        def read_tx(iface):
            if self.tx is None:
                raise OSError("no such interface")
            return self.tx

        def apply_block(conf, on, dry):
            if not dry:
                self.blocked = on

        def run_cmd(cmd, dry):
            if not dry:
                self.commands.append(cmd)
            return 0

        argv = ["egress-guard", "--conf", self.conf] + list(args)
        with mock.patch.object(guard, "read_tx", read_tx), \
             mock.patch.object(guard, "vnstat_month_tx", lambda i, k: self.vnstat), \
             mock.patch.object(guard, "apply_block", apply_block), \
             mock.patch.object(guard, "run", run_cmd), \
             mock.patch.object(guard, "ipt_ok", lambda a: self.blocked), \
             mock.patch.object(guard, "now_utc", lambda: self.now), \
             mock.patch.object(sys, "argv", argv), \
             contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return guard.main()

    def status(self):
        with open(self.status_path) as f:
            return json.load(f)

    def use(self, pct):
        """Run once to start the month, then send pct% of the cap and run again."""
        self.run()
        self.tx += int(CAP * pct / 100)
        return self.run()


class GuardTest(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.box = Box(d.name)

    def test_levels(self):
        conf = guard.load_conf(self.box.conf)
        for pct, level in [(0, "ok"), (69.9, "ok"), (70, "warn"), (85, "alert"),
                           (93, "soft"), (97, "hard"), (150, "hard")]:
            self.assertEqual(guard.level_for(pct, conf), level, pct)

    def test_counts_only_bytes_sent_since_first_run(self):
        self.box.tx = 500000
        self.box.run()
        self.box.tx += 1000
        self.box.run()
        self.assertEqual(self.box.status()["used_bytes"], 1000)

    def test_reboot_resets_the_kernel_counter_but_not_the_total(self):
        self.box.tx = 500000
        self.box.run()
        self.box.tx += 1000
        self.box.run()
        self.box.tx = 300
        self.box.run()
        self.assertEqual(self.box.status()["used_bytes"], 1300)

    def test_uses_the_larger_of_own_count_and_vnstat(self):
        self.box.vnstat = 400000
        self.box.use(10)
        self.assertEqual(self.box.status()["used_bytes"], 400000)

    def test_warn_does_not_block(self):
        self.box.use(75)
        self.assertFalse(self.box.blocked)
        self.assertEqual(self.box.commands, [])

    def test_soft_blocks_without_stopping(self):
        self.box.use(94)
        self.assertTrue(self.box.blocked)
        self.assertEqual(self.box.commands, [])

    def test_hard_blocks_and_stops(self):
        self.box.use(98)
        self.assertTrue(self.box.blocked)
        self.assertEqual(self.box.commands, ["stop-app"])

    def test_block_is_reapplied_after_a_flush(self):
        self.box.use(94)
        self.box.blocked = False
        self.box.run()
        self.assertTrue(self.box.blocked)

    def test_stop_is_repeated_so_a_reboot_cannot_undo_it(self):
        self.box.use(98)
        self.box.tx = 0  # reboot: the app's enabled unit has started again
        self.box.run()
        self.assertEqual(self.box.commands, ["stop-app", "stop-app"])

    def test_new_month_releases_block_and_restarts(self):
        self.box.use(98)
        self.box.commands.clear()
        self.box.now = datetime.datetime(2026, 4, 1, 0, 1, tzinfo=datetime.timezone.utc)
        self.box.run()
        self.assertFalse(self.box.blocked)
        self.assertEqual(self.box.commands, ["start-app"])
        self.assertEqual(self.box.status()["used_bytes"], 0)

    def test_unreadable_counter_changes_nothing(self):
        self.box.use(94)
        self.box.tx = None
        self.assertEqual(self.box.run(), 2)
        self.assertTrue(self.box.blocked)
        self.assertEqual(self.box.status()["level"], "unknown")

    def test_dry_run_changes_nothing(self):
        self.box.run("--dry-run", "--fake-used", str(CAP))
        self.assertFalse(self.box.blocked)
        self.assertEqual(self.box.commands, [])
        self.assertFalse(os.path.exists(self.box.state))

    def test_reset_releases_and_forgets(self):
        self.box.use(94)
        self.box.run("--reset")
        self.assertFalse(self.box.blocked)
        with open(self.box.state) as f:
            self.assertEqual(json.load(f), {})

    def test_port_that_is_not_a_number_is_refused(self):
        self.box.write_conf(ports_tcp="443; rm -rf /")
        with self.assertRaises(SystemExit):
            guard.load_conf(self.box.conf)


class FirewallCommandTest(unittest.TestCase):
    def test_block_rejects_only_new_connections_on_the_configured_ports(self):
        sent = []
        conf = {"tcp": ["443"], "udp": ["51820"]}
        with mock.patch.object(guard, "ipt", lambda a, dry: sent.append(a)), \
             mock.patch.object(guard, "ipt_ok", lambda a: False):
            guard.apply_block(conf, True, False)
        rules = [r for r in sent if r.startswith("-A ")]
        self.assertEqual(len(rules), 2)
        self.assertTrue(all("--ctstate NEW -j REJECT" in r for r in rules))
        self.assertIn("-p tcp --dport 443", rules[0])
        self.assertIn("-p udp --dport 51820", rules[1])
        self.assertEqual(sent[-1], "-I INPUT 1 -j %s" % guard.CHAIN)


if __name__ == "__main__":
    unittest.main()
