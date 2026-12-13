"""Tests for egress_check.py: exit codes, and that an unreadable or silent box is a failure."""
import contextlib, importlib.util, io, json, os, sys, tempfile, time, unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
spec = importlib.util.spec_from_file_location("check", os.path.join(ROOT, "egress_check.py"))
check = importlib.util.module_from_spec(spec)
sys.dont_write_bytecode = True
spec.loader.exec_module(check)


def status(**over):
    s = {"ts": int(time.time()), "level": "ok", "pct": 1.0, "used_bytes": 10, "cap_bytes": 1000,
         "projected_month_bytes": 20, "blocked": False}
    s.update(over)
    return s


class CheckTest(unittest.TestCase):
    def run_check(self, result, hosts={"a": ["ssh", "a"]}):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "hosts.json")
            if hosts is not None:
                with open(path, "w") as f:
                    json.dump(hosts, f)
            out = io.StringIO()
            with mock.patch.object(check, "read", lambda cmd: result), \
                 contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                return check.main(["--hosts", path])

    def test_exit_codes(self):
        for level, rc in [("ok", 0), ("warn", 1), ("alert", 1), ("soft", 2), ("hard", 2), ("unknown", 2)]:
            self.assertEqual(self.run_check((status(level=level), None)), rc, level)

    def test_stale_status_fails(self):
        self.assertEqual(self.run_check((status(ts=int(time.time()) - 3600), None)), 2)

    def test_unreadable_host_fails(self):
        self.assertEqual(self.run_check((None, "ssh rc=255")), 2)

    def test_projection_over_cap_warns(self):
        self.assertEqual(self.run_check((status(projected_month_bytes=2000), None)), 1)

    def test_no_hosts_file_fails(self):
        self.assertEqual(self.run_check((status(), None), hosts=None), 2)

    def test_empty_hosts_file_fails(self):
        self.assertEqual(self.run_check((status(), None), hosts={}), 2)

    def test_example_hosts_file_parses(self):
        with open(os.path.join(ROOT, "hosts.example.json")) as f:
            self.assertTrue(all(isinstance(v, list) for v in json.load(f).values()))


if __name__ == "__main__":
    unittest.main()
