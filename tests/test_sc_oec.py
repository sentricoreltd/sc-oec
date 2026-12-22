"""Tests for sc-oec. Run: python -m unittest discover -s tests"""
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from importlib.machinery import SourceFileLoader

HERE = os.path.dirname(os.path.abspath(__file__))
oec = SourceFileLoader("sc_oec", os.path.join(HERE, "..", "sc-oec")).load_module()
RULES = os.path.join(HERE, "..", "water-plant.rules")
SAMPLE = os.path.join(HERE, "sample-events.json")

PLC, HMI, EWS, ROGUE = "192.0.2.50", "192.0.2.10", "192.0.2.11", "198.51.100.7"
T = 1798000000.0


def mww(ts, rule, src):
    return {"tool": "sc-mww", "rule": rule, "ts": ts, "src": src, "dst": PLC,
            "func": "WRITE_SINGLE_REGISTER", "what": "%s wrote to %s" % (src, PLC)}


def psc(ts, reg, actual):
    return {"tool": "sc-psc", "rule": "PSC-DRIFT", "ts": ts, "plc": "pumphouse-plc",
            "register": reg, "expected": 1, "actual": actual, "what": "%s drift" % reg}


def zeek(ts, src, func="WRITE_SINGLE_REGISTER"):
    return {"ts": ts, "id.orig_h": src, "id.resp_h": PLC, "func": func}


def wazuh_fail(iso, ip=EWS):
    return {"timestamp": iso, "agent": {"name": "ews01", "ip": ip},
            "rule": {"id": "60122", "level": 5, "description": "Logon failure",
                     "groups": ["windows", "authentication_failed"]}}


class Base(unittest.TestCase):
    def setUp(self):
        self.rules, self.aliases = oec.load_rules(RULES)
        self.c = oec.Correlator(self.rules)

    def feed(self, recs):
        out = []
        for r in recs:
            ev = oec.normalise(r, self.aliases)
            if ev:
                out += self.c.event(ev)
        return [i["incident"] for i in out], out


class EachRule(Base):
    def test_rules_load(self):
        self.assertEqual([r.name for r in self.rules],
                         ["WRITER-THEN-DRIFT", "ALARM-SUPPRESSION",
                          "BURST-THEN-LOGIC-CHANGE", "EWS-LOGIN-FAILS-THEN-WRITE"])

    def test_1_writer_then_drift(self):
        names, inc = self.feed([mww(T, "MODBUS-UNEXPECTED-WRITER", ROGUE),
                                psc(T + 120, "hr:2", 180)])
        self.assertEqual(names, ["WRITER-THEN-DRIFT"])
        self.assertEqual(inc[0]["severity"], "high")
        self.assertEqual(len(inc[0]["timeline"]), 2)
        self.assertTrue(inc[0]["why"] and inc[0]["first_check"])

    def test_2_alarm_suppression(self):
        names, inc = self.feed([zeek(T, HMI), psc(T + 60, "hr:1", 900),
                                psc(T + 60, "coil:0", 0)])
        self.assertEqual(names, ["ALARM-SUPPRESSION"])
        self.assertEqual(inc[0]["severity"], "critical")
        self.assertIn("MODBUS-WRITE -> PSC-DRIFT -> PSC-DRIFT", inc[0]["story"])

    def test_2_alarm_still_on_is_quiet(self):
        names, _ = self.feed([zeek(T, HMI), psc(T + 60, "hr:1", 900),
                              psc(T + 60, "coil:0", 1)])
        self.assertEqual(names, [])

    def test_3_burst_then_logic_change(self):
        names, inc = self.feed([mww(T, "MODBUS-WRITE-BURST", EWS),
                                psc(T + 300, "hr:100", 4711)])
        self.assertEqual(names, ["BURST-THEN-LOGIC-CHANGE"])
        self.assertEqual(inc[0]["severity"], "critical")

    def test_4_login_fails_then_write(self):
        names, inc = self.feed([wazuh_fail("2026-12-23T04:26:40.000+0000"),
                                wazuh_fail("2026-12-23T04:27:00.000+0000"),
                                wazuh_fail("2026-12-23T04:27:20.000+0000"),
                                zeek(T + 100, EWS)])
        self.assertEqual(names, ["EWS-LOGIN-FAILS-THEN-WRITE"])
        self.assertEqual(inc[0]["key"], {"host": EWS})

    def test_4_two_fails_is_quiet(self):
        names, _ = self.feed([wazuh_fail("2026-12-23T04:26:40.000+0000"),
                              wazuh_fail("2026-12-23T04:27:00.000+0000"),
                              zeek(T + 100, EWS)])
        self.assertEqual(names, [])


class Windows(Base):
    def test_pair_expires(self):
        names, _ = self.feed([mww(T, "MODBUS-UNEXPECTED-WRITER", ROGUE),
                              psc(T + 301, "hr:2", 180)])
        self.assertEqual(names, [])

    def test_threshold_slides(self):
        # fails at -800, -300, +200, +400 s (from T): the first one has left
        # the 900 s window before the third arrives, so the count is 2, not 3
        # and the write at +100 stays quiet; the fourth fail makes 3.
        iso = ["2026-12-23T04:13:20+00:00", "2026-12-23T04:21:40+00:00",
               "2026-12-23T04:30:00+00:00", "2026-12-23T04:33:20+00:00"]
        names, _ = self.feed([wazuh_fail(iso[0]), wazuh_fail(iso[1]),
                              zeek(T + 600, EWS)])
        self.assertEqual(names, [])
        names, _ = self.feed([wazuh_fail(iso[2]), zeek(T + 300, EWS)])
        self.assertEqual(names, [])
        names, _ = self.feed([wazuh_fail(iso[3]), zeek(T + 550, EWS)])
        self.assertEqual(names, ["EWS-LOGIN-FAILS-THEN-WRITE"])

    def test_sequence_restarts_after_expiry(self):
        names, _ = self.feed([zeek(T, HMI), psc(T + 60, "hr:1", 900),
                              zeek(T + 700, HMI), psc(T + 710, "coil:0", 0)])
        self.assertEqual(names, [])

    def test_dedup_then_fire_again(self):
        pair = lambda t: [mww(t, "MODBUS-UNEXPECTED-WRITER", ROGUE), psc(t + 10, "hr:2", 1)]
        names, _ = self.feed(pair(T) + pair(T + 100) + pair(T + 1000))
        self.assertEqual(names, ["WRITER-THEN-DRIFT", "WRITER-THEN-DRIFT"])


class Quiet(Base):
    def test_unrelated_events(self):
        names, _ = self.feed([
            zeek(T, HMI, "READ_HOLDING_REGISTERS"),
            zeek(T + 1, HMI),                              # normal HMI write
            psc(T + 5000, "hr:2", 125),                    # drift, no writer
            mww(T + 6000, "MODBUS-UNEXPECTED-WRITER", ROGUE),
            {"tool": "sc-psc", "rule": "PSC-DRIFT", "ts": T + 6010,
             "plc": "other-plc", "register": "hr:2", "actual": 1},  # other PLC
            {"host": EWS, "message": "user logged on", "ts": T + 6020},
            wazuh_fail("2026-12-23T06:10:00+00:00", ip="192.0.2.99"),
            {"not": "an event"},
        ])
        self.assertEqual(names, [])

    def test_unknown_input_ignored(self):
        self.assertIsNone(oec.normalise({"foo": 1}, {}))


class Cli(unittest.TestCase):
    def run_cli(self, *args):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = oec.main(list(args))
        return rc, buf.getvalue()

    def test_sample_file(self):
        rc, out = self.run_cli("-r", RULES, "--format", "json", SAMPLE)
        self.assertEqual(rc, 0)
        got = [json.loads(l)["incident"] for l in out.splitlines()]
        self.assertEqual(got, ["WRITER-THEN-DRIFT", "ALARM-SUPPRESSION"])

    def test_text_story(self):
        rc, out = self.run_cli("-r", RULES, "--format", "text", SAMPLE)
        self.assertIn("INCIDENT ALARM-SUPPRESSION [critical]", out)
        self.assertIn("  First check:", out)

    def test_check_and_bad_rules(self):
        rc, out = self.run_cli("-r", RULES, "--check")
        self.assertEqual((rc, out.strip()), (0, "sc-oec: 4 rules OK"))
        with tempfile.NamedTemporaryFile("w", suffix=".rules", delete=False) as f:
            f.write("rule = X\ntype = Pair\nwindow = 5\nstep1 = A\n")
        try:
            rc, _ = self.run_cli("-r", f.name, "--check")
            self.assertEqual(rc, 2)
        finally:
            os.unlink(f.name)


if __name__ == "__main__":
    unittest.main()
