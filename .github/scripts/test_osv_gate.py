"""Tests for osv_gate.py: python3 -I -m unittest discover -s .github/scripts -p 'test_*.py'"""
import contextlib
import datetime as dt
import io
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import osv_gate  # noqa: E402

TODAY = dt.date.today()


def results(*groups, unmaintained=()):
    """osv-scanner JSON with one package carrying the given (ids, max_severity) groups."""
    vulns, grps = [], []
    for ids, score in groups:
        for i in ids:
            v = {"id": i}
            if i in unmaintained:
                v["affected"] = [{"database_specific": {"informational": "unmaintained"}}]
            vulns.append(v)
        grps.append({"ids": list(ids), "max_severity": score})
    clean = {"package": {"name": "clean", "version": "1.0.0"}}
    pkg = {"package": {"name": "demo", "version": "1.0.0"}, "vulnerabilities": vulns, "groups": grps}
    return {"results": [{"source": {"path": "Cargo.lock"}, "packages": [clean, pkg] if groups else [clean]}]}


def waiver(vid, until, detected, reviewed=None):
    reason = f"Detected {detected.isoformat()}. test"
    if reviewed:
        reason = f"Unrated. Reviewed {reviewed.isoformat()}. " + reason
    return f'[[IgnoredVulns]]\nid = "{vid}"\nignoreUntil = {until.isoformat()}\nreason = "{reason}"\n'


def days(n):
    return TODAY + dt.timedelta(days=n)


class GateTest(unittest.TestCase):
    def run_gate(self, data, config="", unwaived=None):
        with tempfile.TemporaryDirectory() as d:
            rp, cp = os.path.join(d, "r.json"), os.path.join(d, "osv-scanner.toml")
            with open(rp, "w") as fh:
                json.dump(data, fh)
            with open(cp, "w") as fh:
                fh.write(config)
            argv = ["osv_gate.py", rp, "--config", cp, "--max-waiver-days", "30"]
            if unwaived is not None:
                up = os.path.join(d, "unwaived.json")
                with open(up, "w") as fh:
                    json.dump(unwaived, fh)
                argv += ["--unwaived", up]
            out = io.StringIO()
            old = sys.argv
            sys.argv = argv
            try:
                with contextlib.redirect_stdout(out):
                    code = osv_gate.main()
            finally:
                sys.argv = old
            return code, out.getvalue()

    def test_clean_passes(self):
        self.assertEqual(self.run_gate(results())[0], 0)

    def test_medium_passes(self):
        self.assertEqual(self.run_gate(results((["RUSTSEC-0000-0001"], "5.9")))[0], 0)

    def test_high_fails(self):
        self.assertEqual(self.run_gate(results((["RUSTSEC-0000-0001"], "7.5")))[0], 1)

    def test_unrated_fails(self):
        for score in ("", "0", "nan"):
            code, out = self.run_gate(results((["RUSTSEC-0000-0002"], score)))
            self.assertEqual(code, 1, score)
            self.assertIn("::error::RUSTSEC-0000-0002 in demo@1.0.0 has no rating", out)

    def test_unrated_with_text_rating_uses_it(self):
        data = results((["GHSA-xxxx"], ""))
        data["results"][0]["packages"][1]["vulnerabilities"][0]["database_specific"] = {"severity": "LOW"}
        self.assertEqual(self.run_gate(data)[0], 0)

    def test_waived_passes(self):
        # osv-scanner drops a waived finding from its results; the waiver itself is valid.
        config = waiver("RUSTSEC-0000-0002", TODAY + dt.timedelta(days=10), TODAY)
        self.assertEqual(self.run_gate(results(), config)[0], 0)

    def test_expired_waiver_fails(self):
        config = waiver("RUSTSEC-0000-0002", TODAY, TODAY - dt.timedelta(days=30))
        code, out = self.run_gate(results(), config)
        self.assertEqual(code, 2)
        self.assertIn("waiver expired", out)

    def test_waiver_too_long_fails(self):
        config = waiver("RUSTSEC-0000-0002", TODAY + dt.timedelta(days=31), TODAY)
        self.assertEqual(self.run_gate(results(), config)[0], 2)

    def test_unmaintained_is_a_warning(self):
        code, out = self.run_gate(results((["RUSTSEC-0000-0003"], ""), unmaintained={"RUSTSEC-0000-0003"}))
        self.assertEqual(code, 0)
        self.assertIn("::warning::demo@1.0.0 RUSTSEC-0000-0003 is unmaintained", out)

    def test_unmaintained_alias_with_a_vulnerability_fails(self):
        data = results((["RUSTSEC-0000-0003", "GHSA-yyyy"], ""), unmaintained={"RUSTSEC-0000-0003"})
        self.assertEqual(self.run_gate(data)[0], 1)

    def test_rated_unmaintained_keeps_its_rating(self):
        data = results((["RUSTSEC-0000-0003"], "8.1"), unmaintained={"RUSTSEC-0000-0003"})
        self.assertEqual(self.run_gate(data)[0], 1)

    def test_renewed_unrated_waiver_passes(self):
        # Detected 60 days ago, reviewed today, 30 days out: a renewal.
        config = waiver("RUSTSEC-0000-0002", days(30), days(-60), reviewed=TODAY)
        self.assertEqual(self.run_gate(results(), config)[0], 0)

    def test_rated_waiver_cannot_be_renewed(self):
        # The same dates without "Unrated." run from detection, so they fail.
        config = waiver("RUSTSEC-0000-0002", days(30), days(-60))
        code, out = self.run_gate(results(), config)
        self.assertEqual(code, 2)
        self.assertIn("days after detection", out)

    def test_unrated_waiver_needs_a_review_date(self):
        config = ('[[IgnoredVulns]]\nid = "RUSTSEC-0000-0002"\nignoreUntil = ' + days(10).isoformat()
                  + '\nreason = "Unrated. Detected ' + TODAY.isoformat() + '. x"\n')
        code, out = self.run_gate(results(), config)
        self.assertEqual(code, 2)
        self.assertIn("Reviewed YYYY-MM-DD", out)

    def test_unrated_waiver_review_in_future_fails(self):
        config = waiver("RUSTSEC-0000-0002", days(20), TODAY, reviewed=days(5))
        self.assertEqual(self.run_gate(results(), config)[0], 2)

    def test_unrated_waiver_more_than_30_days_after_review_fails(self):
        config = waiver("RUSTSEC-0000-0002", days(25), days(-10), reviewed=days(-10))
        self.assertEqual(self.run_gate(results(), config)[0], 2)

    def test_expired_unrated_waiver_fails(self):
        config = waiver("RUSTSEC-0000-0002", days(-1), days(-31), reviewed=days(-31))
        code, out = self.run_gate(results(), config)
        self.assertEqual(code, 2)
        self.assertIn("waiver expired", out)

    def test_unrated_waiver_still_unrated_passes(self):
        config = waiver("RUSTSEC-0000-0002", days(10), TODAY, reviewed=TODAY)
        unwaived = results((["RUSTSEC-0000-0002"], ""))
        self.assertEqual(self.run_gate(results(), config, unwaived)[0], 0)

    def test_unrated_waiver_that_gained_a_rating_fails(self):
        config = waiver("RUSTSEC-0000-0002", days(10), TODAY, reviewed=TODAY)
        unwaived = results((["RUSTSEC-0000-0002", "GHSA-zzzz"], "8.2"))
        code, out = self.run_gate(results(), config, unwaived)
        self.assertEqual(code, 2)
        self.assertIn("now rated HIGH", out)

    def test_unrated_waiver_needs_the_unwaived_scan_when_asked(self):
        config = waiver("RUSTSEC-0000-0002", days(10), TODAY, reviewed=TODAY)
        with tempfile.TemporaryDirectory() as d:
            rp, cp = os.path.join(d, "r.json"), os.path.join(d, "c.toml")
            with open(rp, "w") as fh:
                json.dump(results(), fh)
            with open(cp, "w") as fh:
                fh.write(config)
            old = sys.argv
            sys.argv = ["osv_gate.py", rp, "--config", cp, "--max-waiver-days", "30",
                        "--unwaived", os.path.join(d, "missing.json")]
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(osv_gate.main(), 2)
            finally:
                sys.argv = old

    def test_waiver_without_expiry_fails(self):
        config = '[[IgnoredVulns]]\nid = "RUSTSEC-0000-0002"\nreason = "Detected 2026-12-07. x"\n'
        self.assertEqual(self.run_gate(results(), config)[0], 2)


if __name__ == "__main__":
    unittest.main()
