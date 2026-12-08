"""Tests for osv_gate.py: python3 -I -m unittest discover -s .github/scripts -p 'test_*.py'"""
import contextlib
import datetime as dt
import io
import json
import os
import sys
import subprocess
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


LINK = "https://github.com/example-org/example-repo/issues/45#issuecomment-123"


def waiver(vid, until, detected, unrated=False, exception=None):
    """A waiver line; `exception` is (short name, approval date)."""
    reason = f"Detected {detected.isoformat()}. test"
    if unrated or exception:
        reason = "Unrated. " + reason
    if exception:
        name, approved = exception
        reason += f" Exception {name} approved {approved.isoformat()}: {LINK}"
    return f'[[IgnoredVulns]]\nid = "{vid}"\nignoreUntil = {until.isoformat()}\nreason = "{reason}"\n'


def days(n):
    return TODAY + dt.timedelta(days=n)


class GateTest(unittest.TestCase):
    def lint(self, config, history=None, approvals=None, key=None):
        with tempfile.TemporaryDirectory() as d:
            cp = os.path.join(d, "osv-scanner.toml")
            with open(cp, "w") as fh:
                fh.write(config)
            with contextlib.redirect_stdout(io.StringIO()):
                return osv_gate.lint_waivers(cp, 30, history, approvals, key)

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

    def test_unrated_waiver_within_7_days_passes(self):
        config = waiver("RUSTSEC-0000-0002", days(7), TODAY, unrated=True)
        self.assertEqual(self.run_gate(results(), config)[0], 0)

    def test_unrated_waiver_past_7_days_fails(self):
        config = waiver("RUSTSEC-0000-0002", days(8), TODAY, unrated=True)
        code, out = self.run_gate(results(), config)
        self.assertEqual(code, 2)
        self.assertIn("more than 7 days after detection", out)

    def test_unrated_waiver_cannot_be_renewed_by_a_later_detection_date(self):
        config = waiver("RUSTSEC-0000-0002", days(5), TODAY, unrated=True)
        history = osv_gate.earliest_detections([
            waiver("RUSTSEC-0000-0002", days(-3), days(-10), unrated=True),
        ])
        problems = self.lint(config, history)
        self.assertTrue(any("detected " + days(-10).isoformat() in p for p in problems), problems)
        self.assertTrue(any("more than 7 days" in p for p in problems), problems)

    def test_history_keeps_the_earliest_date_per_id(self):
        texts = [
            waiver("RUSTSEC-0000-0002", days(5), days(-2), unrated=True),
            waiver("RUSTSEC-0000-0002", days(1), days(-6), unrated=True)
            + waiver("RUSTSEC-0000-0009", days(1), days(-1)),
            "not toml [[",
        ]
        self.assertEqual(
            osv_gate.earliest_detections(texts),
            {"RUSTSEC-0000-0002": days(-6), "RUSTSEC-0000-0009": days(-1)},
        )

    # One advisory under several ids: osv-scanner matches a waiver against every
    # alias, so the gate keeps one history per alias group.

    def test_a_waiver_moved_to_a_ghsa_alias_keeps_the_rustsec_detection_date(self):
        key = osv_gate.alias_key(
            ["GHSA-aaaa-bbbb-cccc"], [{"RUSTSEC-0000-0002", "GHSA-aaaa-bbbb-cccc"}]
        )
        history = osv_gate.earliest_detections(
            [waiver("RUSTSEC-0000-0002", days(-3), days(-10), unrated=True)], key
        )
        problems = self.lint(
            waiver("GHSA-aaaa-bbbb-cccc", days(5), TODAY, unrated=True), history, key=key
        )
        self.assertTrue(any("detected " + days(-10).isoformat() in p for p in problems), problems)
        self.assertTrue(any("more than 7 days" in p for p in problems), problems)

    def test_a_cve_alias_found_through_osv_keeps_the_ghsa_detection_date(self):
        # The scan no longer reports it; OSV's record links CVE -> GHSA -> RUSTSEC.
        records = {
            "CVE-2026-0001": ["GHSA-aaaa-bbbb-cccc"],
            "GHSA-aaaa-bbbb-cccc": ["CVE-2026-0001", "RUSTSEC-0000-0002"],
            "RUSTSEC-0000-0002": ["GHSA-aaaa-bbbb-cccc"],
        }
        looked = []

        def lookup(vid):
            looked.append(vid)
            return records[vid]

        key = osv_gate.alias_key(["CVE-2026-0001"], [], lookup)
        self.assertEqual(key("CVE-2026-0001"), key("RUSTSEC-0000-0002"))
        self.assertEqual(sorted(looked), sorted(records))
        history = osv_gate.earliest_detections(
            [waiver("GHSA-aaaa-bbbb-cccc", days(-3), days(-10))], key
        )
        problems = self.lint(waiver("CVE-2026-0001", days(20), TODAY), history, key=key)
        self.assertTrue(any("detected " + days(-10).isoformat() in p for p in problems), problems)

    def test_two_aliases_of_one_advisory_in_one_file_fail(self):
        key = osv_gate.alias_key(
            ["RUSTSEC-0000-0002", "GHSA-aaaa-bbbb-cccc"],
            [{"RUSTSEC-0000-0002", "GHSA-aaaa-bbbb-cccc"}],
        )
        config = waiver("RUSTSEC-0000-0002", days(5), TODAY) + waiver(
            "GHSA-aaaa-bbbb-cccc", days(5), TODAY
        )
        problems = self.lint(config, key=key)
        self.assertTrue(any("more than one waiver (an alias of" in p for p in problems), problems)

    def test_an_exception_moved_to_an_alias_keeps_its_approval_date(self):
        key = osv_gate.alias_key(
            ["GHSA-aaaa-bbbb-cccc"], [{"RUSTSEC-0000-0002", "GHSA-aaaa-bbbb-cccc"}]
        )
        old = waiver("RUSTSEC-0000-0002", days(1), days(-40), exception=("x", days(-29)))
        new = waiver("GHSA-aaaa-bbbb-cccc", days(20), days(-40), exception=("x", days(-1)))
        approvals = osv_gate.earliest_approvals([old], key)
        problems = self.lint(new, approvals=approvals, key=key)
        self.assertTrue(any("recorded as approved" in p for p in problems), problems)

    def test_unrelated_advisories_keep_separate_histories(self):
        key = osv_gate.alias_key(
            ["RUSTSEC-0000-0003"], [{"RUSTSEC-0000-0002", "GHSA-aaaa-bbbb-cccc"}]
        )
        history = osv_gate.earliest_detections(
            [waiver("RUSTSEC-0000-0002", days(-3), days(-10), unrated=True)], key
        )
        self.assertEqual(
            self.lint(waiver("RUSTSEC-0000-0003", days(5), TODAY, unrated=True), history, key=key), []
        )

    def test_scan_aliases_come_from_groups_and_advisory_aliases(self):
        data = results((["RUSTSEC-0000-0002", "GHSA-aaaa-bbbb-cccc"], "0"))
        data["results"][0]["packages"][1]["vulnerabilities"][0]["aliases"] = ["CVE-2026-0001"]
        with tempfile.TemporaryDirectory() as d:
            rp = os.path.join(d, "u.json")
            with open(rp, "w") as fh:
                json.dump(data, fh)
            sets = osv_gate.scan_alias_sets(rp)
        self.assertEqual(sets, [{"RUSTSEC-0000-0002", "GHSA-aaaa-bbbb-cccc", "CVE-2026-0001"}])

    def test_impossible_dates_are_reported_not_a_crash(self):
        bad_detected = waiver("RUSTSEC-0000-0002", days(5), TODAY).replace(
            f"Detected {TODAY.isoformat()}", "Detected 2026-02-30")
        code, out = self.run_gate(results(), bad_detected)
        self.assertEqual(code, 2, out)
        self.assertIn("detection date 2026-02-30 is not a real date", out)
        bad_approved = waiver(
            "RUSTSEC-0000-0002", days(20), days(-10), exception=("x", days(-1))
        ).replace(f"approved {days(-1).isoformat()}", "approved 2026-02-30")
        code, out = self.run_gate(results(), bad_approved)
        self.assertEqual(code, 2, out)
        self.assertIn("exception approval date 2026-02-30 is not a real date", out)

    def test_a_non_string_id_is_reported_not_a_crash(self):
        config = '[[IgnoredVulns]]\nid = 123\nignoreUntil = %s\nreason = "Detected %s. x"\n' % (
            days(5).isoformat(), TODAY.isoformat())
        code, out = self.run_gate(results(), config)
        self.assertEqual(code, 2, out)
        self.assertIn("the waiver id must be a string", out)

    def test_a_failed_osv_lookup_fails_the_gate(self):
        def lookup(vid):
            raise RuntimeError(f"cannot read the OSV record of {vid}: offline")

        with self.assertRaises(RuntimeError):
            osv_gate.alias_key(["GHSA-aaaa-bbbb-cccc"], [], lookup)

    def test_an_unrated_waiver_under_an_alias_that_gained_a_rating_fails(self):
        config = waiver("GHSA-aaaa-bbbb-cccc", days(5), TODAY, unrated=True)
        rated = results((["RUSTSEC-0000-0002", "GHSA-aaaa-bbbb-cccc"], "7.5"))
        code, out = self.run_gate(results(), config, unwaived=rated)
        self.assertEqual(code, 2, out)
        self.assertIn("now rated HIGH", out)

    def test_named_exception_past_7_days_passes(self):
        config = waiver("RUSTSEC-0000-0002", days(20), days(-10), exception=("dalek-avx512", days(-1)))
        self.assertEqual(self.lint(config), [])

    def test_exception_cannot_be_renewed_by_a_later_approval_date(self):
        old = waiver("RUSTSEC-0000-0002", days(1), days(-40), exception=("x", days(-29)))
        new = waiver("RUSTSEC-0000-0002", days(20), days(-40), exception=("x", days(-1)))
        approvals = osv_gate.earliest_approvals([old])
        problems = self.lint(new, approvals=approvals)
        self.assertTrue(any("recorded as approved" in p for p in problems), problems)
        self.assertTrue(any("30 days after the exception's approval" in p for p in problems), problems)

    def test_a_new_decision_link_may_extend_an_exception(self):
        old = waiver("RUSTSEC-0000-0002", days(1), days(-40), exception=("x", days(-29)))
        new = waiver("RUSTSEC-0000-0002", days(20), days(-40), exception=("x", days(-1)))
        new = new.replace("issuecomment-123", "issuecomment-456")
        approvals = osv_gate.earliest_approvals([old])
        self.assertEqual(self.lint(new, approvals=approvals), [])

    def test_history_refuses_a_shallow_clone(self):
        with tempfile.TemporaryDirectory() as d:
            run = lambda *a: subprocess.run(["git", "-C", d, *a], check=True, capture_output=True)
            src = os.path.join(d, "src")
            os.mkdir(src)
            run("init", "-q", src)
            for i in range(2):
                with open(os.path.join(src, "osv-scanner.toml"), "w") as fh:
                    fh.write(f"# {i}\n")
                run("-C", src, "add", "osv-scanner.toml")
                run("-C", src, "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-q", "-m", str(i))
            clone = os.path.join(d, "clone")
            run("clone", "-q", "--depth", "1", "file://" + src, clone)
            cwd = os.getcwd()
            os.chdir(clone)
            try:
                with self.assertRaises(RuntimeError) as ctx:
                    osv_gate.history_texts("osv-scanner.toml")
                self.assertIn("shallow", str(ctx.exception))
                os.chdir(src)
                self.assertEqual(len(osv_gate.history_texts("osv-scanner.toml")), 2)
            finally:
                os.chdir(cwd)

    def test_exception_ends_at_most_30_days_after_approval(self):
        config = waiver("RUSTSEC-0000-0002", days(30), days(-10), exception=("dalek-avx512", days(-1)))
        problems = self.lint(config)
        self.assertTrue(any("30 days after the exception's approval" in p for p in problems), problems)

    def test_exception_approved_in_the_future_or_before_detection_fails(self):
        future = waiver("RUSTSEC-0000-0002", days(10), days(-10), exception=("x", days(1)))
        early = waiver("RUSTSEC-0000-0002", days(10), days(-10), exception=("x", days(-11)))
        self.assertTrue(any("in the future" in p for p in self.lint(future)))
        self.assertTrue(any("before detection" in p for p in self.lint(early)))

    def test_malformed_exception_is_refused(self):
        bad = ('[[IgnoredVulns]]\nid = "RUSTSEC-0000-0002"\nignoreUntil = ' + days(10).isoformat()
               + '\nreason = "Unrated. Detected ' + days(-10).isoformat()
               + '. Exception approved by owner."\n')
        problems = self.lint(bad)
        self.assertTrue(any("malformed exception" in p for p in problems), problems)

    def test_a_rated_waiver_may_mention_a_word_containing_exception(self):
        config = waiver("RUSTSEC-0000-0002", days(5), TODAY).replace(
            '. test"', '. Only DecodeException paths reach it."')
        self.assertIn("DecodeException", config)
        self.assertEqual(self.lint(config), [])

    def test_exception_on_a_rated_waiver_is_refused(self):
        bad = ('[[IgnoredVulns]]\nid = "RUSTSEC-0000-0002"\nignoreUntil = ' + days(10).isoformat()
               + '\nreason = "Detected ' + TODAY.isoformat() + '. Exception x approved '
               + TODAY.isoformat() + ': ' + LINK + '"\n')
        self.assertTrue(any("only to an Unrated" in p for p in self.lint(bad)))

    def test_a_second_waiver_for_the_same_id_fails(self):
        config = waiver("RUSTSEC-0000-0002", days(3), TODAY, unrated=True) * 2
        self.assertTrue(any("more than one waiver" in p for p in self.lint(config)))

    def test_exception_that_gained_a_rating_fails(self):
        config = waiver("RUSTSEC-0000-0002", days(10), days(-10), exception=("x", TODAY))
        unwaived = results((["RUSTSEC-0000-0002"], "7.5"))
        code, out = self.run_gate(results(), config, unwaived)
        self.assertEqual(code, 2)
        self.assertIn("now rated HIGH", out)

    def test_expired_unrated_waiver_fails(self):
        config = waiver("RUSTSEC-0000-0002", days(-1), days(-5), unrated=True)
        code, out = self.run_gate(results(), config)
        self.assertEqual(code, 2)
        self.assertIn("waiver expired", out)

    def test_unrated_waiver_still_unrated_passes(self):
        config = waiver("RUSTSEC-0000-0002", days(5), TODAY, unrated=True)
        unwaived = results((["RUSTSEC-0000-0002"], ""))
        self.assertEqual(self.run_gate(results(), config, unwaived)[0], 0)

    def test_unrated_waiver_that_gained_a_rating_fails(self):
        config = waiver("RUSTSEC-0000-0002", days(5), TODAY, unrated=True)
        unwaived = results((["RUSTSEC-0000-0002", "GHSA-zzzz"], "8.2"))
        code, out = self.run_gate(results(), config, unwaived)
        self.assertEqual(code, 2)
        self.assertIn("now rated HIGH", out)

    def test_unrated_waiver_needs_the_unwaived_scan_when_asked(self):
        config = waiver("RUSTSEC-0000-0002", days(5), TODAY, unrated=True)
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

    # A waiver not marked Unrated for an advisory that is unrated: the 7-day rule
    # must not be skipped by leaving out the prefix.

    def test_a_rated_waiver_for_an_unrated_advisory_fails(self):
        config = waiver("RUSTSEC-0000-0002", days(20), TODAY)
        code, out = self.run_gate(results(), config, unwaived=results((["RUSTSEC-0000-0002"], "0")))
        self.assertEqual(code, 2, out)
        self.assertIn('the advisory is unrated; start the reason with "Unrated."', out)

    def test_a_rated_waiver_under_an_alias_of_an_unrated_advisory_fails(self):
        config = waiver("GHSA-aaaa-bbbb-cccc", days(20), TODAY)
        unwaived = results((["RUSTSEC-0000-0002", "GHSA-aaaa-bbbb-cccc"], "0"))
        code, out = self.run_gate(results(), config, unwaived=unwaived)
        self.assertEqual(code, 2, out)
        self.assertIn("the advisory is unrated", out)

    def test_a_rated_waiver_for_a_high_advisory_passes(self):
        config = waiver("RUSTSEC-0000-0002", days(20), TODAY)
        code, out = self.run_gate(results(), config, unwaived=results((["RUSTSEC-0000-0002"], "7.5")))
        self.assertEqual(code, 0, out)

    def test_a_rated_waiver_whose_advisory_is_gone_is_left_to_expiry(self):
        config = waiver("RUSTSEC-0000-0002", days(20), TODAY)
        code, out = self.run_gate(results(), config, unwaived=results((["RUSTSEC-0000-0009"], "7.5")))
        self.assertNotIn("RUSTSEC-0000-0002:", out)
        self.assertEqual(code, 0, out)

    def test_a_waiver_for_a_medium_or_unmaintained_finding_is_harmless(self):
        config = waiver("RUSTSEC-0000-0002", days(20), TODAY) + waiver("RUSTSEC-0000-0003", days(20), TODAY)
        unwaived = results(
            (["RUSTSEC-0000-0002"], "5.0"), (["RUSTSEC-0000-0003"], "0"),
            unmaintained=("RUSTSEC-0000-0003",),
        )
        code, out = self.run_gate(results(), config, unwaived=unwaived)
        self.assertEqual(code, 0, out)

    def test_a_rated_waiver_needs_the_unwaived_scan_when_asked(self):
        config = waiver("RUSTSEC-0000-0002", days(20), TODAY)
        with tempfile.TemporaryDirectory() as d:
            up = os.path.join(d, "empty.json")
            open(up, "w").close()
            code, out = self.run_gate(results(), config, unwaived=None)
            self.assertEqual(code, 0, out)  # without --unwaived nothing is checked
            self.assertEqual(osv_gate.check_waiver_ratings(self._cfg(d, config), up),
                             [f"no unwaived scan results at {up}; cannot check the waivers' ratings"])

    def _cfg(self, d, config):
        cp = os.path.join(d, "c.toml")
        with open(cp, "w") as fh:
            fh.write(config)
        return cp

    # One definition of "rated" for both kinds of waiver: an advisory is rated when
    # any source rates it. Each row: the levels the unwaived scan reports for one
    # advisory, then the exit code for an Unrated waiver and for a rated waiver.

    RATING_ROWS = [
        (("MEDIUM", "UNKNOWN"), 2, 0),
        (("HIGH", "UNKNOWN"), 2, 0),
        (("UNKNOWN",), 0, 2),
        (("MEDIUM",), 2, 0),
        (("LOW", "UNKNOWN"), 2, 0),
        (("UNMAINTAINED", "UNKNOWN"), 0, 2),
    ]

    def test_both_kinds_of_waiver_use_one_definition_of_rated(self):
        score = {"HIGH": "7.5", "MEDIUM": "5.0", "LOW": "2.0", "UNKNOWN": "0", "UNMAINTAINED": "0"}
        for levels, unrated_code, rated_code in self.RATING_ROWS:
            # One advisory reported in several packages, one level each.
            data = {"results": [{"source": {"path": "Cargo.lock"}, "packages": [
                {"package": {"name": f"p{i}", "version": "1.0.0"},
                 "vulnerabilities": [dict({"id": "RUSTSEC-0000-0002"}, **(
                     {"affected": [{"database_specific": {"informational": "unmaintained"}}]}
                     if level == "UNMAINTAINED" else {}))],
                 "groups": [{"ids": ["RUSTSEC-0000-0002"], "max_severity": score[level]}]}
                for i, level in enumerate(levels)
            ]}]}
            for unrated, expected in ((True, unrated_code), (False, rated_code)):
                with self.subTest(levels=levels, unrated=unrated):
                    config = waiver("RUSTSEC-0000-0002", days(5), TODAY, unrated=unrated)
                    code, out = self.run_gate(results(), config, unwaived=data)
                    self.assertEqual(code, expected, out)

    def test_waiver_without_expiry_fails(self):
        config = '[[IgnoredVulns]]\nid = "RUSTSEC-0000-0002"\nreason = "Detected 2026-12-07. x"\n'
        self.assertEqual(self.run_gate(results(), config)[0], 2)


if __name__ == "__main__":
    unittest.main()
