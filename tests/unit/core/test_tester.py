#
# Copyright 2024 Hewlett-Packard Development Company, L.P.
#
# SPDX-License-Identifier: Apache-2.0
import testtools

from bandit.core import issue
from bandit.core import metrics
from bandit.core import tester


def _make_issue(test_id):
    return issue.Issue(
        severity="LOW",
        confidence="HIGH",
        text=f"finding {test_id}",
        test_id=test_id,
    )


class FakeTestSet:
    def __init__(self, tests):
        self._tests = tests

    def get_tests(self, checktype):
        return self._tests


class TesterTests(testtools.TestCase):
    def setUp(self):
        super().setUp()
        self.raw_context = {
            "filename": "example.py",
            "file_data": None,
            "lineno": 1,
            "linerange": [1],
            "col_offset": 0,
            "end_col_offset": 0,
        }

    def _run(self, test, nosec_lines):
        met = metrics.Metrics()
        met.begin("example.py")
        b_tester = tester.BanditTester(
            FakeTestSet([test]), debug=False, nosec_lines=nosec_lines,
            metrics=met,
        )
        scores = b_tester.run_tests(self.raw_context, "Import")
        return b_tester, scores, met

    def test_multiple_findings_are_all_reported(self):
        def fake_test(context, config):
            return [_make_issue("B403"), _make_issue("B404")]

        fake_test._test_id = "B001"
        fake_test._config = {}
        b_tester, _, _ = self._run(fake_test, nosec_lines={})

        self.assertEqual(2, len(b_tester.results))
        self.assertEqual(
            ["B403", "B404"], [r.test_id for r in b_tester.results]
        )

    def test_nosec_for_one_check_keeps_other_findings(self):
        def fake_test(context, config):
            return [_make_issue("B403"), _make_issue("B404")]

        fake_test._test_id = "B001"
        fake_test._config = {}
        b_tester, _, met = self._run(
            fake_test, nosec_lines={1: {"B403"}}
        )

        self.assertEqual(1, len(b_tester.results))
        self.assertEqual("B404", b_tester.results[0].test_id)
        self.assertEqual(1, met.data["example.py"]["skipped_tests"])

    def test_blanket_nosec_suppresses_all_findings_once(self):
        def fake_test(context, config):
            return [_make_issue("B403"), _make_issue("B404")]

        fake_test._test_id = "B001"
        fake_test._config = {}
        # an empty set means a blanket '# nosec' without a test id
        b_tester, _, met = self._run(
            fake_test, nosec_lines={1: set()}
        )

        self.assertEqual(0, len(b_tester.results))
        # the comment itself is counted once, not once per finding
        self.assertEqual(1, met.data["example.py"]["nosec"])
        self.assertEqual(0, met.data["example.py"]["skipped_tests"])

    def test_single_issue_return_still_supported(self):
        def fake_test(context, config):
            return _make_issue("B403")

        fake_test._test_id = "B001"
        fake_test._config = {}
        b_tester, _, _ = self._run(fake_test, nosec_lines={})

        self.assertEqual(1, len(b_tester.results))
        self.assertEqual("B403", b_tester.results[0].test_id)
