#
# Copyright 2026 Hewlett-Packard Development Company, L.P.
#
# SPDX-License-Identifier: Apache-2.0
import os
import re

import fixtures
import testtools

from bandit.core import config as b_config
from bandit.core import constants
from bandit.core import manager as b_manager

_TEST_ID = "B701"
# Each line that describes an environment ends with a trailing comment such
# as ``# outer`` so expectations can be expressed by name instead of by a
# hard-coded line number.
_TAG = re.compile(r"#\s*([a-z][a-z0-9_]*)\s*$")


class Jinja2AutoescapeTests(testtools.TestCase):
    """Behavior tests for the Jinja2 autoescape check (B701).

    The verdict for every ``jinja2.Environment`` call must follow the
    escaping policy the environment actually receives.  A safe-looking
    identifier is not a policy, and a nested call's keyword arguments do
    not configure the enclosing environment.
    """

    def setUp(self):
        super().setUp()
        self.config = b_config.BanditConfig()
        self.workdir = self.useFixture(fixtures.TempDir()).path
        self.path = os.path.join(self.workdir, "sample.py")

    def _scan(self, source):
        with open(self.path, "w", encoding="utf-8") as handle:
            handle.write(source)
        mgr = b_manager.BanditManager(
            self.config, "file", profile={"include": [_TEST_ID]}
        )
        mgr.discover_files([self.path], True)
        mgr.run_tests()
        self.assertEqual([], mgr.get_skipped())
        return mgr.results

    def _assert_findings(self, source, expected):
        """Scan ``source`` and compare findings against ``expected``.

        ``expected`` maps a tag found in a trailing comment to either
        ``None`` (no finding is expected on that line) or the expected
        severity.  Findings on any line that carries no tag are treated as
        a misattribution and fail the test.
        """
        tags = {}
        for lineno, text in enumerate(source.splitlines(), start=1):
            match = _TAG.search(text)
            if match:
                tags.setdefault(match.group(1), []).append(lineno)

        for marker in expected:
            self.assertIn(marker, tags, f"missing tag {marker}")
            self.assertEqual(1, len(tags[marker]), f"repeated tag {marker}")

        by_line = {}
        for issue in self._scan(source):
            self.assertEqual(_TEST_ID, issue.test_id)
            by_line.setdefault(issue.lineno, []).append(issue)

        for marker, severity in expected.items():
            lineno = tags[marker][0]
            findings = by_line.get(lineno, [])
            if severity is None:
                self.assertEqual(
                    [], findings, f"unexpected B701 finding at {marker}"
                )
            else:
                self.assertEqual(
                    1, len(findings), f"expected one B701 issue at {marker}"
                )
                self.assertEqual(
                    severity,
                    findings[0].severity,
                    f"unexpected severity at {marker}",
                )

        tagged = {lines[0] for lines in tags.values()}
        stray = [lineno for lineno in by_line if lineno not in tagged]
        self.assertEqual([], stray, f"findings on untagged lines: {stray}")

    def test_explicit_autoescape_true_is_not_reported(self):
        source = (
            "import jinja2\n"
            "jinja2.Environment(autoescape=True)  # direct\n"
            "from jinja2 import Environment\n"
            "Environment(autoescape=True)  # imported\n"
            "import jinja2 as j\n"
            "j.Environment(autoescape=True)  # module_alias\n"
            "from jinja2 import Environment as Env\n"
            "Env(autoescape=True)  # renamed\n"
        )
        self._assert_findings(
            source,
            {
                "direct": None,
                "imported": None,
                "module_alias": None,
                "renamed": None,
            },
        )

    def test_select_autoescape_is_a_protective_policy(self):
        # The effective policy is the real select_autoescape, regardless of
        # how the name was imported or spelled at the call site.
        source = (
            "import jinja2\n"
            "jinja2.Environment("
            "autoescape=jinja2.select_autoescape(['html']))  # qualified\n"
            "from jinja2 import Environment, select_autoescape\n"
            "Environment(autoescape=select_autoescape(['html']))  # imported\n"
            "import jinja2 as j2\n"
            "j2.Environment("
            "autoescape=j2.select_autoescape(['html']))  # module_alias\n"
        )
        self._assert_findings(
            source,
            {
                "qualified": None,
                "imported": None,
                "module_alias": None,
            },
        )

    def test_explicit_false_and_falsy_literals_are_high(self):
        # Every expression below disables escaping at run time.  Rewording
        # the configuration must not erase the risk.
        source = (
            "import jinja2\n"
            "jinja2.Environment(autoescape=False)  # false\n"
            "jinja2.Environment(autoescape=(False))  # parenthesised\n"
            "jinja2.Environment(autoescape=not True)  # negation\n"
            "jinja2.Environment(autoescape=0)  # zero\n"
            "jinja2.Environment(autoescape=None)  # none\n"
            "jinja2.Environment(autoescape='')  # empty_str\n"
            "jinja2.Environment(autoescape=[])  # empty_list\n"
            "jinja2.Environment(autoescape=())  # empty_tuple\n"
        )
        self._assert_findings(
            source,
            {
                tag: constants.HIGH
                for tag in (
                    "false",
                    "parenthesised",
                    "negation",
                    "zero",
                    "none",
                    "empty_str",
                    "empty_list",
                    "empty_tuple",
                )
            },
        )

    def test_omitted_autoescape_defaults_to_unsafe(self):
        source = (
            "import jinja2\n"
            "jinja2.Environment()  # bare\n"
            "jinja2.Environment(loader=template_loader)  # loader_only\n"
            "jinja2.Environment(**options)  # packed\n"
            "jinja2.Environment(**{'autoescape': False})  # packed_false\n"
            "from jinja2 import Environment\n"
            "Environment(loader=template_loader)  # imported\n"
            "import jinja2 as j\n"
            "j.Environment(cache_size=10)  # module_alias\n"
            "from jinja2 import Environment as Env\n"
            "Env()  # renamed\n"
        )
        self._assert_findings(
            source,
            {
                tag: constants.HIGH
                for tag in (
                    "bare",
                    "loader_only",
                    "packed",
                    "packed_false",
                    "imported",
                    "module_alias",
                    "renamed",
                )
            },
        )

    def test_unresolved_policies_keep_high_severity(self):
        # A policy that cannot be proven protective has not enabled
        # protection, so the environment remains a high-severity risk.
        source = (
            "import jinja2\n"
            "jinja2.Environment(autoescape=escape_policy)  # variable\n"
            "jinja2.Environment(autoescape=decide_escaping())  # foreign\n"
            "jinja2.Environment("
            "autoescape=(True if debug else False))  # conditional\n"
        )
        self._assert_findings(
            source,
            {
                tag: constants.HIGH
                for tag in ("variable", "foreign", "conditional")
            },
        )

    def test_foreign_select_autoescape_is_not_protection(self):
        # Only the real jinja2.select_autoescape enables escaping.  A
        # same-named callable from elsewhere, a bare unbound name, or a
        # local definition that shadows the name proves nothing.
        source = (
            "import jinja2\n"
            "import some_library\n"
            "jinja2.Environment("
            "autoescape=some_library.select_autoescape())  # foreign_module\n"
            "jinja2.Environment(autoescape=select_autoescape())  # unbound\n"
            "def select_autoescape():\n"
            "    return lambda name: False\n"
            "jinja2.Environment(autoescape=select_autoescape())  # shadowed\n"
        )
        self._assert_findings(
            source,
            {
                tag: constants.HIGH
                for tag in ("foreign_module", "unbound", "shadowed")
            },
        )

    def test_nested_keyword_does_not_configure_outer_environment(self):
        # The autoescape keyword belongs to the helper call, not to the
        # jinja2 environment, so the environment still uses the unsafe
        # default.
        source = (
            "import jinja2\n"
            "jinja2.Environment(loader=loader(autoescape=True))  # helper\n"
            "jinja2.Environment(  # helper_multiline\n"
            "    loader=loader(\n"
            "        autoescape=True\n"
            "    )\n"
            ")\n"
        )
        self._assert_findings(
            source,
            {"helper": constants.HIGH, "helper_multiline": constants.HIGH},
        )

    def test_nested_helper_select_does_not_protect_outer_environment(self):
        source = (
            "import jinja2\n"
            "from jinja2 import select_autoescape\n"
            "jinja2.Environment(  # outer\n"
            "    loader=loader(autoescape=select_autoescape())\n"
            ")\n"
        )
        self._assert_findings(source, {"outer": constants.HIGH})

    def test_outer_autoescape_true_ignores_nested_helper_config(self):
        # The nested helper is unrelated to the enclosing environment, so
        # it cannot make the safe environment unsafe either.
        source = (
            "import jinja2\n"
            "from jinja2 import select_autoescape\n"
            "jinja2.Environment(  # outer\n"
            "    autoescape=True,\n"
            "    loader=loader(autoescape=select_autoescape())\n"
            ")\n"
        )
        self._assert_findings(source, {"outer": None})

    def test_nested_environment_true_does_not_protect_outer(self):
        # The outer environment takes the unsafe default even though the
        # inner environment enables escaping.
        source = (
            "import jinja2\n"
            "outer = jinja2.Environment(  # outer\n"
            "    loader=loader(\n"
            "        jinja2.Environment(autoescape=True)  # inner\n"
            "    )\n"
            ")\n"
        )
        self._assert_findings(source, {"outer": constants.HIGH, "inner": None})

    def test_nested_environment_false_is_reported_where_it_is(self):
        # The enclosing environment is safe; only the nested environment
        # is unsafe, and the finding belongs on the nested call.
        source = (
            "import jinja2\n"
            "outer = jinja2.Environment(  # outer\n"
            "    autoescape=True,\n"
            "    loader=loader(\n"
            "        jinja2.Environment(autoescape=False)  # inner\n"
            "    )\n"
            ")\n"
        )
        self._assert_findings(source, {"outer": None, "inner": constants.HIGH})

    def test_nested_omitted_environment_is_reported_where_it_is(self):
        source = (
            "import jinja2\n"
            "outer = jinja2.Environment(  # outer\n"
            "    autoescape=True,\n"
            "    loader=loader(\n"
            "        jinja2.Environment()  # inner\n"
            "    )\n"
            ")\n"
        )
        self._assert_findings(source, {"outer": None, "inner": constants.HIGH})

    def test_both_environments_are_judged_independently(self):
        # Neither environment may borrow the other's configuration: the
        # outer one omits autoescape and the inner one disables it.
        source = (
            "import jinja2\n"
            "outer = jinja2.Environment(  # outer\n"
            "    loader=loader(\n"
            "        jinja2.Environment(autoescape=False)  # inner\n"
            "    )\n"
            ")\n"
        )
        self._assert_findings(
            source, {"outer": constants.HIGH, "inner": constants.HIGH}
        )

    def test_outer_false_nested_true_is_reported_on_outer_only(self):
        source = (
            "import jinja2\n"
            "outer = jinja2.Environment(  # outer\n"
            "    autoescape=False,\n"
            "    loader=loader(\n"
            "        jinja2.Environment(autoescape=True)  # inner\n"
            "    )\n"
            ")\n"
        )
        self._assert_findings(source, {"outer": constants.HIGH, "inner": None})

    def test_sibling_environments_keep_their_own_verdicts(self):
        source = (
            "import jinja2\n"
            "safe_env = jinja2.Environment(autoescape=True)  # safe\n"
            "default_env = jinja2.Environment(loader=loader)  # default\n"
            "unsafe_env = jinja2.Environment(autoescape=False)  # unsafe\n"
        )
        self._assert_findings(
            source,
            {
                "safe": None,
                "default": constants.HIGH,
                "unsafe": constants.HIGH,
            },
        )
