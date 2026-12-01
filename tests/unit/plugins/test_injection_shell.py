#
# Copyright 2024 Hewlett-Packard Development Company, L.P.
#
# SPDX-License-Identifier: Apache-2.0
import ast

import testtools

from bandit.core import context
from bandit.plugins import injection_shell as shell


def _make_context(source, call_index=0):
    """Parse source and build a Context around the nth function call."""
    tree = ast.parse(source)
    calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call)]
    call = calls[call_index]
    if isinstance(call.func, ast.Attribute):
        qualname = f"{ast.unparse(call.func.value)}.{call.func.attr}"
        name = call.func.attr
    else:
        qualname = call.func.id
        name = call.func.id
    return context.Context(
        context_object={
            "call": call,
            "node": call,
            "name": name,
            "qualname": qualname,
        }
    )


class EvaluateShellCallTests(testtools.TestCase):
    def _severity(self, source):
        ctx = _make_context(source)
        return shell._evaluate_shell_call(ctx)

    def test_static_string_is_low(self):
        import bandit

        self.assertEqual(
            bandit.LOW, self._severity('subprocess.Popen("/bin/ls -l")')
        )

    def test_dynamic_string_is_high(self):
        import bandit

        self.assertEqual(
            bandit.HIGH, self._severity("subprocess.Popen('ls ' + name)")
        )

    def test_formatted_strings_are_high(self):
        import bandit

        for source in (
            "subprocess.Popen('ls %s' % name)",
            "subprocess.Popen('ls {}'.format(name))",
            'subprocess.Popen(f"ls {name}")',
        ):
            self.assertEqual(bandit.HIGH, self._severity(source), source)

    def test_static_sequence_matches_static_string(self):
        import bandit

        # A list/tuple of literal arguments carries no more injection risk
        # than a single literal string, so both must be LOW.
        for source in (
            "subprocess.Popen(['/bin/ls', '-l'])",
            "subprocess.Popen(('/bin/ls', '-l'))",
            "subprocess.Popen({'/bin/ls'})",
        ):
            self.assertEqual(bandit.LOW, self._severity(source), source)

    def test_dynamic_sequence_matches_dynamic_string(self):
        import bandit

        for source in (
            "subprocess.Popen(['/bin/ls', name])",
            "subprocess.Popen(('/bin/ls', name))",
        ):
            self.assertEqual(bandit.HIGH, self._severity(source), source)

    def test_empty_sequence_is_high(self):
        import bandit

        self.assertEqual(
            bandit.HIGH, self._severity("subprocess.Popen([])")
        )

    def test_keyword_command_argument(self):
        import bandit

        self.assertEqual(
            bandit.LOW,
            self._severity('subprocess.Popen(args="/bin/ls -l")'),
        )
        self.assertEqual(
            bandit.HIGH, self._severity("subprocess.Popen(args=command)")
        )

    def test_starred_command_cannot_be_judged_static(self):
        import bandit

        self.assertEqual(
            bandit.HIGH, self._severity("subprocess.Popen(*arguments)")
        )


class HasShellTests(testtools.TestCase):
    config = shell.gen_config("shell_injection")

    def _has_shell(self, source):
        ctx = _make_context(source)
        return shell.has_shell(ctx, self.config)

    def test_keyword_shell_true_and_false(self):
        self.assertTrue(
            self._has_shell('subprocess.Popen("ls", shell=True)')
        )
        self.assertFalse(
            self._has_shell('subprocess.Popen("ls", shell=False)')
        )

    def test_positional_shell_equivalent_to_keyword(self):
        # Popen's ninth positional parameter is ``shell``.
        positional_true = (
            'subprocess.Popen("ls", -1, None, None, None, None, None, '
            "True, True)"
        )
        positional_false = (
            'subprocess.Popen("ls", -1, None, None, None, None, None, '
            "True, False)"
        )
        self.assertTrue(self._has_shell(positional_true))
        self.assertFalse(self._has_shell(positional_false))

    def test_kwargs_expansion_is_conservative(self):
        self.assertTrue(
            self._has_shell('subprocess.Popen("ls", **options)')
        )

    def test_custom_wrapper_without_keyword_is_not_guessed(self):
        # B604-style custom functions keep their original behavior: without an
        # explicit shell= keyword, has_shell must not infer anything.
        ctx = _make_context('my_wrapper("ls", True)')
        self.assertFalse(shell.has_shell(ctx))


class PluginIssueTests(testtools.TestCase):
    config = shell.gen_config("shell_injection")

    def _issue(self, source, plugin):
        ctx = _make_context(source)
        return plugin(ctx, self.config)

    def test_b602_static_list_not_promoted_to_high(self):
        issue = self._issue(
            "subprocess.Popen(['/bin/ls', '-l'], shell=True)",
            shell.subprocess_popen_with_shell_equals_true,
        )
        self.assertIsNotNone(issue)
        self.assertEqual("LOW", issue.severity)
        self.assertEqual("HIGH", issue.confidence)

    def test_b602_dynamic_list_is_high(self):
        issue = self._issue(
            "subprocess.Popen(['/bin/ls', name], shell=True)",
            shell.subprocess_popen_with_shell_equals_true,
        )
        self.assertIsNotNone(issue)
        self.assertEqual("HIGH", issue.severity)
        self.assertEqual("HIGH", issue.confidence)

    def test_b602_positional_shell_does_not_evade(self):
        source = (
            'subprocess.Popen("ls " + name, -1, None, None, None, None, '
            "None, True, True)"
        )
        issue = self._issue(
            source, shell.subprocess_popen_with_shell_equals_true
        )
        self.assertIsNotNone(issue)
        self.assertEqual("HIGH", issue.severity)

    def test_b603_fires_for_positional_shell_false(self):
        source = (
            'subprocess.Popen(["/bin/ls"], -1, None, None, None, None, '
            "None, True, False)"
        )
        issue = self._issue(
            source, shell.subprocess_without_shell_equals_true
        )
        self.assertIsNotNone(issue)
        self.assertEqual("LOW", issue.severity)
        self.assertEqual("HIGH", issue.confidence)

    def test_b605_static_and_dynamic(self):
        low = self._issue(
            "os.system('/bin/echo hi')", shell.start_process_with_a_shell
        )
        self.assertEqual("LOW", low.severity)
        high = self._issue(
            "os.system('echo ' + name)", shell.start_process_with_a_shell
        )
        self.assertEqual("HIGH", high.severity)

    def test_b605_keyword_command_form(self):
        issue = self._issue(
            "subprocess.getoutput(cmd='/bin/ls')",
            shell.start_process_with_a_shell,
        )
        self.assertEqual("LOW", issue.severity)

    def test_b607_spawn_family_uses_command_position(self):
        issue = self._issue(
            "os.spawnvp(mode, 'tar', ['tar', 'xvzf'])",
            shell.start_process_with_partial_path,
        )
        self.assertIsNotNone(issue)
        self.assertEqual("LOW", issue.severity)

    def test_b607_full_path_not_flagged(self):
        issue = self._issue(
            "os.spawnvp(mode, '/bin/tar', ['/bin/tar', 'xvzf'])",
            shell.start_process_with_partial_path,
        )
        self.assertIsNone(issue)
