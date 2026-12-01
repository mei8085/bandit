#
# SPDX-License-Identifier: Apache-2.0
"""Unit tests for the B615 Hugging Face download check.

The tests exercise the plugin end-to-end through BanditManager on inline
sources (so import alias and parent-link resolution are real) as well as
the plugin function directly with a minimal Context.
"""

import ast
import os
import tempfile
import unittest

import bandit
from bandit.core import config as b_config
from bandit.core import context as b_context
from bandit.core import manager as b_manager
from bandit.core import test_set as b_test_set
from bandit.plugins import huggingface_unsafe_download as b615

PLUGINS_DIR = os.path.abspath(
    os.path.join(
        os.path.dirname(__file__), "..", "..", "..", "bandit", "plugins"
    )
)

FULL_SHA = "5d0f2e8a7f1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d"


def scan_b615(source):
    """Run the B615 plugin over *source* and return its Issue objects."""
    with tempfile.TemporaryDirectory() as tmpdir:
        path = os.path.join(tmpdir, "sample.py")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(source)

        conf = b_config.BanditConfig()
        manager = b_manager.BanditManager(conf, "file")
        manager.b_conf._settings["plugins_dir"] = PLUGINS_DIR
        manager.b_ts = b_test_set.BanditTestSet(config=conf)
        manager.discover_files([path], True)
        manager.run_tests()
        return [r for r in manager.results if r.test_id == "B615"]


def invoke_with_context(source, qualname, include_imports=True):
    """Invoke the decorated plugin with a hand-built Context."""
    tree = ast.parse(source)
    call = next(node for node in ast.walk(tree) if isinstance(node, ast.Call))
    context_object = {
        "call": call,
        "node": call,
        "name": qualname.split(".")[-1],
        "qualname": qualname,
    }
    if include_imports:
        context_object["imports"] = set()
        context_object["import_aliases"] = {}
    ctx = b_context.Context(context_object)
    return b615.huggingface_unsafe_download(ctx)


class PredicateTests(unittest.TestCase):
    def test_commit_sha_literals(self):
        self.assertTrue(b615._is_commit_sha(FULL_SHA))
        self.assertTrue(b615._is_commit_sha("548fc3543a"))
        self.assertTrue(b615._is_commit_sha("a" * 64))
        self.assertFalse(b615._is_commit_sha("main"))
        self.assertFalse(b615._is_commit_sha("v1.0.0"))
        self.assertFalse(b615._is_commit_sha("abc"))
        self.assertFalse(b615._is_commit_sha("z" * 40))

    def test_local_path_detection(self):
        for path in (
            "./model",
            "../models/model",
            "/opt/models/model",
            "~/models/model",
            r"C:\models\model",
            ".\\models\\model",
        ):
            self.assertTrue(b615._is_local_path(path), path)
        for path in ("org/model", "model-name", "main", "", "v1.0.0"):
            self.assertFalse(b615._is_local_path(path), path)


class PinningOnlyTests(unittest.TestCase):
    """The original B615 behaviour: floating/missing revisions."""

    CASES = (
        (
            "from transformers import AutoModel\n"
            'AutoModel.from_pretrained("org/model")\n'
        ),
        (
            "from transformers import AutoModel\n"
            'AutoModel.from_pretrained("org/model", revision="main")\n'
        ),
        (
            "from transformers import AutoTokenizer\n"
            'AutoTokenizer.from_pretrained("org/model", '
            'revision="v1.0.0")\n'
        ),
        (
            "from datasets import load_dataset\n"
            'load_dataset("org/dataset")\n'
        ),
        (
            "from huggingface_hub import hf_hub_download\n"
            'hf_hub_download(repo_id="org/model", filename="c.json")\n'
        ),
        (
            "from huggingface_hub import snapshot_download\n"
            'snapshot_download(repo_id="org/model", revision="v2.0")\n'
        ),
        (
            "from transformers import pipeline\n"
            'pipeline("text-generation", model="org/model")\n'
        ),
        (
            "import transformers\n"
            'transformers.AutoConfig.from_pretrained("org/model", '
            'revision="v1")\n'
        ),
    )

    def test_all_entries_report_medium_high(self):
        for source in self.CASES:
            with self.subTest(source=source.splitlines()[1][:50]):
                issues = scan_b615(source)
                self.assertEqual(1, len(issues), source)
                self.assertEqual(bandit.MEDIUM, issues[0].severity)
                self.assertEqual(bandit.HIGH, issues[0].confidence)


class TrustRemoteCodeTests(unittest.TestCase):
    def test_unpinned_with_trust_true_is_high_high(self):
        cases = (
            "from transformers import AutoModel\n"
            'AutoModel.from_pretrained("org/model", '
            "trust_remote_code=True)\n",
            "from transformers import AutoModel\n"
            'AutoModel.from_pretrained("org/model", revision="main", '
            "trust_remote_code=True)\n",
            "from transformers import pipeline\n"
            'pipeline("text-generation", model="org/model", '
            "trust_remote_code=True)\n",
            "from datasets import load_dataset\n"
            'load_dataset("org/dataset", trust_remote_code=True)\n',
        )
        for source in cases:
            with self.subTest(source=source[:60]):
                issues = scan_b615(source)
                self.assertEqual(1, len(issues))
                self.assertEqual(bandit.HIGH, issues[0].severity)
                self.assertEqual(bandit.HIGH, issues[0].confidence)
                self.assertIn("trust_remote_code=True", issues[0].text)

    def test_pinned_with_trust_true_is_medium_high(self):
        source = (
            "from transformers import AutoModel\n"
            'AutoModel.from_pretrained("org/model", '
            f'revision="{FULL_SHA}", trust_remote_code=True)\n'
        )
        issues = scan_b615(source)
        self.assertEqual(1, len(issues))
        self.assertEqual(bandit.MEDIUM, issues[0].severity)
        self.assertEqual(bandit.HIGH, issues[0].confidence)
        self.assertIn("trust_remote_code=True", issues[0].text)

    def test_trust_false_without_pin_still_flags_pinning(self):
        source = (
            "from transformers import AutoModel\n"
            'AutoModel.from_pretrained("org/model", '
            "trust_remote_code=False)\n"
        )
        issues = scan_b615(source)
        self.assertEqual(1, len(issues))
        self.assertEqual(bandit.MEDIUM, issues[0].severity)
        self.assertEqual(bandit.HIGH, issues[0].confidence)
        self.assertIn("no revision is pinned", issues[0].text)

    def test_dynamic_trust_value_lowers_confidence(self):
        source = (
            "from transformers import AutoModel\n"
            "TRUST = True\n"
            'AutoModel.from_pretrained("org/model", '
            "trust_remote_code=TRUST)\n"
        )
        issues = scan_b615(source)
        self.assertEqual(1, len(issues))
        self.assertEqual(bandit.MEDIUM, issues[0].severity)
        self.assertEqual(bandit.MEDIUM, issues[0].confidence)
        self.assertIn(
            "trust_remote_code is the dynamic reference", issues[0].text
        )

    def test_hub_downloads_have_no_remote_code_basis(self):
        # hf_hub_download does not execute repository code; an explicit
        # trust_remote_code keyword is simply not part of its assessment.
        source = (
            "from huggingface_hub import hf_hub_download\n"
            'hf_hub_download(repo_id="org/model", filename="c.json", '
            "revision="
            f'"{FULL_SHA}")\n'
        )
        self.assertEqual([], scan_b615(source))


class PinningSafetyTests(unittest.TestCase):
    SAFE_CASES = (
        f"from transformers import AutoModel\nAutoModel.from_pretrained("
        f'"org/model", revision="{FULL_SHA}")\n',
        "from transformers import AutoModel\n"
        'AutoModel.from_pretrained("org/model", revision="548fc3543a")\n',
        "from transformers import AutoModel\n"
        'AutoModel.from_pretrained("org/model", revision="'
        + "a" * 64
        + '")\n',
        f"from transformers import AutoModel\nAutoModel.from_pretrained("
        f'"org/model", revision="{FULL_SHA}", '
        "trust_remote_code=False)\n",
        "from transformers import AutoModel\n"
        'AutoModel.from_pretrained("./local_model")\n',
        "from transformers import AutoModel\n"
        'AutoModel.from_pretrained("/opt/models/model")\n',
        "from transformers import AutoModel\n"
        'AutoModel.from_pretrained("../models/model")\n',
        "from transformers import AutoModel\n"
        'AutoModel.from_pretrained("~/models/model")\n',
        "from transformers import AutoModel\n"
        'AutoModel.from_pretrained(r"C:\\models\\model")\n',
        "from transformers import AutoModel\n"
        'AutoModel.from_pretrained("./local_model", '
        "trust_remote_code=True)\n",
        "from transformers import pipeline\n"
        'pipeline(model="./local_pipeline")\n',
    )

    def test_pinned_and_local_calls_are_clean(self):
        for source in self.SAFE_CASES:
            with self.subTest(source=source[:60]):
                self.assertEqual([], scan_b615(source), source)


class DynamicReferenceTests(unittest.TestCase):
    def test_hash_looking_variable_revision_is_not_auto_safe(self):
        # Regression for the stance behind issue #1345 / PR #1358: a
        # variable whose assignment looks like a short SHA is a mutable
        # reference and must not receive the immutable-pin guarantee.
        source = (
            "from transformers import AutoModel\n"
            'MODEL_REVISION = "548fc3543a"\n'
            'AutoModel.from_pretrained("org/model", '
            "revision=MODEL_REVISION)\n"
        )
        issues = scan_b615(source)
        self.assertEqual(1, len(issues))
        self.assertEqual(bandit.MEDIUM, issues[0].severity)
        self.assertEqual(bandit.MEDIUM, issues[0].confidence)
        self.assertIn("MODEL_REVISION", issues[0].text)
        self.assertIn("commit hash", issues[0].text)

    def test_subscript_revision_is_medium_confidence(self):
        source = (
            "from transformers import AutoModel\n"
            'config = {"revision": "abc1234567"}\n'
            'AutoModel.from_pretrained("org/model", '
            'revision=config["revision"])\n'
        )
        issues = scan_b615(source)
        self.assertEqual(1, len(issues))
        self.assertEqual(bandit.MEDIUM, issues[0].severity)
        self.assertEqual(bandit.MEDIUM, issues[0].confidence)
        self.assertIn("config['revision']", issues[0].text)

    def test_dynamic_revision_with_known_trust_true_is_high_medium(self):
        source = (
            "from transformers import AutoModel\n"
            'AutoModel.from_pretrained("org/model", revision=rev, '
            "trust_remote_code=True)\n"
        )
        issues = scan_b615(source)
        self.assertEqual(1, len(issues))
        self.assertEqual(bandit.HIGH, issues[0].severity)
        self.assertEqual(bandit.MEDIUM, issues[0].confidence)


class ScopeTests(unittest.TestCase):
    def test_unrelated_from_pretrained_not_flagged(self):
        source = (
            "from mylib import MyModel\n"
            'MyModel.from_pretrained("something")\n'
        )
        self.assertEqual([], scan_b615(source))

    def test_local_call_without_hf_import_not_flagged(self):
        source = (
            "class Foo:\n"
            "    @classmethod\n"
            "    def from_pretrained(cls, path):\n"
            "        return path\n"
            'Foo.from_pretrained("./local")\n'
        )
        self.assertEqual([], scan_b615(source))

    def test_plugin_metadata(self):
        self.assertEqual("B615", b615.huggingface_unsafe_download._test_id)
        self.assertIn("Call", b615.huggingface_unsafe_download._checks)

    def test_minimal_context_without_import_tracking(self):
        issue = invoke_with_context(
            'AutoModel.from_pretrained("org/model", revision="main")',
            "AutoModel.from_pretrained",
            include_imports=False,
        )
        self.assertIsNotNone(issue)
        self.assertEqual(bandit.MEDIUM, issue.severity)
        self.assertEqual(bandit.HIGH, issue.confidence)

        safe = invoke_with_context(
            f'AutoModel.from_pretrained("org/model", revision="{FULL_SHA}")',
            "AutoModel.from_pretrained",
            include_imports=False,
        )
        self.assertIsNone(safe)


if __name__ == "__main__":
    unittest.main()
