#
# Copyright 2016 Hewlett-Packard Development Company, L.P.
#
# SPDX-License-Identifier: Apache-2.0
import ast

import testtools

from bandit.core import blacklisting


def _context(node):
    return type("Context", (), {"node": node})()


CONFIG = {
    "Import": [
        {
            "name": "import_pickle",
            "id": "B403",
            "cwe": 502,
            "message": "Consider possible security implications "
            "associated with {name} module.",
            "qualnames": ["pickle", "dill"],
            "level": "LOW",
        },
        {
            "name": "import_subprocess",
            "id": "B404",
            "cwe": 78,
            "message": "Consider possible security implications "
            "associated with the subprocess module.",
            "qualnames": ["subprocess"],
            "level": "LOW",
        },
        {
            "name": "import_pycrypto",
            "id": "B413",
            "cwe": 327,
            "message": "The pyCrypto library and its module {name} are no "
            "longer actively maintained.",
            "qualnames": ["Crypto.Cipher"],
            "level": "HIGH",
        },
    ],
    "ImportFrom": [
        {
            "name": "import_xml_minidom",
            "id": "B408",
            "cwe": 20,
            "message": "Using {name} to parse untrusted XML data.",
            "qualnames": ["xml.dom.minidom"],
            "level": "LOW",
        },
        {
            "name": "import_xml_pulldom",
            "id": "B409",
            "cwe": 20,
            "message": "Using {name} to parse untrusted XML data.",
            "qualnames": ["xml.dom.pulldom"],
            "level": "LOW",
        },
    ],
    "Call": [
        {
            "name": "random",
            "id": "B311",
            "cwe": 330,
            "message": "Standard pseudo-random generators are not suitable.",
            "qualnames": ["random.randrange"],
            "level": "LOW",
        }
    ],
}


class BlacklistingTests(testtools.TestCase):
    def test_report_issue(self):
        data = {"level": "HIGH", "message": "test {name}", "id": "B000"}

        issue = blacklisting.report_issue(data, "name")
        issue_dict = issue.as_dict(with_code=False)
        self.assertIsInstance(issue_dict, dict)
        self.assertEqual("B000", issue_dict["test_id"])
        self.assertEqual("HIGH", issue_dict["issue_severity"])
        self.assertEqual({}, issue_dict["issue_cwe"])
        self.assertEqual("HIGH", issue_dict["issue_confidence"])
        self.assertEqual("test name", issue_dict["issue_text"])

    def test_report_issue_defaults(self):
        data = {"message": "test {name}"}

        issue = blacklisting.report_issue(data, "name")
        issue_dict = issue.as_dict(with_code=False)
        self.assertIsInstance(issue_dict, dict)
        self.assertEqual("LEGACY", issue_dict["test_id"])
        self.assertEqual("MEDIUM", issue_dict["issue_severity"])
        self.assertEqual({}, issue_dict["issue_cwe"])
        self.assertEqual("HIGH", issue_dict["issue_confidence"])
        self.assertEqual("test name", issue_dict["issue_text"])

    def test_multiple_findings_keep_separate_check_identities(self):
        # A single import statement triggering two different blacklist
        # checks must produce two findings, each with its own test id.
        node = ast.parse("import pickle, subprocess").body[0]
        issues = blacklisting.blacklist(_context(node), CONFIG)

        self.assertEqual(2, len(issues))
        self.assertEqual({"B403", "B404"}, {i.test_id for i in issues})

    def test_each_imported_name_is_checked(self):
        node = ast.parse("import pickle, dill").body[0]
        issues = blacklisting.blacklist(_context(node), CONFIG)

        self.assertEqual(2, len(issues))
        self.assertEqual(
            ["dill", "pickle"], sorted(i.ident for i in issues)
        )
        self.assertTrue(all(i.test_id == "B403" for i in issues))

    def test_module_prefix_is_not_a_module_boundary(self):
        # 'Crypto.CipherXYZ' merely shares a prefix with the blacklisted
        # 'Crypto.Cipher' module and must not be reported.
        node = ast.parse(
            "import Crypto.Cipher, Crypto.CipherXYZ"
        ).body[0]
        issues = blacklisting.blacklist(_context(node), CONFIG)

        self.assertEqual(1, len(issues))
        self.assertEqual("B413", issues[0].test_id)
        self.assertEqual("Crypto.Cipher", issues[0].ident)

    def test_dotted_submodule_matches_blacklisted_module(self):
        node = ast.parse("import Crypto.Cipher.AES").body[0]
        issues = blacklisting.blacklist(_context(node), CONFIG)

        self.assertEqual(1, len(issues))
        self.assertEqual("B413", issues[0].test_id)

    def test_import_from_respects_module_boundaries(self):
        node = ast.parse(
            "from xml.dom import minidom, pulldom, minidomx"
        ).body[0]
        issues = blacklisting.blacklist(_context(node), CONFIG)

        self.assertEqual(2, len(issues))
        self.assertEqual(
            {"B408", "B409"}, {i.test_id for i in issues}
        )

    def test_duplicate_qualnames_do_not_duplicate_findings(self):
        # Duplicated blacklist entries (also possible via legacy user
        # config) must collapse into a single finding per check/name pair.
        config = {
            "Import": [
                {
                    "name": "import_pickle",
                    "id": "B403",
                    "cwe": 502,
                    "message": "Consider possible security implications "
                    "associated with {name} module.",
                    "qualnames": ["pickle", "pickle"],
                    "level": "LOW",
                }
            ],
            "ImportFrom": [],
            "Call": [],
        }
        node = ast.parse("import pickle").body[0]
        issues = blacklisting.blacklist(_context(node), config)

        self.assertEqual(1, len(issues))
        self.assertEqual("B403", issues[0].test_id)

    def test_no_match_returns_empty_list(self):
        node = ast.parse("import os, sys").body[0]
        issues = blacklisting.blacklist(_context(node), CONFIG)

        self.assertEqual([], issues)
