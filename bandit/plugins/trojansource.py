#
# SPDX-License-Identifier: Apache-2.0
r"""
=====================================================
B613: TrojanSource - Bidirectional control characters
=====================================================

This plugin checks for the presence of unicode bidirectional control characters
in Python source files. Those characters can be embedded in comments and strings
to reorder source code characters in a way that changes its logic.

Each bidirectional control character found is reported as an individual issue
so that every occurrence can be located (and suppressed) independently.
Confidence is assigned based on the surrounding bidirectional control context:
characters that are part of an unterminated or unmatched control sequence
(which can visually reorder code in a misleading way) are reported with high
confidence, while properly terminated sequences and direction marks (which are
commonly used legitimately, e.g. in right-to-left text) are reported with
medium confidence.

:Example:

.. code-block:: none

    >> Issue: [B613:trojansource] A Python source file contains bidirectional control characters ('\u202e') with an unterminated or unmatched control sequence.
       Severity: High   Confidence: High
       CWE: CWE-838 (https://cwe.mitre.org/data/definitions/838.html)
       More Info: https://bandit.readthedocs.io/en/1.7.5/plugins/b113_trojansource.html
       Location: examples/trojansource.py:4:25
     3  	access_level = "user"
     4  	    if access_level != 'none‮⁦': # Check if admin ⁩⁦' and access_level != 'user
     5        print("You are an admin.\n")

.. seealso::

 - https://trojansource.codes/
 - https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2021-42574

.. versionadded:: 1.7.10

.. versionchanged:: 1.8.0
    Each bidirectional control character is now reported as a separate issue
    and confidence reflects whether the control sequence is properly
    terminated.

"""  # noqa: E501
from tokenize import detect_encoding

import bandit
from bandit.core import issue
from bandit.core import test_properties as test


# Characters that open a bidirectional control sequence, mapped to the
# character that properly terminates them.
BIDI_OPENERS = {
    "\u202a": "\u202c",  # LRE -> PDF
    "\u202b": "\u202c",  # RLE -> PDF
    "\u202d": "\u202c",  # LRO -> PDF
    "\u202e": "\u202c",  # RLO -> PDF
    "\u2066": "\u2069",  # LRI -> PDI
    "\u2067": "\u2069",  # RLI -> PDI
    "\u2068": "\u2069",  # FSI -> PDI
}

# Characters that close a bidirectional control sequence.
BIDI_CLOSERS = (
    "\u202c",  # POP DIRECTIONAL FORMATTING
    "\u2069",  # POP DIRECTIONAL ISOLATE
)

# Direction marks; they do not open a sequence and need no terminator.
BIDI_MARKS = (
    "\u200e",  # LEFT-TO-RIGHT MARK
    "\u200f",  # RIGHT-TO-LEFT MARK
)

BIDI_CHARACTERS = tuple(BIDI_OPENERS) + BIDI_CLOSERS + BIDI_MARKS


def _bidi_findings(line):
    """Locate bidirectional control characters in a single line.

    :param line: the source line to inspect
    :return: a list of [col_offset, char, terminated] entries, one per
        bidirectional control character found. ``terminated`` is True when
        the character is properly balanced (a terminated opener, a matched
        closer, or a direction mark) and False when it is part of an
        unterminated or unmatched control sequence.
    """
    findings = []
    open_stack = []  # indexes into findings for unmatched openers
    for col_offset, char in enumerate(line, start=1):
        if char in BIDI_OPENERS:
            findings.append([col_offset, char, False])
            open_stack.append(len(findings) - 1)
        elif char in BIDI_CLOSERS:
            matched = False
            for pos in range(len(open_stack) - 1, -1, -1):
                idx = open_stack[pos]
                if BIDI_OPENERS[findings[idx][1]] == char:
                    findings[idx][2] = True
                    del open_stack[pos]
                    matched = True
                    break
            # a closer without a matching opener is anomalous too
            findings.append([col_offset, char, matched])
        elif char in BIDI_MARKS:
            findings.append([col_offset, char, True])
    return findings


@test.test_id("B613")
@test.checks("File")
def trojansource(context):
    src_data = context.file_data
    src_data.seek(0)
    encoding, _ = detect_encoding(src_data.readline)
    src_data.seek(0)
    issues = []
    for lineno, line in enumerate(
        src_data.read().decode(encoding).splitlines(), start=1
    ):
        for col_offset, char, terminated in _bidi_findings(line):
            if terminated:
                text = (
                    "A Python source file contains bidirectional"
                    " control characters (%r)." % char
                )
                confidence = bandit.MEDIUM
            else:
                text = (
                    "A Python source file contains bidirectional"
                    " control characters (%r) with an unterminated or"
                    " unmatched control sequence." % char
                )
                confidence = bandit.HIGH
            b_issue = bandit.Issue(
                severity=bandit.HIGH,
                confidence=confidence,
                cwe=issue.Cwe.INAPPROPRIATE_ENCODING_FOR_OUTPUT_CONTEXT,
                text=text,
                lineno=lineno,
                col_offset=col_offset,
            )
            b_issue.linerange = [lineno]
            issues.append(b_issue)
    return issues
