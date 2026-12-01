#
# Copyright 2014 Hewlett-Packard Development Company, L.P.
#
# SPDX-License-Identifier: Apache-2.0
import ast
import re

import bandit
from bandit.core import issue
from bandit.core import test_properties as test

RE_WORDS = "(pas+wo?r?d|pass(phrase)?|pwd|token|secrete?)"
RE_CANDIDATES = re.compile(
    "(^{0}$|_{0}_|^{0}_|_{0}$)".format(RE_WORDS), re.IGNORECASE
)


def _report(value, lineno=None):
    return bandit.Issue(
        severity=bandit.LOW,
        confidence=bandit.MEDIUM,
        cwe=issue.Cwe.HARD_CODED_PASSWORD,
        text=f"Possible hardcoded password: '{value}'",
        lineno=lineno,
    )


def _candidate_name(node):
    """Return the name used by an assignment target, if it has one."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return None


def _has_candidate_target(targets):
    """Return True if any assignment target looks like a password."""
    for target in targets:
        name = _candidate_name(target)
        if name is not None and RE_CANDIDATES.search(name):
            return True
    return False


@test.checks("Str")
@test.test_id("B105")
def hardcoded_password_string(context):
    """**B105: Test for use of hard-coded password strings**

    The use of hard-coded passwords increases the possibility of password
    guessing tremendously. This plugin test looks for all string literals and
    checks the following conditions:

    - assigned to a variable that looks like a password
    - assigned to an annotated variable that looks like a password
    - assigned to a dict key that looks like a password
    - assigned to a class attribute that looks like a password
    - used in a comparison with a variable that looks like a password

    Variables are considered to look like a password if they have match any one
    of:

    - "password"
    - "pass"
    - "passwd"
    - "pwd"
    - "secret"
    - "token"
    - "secrete"

    Note: this can be noisy and may generate false positives.

    **Config Options:**

    None

    :Example:

    .. code-block:: none

        >> Issue: Possible hardcoded password '(root)'
           Severity: Low   Confidence: Low
           CWE: CWE-259 (https://cwe.mitre.org/data/definitions/259.html)
           Location: ./examples/hardcoded-passwords.py:5
        4 def someFunction2(password):
        5     if password == "root":
        6         print("OK, logged in")

    .. seealso::

        - https://www.owasp.org/index.php/Use_of_hard-coded_password
        - https://cwe.mitre.org/data/definitions/259.html

    .. versionadded:: 0.9.0

    .. versionchanged:: 1.7.3
        CWE information added

    .. versionchanged:: 1.9.5
        Annotated assignments and named expressions are reported the same way
        as plain assignments, and findings point at the literal value.

    """
    node = context.node
    parent = node._bandit_parent

    if isinstance(parent, ast.Assign):
        # looks for "candidate='some_string'"
        if _has_candidate_target(parent.targets):
            return _report(node.value, lineno=node.lineno)

    elif isinstance(parent, ast.AnnAssign):
        # looks for "candidate: annotation = 'some_string'"; the annotation
        # itself is not a credential, so only the assigned value counts
        if node is parent.value and _has_candidate_target([parent.target]):
            return _report(node.value, lineno=node.lineno)

    elif isinstance(parent, ast.NamedExpr):
        # looks for "(candidate := 'some_string')"
        if node is parent.value and _has_candidate_target([parent.target]):
            return _report(node.value, lineno=node.lineno)

    elif (
        isinstance(parent, ast.Dict)
        and node in parent.keys
        and RE_CANDIDATES.search(node.value)
    ):
        # looks for "{'candidate': 'some_string'}"
        pos = parent.keys.index(node)
        value_node = parent.values[pos]
        if isinstance(value_node, ast.Constant):
            return _report(value_node.value, lineno=value_node.lineno)

    elif (
        isinstance(parent, ast.Subscript)
        and isinstance(node.value, str)
        and RE_CANDIDATES.search(node.value)
    ):
        # looks for "dict[candidate]='some_string'"
        # subscript -> index -> string
        assign = parent._bandit_parent
        if (
            isinstance(assign, (ast.Assign, ast.AnnAssign))
            and isinstance(assign.value, ast.Constant)
            and isinstance(assign.value.value, str)
        ):
            return _report(assign.value.value, lineno=assign.value.lineno)

    elif isinstance(parent, ast.Index) and RE_CANDIDATES.search(node.value):
        # looks for "dict[candidate]='some_string'"
        # assign -> subscript -> index -> string
        assign = parent._bandit_parent._bandit_parent
        if (
            isinstance(assign, (ast.Assign, ast.AnnAssign))
            and isinstance(assign.value, ast.Constant)
            and isinstance(assign.value.value, str)
        ):
            return _report(assign.value.value, lineno=assign.value.lineno)

    elif isinstance(parent, ast.Compare):
        # looks for "candidate == 'some_string'"
        comp = parent
        left = _candidate_name(comp.left)
        if left is not None and RE_CANDIDATES.search(left):
            comparator = comp.comparators[0]
            if isinstance(comparator, ast.Constant) and isinstance(
                comparator.value, str
            ):
                return _report(comparator.value, lineno=comparator.lineno)


@test.checks("Call")
@test.test_id("B106")
def hardcoded_password_funcarg(context):
    """**B106: Test for use of hard-coded password function arguments**

    The use of hard-coded passwords increases the possibility of password
    guessing tremendously. This plugin test looks for all function calls being
    passed a keyword argument that is a string literal. It checks that the
    assigned local variable does not look like a password.

    Variables are considered to look like a password if they have match any one
    of:

    - "password"
    - "pass"
    - "passwd"
    - "pwd"
    - "secret"
    - "token"
    - "secrete"

    Note: this can be noisy and may generate false positives.

    **Config Options:**

    None

    :Example:

    .. code-block:: none

        >> Issue: [B106:hardcoded_password_funcarg] Possible hardcoded
        password: 'blerg'
           Severity: Low   Confidence: Medium
           CWE: CWE-259 (https://cwe.mitre.org/data/definitions/259.html)
           Location: ./examples/hardcoded-passwords.py:16
        15
        16    doLogin(password="blerg")

    .. seealso::

        - https://www.owasp.org/index.php/Use_of_hard-coded_password
        - https://cwe.mitre.org/data/definitions/259.html

    .. versionadded:: 0.9.0

    .. versionchanged:: 1.7.3
        CWE information added

    """
    # looks for "function(candidate='some_string')"
    for kw in context.node.keywords:
        if (
            kw.arg is not None
            and isinstance(kw.value, ast.Constant)
            and isinstance(kw.value.value, str)
            and RE_CANDIDATES.search(kw.arg)
        ):
            return _report(kw.value.value, lineno=kw.value.lineno)


@test.checks("FunctionDef", "AsyncFunctionDef")
@test.test_id("B107")
def hardcoded_password_default(context):
    """**B107: Test for use of hard-coded password argument defaults**

    The use of hard-coded passwords increases the possibility of password
    guessing tremendously. This plugin test looks for all function definitions
    that specify a default string literal for some argument. It checks that
    the argument does not look like a password.

    Both regular and asynchronous function definitions are inspected, and all
    kinds of parameters are covered: positional-only, regular, and
    keyword-only parameters.

    Variables are considered to look like a password if they have match any one
    of:

    - "password"
    - "pass"
    - "passwd"
    - "pwd"
    - "secret"
    - "token"
    - "secrete"

    Note: this can be noisy and may generate false positives.  We do not
    report on None values which can be legitimately used as a default value,
    when initializing a function or class. Defaults that are not string
    literals are ignored as well.

    **Config Options:**

    None

    :Example:

    .. code-block:: none

        >> Issue: [B107:hardcoded_password_default] Possible hardcoded
        password: 'Admin'
           Severity: Low   Confidence: Medium
           CWE: CWE-259 (https://cwe.mitre.org/data/definitions/259.html)
           Location: ./examples/hardcoded-passwords.py:1

        1    def someFunction(user, password="Admin"):
        2      print("Hi " + user)

    .. seealso::

        - https://www.owasp.org/index.php/Use_of_hard-coded_password
        - https://cwe.mitre.org/data/definitions/259.html

    .. versionadded:: 0.9.0

    .. versionchanged:: 1.7.3
        CWE information added

    .. versionchanged:: 1.9.5
        Positional-only, keyword-only, annotated, and asynchronous function
        definitions are now inspected, and findings point at the literal
        default value.

    """
    # looks for "def function(candidate='some_string')"

    args = context.node.args
    # regular positional parameters share their defaults with positional-only
    # ones, so pair the combined list against the (right-aligned) defaults
    positional = list(args.posonlyargs) + list(args.args)
    padded_defaults = [None] * (len(positional) - len(args.defaults)) + list(
        args.defaults
    )
    pairs = list(zip(positional, padded_defaults))
    # keyword-only parameters have their own defaults, where None marks a
    # required keyword-only parameter rather than a "None" default
    pairs.extend(zip(args.kwonlyargs, args.kw_defaults))

    for key, val in pairs:
        # Skip if the default value is None or not a string literal
        if not (isinstance(val, ast.Constant) and isinstance(val.value, str)):
            continue
        if RE_CANDIDATES.search(key.arg):
            return _report(val.value, lineno=val.lineno)
