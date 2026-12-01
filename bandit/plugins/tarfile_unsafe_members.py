#
# SPDX-License-Identifier: Apache-2.0
#
r"""
======================================================
B202: Test for tarfile.extract and tarfile.extractall
======================================================

This plugin looks for usage of ``tarfile.extract()`` and
``tarfile.extractall()`` where archive members are extracted without
any validation, exposing the code to path traversal (CWE-22) via
crafted member names or links.

Only calls that can be attributed to a ``tarfile`` archive are
reported. Calls to unrelated objects that merely happen to have an
``extract``/``extractall`` method (for example ``zipfile`` archives)
are not reported just because the ``tarfile`` module is imported in
the same file. Single member extraction (``extract``) and bulk
extraction (``extractall``) are judged with the same rules, since both
accept the same ``filter`` parameter and both trust member names by
default.

Severity is set as follows:

* ``tarfile.extract*()`` with ``filter="data"`` - not reported, the
  data filter blocks directory traversal, absolute paths and special
  files
* ``tarfile.extract*(members=function(tarfile))`` or a custom
  ``filter`` callable - LOW
* ``tarfile.extractall(members=?)`` - member is not a function - MEDIUM
* ``tarfile.extract*()`` - members from the archive are trusted - HIGH
* ``tarfile.extract*(filter="tar")`` or ``filter="fully_trusted"`` -
  the filter explicitly disables protection - HIGH

Use ``tarfile.extractall(filter="data")`` (Python 3.12+) or pass
``members=function_name`` and define a function that will inspect each
member. Discard files that contain a directory traversal sequences
such as ``../`` or ``\..`` along with all special filetypes unless you
explicitly need them.

:Example:

.. code-block:: none

    >> Issue: [B202:tarfile_unsafe_members] tarfile.extractall used without
    any validation. You should check members and discard dangerous ones
    Severity: High   Confidence: High
    CWE: CWE-22 (https://cwe.mitre.org/data/definitions/22.html)
    Location: examples/tarfile_extractall.py:8
    More Info:
    https://bandit.readthedocs.io/en/latest/plugins/b202_tarfile_unsafe_members.html
    7	    tar = tarfile.open(filename)
    8	    tar.extractall(path=tempfile.mkdtemp())
    9	    tar.close()


.. seealso::

 - https://docs.python.org/3/library/tarfile.html#tarfile.TarFile.extractall
 - https://docs.python.org/3/library/tarfile.html#tarfile.TarInfo

.. versionadded:: 1.7.5

.. versionchanged:: 1.7.8
    Added check for filter parameter

.. versionchanged:: 1.8.0
    Check ``tarfile.extract()`` in addition to ``tarfile.extractall()``,
    honor the real protection scope of the ``filter`` parameter and stop
    reporting extraction calls that belong to other archive modules.

"""
import ast

import bandit
from bandit.core import issue
from bandit.core import test_properties as test

_EXTRACTION_METHODS = ("extract", "extractall")

# filters that sanitize member names, links and file types
_SAFE_FILTERS = ("data", "data_filter")
# filters that explicitly keep the historical, unsafe behavior
_UNSAFE_FILTERS = (
    "tar",
    "tar_filter",
    "fully_trusted",
    "fully_trusted_filter",
)


def exec_issue(level, function_name, members="", filter_value=None):
    if level == bandit.LOW:
        detail = " {}".format(members) if members else ""
        return bandit.Issue(
            severity=bandit.LOW,
            confidence=bandit.LOW,
            cwe=issue.Cwe.PATH_TRAVERSAL,
            text="Usage of {} with custom member filtering. "
            "Make sure the filtering properly discards dangerous "
            "members{}.".format(function_name, detail),
        )
    elif level == bandit.MEDIUM:
        return bandit.Issue(
            severity=bandit.MEDIUM,
            confidence=bandit.MEDIUM,
            cwe=issue.Cwe.PATH_TRAVERSAL,
            text="Found {}(members=?) but couldn't "
            "identify the type of members. "
            "Check if the members were properly validated "
            "{}.".format(function_name, members),
        )
    elif filter_value is not None:
        return bandit.Issue(
            severity=bandit.HIGH,
            confidence=bandit.HIGH,
            cwe=issue.Cwe.PATH_TRAVERSAL,
            text='{} used with filter="{}" which does not protect '
            "against dangerous members. Use filter=\"data\" or "
            "validate members instead.".format(
                function_name, filter_value
            ),
        )
    else:
        return bandit.Issue(
            severity=bandit.HIGH,
            confidence=bandit.HIGH,
            cwe=issue.Cwe.PATH_TRAVERSAL,
            text="{} used without any validation. "
            "Please check and discard dangerous members.".format(
                function_name
            ),
        )


def get_members_value(context):
    for keyword in context.node.keywords:
        if keyword.arg == "members":
            arg = keyword.value
            if isinstance(arg, ast.Call):
                return {"Function": arg.func.id}
            else:
                value = arg.id if isinstance(arg, ast.Name) else arg
                return {"Other": value}


def get_filter_value(context):
    for keyword in context.node.keywords:
        if keyword.arg == "filter":
            arg = keyword.value
            if isinstance(arg, ast.Constant):
                return arg.value
            if isinstance(arg, ast.Name):
                return arg.id
            if isinstance(arg, ast.Attribute):
                return arg.attr
            return arg


def _tarfile_imported(context):
    if context.is_module_imported_exact("tarfile"):
        return True
    # handle from-imports such as ``from tarfile import TarFile``
    for alias in (context.import_aliases or {}).values():
        if alias == "tarfile" or alias.startswith("tarfile."):
            return True
    return False


def _is_imported_module(context, name):
    if context.is_module_imported_exact(name):
        return True
    for alias in (context.import_aliases or {}).values():
        if alias == name or alias.startswith(name + "."):
            return True
    return False


def _is_tarfile_extraction(context, qualname):
    """Attribute the extraction call to the archive it is invoked on.

    A call is considered a tarfile extraction unless the object it is
    invoked on resolves to another imported module (e.g. ``zipfile``),
    in which case the call is unrelated to tarfile and must not be
    reported by this check.
    """
    parts = qualname.split(".")
    base = parts[0] if len(parts) > 1 else ""
    if not base or base == "tarfile":
        return True
    return not _is_imported_module(context, base)


@test.test_id("B202")
@test.checks("Call")
def tarfile_unsafe_members(context):
    if not _tarfile_imported(context):
        return None

    qualname = context.call_function_name_qual or ""
    name = qualname.split(".")[-1]
    if name not in _EXTRACTION_METHODS:
        return None
    if not _is_tarfile_extraction(context, qualname):
        return None

    function_name = "tarfile.{}".format(name)

    if "filter" in context.call_keywords:
        filter_value = get_filter_value(context)
        if filter_value in _SAFE_FILTERS:
            return None
        if filter_value in _UNSAFE_FILTERS:
            return exec_issue(
                bandit.HIGH, function_name, filter_value=filter_value
            )
        # a custom filter callable provides its own validation
        return exec_issue(bandit.LOW, function_name)

    if name == "extractall" and "members" in context.call_keywords:
        members = get_members_value(context)
        if "Function" in members:
            return exec_issue(bandit.LOW, function_name, members)
        return exec_issue(bandit.MEDIUM, function_name, members)

    return exec_issue(bandit.HIGH, function_name)
