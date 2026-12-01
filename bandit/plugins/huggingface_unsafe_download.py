# SPDX-License-Identifier: Apache-2.0
r"""
================================================
B615: Test for unsafe Hugging Face Hub downloads
================================================

This plugin checks the common model, dataset and file loading entry points
that fetch artifacts from the Hugging Face Hub (and compatible libraries).
The supply-chain risk of such a call depends on **two independent trust
bases**, which are evaluated together for every supported entry point
with the same meaning:

1. **Version pinning** -- the downloaded revision must refer to an
   immutable commit.  With no ``revision`` argument the call uses the
   repository's floating default branch (usually ``main``); branch and
   tag names are mutable references that can later serve different
   content (a tag whose name merely looks like a commit hash is no
   exception).  A literal commit identifier -- a full 40/64 character
   SHA, or a literal abbreviated hex SHA of at least 7 characters -- is
   accepted as a pinned revision.  A revision passed through a variable,
   subscript, attribute or call is itself a mutable reference: even when
   the visible assignment contains a hash-looking string, static
   analysis cannot prove the value at the call site, so it never
   automatically receives the immutable-source guarantee.

2. **Remote code execution** -- loading entry points that execute code
   shipped inside the downloaded repository when
   ``trust_remote_code=True`` is set (the ``from_pretrained`` family,
   ``transformers.pipeline`` and ``datasets.load_dataset``) can run
   arbitrary code from the downloaded artifact.  Pinning the revision
   fixes *which* revision is fetched but does not make third-party
   repository code safe, so an explicit ``trust_remote_code=True`` is
   reported together with the pinning state.  Hub file and snapshot
   downloads (``hf_hub_download`` and ``snapshot_download``) never
   execute repository code and therefore carry only the pinning trust
   basis.

A local model directory (``"./model"``, ``"../model"``, ``"/abs/path"``,
``"~/model"`` or a Windows drive path such as ``"C:\\models\\model"``)
is not a Hub download and is not reported by this check, regardless of
the other arguments.

Severity and confidence reflect the information that is actually
knowable:

* all security-relevant values are literals (or omitted, which relies on
  the libraries' safe defaults) -> the configuration is known exactly
  and the issue is reported with **High** confidence;
* a relevant value is a dynamic expression that cannot be resolved
  statically -> the configuration is only partially known and the issue
  is reported with **Medium** confidence;
* an unpinned or missing revision together with explicit
  ``trust_remote_code=True`` is the worst combination -> **High**
  severity;
* exactly one trust basis is missing or explicitly permissive (an
  unpinned revision, or remote code enabled behind a pinned revision)
  -> **Medium** severity;
* a literal commit-pinned revision with remote code disabled or not
  requested -> no issue.

Common unsafe patterns:
- ``AutoModel.from_pretrained("org/model-name")``
- ``AutoModel.from_pretrained("org/model-name", revision="main")``
- ``AutoModel.from_pretrained("org/model-name", revision="v1.0.0")``
- ``AutoModel.from_pretrained("org/model-name", trust_remote_code=True)``
- ``AutoModel.from_pretrained(
      "org/model-name",
      revision="5d0f2e8a7f1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d",
      trust_remote_code=True,
  )``
- ``pipeline("text-generation", model="org/model-name")``
- ``load_dataset("org/dataset-name")`` without revision
- ``load_dataset("org/dataset-name", revision="main")``
- ``load_dataset("org/dataset-name", trust_remote_code=True)``
- ``hf_hub_download(repo_id="org/model_name", filename="file_name")``
- ``hf_hub_download(repo_id="org/model_name",
        filename="file_name", revision="main")``
- ``snapshot_download(repo_id="org/model_name", revision="v2.0.0")``
- ``AutoModel.from_pretrained("org/model-name", revision=MODEL_REVISION)``
  where ``MODEL_REVISION`` is a variable: the reference is dynamic and
  is not assumed to be an immutable commit.

The secure approach is to pin every download to a literal commit SHA and
to leave ``trust_remote_code`` disabled unless the repository code is
explicitly trusted and reviewed.

:Example:

.. code-block:: none

        >> Issue: Unsafe Hugging Face Hub download in from_pretrained():
           no revision is pinned to an immutable commit ...
        Severity: Medium   Confidence: High
        CWE: CWE-494 (https://cwe.mitre.org/data/definitions/494.html)
        Location: examples/huggingface_unsafe_download.py:10

.. seealso::

     - https://cwe.mitre.org/data/definitions/494.html
     - https://huggingface.co/docs/huggingface_hub/en/guides/download
     - https://huggingface.co/docs/transformers/en/main_classes/model

.. versionadded:: 1.8.6

"""

import ast
import re
from collections import namedtuple

import bandit
from bandit.core import issue
from bandit.core import test_properties as test

# A full immutable Git commit identifier: SHA-1 (40 hex) or SHA-256
# (64 hex).  Abbreviated commit SHAs are accepted as literal hex strings
# of at least 7 characters, matching Git's minimum unambiguous length.
_FULL_COMMIT_SHA_RE = re.compile(r"^(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$")
_SHORT_COMMIT_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,39}$")

# Syntactic forms that identify a local filesystem path rather than a
# Hugging Face repository id.  A repository id is ``owner/name`` (or a
# bare name) and never starts with a path marker.
_LOCAL_PATH_PREFIXES = (
    "./",
    "../",
    "/",
    "~/",
    ".\\",
    "..\\",
    "\\",
)
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:[\\/]")

# Modules that can host a ``from_pretrained``-style model loader.  The
# three first-party Hugging Face libraries are always covered; the other
# entries are common ecosystem wrappers that re-export the same loading
# semantics (and the same ``trust_remote_code`` meaning).
_PRETRAINED_MODULES = (
    "transformers",
    "peft",
    "sentence_transformers",
    "adapter_transformers",
    "optimum",
    "trl",
)

LoaderSpec = namedtuple(
    "LoaderSpec",
    [
        "func_name",
        "modules",
        "source_keywords",
        "source_positions",
        "supports_remote_code",
    ],
)

# Registry of the common model/dataset/file loading entry points.  Every
# entry is evaluated by the same classification logic so that equivalent
# arguments carry the same severity and confidence across entry points.
_LOADERS = {
    "from_pretrained": LoaderSpec(
        func_name="from_pretrained",
        modules=_PRETRAINED_MODULES,
        source_keywords=(
            "pretrained_model_name_or_path",
            "model_name_or_path",
        ),
        source_positions=(0,),
        supports_remote_code=True,
    ),
    "pipeline": LoaderSpec(
        func_name="pipeline",
        modules=("transformers",),
        # Positional argument 0 is the task; when only one positional
        # argument is given it is the model id/path.  With a task plus a
        # model, the model is positional argument 1.
        source_keywords=("model", "model_name_or_path"),
        source_positions=(1, 0),
        supports_remote_code=True,
    ),
    "load_dataset": LoaderSpec(
        func_name="load_dataset",
        modules=("datasets",),
        source_keywords=("path",),
        source_positions=(0,),
        supports_remote_code=True,
    ),
    "hf_hub_download": LoaderSpec(
        func_name="hf_hub_download",
        modules=("huggingface_hub",),
        source_keywords=("repo_id",),
        source_positions=(0,),
        supports_remote_code=False,
    ),
    "snapshot_download": LoaderSpec(
        func_name="snapshot_download",
        modules=("huggingface_hub",),
        source_keywords=("repo_id",),
        source_positions=(0,),
        supports_remote_code=False,
    ),
}

# The libraries that define the download surface this plugin covers; used
# only as a fallback gate for contexts that omit qualified names.
_HF_IMPORT_MODULES = ("transformers", "datasets", "huggingface_hub")


def _is_commit_sha(value):
    """Return True for a literal string that is a commit SHA identifier."""
    return isinstance(value, str) and (
        _FULL_COMMIT_SHA_RE.match(value) or _SHORT_COMMIT_SHA_RE.match(value)
    )


def _is_local_path(value):
    """Return True when *value* is syntactically a local filesystem path."""
    if not isinstance(value, str) or not value:
        return False
    if value in (".", "..", "~"):
        return True
    if value.startswith(_LOCAL_PATH_PREFIXES):
        return True
    return bool(_WINDOWS_DRIVE_RE.match(value))


def _match_loader(context, qualname):
    """Return the LoaderSpec for the call, or None when it is not covered."""
    if not isinstance(qualname, str) or not qualname:
        return None

    parts = qualname.split(".")
    spec = _LOADERS.get(parts[-1])
    if spec is None:
        return None

    # Normal Bandit runs resolve imported names through import aliases, so
    # the qualified name carries the defining module (e.g.
    # ``transformers.AutoModel.from_pretrained``).
    if set(parts[:-1]) & set(spec.modules):
        return spec

    # Synthetic/unit-test contexts may build a minimal Context without
    # import tracking.  In real Bandit runs the ``imports`` key is always
    # present, so this fallback never broadens production scans.
    raw_context = getattr(context, "_context", {})
    if "imports" not in raw_context:
        return spec

    # Last-resort gate for partially resolved qualified names (for example
    # star imports): require that a Hugging Face library was imported.
    if any(
        context.is_module_imported_like(module)
        for module in _HF_IMPORT_MODULES
    ):
        return spec

    return None


def _find_keyword(call, *names):
    """Return the AST value of the first matching keyword, or None."""
    for keyword in getattr(call, "keywords", []):
        if keyword.arg in names:
            return keyword.value
    return None


def _source_node(call, spec):
    """Locate the argument holding the repository id or local path."""
    for name in spec.source_keywords:
        node = _find_keyword(call, name)
        if node is not None:
            return node

    args = getattr(call, "args", [])
    for index in spec.source_positions:
        if 0 <= index < len(args):
            return args[index]
    return None


def _expression_text(node):
    """Best-effort source text of an AST expression for report messages."""
    try:
        return ast.unparse(node)
    except Exception:  # pragma: no cover - defensive for unusual nodes
        return type(node).__name__


def _module_root(node):
    """Walk Bandit parent links to the enclosing module AST, if present."""
    current = node
    while current is not None:
        if isinstance(current, ast.Module):
            return current
        current = getattr(current, "_bandit_parent", None)
    return None


def _resolve_module_constant(name, call, root):
    """Resolve a bare Name to a module-level constant assigned before call.

    This is a best-effort, flow-insensitive hint used for reporting; it
    never promotes a dynamic reference to a verified immutable pin.
    """
    if root is None:
        return None

    resolved = None
    for statement in root.body:
        if isinstance(statement, ast.Assign):
            targets = statement.targets
            value_node = statement.value
        elif isinstance(statement, ast.AnnAssign):
            targets = [statement.target]
            value_node = statement.value
        else:
            continue

        if not isinstance(value_node, ast.Constant):
            continue
        if statement.lineno > call.lineno:
            continue
        for target in targets:
            if isinstance(target, ast.Name) and target.id == name:
                resolved = value_node.value
    return resolved


def _assess_source(call, spec):
    """Classify the model/dataset source argument.

    Returns ``(is_local, known, description)`` where *known* reports
    whether the source could be resolved to a concrete literal.
    """
    node = _source_node(call, spec)
    if node is None:
        return False, False, None

    if isinstance(node, ast.Constant):
        if isinstance(node.value, str) and _is_local_path(node.value):
            return True, True, node.value
        return False, True, node.value

    # A bare variable may carry a literal local path or repository id;
    # resolve the simple module-level assignment when Bandit has parent
    # links available.
    if isinstance(node, ast.Name):
        resolved = _resolve_module_constant(node.id, call, _module_root(call))
        if isinstance(resolved, str):
            if _is_local_path(resolved):
                return True, True, resolved
            return False, True, resolved

    return False, False, _expression_text(node)


def _assess_revision(call):
    """Classify the revision/commit-id pinning trust basis.

    State is one of ``missing``, ``pinned`` (literal commit SHA),
    ``floating`` (other literal ref) or ``dynamic`` (non-literal
    expression that cannot be guaranteed immutable).
    """
    node = _find_keyword(call, "revision", "commit_id")
    if node is None:
        return {
            "state": "missing",
            "pinned": False,
            "known": True,
            "display": None,
            "expression": None,
        }

    if isinstance(node, ast.Constant):
        value = node.value
        if isinstance(value, str) and _is_commit_sha(value):
            return {
                "state": "pinned",
                "pinned": True,
                "known": True,
                "display": value,
                "expression": None,
            }
        return {
            "state": "floating",
            "pinned": False,
            "known": True,
            "display": value if isinstance(value, str) else str(value),
            "expression": None,
        }

    # Non-literal references are mutable: never treat a hash-like shape
    # (or a hash-looking assignment) as proof of an immutable source.
    hint = None
    if isinstance(node, ast.Name):
        resolved = _resolve_module_constant(node.id, call, _module_root(call))
        if resolved is not None:
            hint = resolved

    return {
        "state": "dynamic",
        "pinned": False,
        "known": False,
        "display": hint,
        "expression": _expression_text(node),
    }


def _assess_remote_code(call, spec):
    """Classify the ``trust_remote_code`` execution trust basis."""
    if not spec.supports_remote_code:
        return {
            "state": "not_applicable",
            "enabled": False,
            "known": True,
            "expression": None,
        }

    node = _find_keyword(call, "trust_remote_code")
    if node is None:
        # Omitted: the supported libraries default to not executing code
        # shipped in the downloaded repository.
        return {
            "state": "absent",
            "enabled": False,
            "known": True,
            "expression": None,
        }

    if isinstance(node, ast.Constant):
        enabled = bool(node.value)
        return {
            "state": "true" if enabled else "false",
            "enabled": enabled,
            "known": True,
            "expression": None,
        }

    return {
        "state": "dynamic",
        "enabled": False,
        "known": False,
        "expression": _expression_text(node),
    }


def _format_value(value):
    if isinstance(value, str):
        return repr(value)
    return str(value)


def _build_message(func_name, revision, remote_code):
    """Build the combined finding text from the two trust assessments."""
    reasons = []

    if not revision["pinned"]:
        if revision["state"] == "missing":
            reasons.append(
                "no revision is pinned to an immutable commit, so the "
                "download resolves to the repository's floating default "
                "branch"
            )
        elif revision["state"] == "floating":
            reasons.append(
                f"revision={_format_value(revision['display'])} is a "
                "mutable branch/tag reference rather than a literal "
                "commit SHA"
            )
        else:
            expression = revision["expression"]
            hint = revision["display"]
            if hint is not None and _is_commit_sha(hint):
                reasons.append(
                    f"revision is the dynamic reference {expression} "
                    f"(its visible value {_format_value(hint)} only "
                    "looks like a commit hash); the immutable revision "
                    "cannot be guaranteed at the call site"
                )
            elif hint is not None:
                reasons.append(
                    f"revision is the dynamic reference {expression} "
                    f"(the visible assignment is {_format_value(hint)}); "
                    "a variable reference is not a fixed immutable "
                    "revision at the call site"
                )
            else:
                reasons.append(
                    f"revision is the dynamic reference {expression}; "
                    "its value cannot be resolved to an immutable "
                    "commit at the call site"
                )

    if remote_code["state"] == "true":
        reasons.append(
            "trust_remote_code=True allows arbitrary code shipped in "
            "the downloaded repository to execute"
        )
    elif remote_code["state"] == "dynamic":
        reasons.append(
            f"trust_remote_code is the dynamic reference "
            f"{remote_code['expression']}; whether remote code "
            "execution is enabled cannot be determined"
        )

    detail = "; ".join(reasons)
    return (
        f"Unsafe Hugging Face Hub download in {func_name}(): {detail}. "
        "Pin the revision to a literal commit SHA and keep "
        "trust_remote_code disabled unless the repository code is "
        "explicitly trusted and reviewed."
    )


def evaluate_call(call, spec):
    """Evaluate one loading call and return a Bandit Issue or None."""
    is_local, source_known, _source_description = _assess_source(call, spec)
    if is_local:
        # A local model directory is not a remote download.
        return None

    revision = _assess_revision(call)
    remote_code = _assess_remote_code(call, spec)

    # Both trust bases are confirmed safe: an immutable literal pin and
    # remote code execution explicitly disabled, absent or not applicable.
    remote_code_safe = remote_code["state"] in (
        "absent",
        "false",
        "not_applicable",
    )
    if revision["pinned"] and remote_code_safe:
        return None

    # Confidence tracks how much of the configuration is statically
    # knowable: every relevant value literal/omitted -> High, otherwise
    # the unresolved reference caps confidence at Medium.
    fully_known = source_known and revision["known"] and remote_code["known"]
    confidence = bandit.HIGH if fully_known else bandit.MEDIUM

    # The worst combination is a concretely enabled remote-code switch
    # without a verified immutable pin.
    if remote_code["enabled"] and not revision["pinned"]:
        severity = bandit.HIGH
    else:
        severity = bandit.MEDIUM

    return bandit.Issue(
        severity=severity,
        confidence=confidence,
        text=_build_message(spec.func_name, revision, remote_code),
        cwe=issue.Cwe.DOWNLOAD_OF_CODE_WITHOUT_INTEGRITY_CHECK,
        lineno=getattr(call, "lineno", None),
    )


@test.checks("Call")
@test.test_id("B615")
def huggingface_unsafe_download(context):
    """
    Check Hugging Face model/dataset/file downloads for the two supply
    chain trust bases: immutable revision pinning and absence of
    ``trust_remote_code``.  Entry points share one classification so the
    same arguments always receive the same severity and confidence.
    """
    qualname = context.call_function_name_qual
    spec = _match_loader(context, qualname)
    if spec is None:
        return

    call = context._context.get("call")
    if call is None:
        return

    return evaluate_call(call, spec)
