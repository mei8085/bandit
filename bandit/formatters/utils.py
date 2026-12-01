# Copyright (c) 2016 Rackspace, Inc.
#
# SPDX-License-Identifier: Apache-2.0
"""Utility functions for formatting plugins for Bandit."""
import io


def wrap_file_object(fileobj):
    """If the fileobj passed in cannot handle text, use TextIOWrapper
    to handle the conversion.
    """
    if isinstance(fileobj, io.TextIOBase):
        return fileobj
    return io.TextIOWrapper(fileobj)


def describe_error(error):
    """Return a machine-readable dict describing a single scan gap.

    Machine-readable reports expose an ``errors`` list that explains *why* a
    scan is not a complete, clean result. Two situations are distinguished by
    ``kind``:

    * ``"file"`` - the file could not be read or parsed, so nothing in it was
      scanned;
    * ``"test"`` - a check raised an exception while inspecting a file, so
      that particular check did not complete.

    Both carry ``filename`` and ``reason``; ``test`` errors additionally name
    the affected check.

    :param error: A scan-gap dict as returned by ``manager.get_errors()``
    :return: A dict suitable for serialising into the report
    """
    described = {
        "kind": error.get("kind") or "file",
        "filename": error.get("filename") or "",
        "reason": error.get("reason") or "",
    }
    if described["kind"] == "test":
        described["test_id"] = error.get("test_id") or ""
        described["test_name"] = error.get("test_name") or ""
        described["line"] = error.get("line")
    return described
