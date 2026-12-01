#!/usr/bin/env python3
"""Effective-policy diagnostic for Bandit scans.

Bandit's YAML/TOML/INI/CLI inputs are merged in several stages, and a
configuration section that is *present* is not necessarily *effective*:
the plugin may be excluded from the test set, the section name may be
misspelled (silently ignored), or the plugin may simply be running with
its built-in defaults. This script reconstructs the policy exactly the way
bandit.core.test_set.BanditTestSet does, and reports:

  1. which checks are excluded before any AST is visited;
  2. for every active config-taking plugin, whether its parameters come
     from the user's config file or from the plugin's gen_config() default;
  3. given a JSON report (optional), which active checks executed but
     produced no finding.

It imports Bandit itself rather than re-parsing the YAML, so the answer
stays consistent with the installed Bandit version.

Usage:
  python -I effective_policy.py -c bandit.yaml
  python -I effective_policy.py -c bandit.yaml --report out.json
  python -I effective_policy.py            # no config file: pure defaults
  python -I effective_policy.py -c bandit.yaml -t B101 -s B108
"""
import argparse
import importlib
import json
import sys

from bandit.core import config as b_config
from bandit.core import extension_loader
from bandit.core import test_set as b_test_set


def build_profile(conf, tests_cli, skips_cli, profile_name):
    """Mirror bandit.cli.main._get_profile + CLI merge (main.py:618-624)."""
    if profile_name:
        profiles = conf.get_option("profiles") or {}
        profile = profiles.get(profile_name)
        if profile is None:
            raise SystemExit(f"profile not found: {profile_name}")
        profile = {
            "include": set(profile.get("include") or []),
            "exclude": set(profile.get("exclude") or []),
        }
    else:
        profile = {
            "include": set(conf.get_option("tests") or []),
            "exclude": set(conf.get_option("skips") or []),
        }
    if tests_cli:
        profile["include"].update(t for t in tests_cli.split(",") if t)
    if skips_cli:
        profile["exclude"].update(s for s in skips_cli.split(",") if s)
    return profile


def gen_default(plugin_func):
    """Replicate test_set._load_tests default-generation branch."""
    if not hasattr(plugin_func, "_takes_config"):
        return None
    module = importlib.import_module(plugin_func.__module__)
    if not hasattr(module, "gen_config"):
        return None
    return module.gen_config(plugin_func._takes_config)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-c", "--configfile")
    ap.add_argument("-p", "--profile")
    ap.add_argument("-t", "--tests")
    ap.add_argument("-s", "--skips")
    ap.add_argument(
        "--report",
        help="bandit JSON report, used to classify run outcomes",
    )
    args = ap.parse_args()

    extman = extension_loader.MANAGER
    conf = b_config.BanditConfig(config_file=args.configfile)
    profile = build_profile(conf, args.tests, args.skips, args.profile)

    # Validate the same way cli/main.py does (unknown IDs -> warning,
    # include/exclude overlap -> hard error inside bandit itself).
    extman.validate_profile(profile)

    ts = b_test_set.BanditTestSet(conf, profile)
    active_ids = {p.plugin._test_id for p in ts.plugins}

    # The blacklist builtin dresses up as one plugin (B001) but carries
    # many effective IDs in its _config (test_set.py:59-86).
    for p in ts.plugins:
        if p.plugin._test_id == "B001":
            active_ids.update(
                t["id"]
                for entries in p.plugin._config.values()
                for t in entries
            )

    all_ids = set(extman.plugins_by_id) | set(extman.blacklist_by_id)
    excluded = sorted(all_ids - active_ids)

    findings_by_id = {}
    if args.report:
        with open(args.report, encoding="utf-8") as fh:
            report = json.load(fh)
        for r in report.get("results", []):
            findings_by_id.setdefault(r["test_id"], 0)
            findings_by_id[r["test_id"]] += 1

    print("=" * 72)
    print("EFFECTIVE BANDIT POLICY")
    print("=" * 72)
    print(f"config file        : {args.configfile or '(none, built-in defaults)'}")
    print(f"merged include set : {sorted(profile['include']) or '(empty -> all tests)'}")
    print(f"merged exclude set : {sorted(profile['exclude']) or '(none)'}")
    print(f"active checks      : {len(active_ids)}")
    print(f"excluded checks    : {len(excluded)}")

    print("\n-- active config-taking plugins: parameter provenance --")
    saw_config_plugin = False
    for p in sorted(ts.plugins, key=lambda x: x.plugin._test_id):
        func = p.plugin
        if not hasattr(func, "_takes_config"):
            continue
        saw_config_plugin = True
        key = func._takes_config
        default_cfg = gen_default(func)
        user_cfg = conf.get_option(key)
        source = "USER CONFIG FILE" if user_cfg is not None else "plugin gen_config() DEFAULT"
        print(
            f"  {func._test_id:5} {func.__name__:40} key={key:24} {source}"
        )
        if user_cfg is not None and default_cfg is not None:
            for opt in sorted(set(default_cfg) | set(user_cfg)):
                if opt not in user_cfg:
                    print(f"        - {opt}: default-only key, not overridden -> {default_cfg[opt]!r}")
                elif user_cfg[opt] != default_cfg.get(opt):
                    print(f"        ! {opt}: {default_cfg.get(opt)!r} -> {user_cfg[opt]!r}")
    if not saw_config_plugin:
        print("  (none)")

    # Sections in the user's config that no active plugin consumes.
    if args.configfile:
        consumed = {
            p.plugin._takes_config
            for p in ts.plugins
            if hasattr(p.plugin, "_takes_config")
        }
        orphans = sorted(
            k
            for k in conf.config
            if k not in consumed
            and k not in ("tests", "skips", "profiles", "exclude_dirs",
                          "include", "plugin_name_pattern", "log_format")
        )
        if orphans:
            print("\n-- WARNING: config sections no active plugin consumes --")
            for k in orphans:
                print(f"  ! {k}: (typo, or its plugin is excluded) silently ignored")

    print("\n-- three-way outcome classification --")
    for tid in sorted(all_ids):
        if tid in excluded:
            verdict = "EXCLUDED (never executed)"
        elif tid in findings_by_id:
            verdict = f"EXECUTED, {findings_by_id[tid]} finding(s) reported"
        else:
            verdict = "EXECUTED, no finding"
        print(f"  {tid:5} {verdict}")

    if args.report:
        nosec = report["metrics"]["_totals"].get("nosec", 0)
        skipped_tests = report["metrics"]["_totals"].get("skipped_tests", 0)
        print(
            f"\nnote: {nosec} blanket #nosec suppression(s), "
            f"{skipped_tests} targeted #nosec <id> suppression(s) "
            "also remove findings without excluding the check."
        )


if __name__ == "__main__":
    main()
