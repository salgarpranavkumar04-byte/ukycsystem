#!/usr/bin/env python3
"""Summarise `go test -json` output, and fail on failures and on unexpected skips.

Rationale
---------
Most integration tests skip when their database is unreachable, and the
depguard negative test skips when golangci-lint is not on PATH. That is right
on a laptop without services, and wrong in CI: a misconfigured CI database
would turn the gate's evidence into skips and still show a green build. The
README warned about this; this script enforces it wherever it runs.

    go test -json ./... > results.json
    python3 scripts/test-report.py results.json [more.json ...]

Prints a per-run summary and the output of every failed test. Exit code 0 only
when nothing failed and nothing skipped except the allowlist below.
"""
from __future__ import annotations

import json
import sys
from collections import defaultdict

# Tests that skip by design, with the reason.
ALLOWED_SKIPS = {
    ("internal/domain/scoring", "TestHelperProcessPrintsTheStubResult"):
        "runs only as the subprocess of TestStubMatchesAFreshProcessAndTheGoldenFile",
}

# Tests that need software this machine may not have. verify.sh starts OpenBao
# when `bao` is installed, so these run wherever they can; the allowance exists
# for a machine without it, and names what to install rather than shrugging.
#
# The allowance is deliberately narrow — a package and a prefix, not a
# wildcard — because "the key custody tests did not run" must never become
# invisible.
CONDITIONAL_SKIPS = [
    ("internal/crypto/keyprovider", "TestTransit",
     "needs OpenBao: brew install openbao, then scripts/bao-dev.sh"),
]


def conditional(package: str, test: str) -> str | None:
    for pkg, prefix, reason in CONDITIONAL_SKIPS:
        if package == pkg and test.startswith(prefix):
            return reason
    return None

PREFIX = "ukyc/services/api-gateway/"


def main(paths: list[str]) -> int:
    if not paths:
        print("usage: test-report.py results.json [...]", file=sys.stderr)
        return 2
    output: dict[tuple[str, str], list[str]] = defaultdict(list)
    results: dict[tuple[str, str], str] = {}
    packages: dict[str, str] = {}
    build_errors: list[str] = []

    for path in paths:
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line.startswith("{"):
                    # Not an event (for example "go: downloading ..."). The
                    # wrapper checks go test's own exit status as well.
                    continue
                e = json.loads(line)
                pkg = e.get("Package", "").removeprefix(PREFIX)
                test = e.get("Test", "")
                action = e.get("Action")
                if action == "build-output":
                    build_errors.append(e.get("Output", "").rstrip())
                elif action == "build-fail":
                    build_errors.append(f"build failed: {e.get('ImportPath', '').removeprefix(PREFIX)}")
                elif action == "output":
                    output[(pkg, test)].append(e.get("Output", ""))
                elif action in ("pass", "fail", "skip"):
                    if test:
                        results[(pkg, test)] = action
                    else:
                        packages[pkg] = action

    failed = sorted(k for k, v in results.items() if v == "fail")
    skipped = sorted(k for k, v in results.items() if v == "skip" and "/" not in k[1])
    unexpected = [k for k in skipped if k not in ALLOWED_SKIPS and not conditional(*k)]
    failed_pkgs = sorted(p for p, v in packages.items() if v == "fail")
    top = [k for k in results if "/" not in k[1]]

    for pkg, test in failed:
        print(f"--- FAIL {pkg} {test}")
        print("".join(output[(pkg, test)]).rstrip())
    for pkg in failed_pkgs:
        if not any(k[0] == pkg for k in failed):
            # A package that failed without a failing test: a build error or a panic.
            print(f"--- FAIL {pkg} (package)")
            print("".join(output[(pkg, "")]).rstrip())
    if build_errors:
        print("\n".join(build_errors))

    passed = sum(1 for v in packages.values() if v == "pass")
    print(f"{passed} packages passed, {len(failed_pkgs)} failed; "
          f"{sum(1 for k in top if results[k] == 'pass')} tests passed, {len(failed)} failed, {len(skipped)} skipped")
    for pkg, test in skipped:
        reason = ALLOWED_SKIPS.get((pkg, test))
        label = "skip (allowed)"
        if reason is None:
            reason = conditional(pkg, test)
            # A conditional skip is reported differently: it did not run, and
            # saying so plainly is the point.
            label = "SKIP (software missing)" if reason else "SKIP (not allowed)"
        why = reason or next((l.strip() for l in output[(pkg, test)] if "Skip" in l or "skip" in l), "no reason given")
        print(f"  {label}: {pkg} {test} — {why}")

    if unexpected:
        print(f"\n{len(unexpected)} unexpected skip(s). A skipped test proves nothing: provide what it needs "
              f"(database, golangci-lint on PATH) or add it to ALLOWED_SKIPS with the reason.")
    return 1 if failed or failed_pkgs or unexpected or build_errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
