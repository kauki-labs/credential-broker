#!/usr/bin/env python3
"""Compute the release version for a commit on main from Conventional Commits.

Reads only git history; writes nothing. Prints `version=vX.Y.Z` and `released=true|false`
(also appended to $GITHUB_OUTPUT when set).

Rules (SemVer; while the major is 0 a breaking change bumps the minor):
  breaking change (`type!:` or a `BREAKING CHANGE:` footer) -> major (minor while 0.x)
  `feat`                                                   -> minor
  anything else                                            -> patch
The base is the highest `vX.Y.Z` tag reachable from the commit; with none, 0.0.0.
If the commit is already contained in a `vX.Y.Z` tag the run is a re-run: `released=true` and the
existing tag is reported, so a retried workflow never moves a published version.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys

TAG_RE = re.compile(r"^v(\d+)\.(\d+)\.(\d+)$")
SUBJECT_RE = re.compile(r"^(?P<type>[a-z]+)(\([^)]*\))?(?P<bang>!)?: ")
BREAKING_RE = re.compile(r"(?m)^BREAKING[ -]CHANGE: ")

Version = tuple[int, int, int]


def _git(repo: str, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", repo, *args], check=True, capture_output=True, text=True
    ).stdout


def _semver_tags(repo: str, *extra: str) -> list[Version]:
    names = _git(repo, "tag", "--list", "v*", *extra).split()
    return sorted(tuple(map(int, m.groups())) for n in names if (m := TAG_RE.match(n)))  # type: ignore[misc]


def bump(base: Version, messages: list[str]) -> Version:
    major, minor, patch = base
    level = "patch"
    for msg in messages:
        m = SUBJECT_RE.match(msg.splitlines()[0] if msg else "")
        if BREAKING_RE.search(msg) or (m and m.group("bang")):
            level = "major"
            break
        if m and m.group("type") == "feat":
            level = "minor"
    if level == "major" and major == 0:
        level = "minor"
    if level == "major":
        return (major + 1, 0, 0)
    if level == "minor":
        return (major, minor + 1, 0)
    return (major, minor, patch + 1)


def compute(repo: str, sha: str) -> tuple[str, bool]:
    sha = _git(repo, "rev-parse", "--verify", f"{sha}^{{commit}}").strip()
    # A tag on this commit or on any descendant means the commit already shipped (a re-run of an
    # older run must not re-push a released version).
    here = _semver_tags(repo, "--contains", sha)
    if here:
        return "v%d.%d.%d" % here[0], True
    reachable = _semver_tags(repo, "--merged", sha)
    base: Version = reachable[-1] if reachable else (0, 0, 0)
    rev = f"v{base[0]}.{base[1]}.{base[2]}..{sha}" if reachable else sha
    raw = _git(repo, "log", "--format=%B%x00", rev)
    messages = [m.strip() for m in raw.split("\x00") if m.strip()]
    return "v%d.%d.%d" % bump(base, messages), False


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--repo", default=".")
    ap.add_argument("--sha", default="HEAD")
    args = ap.parse_args()
    version, released = compute(args.repo, args.sha)
    lines = [f"version={version}", f"released={'true' if released else 'false'}"]
    print("\n".join(lines))
    if out := os.environ.get("GITHUB_OUTPUT"):
        with open(out, "a", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
