#!/usr/bin/env python3
"""Tests for scripts/next_version.py."""

from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import next_version  # type: ignore[import-not-found]


class BumpTest(unittest.TestCase):
    def test_levels(self) -> None:
        b = next_version.bump
        self.assertEqual(b((1, 2, 3), ["docs: x"]), (1, 2, 4))
        self.assertEqual(b((1, 2, 3), ["fix: x", "feat(a): y"]), (1, 3, 0))
        self.assertEqual(b((1, 2, 3), ["feat!: x"]), (2, 0, 0))
        self.assertEqual(b((1, 2, 3), ["fix: x\n\nBREAKING CHANGE: y"]), (2, 0, 0))

    def test_breaking_on_zero_major_bumps_minor(self) -> None:
        self.assertEqual(next_version.bump((0, 4, 2), ["fix(x)!: y"]), (0, 5, 0))

    def test_non_conventional_subject_is_patch(self) -> None:
        self.assertEqual(next_version.bump((0, 1, 0), ["random subject"]), (0, 1, 1))


class GitTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.repo = self._tmp.name
        self.git("init", "-q", "-b", "main")

    def git(self, *args: str) -> str:
        env = {
            "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.org",
            "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.org",
            "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null",
            "PATH": __import__("os").environ["PATH"],
        }
        return subprocess.run(
            ["git", "-C", self.repo, *args], check=True, capture_output=True, text=True, env=env
        ).stdout

    def commit(self, msg: str) -> None:
        self.git("commit", "-q", "--allow-empty", "-m", msg)

    def test_no_tags_starts_from_zero(self) -> None:
        self.commit("feat: first")
        self.assertEqual(next_version.compute(self.repo, "HEAD"), ("v0.1.0", False))

    def test_bumps_from_highest_reachable_tag_ignoring_non_semver(self) -> None:
        self.commit("feat: a")
        self.git("tag", "v0.2.0")
        self.git("tag", "v0.10.0-rc1")
        self.git("tag", "latest-ish")
        self.commit("fix: b")
        self.assertEqual(next_version.compute(self.repo, "HEAD"), ("v0.2.1", False))

    def test_only_commits_since_tag_count(self) -> None:
        self.commit("feat!: old break")
        self.git("tag", "v1.0.0")
        self.commit("docs: later")
        self.assertEqual(next_version.compute(self.repo, "HEAD"), ("v1.0.1", False))

    def test_rerun_on_tagged_commit_reports_existing_tag(self) -> None:
        self.commit("feat: a")
        self.git("tag", "v0.3.0")
        self.assertEqual(next_version.compute(self.repo, "HEAD"), ("v0.3.0", True))

    def test_rerun_of_older_commit_after_newer_release_is_noop(self) -> None:
        self.commit("feat: c1")
        old = self.git("rev-parse", "HEAD").strip()
        self.commit("fix: c2")
        self.git("tag", "v0.1.0")
        self.assertEqual(next_version.compute(self.repo, old), ("v0.1.0", True))

    def test_skipped_intermediate_commits_still_counted(self) -> None:
        self.commit("chore: base")
        self.git("tag", "v0.1.0")
        self.commit("feat: skipped run")
        self.commit("docs: newest")
        self.assertEqual(next_version.compute(self.repo, "HEAD"), ("v0.2.0", False))


if __name__ == "__main__":
    unittest.main()
