#!/usr/bin/env python3
"""Guard: the publish workflow must run on every push to main, with no path filter.

A path filter once missed the real build inputs (crates/, apps/): three merges never published.
The issue requires every merge to produce a tag and image, so any `paths`/`paths-ignore` under
`on:` fails this test.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

WORKFLOW = Path(__file__).resolve().parent.parent / ".github" / "workflows" / "images.yaml"


class TriggerTest(unittest.TestCase):
    def setUp(self) -> None:
        text = WORKFLOW.read_text(encoding="utf-8")
        m = re.search(r"(?ms)^on:\n(.*?)^\S", text)
        self.assertIsNotNone(m, "no top-level `on:` block")
        self.on_block = m.group(1)

    def test_push_to_main_present(self) -> None:
        self.assertRegex(self.on_block, r"(?m)^  push:")
        self.assertRegex(self.on_block, r"branches: \[main\]")

    def test_no_path_filter(self) -> None:
        self.assertNotRegex(self.on_block, r"(?m)^\s*paths(-ignore)?:")


if __name__ == "__main__":
    unittest.main()
