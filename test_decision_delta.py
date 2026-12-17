"""Black-box tests: each assertion exercises the shipped CLI in a subprocess."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent
BASE = ROOT / "examples/baseline.jsonl"
CAND = ROOT / "examples/candidate.jsonl"


class DecisionDelta(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)

    def run_cli(self, expected, *args):
        result = subprocess.run(
            [sys.executable, ROOT / "decision_delta.py", *args],
            cwd=self.folder, capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(result.returncode, expected, result)
        if expected == 2:
            self.assertEqual(result.stdout, "")
            self.assertIn("error:", result.stderr)
            self.assertNotIn("Traceback", result.stderr)
        else:
            self.assertEqual(result.stderr, "")
        return result

    def write(self, name, pairs):
        path = self.folder / name
        path.write_text("".join(json.dumps(dict(id=k, label=v)) + "\n"
                                for k, v in pairs), encoding="utf-8")
        return path

    def test_demo(self):
        result = self.run_cli(1, BASE, CAND, "--deny", "review", "accept")
        self.assertEqual(result.stdout, '''fail | matched 4 | unchanged 2 | changed 2
allow "accept" -> "review" (1): ["crop-03"]
BLOCK "review" -> "accept" (1): ["smudge-02"]
''')

    def test_changes_allowed_by_default(self):
        data = json.loads(self.run_cli(0, BASE, CAND, "--json").stdout)
        self.assertEqual(data["gate"], "pass")
        self.assertEqual(data["changed"], 2)

    def test_identical(self):
        result = self.run_cli(0, BASE, BASE, "--deny", "review", "accept", "--json")
        self.assertEqual(json.loads(result.stdout), {
            "matched": 4, "unchanged": 4, "changed": 0, "transitions": [],
            "gate": "pass", "missing": [], "added": [],
        })

    def test_multiple_rules(self):
        result = self.run_cli(1, BASE, CAND, "--deny", "review", "accept",
                              "--deny", "accept", "review", "--json")
        self.assertEqual([t["blocked"] for t in json.loads(result.stdout)["transitions"]],
                         [True, True])

    def test_stable_groups(self):
        a = self.write("a", [("z", "α"), ("a", "α")])
        b = self.write("b", [("a", "A"), ("z", "A")])
        result = self.run_cli(0, a, b, "--deny", "A", "α", "--json")
        self.assertEqual(json.loads(result.stdout)["transitions"], [
            {"from": "α", "to": "A", "count": 2, "ids": ["a", "z"], "blocked": False}
        ])
        a_reordered = self.write("a2", [("a", "α"), ("z", "α")])
        self.assertEqual(self.run_cli(0, a_reordered, b, "--json").stdout, result.stdout)

    def test_coverage_drift(self):
        small = self.write("small", [("clear-01", "review")])
        for a, b, kind in [(BASE, small, "missing"), (small, BASE, "added")]:
            with self.subTest(kind=kind):
                data = json.loads(self.run_cli(1, a, b, "--json").stdout)
                self.assertEqual(data[kind], ["blank-04", "crop-03", "smudge-02"])
                self.assertEqual(data["matched"], 1)
                self.assertEqual(data["changed"], 1)

    def test_disjoint(self):
        other = self.write("other", [("other", "review")])
        out = self.run_cli(1, BASE, other).stdout
        self.assertIn("matched 0", out)
        self.assertIn("missing:", out)
        self.assertIn('added: ["other"]', out)

    def test_duplicate_ids(self):
        bad = self.write("bad", [("k", "x"), ("k", "x")])
        self.assertIn("bad:2: duplicate id", self.run_cli(2, BASE, bad, "--json").stderr)

    def test_invalid_input(self):
        bad = self.folder / "bad"
        for content in (b"", b"\n", b"\xff", b"{", b"null", b"[]", b'{"id":"x"}',
                        b'{"id":"x","label":"a","label":"b"}',
                        b'{"id":"x","label":"a","extra":0}',
                        b'{"id":1,"label":"a"}', b'{"id":"x","label":false}',
                        b'{"id":"","label":"a"}', b'{"id":"x","label":" a"}',
                        br'{"id":"x","label":"a\nb"}'):
            with self.subTest(content=content):
                bad.write_bytes(content)
                self.run_cli(2, bad, BASE)

    def test_unreadable_file(self):
        self.run_cli(2, BASE, "does-not-exist")

    def test_invalid_rule(self):
        self.run_cli(2, BASE, CAND, "--deny", "review", "review")
