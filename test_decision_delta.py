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
LABELS = ROOT / "examples/labels.json"
POLICY = ROOT / "examples/policy.json"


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

    def test_frozen_demo_matches_original(self):
        for args, code in [((), 0), (("--deny", "review", "accept"), 1)]:
            legacy = self.run_cli(code, BASE, CAND, *args, "--json")
            frozen = self.run_cli(code, BASE, CAND, *args, "--json", "--labels", LABELS)
            self.assertEqual(frozen.stdout, legacy.stdout)

    def test_unknown_label_is_invalid_even_on_unmatched_or_unchanged_rows(self):
        good = self.write("good", [("case", "review")])
        typo = self.write("typo", [("case", "accpet")])
        extra = self.write("extra", [("case", "review"), ("private-id", "Accept")])
        rule = ("--deny", "review", "accept")
        self.run_cli(0, good, typo, *rule)
        for a, b, where in [(good, typo, "typo:1"), (typo, typo, "typo:1"),
                            (extra, good, "extra:2"), (good, extra, "extra:2")]:
            with self.subTest(a=a, b=b):
                err = self.run_cli(2, a, b, *rule, "--labels", LABELS, "--json").stderr
                self.assertIn(where + ": label not listed", err)
                self.assertNotIn("private-id", err)
                self.assertNotIn("accpet", err)

    def test_frozen_rule_endpoints(self):
        for a, b in [("Review", "accept"), ("review", "accpet")]:
            err = self.run_cli(2, BASE, BASE, "--deny", "review", "accept",
                               "--deny", a, b, "--labels", LABELS).stderr
            self.assertIn("--deny rule 2", err)

    def test_unused_and_multiword_labels(self):
        labels = self.folder / "labels"
        labels.write_text('["α", "manual review", "unused"]', encoding="utf-8")
        a = self.write("a", [("x", "α")])
        b = self.write("b", [("x", "manual review")])
        self.run_cli(0, a, b, "--labels", labels, "--deny", "unused", "α")

    def test_invalid_labels_file(self):
        bad = self.folder / "bad"
        self.run_cli(2, BASE, CAND, "--labels", bad)
        self.run_cli(2, BASE, CAND, "--labels", LABELS, "--labels", LABELS)
        for content in (b"", b"\\xff", b"{}", b'"accept"', b"[]", b'["accept","review","review"]',
                        b'["accept","review",""]', b'["accept","review"," x"]',
                        b'["accept","review",[]]', b'["accept","review",true]'):
            with self.subTest(content=content):
                bad.write_bytes(content)
                self.run_cli(2, BASE, CAND, "--labels", bad, "--json")

    def test_policy_fails_demo_and_passes_same_baseline(self):
        for candidate, code in [(CAND, 1), (BASE, 0)]:
            with self.subTest(candidate=candidate):
                expected = self.run_cli(code, BASE, candidate, "--json", "--labels",
                                        LABELS, "--deny", "review", "accept")
                with_policy = self.run_cli(code, BASE, candidate, "--json", "--policy", POLICY)
                self.assertEqual(with_policy.stdout, expected.stdout)

    def test_policy_rejects_typo_but_accepts_explicit_empty_denies(self):
        path = self.folder / "policy.json"
        path.write_text('{"labels":["accept","review"],"deny":[]}', encoding="utf-8")
        self.run_cli(0, BASE, CAND, "--policy", path)
        typo = self.write("typo", [("case", "accpet")])
        err = self.run_cli(2, BASE, typo, "--policy", path).stderr
        self.assertIn("typo:1: label not listed", err)

    def test_policy_accepts_label_that_collides_with_options(self):
        path = self.folder / "policy.json"
        path.write_text('{"labels":["--json","review"],"deny":[["review","--json"]]}',
                        encoding="utf-8")
        a = self.write("a", [("case", "review")])
        b = self.write("b", [("case", "--json")])
        self.run_cli(1, a, b, "--policy", path, "--json")
        self.run_cli(0, b, a, "--policy", path)

    def test_invalid_policy(self):
        path = self.folder / "policy.json"
        for content in (
            b"", b"\xff", b"{}", b"[]", b'{"labels":["x"]}', b'{"labels":["x"],"denies":[]}',
            b'{"labels":["x"],"deny":[],"extra":1}', b'{"labels":["x"],"deny":[],"deny":[]}',
            b'{"labels":["x","x"],"deny":[]}', b'{"labels":["x"],"deny":null}',
            b'{"labels":["x","y"],"deny":["xy"]}', b'{"labels":["x","y"],"deny":[["x","x"]]}',
            b'{"labels":["x","y"],"deny":[["X","y"]]}',
            b'{"labels":["x","y"],"deny":[["x",["y"]]]}',
            b'{"labels":["x","y"],"deny":[["x","y"],["x","y"]]}',
        ):
            with self.subTest(content=content):
                path.write_bytes(content)
                self.run_cli(2, BASE, CAND, "--policy", path, "--json")
        self.run_cli(2, BASE, CAND, "--policy", self.folder / "missing")

    def test_policy_limit(self):
        path = self.folder / "policy.json"
        content = POLICY.read_bytes().ljust(64 * 1024)
        path.write_bytes(content)
        self.run_cli(1, BASE, CAND, "--policy", path)
        path.write_bytes(content + b" ")
        err = self.run_cli(2, BASE, CAND, "--policy", path).stderr
        self.assertIn("policy exceeds 65536 bytes", err)

    def test_policy_cannot_mix_with_legacy_flags_or_repeat(self):
        for flags in [("--labels", LABELS), ("--deny", "review", "accept"), ("--policy", POLICY)]:
            with self.subTest(flags=flags):
                self.run_cli(2, BASE, CAND, "--policy", POLICY, *flags)
