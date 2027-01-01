"""Black-box tests: each assertion exercises the shipped CLI in a subprocess."""

import hashlib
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
CASES = ROOT / "examples/cases.json"


class DecisionDelta(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)

    def run_cli(self, expected, *args, mismatch=False):
        result = subprocess.run(
            [sys.executable, ROOT / "decision_delta.py", *args],
            cwd=self.folder, capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(result.returncode, expected, result)
        if expected == 2:
            self.assertEqual(result.stdout, "")
            self.assertIn("error:", result.stderr)
            self.assertNotIn("Traceback", result.stderr)
        elif mismatch:
            self.assertEqual(result.stdout, "")
            self.assertIn("verification mismatch:", result.stderr)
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

    def test_best_first_paired_recovery_cannot_offset_losses(self):
        order = self.folder / "order"
        order.write_bytes(b'["exact","partial","blank"]')
        paired = self.folder / "pairs"
        args = ("--paired", paired, "--best-first", order, "--json", "--counts-only")
        recovery = b'{"id":"clip-1","baseline":"blank","candidate":"exact"}\n'
        paired.write_bytes(recovery)
        report = json.loads(self.run_cli(0, *args).stdout)
        self.assertEqual(report["rank_changes"], {"improved": 1, "worsened": 0})
        paired.write_bytes(recovery + b'{"id":"clip-2","baseline":"exact","candidate":"blank"}\n'
                           b'{"id":"clip-3","baseline":"exact","candidate":"blank"}\n')
        summary = self.run_cli(1, *args).stdout
        self.assertNotIn("clip-", summary)
        data = json.loads(summary)
        self.assertEqual(data["rank_changes"], {"improved": 1, "worsened": 2})
        self.assertEqual([(t["from"], t["blocked"]) for t in data["transitions"]],
                         [("blank", False), ("exact", True)])

    def test_best_first_only_ranks_shared_changes(self):
        before = self.write("a", [("same", "accept"), ("fixed", "review"), ("gone", "accept")])
        after = self.write("b", [("new", "review"), ("fixed", "accept"), ("same", "accept")])
        report = json.loads(self.run_cli(1, before, after, "--best-first", LABELS, "--json").stdout)
        self.assertEqual(report["rank_changes"], {"improved": 1, "worsened": 0})
        self.assertEqual(report["missing"], ["gone"])
        self.assertEqual(report["added"], ["new"])

    def test_best_first_audit_binds_order_even_without_changes(self):
        order = self.folder / "order"
        order.write_bytes(LABELS.read_bytes())
        args = (BASE, BASE, "--best-first", order, "--json", "--audit")
        original = self.run_cli(0, *args).stdout
        self.assertEqual(json.loads(original)["audit"]["sha256"]["best_first"],
                         hashlib.sha256(order.read_bytes()).hexdigest())
        saved = self.folder / "report"
        saved.write_text(original, encoding="utf-8")
        self.run_cli(0, *args, "--verify", saved)
        order.write_bytes(b'["review","accept"]')
        replay = self.run_cli(1, *args, "--verify", saved, mismatch=True)
        self.assertIn("input fingerprints differ for: best_first", replay.stderr)

    def test_best_first_rejects_invalid_order_unknown_labels_and_conflicts(self):
        order = self.folder / "order"
        args = (BASE, CAND, "--best-first", order)
        valid = LABELS.read_bytes().ljust(65536)
        for raw in (b'["accept","review","accept"]', b'["accept"]', b'{}', valid + b" "):
            order.write_bytes(raw)
            self.run_cli(2, *args)
        order.write_bytes(valid)
        self.run_cli(1, *args)
        for flags in (("--policy", POLICY), ("--labels", LABELS), ("--deny", "accept", "review"),
                      ("--best-first", LABELS)):
            self.run_cli(2, *args, *flags)

    def test_paired_matches_two_runs_including_shared_omissions(self):
        paired = self.folder / "paired.jsonl"
        paired.write_bytes(b'{"id":"clear-01","baseline":"accept","candidate":"accept"}\n'
                           b'{"id":"smudge-02","baseline":"review","candidate":"accept"}\n')
        before = self.write("before", [("smudge-02", "review"), ("clear-01", "accept")])
        after = self.write("after", [("clear-01", "accept"), ("smudge-02", "accept")])
        for code, flags in ((0, ()), (1, ("--policy", POLICY)), (1, ("--max-changed", "0")),
                            (1, ("--cases", CASES, "--json"))):
            with self.subTest(flags=flags):
                expected = self.run_cli(code, before, after, *flags).stdout
                self.assertEqual(self.run_cli(code, "--paired", paired, *flags).stdout, expected)
        paired.write_bytes(paired.read_bytes().splitlines()[0])
        self.run_cli(0, "--paired", paired, "--max-changed", "0")

    def test_paired_audit_binds_original_bytes_and_replays_block(self):
        paired = self.folder / "paired.jsonl"
        paired.write_bytes(b'{"id":"x","baseline":"review","candidate":"accept"}\r\n')
        args = ("--paired", paired, "--json", "--audit", "--max-changed", "0")
        original = self.run_cli(1, *args).stdout
        self.assertEqual(json.loads(original)["audit"]["sha256"],
                         {"paired": hashlib.sha256(paired.read_bytes()).hexdigest()})
        saved = self.folder / "saved.json"
        saved.write_text(original, encoding="utf-8")
        self.assertEqual(self.run_cli(1, *args, "--verify", saved).stdout, original)
        paired.write_bytes(paired.read_bytes().rstrip())
        mismatch = self.run_cli(1, *args, "--verify", saved, mismatch=True)
        self.assertIn("input fingerprints differ for: paired", mismatch.stderr)

    def test_paired_rejects_invalid_rows_and_mixed_sources(self):
        paired = self.folder / "paired.jsonl"
        row = b'{"id":"x","baseline":"review","candidate":"accept"}\n'
        for data in (b"", row * 2, row + b"\n", row + b"{", row + b"\xff", b'{"id":"x","baseline":"review"}',
                     row.replace(b'{', b'{"id":"x",'), row.replace(b'{', b'{"extra":0,'),
                     row.replace(b'"x"', b'""'), row.replace(b'"review"', b'null'),
                     row.replace(b'accept', b' accept'), row.replace(b'review', b'unknown'),
                     row.replace(b'accept', b'unknown')):
            with self.subTest(data=data):
                paired.write_bytes(data)
                self.run_cli(2, "--paired", paired, "--labels", LABELS, "--json")
        paired.write_bytes(row)
        for args in ((BASE,), (BASE, CAND), ("--paired", paired)):
            self.run_cli(2, "--paired", paired, *args)
        self.run_cli(2, "--paired")
        self.run_cli(2, BASE)
        self.run_cli(2)

    def test_max_changed_enforces_total_even_when_each_group_is_allowed(self):
        common = ("--json", "--counts-only", "--labels", LABELS)
        default = json.loads(self.run_cli(0, BASE, CAND, *common).stdout)
        self.assertNotIn("change_budget", default)
        report = json.loads(self.run_cli(1, BASE, CAND, *common, "--max-changed", "1").stdout)
        self.assertEqual((report["gate"], report["changed"]), ("fail", 2))
        self.assertEqual(report["transitions"], default["transitions"])
        self.assertTrue(all(not transition["blocked"] for transition in report["transitions"]))
        self.assertEqual(report["change_budget"], {"max_changed": 1, "exceeded": True})
        text = self.run_cli(1, BASE, CAND, "--counts-only", "--max-changed", "1").stdout
        self.assertIn("change budget: 2 changed, limit 1 (BLOCK)", text)
        self.assertNotIn("smudge-02", text)
        report = json.loads(self.run_cli(0, BASE, CAND, *common, "--max-changed", "2").stdout)
        self.assertEqual(report["change_budget"], {"max_changed": 2, "exceeded": False})
        self.run_cli(0, BASE, BASE, "--max-changed", "0")
        same_group = self.write("same-group", [("a", "x"), ("b", "x")])
        both_changed = self.write("both-changed", [("a", "y"), ("b", "y")])
        report = json.loads(self.run_cli(1, same_group, both_changed, "--json", "--max-changed", "1").stdout)
        self.assertEqual((len(report["transitions"]), report["changed"]), (1, 2))

    def test_budget_cannot_override_policy_or_coverage_failure(self):
        flags = ("--json", "--max-changed", "2", "--policy", POLICY, "--cases", CASES)
        report = json.loads(self.run_cli(1, BASE, CAND, *flags).stdout)
        self.assertFalse(report["change_budget"]["exceeded"])
        self.assertTrue(any(transition["blocked"] for transition in report["transitions"]))
        short = self.write("short", [("clear-01", "accept")])
        report = json.loads(self.run_cli(1, BASE, short, *flags).stdout)
        self.assertFalse(report["change_budget"]["exceeded"])
        self.assertTrue(report["inventory"]["candidate"]["missing"])
        self.assertTrue(report["missing"])

    def test_invalid_and_repeated_change_budgets(self):
        for value in ("-1", "1.0", "1e2", "1_000", "+1", "", " 1 ", "９", "1" * 21):
            with self.subTest(value=value):
                result = self.run_cli(2, BASE, CAND, "--max-changed", value, "--json")
                self.assertIn("expected a nonnegative integer", result.stderr)
        self.run_cli(2, BASE, CAND, "--max-changed")
        result = self.run_cli(2, BASE, CAND, "--max-changed", "1", "--max-changed", "2")
        self.assertIn("provide --max-changed only once", result.stderr)

    def test_verify_retains_effective_change_budget(self):
        saved = self.folder / "budget-report.json"
        flags = ("--json", "--audit", "--counts-only")
        for limit, code in (("1", 1), ("2", 0)):
            with self.subTest(limit=limit):
                args = (*flags, "--max-changed", limit)
                original = self.run_cli(code, BASE, CAND, *args).stdout
                saved.write_text(original, encoding="utf-8")
                verified = self.run_cli(code, BASE, CAND, *args, "--verify", saved)
                self.assertEqual(verified.stdout, original)
                mismatch = self.run_cli(1, BASE, CAND, *flags, "--max-changed", "3",
                                        "--verify", saved, mismatch=True)
                self.assertIn("input fingerprints match", mismatch.stderr)
                self.run_cli(1, BASE, CAND, *flags, "--verify", saved, mismatch=True)
        self.assertEqual(saved.read_text(encoding="utf-8"), original)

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

    def test_cases_detect_shared_omission(self):
        pairs = [(row["id"], row["label"])
                 for row in map(json.loads, BASE.read_text(encoding="utf-8").splitlines())
                 if row["id"] != "blank-04"]
        trimmed = self.write("trimmed", pairs)
        flags = ("--policy", POLICY, "--json")
        before = json.loads(self.run_cli(0, trimmed, trimmed, *flags).stdout)
        after = json.loads(self.run_cli(1, trimmed, trimmed, *flags, "--cases", CASES).stdout)
        self.assertEqual(after.pop("inventory"), {
            side: {"missing": ["blank-04"], "unexpected": []}
            for side in ("baseline", "candidate")
        })
        self.assertEqual(after.pop("gate"), "fail")
        self.assertEqual(before.pop("gate"), "pass")
        self.assertEqual(before, after)

    def test_cases_detect_extras_and_disjoint_mismatches_per_side(self):
        a = self.write("a", [("a", "accept"), ("z", "review"), ("c", "review")])
        b = self.write("b", [("b", "accept"), ("y", "review"), ("z", "review")])
        cases = self.folder / "inventory.json"
        cases.write_text('["b","a"]', encoding="utf-8")
        flags = ("--cases", cases)
        data = json.loads(self.run_cli(1, a, b, *flags, "--json").stdout)
        self.assertEqual(data["inventory"], {
            "baseline": {"missing": ["b"], "unexpected": ["c", "z"]},
            "candidate": {"missing": ["a"], "unexpected": ["y", "z"]},
        })
        self.assertEqual(data["missing"], ["a", "c"])
        self.assertEqual(data["added"], ["b", "y"])
        text = self.run_cli(1, a, b, *flags).stdout
        self.assertIn('inventory baseline unexpected: ["c", "z"]', text)
        self.assertIn('inventory candidate missing: ["a"]', text)

    def test_cases_detect_shared_extra_even_with_all_expected_cases(self):
        path = self.folder / "extra.jsonl"
        path.write_bytes(BASE.read_bytes() + b'{"id":"outside","label":"accept"}\n')
        self.run_cli(0, path, path)
        data = json.loads(self.run_cli(1, path, path, "--cases", CASES, "--json").stdout)
        self.assertEqual(data["inventory"], {
            side: {"missing": [], "unexpected": ["outside"]}
            for side in ("baseline", "candidate")
        })
        self.assertEqual(data["missing"], [])
        self.assertEqual(data["added"], [])

    def test_complete_inventory_preserves_comparison_and_gate(self):
        for candidate, code in [(BASE, 0), (CAND, 1)]:
            with self.subTest(candidate=candidate):
                args = (BASE, candidate, "--policy", POLICY, "--json")
                legacy = json.loads(self.run_cli(code, *args).stdout)
                with_cases = json.loads(self.run_cli(code, *args, "--cases", CASES).stdout)
                self.assertEqual(with_cases.pop("inventory"), {
                    side: {"missing": [], "unexpected": []}
                    for side in ("baseline", "candidate")
                })
                self.assertEqual(with_cases, legacy)

    def test_cases_invalid_or_repeated_file(self):
        path = self.folder / "cases"
        for content in (b"", b"\xff", b"{}", b"[]", b'["a","a"]', b'[" a"]',
                        b'["a",true]', b'[""]', b'["a",[]]'):
            with self.subTest(content=content):
                path.write_bytes(content)
                self.run_cli(2, BASE, BASE, "--cases", path, "--json")
        err = self.run_cli(2, BASE, BASE, "--cases", CASES, "--cases", CASES).stderr
        self.assertIn("provide --cases only once", err)
        self.run_cli(2, BASE, BASE, "--cases", self.folder / "missing")

    def test_case_list_limit(self):
        path = self.folder / "cases"
        limit = 64 * 1024
        content = CASES.read_bytes().ljust(limit)
        path.write_bytes(content)
        self.run_cli(0, BASE, BASE, "--cases", path)
        path.write_bytes(content + b" ")
        err = self.run_cli(2, BASE, BASE, "--cases", path).stderr
        self.assertIn("case list exceeds 65536 bytes", err)

    def test_audit_identifies_exact_inputs_without_changing_gate(self):
        copy = self.folder / "different-name.jsonl"
        copy.write_bytes(CAND.read_bytes())
        flags = ("--policy", POLICY, "--cases", CASES, "--json")
        plain = self.run_cli(1, BASE, CAND, *flags).stdout
        audited = self.run_cli(1, BASE, CAND, *flags, "--audit").stdout
        self.assertEqual(audited, self.run_cli(1, BASE, copy, *flags, "--audit").stdout)
        report = json.loads(audited)
        audit = report.pop("audit")
        self.assertEqual(report, json.loads(plain))
        self.assertEqual(audit, {
            "schema": "decision-delta/audit-v1",
            "sha256": {
                role: hashlib.sha256(path.read_bytes()).hexdigest()
                for role, path in {"baseline": BASE, "candidate": CAND,
                                   "policy": POLICY, "cases": CASES}.items()
            },
            "cli_deny": [],
        })
        self.assertNotIn(str(BASE), audited)
        # A valid line-ending change is still an exact-byte substitution.
        copy.write_bytes(CAND.read_bytes().replace(b"\n", b"\r\n"))
        self.assertEqual(plain, self.run_cli(1, BASE, copy, *flags).stdout)
        more = json.loads(self.run_cli(1, BASE, copy, *flags, "--audit").stdout)
        self.assertNotEqual(audit["sha256"]["candidate"], more["audit"]["sha256"]["candidate"])
        self.assertEqual(more["audit"]["sha256"]["candidate"],
                         hashlib.sha256(copy.read_bytes()).hexdigest())

    def test_audit_distinguishes_exports_with_the_same_pass_summary(self):
        a = self.write("a", [("case", "accept")])
        b = self.write("b", [("case", "review")])
        self.assertEqual(self.run_cli(0, a, a, "--json").stdout,
                         self.run_cli(0, b, b, "--json").stdout)
        modes = ("--json", "--audit", "--labels", LABELS, "--deny", "review", "accept",
                 "--deny", "accept", "review")
        aa = json.loads(self.run_cli(0, a, a, *modes).stdout)["audit"]
        bb = json.loads(self.run_cli(0, b, b, *modes).stdout)["audit"]
        self.assertNotEqual(aa["sha256"]["candidate"], bb["sha256"]["candidate"])
        self.assertEqual(aa["sha256"]["candidate"], aa["sha256"]["baseline"])
        self.assertEqual(set(aa["sha256"]), {"baseline", "candidate", "labels"})
        self.assertEqual(aa["cli_deny"], [["accept","review"], ["review","accept"]])
        self.assertEqual(aa["sha256"]["labels"], hashlib.sha256(LABELS.read_bytes()).hexdigest())

    def test_audit_rejects_text_mode_and_keeps_invalid_output_empty(self):
        self.assertIn("--audit requires --json", self.run_cli(2, BASE, BASE, "--audit").stderr)
        invalid = self.folder / "invalid"
        invalid.write_bytes(b"")
        self.run_cli(2, BASE, BASE, "--json", "--audit", "--cases", invalid)
        self.run_cli(2, BASE, invalid, "--json", "--audit")

    def test_counts_only_retains_gate_and_all_coverage_without_case_ids(self):
        baseline = self.write("a", [("id-changed", "review"), ("id-missing", "accept")])
        candidate = self.write("b", [("id-changed", "accept"), ("id-added", "review")])
        cases = self.folder / "list"
        cases.write_text('["id-changed", "id-missing"]', encoding="utf-8")
        flags = ("--policy", POLICY, "--cases", cases)
        detailed = self.run_cli(1, baseline, candidate, *flags, "--json").stdout
        for case_id in ("id-changed", "id-missing", "id-added"):
            self.assertIn(case_id, detailed)
        summary = self.run_cli(1, baseline, candidate, *flags, "--json", "--counts-only").stdout
        self.assertEqual(json.loads(summary), {
            "gate": "fail", "matched": 1, "unchanged": 0, "changed": 1,
            "missing_count": 1, "added_count": 1,
            "inventory": {
                "baseline": {"missing_count": 0, "unexpected_count": 0},
                "candidate": {"missing_count": 1, "unexpected_count": 1},
            },
            "transitions": [{"from": "review", "to": "accept", "blocked": True, "count": 1}],
        })
        text = self.run_cli(1, baseline, candidate, *flags, "--counts-only").stdout
        self.assertEqual(text, 'fail | matched 1 | unchanged 0 | changed 1\n'
                               'missing: 1\nadded: 1\n'
                               'inventory candidate missing: 1\ninventory candidate unexpected: 1\n'
                               'BLOCK "review" -> "accept" (1)\n')

    def test_counts_only_works_with_audit_and_pass(self):
        flags = ("--json", "--audit", "--policy", POLICY)
        ordinary = json.loads(self.run_cli(0, BASE, BASE, *flags).stdout)
        summary = json.loads(self.run_cli(0, BASE, BASE, *flags, "--counts-only").stdout)
        self.assertEqual(summary.pop("audit"), ordinary["audit"])
        self.assertEqual(summary["missing_count"], 0)
        self.assertEqual(summary["added_count"], 0)
        self.assertEqual(summary["transitions"], [])
        self.assertNotIn("inventory", summary)

    def test_counts_only_does_not_allow_invalid_runs(self):
        bad = self.folder / "invalid"
        bad.write_text('{"id":"one"}', encoding="utf-8")
        self.run_cli(2, BASE, bad, "--counts-only")
        self.run_cli(2, BASE, bad, "--json", "--counts-only")

    def test_label_counts_explain_identical_transition_reports(self):
        a1 = self.write("a1", [("smudge", "review"), ("no-change", "accept")])
        b1 = self.write("b1", [("smudge", "accept"), ("no-change", "accept")])
        a2 = self.write("a2", [("smudge", "review"), ("no-change", "review")])
        b2 = self.write("b2", [("smudge", "accept"), ("no-change", "review")])
        flags = ("--deny", "review", "accept", "--json")
        ordinary = self.run_cli(1, a1, b1, *flags).stdout
        self.assertEqual(self.run_cli(1, a2, b2, *flags).stdout, ordinary)
        for a, b, counts in (
            (a1, b1, [("accept", 1, 2, 1), ("review", 1, 0, 0)]),
            (a2, b2, [("accept", 0, 1, 0), ("review", 2, 1, 1)]),
        ):
            report = json.loads(self.run_cli(1, a, b, *flags, "--label-counts").stdout)
            self.assertEqual(report.pop("label_counts"), [
                {"label": label, "baseline": before, "candidate": after, "unchanged": unchanged}
                for label, before, after, unchanged in counts
            ])
            self.assertEqual(report, json.loads(ordinary))

    def test_label_counts_include_unmatched_rows_without_exposing_ids_in_counts_only(self):
        before = self.write("before", [("shared", "waiting"), ("private-old", "archived")])
        after = self.write("after", [("shared", "waiting"), ("private-new", "arrived")])
        args = (before, after, "--label-counts", "--counts-only")
        text = self.run_cli(1, *args).stdout
        self.assertIn('label "waiting": baseline 1 | candidate 1 | unchanged 1\n', text)
        report_text = self.run_cli(1, *args, "--json", "--audit").stdout
        self.assertNotIn("private-", text + report_text)
        result = json.loads(report_text)
        self.assertEqual(result["label_counts"], [
            {"label": "archived", "baseline": 1, "candidate": 0, "unchanged": 0},
            {"label": "arrived", "baseline": 0, "candidate": 1, "unchanged": 0},
            {"label": "waiting", "baseline": 1, "candidate": 1, "unchanged": 1},
        ])
        self.assertEqual((result["missing_count"], result["added_count"]), (1, 1))
        self.assertEqual(result["audit"]["sha256"]["baseline"], hashlib.sha256(before.read_bytes()).hexdigest())
        self.assertEqual(result["audit"]["sha256"]["candidate"], hashlib.sha256(after.read_bytes()).hexdigest())


    def test_verify_match_preserves_pass_and_block(self):
        flags = ("--json", "--audit", "--policy", POLICY, "--cases", CASES,
                 "--label-counts", "--counts-only")
        saved = self.folder / "saved.json"
        for candidate, code in [(BASE, 0), (CAND, 1)]:
            with self.subTest(candidate=candidate):
                report = self.run_cli(code, BASE, candidate, *flags).stdout
                reformatted = json.dumps(dict(reversed(list(json.loads(report).items()))), indent=2)
                saved.write_text(reformatted, encoding="utf-8")
                verified = self.run_cli(code, BASE, candidate, *flags, "--verify", saved)
                self.assertEqual(verified.stdout, report)
                self.assertEqual(saved.read_text(encoding="utf-8"), reformatted)

    def test_verify_detects_nonidentical_types_reports_and_inputs(self):
        flags = ("--json", "--audit")
        saved = self.folder / "saved.json"
        ordinary = self.run_cli(0, BASE, BASE, *flags).stdout
        for key, value in [("gate", "fail"), ("matched", 4.0), ("changed", False), ("missing", [1])]:
            with self.subTest(key=key, value=value):
                report = json.loads(ordinary)
                report[key] = value
                saved.write_text(json.dumps(report), encoding="utf-8")
                replay = self.run_cli(1, BASE, BASE, *flags, "--verify", saved, mismatch=True)
                self.assertIn("input fingerprints match", replay.stderr)
                self.assertIn("replay options", replay.stderr)
        saved.write_text(ordinary, encoding="utf-8")
        reformatted = self.folder / "run.jsonl"
        reformatted.write_bytes(BASE.read_bytes().replace(b"\n", b"\r\n"))
        self.assertEqual(self.run_cli(0, BASE, BASE, "--json").stdout,
                         self.run_cli(0, BASE, reformatted, "--json").stdout)
        replay = self.run_cli(1, BASE, reformatted, *flags, "--verify", saved, mismatch=True)
        self.assertIn("input fingerprints differ for: candidate", replay.stderr)
        self.assertNotIn(str(reformatted), replay.stderr)
        self.assertNotIn(hashlib.sha256(reformatted.read_bytes()).hexdigest(), replay.stderr)

        mismatched_options = self.run_cli(
            1, BASE, BASE, *flags, "--label-counts", "--verify", saved, mismatch=True)
        self.assertIn("input fingerprints match", mismatched_options.stderr)
        self.assertIn("replay options", mismatched_options.stderr)

    def test_verify_explains_only_known_input_roles(self):
        flags = ("--json", "--audit", "--counts-only", "--policy", POLICY, "--cases", CASES)
        report = self.run_cli(0, BASE, BASE, *flags).stdout
        saved = self.folder / "saved.json"
        saved.write_text(report, encoding="utf-8")
        baseline = self.folder / "private-baseline.jsonl"
        policy = self.folder / "private-policy.json"
        baseline.write_bytes(BASE.read_bytes().replace(b"\n", b"\r\n"))
        policy.write_bytes(POLICY.read_bytes() + b"\n")
        replay = self.run_cli(1, baseline, BASE, "--json", "--audit", "--counts-only",
                              "--policy", policy, "--verify", saved, mismatch=True)
        self.assertIn("input fingerprints differ for: baseline, policy, cases", replay.stderr)
        self.assertNotIn("private-", replay.stderr)
        self.assertNotIn(str(self.folder), replay.stderr)
        self.assertEqual(saved.read_text(encoding="utf-8"), report)

        corrupt = json.loads(report)
        corrupt["audit"]["sha256"]["synthetic-raw-field"] = "synthetic-raw-value"
        saved.write_text(json.dumps(corrupt), encoding="utf-8")
        replay = self.run_cli(1, BASE, BASE, *flags, "--verify", saved, mismatch=True)
        self.assertIn("saved input fingerprints are missing or invalid", replay.stderr)
        self.assertNotIn("synthetic-raw-", replay.stderr)


    def test_verify_rejects_invalid_reports_and_ambiguous_flags(self):
        saved = self.folder / "saved.json"
        flags = ("--json", "--audit")
        original = self.run_cli(0, BASE, BASE, *flags).stdout
        for raw in ('null', '{}', '{', ' ', '{"audit":{"schema":"other"}}',
                    original.replace('"changed": 0', '"changed": 0, "changed": 0'),
                    *(original.replace('"changed": 0', f'"changed": {value}')
                      for value in ("NaN", "Infinity", "-Infinity", "1e999"))):
            with self.subTest(raw=raw[:100]):
                saved.write_text(raw, encoding="utf-8")
                self.run_cli(2, BASE, BASE, *flags, "--verify", saved)
        saved.write_text(original, encoding="utf-8")
        self.run_cli(2, BASE, BASE, "--json", "--verify", saved)
        self.run_cli(2, BASE, BASE, *flags, "--verify", saved, "--verify", saved)
        saved.write_bytes(original.encode().ljust(16 * 1024 * 1024 + 1))
        result = self.run_cli(2, BASE, BASE, *flags, "--verify", saved)
        self.assertIn("saved report exceeds", result.stderr)
