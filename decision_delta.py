"""Compare two recorded sets of categorical decisions. No model calls."""

import argparse
import json
import math
import sys
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path


MAX_SAVED_REPORT_BYTES = 16 * 1024 * 1024
AUDIT_SCHEMA = "decision-delta/audit-v1"
AUDIT_INPUT_ROLES = ("baseline", "candidate", "paired", "labels", "policy", "best_first", "cases")


def valid(value):
    return (isinstance(value, str) and bool(value)
            and value.isprintable() and value == value.strip())


def unique_fields(pairs):
    record = dict(pairs)
    if len(record) != len(pairs):
        raise ValueError("duplicate field")
    return record


def reject_constant(_token):
    raise ValueError("nonfinite JSON number")


def finite_float(token):
    value = float(token)
    if not math.isfinite(value):
        raise ValueError("nonfinite JSON number")
    return value


def read_json(path, max_bytes=None, kind="file", digest=None, *, strict_numbers=False):
    if max_bytes is None:
        data = path.read_bytes()
    else:
        with path.open("rb") as stream:
            data = stream.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise ValueError(f"{path}: {kind} exceeds {max_bytes} bytes")
    if digest is not None:
        digest.update(data)
    options = {"parse_constant": reject_constant, "parse_float": finite_float} if strict_numbers else {}
    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=unique_fields, **options)
    except (ValueError, RecursionError) as exc:
        issue = "invalid UTF-8 JSON or duplicate field"
        if strict_numbers:
            issue += " or unsupported number"
        raise ValueError(f"{path}: {issue}") from exc


def checked_labels(values, where):
    if not isinstance(values, list) or not values or not all(map(valid, values)):
        raise ValueError(f"{where}: expected a nonempty array of printable, trimmed nonempty labels")
    allowed = set(values)
    if len(allowed) != len(values):
        raise ValueError(f"{where}: duplicate label")
    return allowed


def checked_rules(rules, where, allowed=None, reject_duplicates=False):
    if not isinstance(rules, list):
        raise ValueError(f"{where}: expected an array of directed label pairs")
    forbidden = set()
    for n, pair in enumerate(rules, 1):
        rule = f"{where} rule {n}"
        if (not isinstance(pair, list) or len(pair) != 2
                or not all(map(valid, pair)) or pair[0] == pair[1]):
            raise ValueError(f"{rule}: requires two distinct, printable, trimmed nonempty labels")
        if allowed is not None and not all(label in allowed for label in pair):
            raise ValueError(f"{rule}: label not listed in the vocabulary")
        key = tuple(pair)
        if reject_duplicates and key in forbidden:
            raise ValueError(f"{rule}: duplicate directed rule")
        forbidden.add(key)
    return forbidden


def read_policy(path, digest=None):
    config = read_json(path, max_bytes=64 * 1024, kind="policy", digest=digest)
    if not isinstance(config, dict) or set(config) != {"labels", "deny"}:
        raise ValueError(f"{path}: expected exactly two fields: labels and deny")
    allowed = checked_labels(config["labels"], f"{path}: labels")
    return allowed, checked_rules(config["deny"], f"{path}: deny", allowed,
                                  reject_duplicates=True)


def read_best_first(path, digest=None):
    labels = read_json(path, max_bytes=64 * 1024, kind="best-first order", digest=digest, strict_numbers=True)
    checked_labels(labels, path)
    return {label: rank for rank, label in enumerate(labels)}


def read_cases(path, digest=None):
    values = read_json(path, max_bytes=64 * 1024, kind="case list", digest=digest)
    if not isinstance(values, list) or not values or not all(map(valid, values)):
        raise ValueError(f"{path}: expected a nonempty array of printable, trimmed nonempty IDs")
    cases = set(values)
    if len(cases) != len(values):
        raise ValueError(f"{path}: duplicate case ID")
    return cases


def read_run(path, allowed=None, digest=None):
    return _read_runs(path, ("label",), allowed, digest)[0]


def _read_runs(path, columns, allowed, digest):
    fields = {"id", *columns}
    runs = tuple({} for _ in columns)
    with path.open("rb") as stream:
        for n, line in enumerate(stream, 1):
            if digest is not None:
                digest.update(line)
            where = f"{path}:{n}"
            try:
                row = json.loads(line.decode("utf-8"), object_pairs_hook=unique_fields)
            except (ValueError, RecursionError) as exc:
                raise ValueError(f"{where}: invalid UTF-8 JSON or duplicate field") from exc
            if (not isinstance(row, dict) or set(row) != fields
                    or not all(map(valid, row.values()))):
                raise ValueError(f"{where}: expected printable, trimmed nonempty strings: id, {', '.join(columns)}")
            if allowed is not None and any(row[key] not in allowed for key in columns):
                raise ValueError(f"{where}: label not listed in the vocabulary")
            if row["id"] in runs[0]:
                raise ValueError(f"{where}: duplicate id")
            for run, key in zip(runs, columns):
                run[row["id"]] = row[key]
    if not runs[0]:
        raise ValueError(f"{path}: empty run")
    return runs


def change_limit(value):
    if not (value.isascii() and value.isdecimal() and len(value) <= 20):
        raise argparse.ArgumentTypeError("expected a nonnegative integer (up to 20 decimal digits)")
    return int(value)


def compare(before, after, forbidden, cases=None, *, max_changed=None, best_first=None):
    missing = sorted(before.keys() - after.keys())
    added = sorted(after.keys() - before.keys())
    shared = before.keys() & after.keys()
    groups = defaultdict(list)
    for key in sorted(shared):
        if before[key] != after[key]:
            groups[before[key], after[key]].append(key)
    transitions = []
    worsened = 0
    for (a, b), ids in sorted(groups.items()):
        # Check observed transitions only, never materialize all ordered label pairs.
        downgrade = best_first is not None and best_first[b] > best_first[a]
        if downgrade:
            worsened += len(ids)
        transitions.append({"from": a, "to": b, "count": len(ids), "ids": ids,
                            "blocked": downgrade or (a, b) in forbidden})
    changed = sum(t["count"] for t in transitions)
    failed = bool(missing or added or any(t["blocked"] for t in transitions))
    report = {
        "gate": "fail" if failed else "pass",
        "matched": len(shared), "unchanged": len(shared) - changed,
        "changed": changed, "missing": missing, "added": added,
        "transitions": transitions,
    }
    if best_first is not None:
        report["rank_changes"] = {"improved": changed - worsened, "worsened": worsened}
    if max_changed is not None:
        exceeded = changed > max_changed
        report["change_budget"] = {"max_changed": max_changed, "exceeded": exceeded}
        if exceeded:
            report["gate"] = "fail"
    if cases is not None:
        report["inventory"] = {}
        for side, run in (("baseline", before), ("candidate", after)):
            mismatches = {
                "missing": sorted(cases - run.keys()),
                "unexpected": sorted(run.keys() - cases),
            }
            report["inventory"][side] = mismatches
            if any(mismatches.values()):
                report["gate"] = "fail"
    return report


def label_breakdown(before, after):
    baseline, candidate = Counter(before.values()), Counter(after.values())
    unchanged = Counter(label for case, label in before.items() if after.get(case) == label)
    return [
        {"label": label, "baseline": baseline[label], "candidate": candidate[label],
         "unchanged": unchanged[label]}
        for label in sorted(baseline.keys() | candidate.keys())
    ]


def counts_report(report):
    summary = dict(report)
    for kind in ("missing", "added"):
        summary[kind + "_count"] = len(summary.pop(kind))
    if "inventory" in report:
        summary["inventory"] = {
            side: {kind + "_count": len(ids) for kind, ids in mismatches.items()}
            for side, mismatches in report["inventory"].items()
        }
    summary["transitions"] = [
        {key: value for key, value in transition.items() if key != "ids"}
        for transition in report["transitions"]
    ]
    return summary


def render(report, counts_only=False):
    print("{gate} | matched {matched} | unchanged {unchanged} | changed {changed}".format(**report))

    def coverage(section, kind, values):
        value = values[kind + "_count" if counts_only else kind]
        if value:
            print(f"{section}{kind}: {json.dumps(value)}")

    for kind in ("missing", "added"):
        coverage("", kind, report)
    for side, mismatches in report.get("inventory", {}).items():
        for kind in ("missing", "unexpected"):
            coverage(f"inventory {side} ", kind, mismatches)
    if "rank_changes" in report:
        print("rank changes: improved {improved} | worsened {worsened}".format(**report["rank_changes"]))
    if "change_budget" in report:
        budget = report["change_budget"]
        status = "BLOCK" if budget["exceeded"] else "within limit"
        print(f'change budget: {report["changed"]} changed, limit {budget["max_changed"]} ({status})')
    for t in report["transitions"]:
        flag = "BLOCK" if t["blocked"] else "allow"
        line = f'{flag} {json.dumps(t["from"])} -> {json.dumps(t["to"])} ({t["count"]})'
        print(line if counts_only else f'{line}: {json.dumps(t["ids"])}')
    for row in report.get("label_counts", []):
        print(f'label {json.dumps(row["label"])}: baseline {row["baseline"]} | '
              f'candidate {row["candidate"]} | unchanged {row["unchanged"]}')


def read_saved_report(path):
    saved = read_json(path, max_bytes=MAX_SAVED_REPORT_BYTES, kind="saved report", strict_numbers=True)
    audit = saved.get("audit") if isinstance(saved, dict) else None
    if not isinstance(audit, dict) or audit.get("schema") != AUDIT_SCHEMA:
        raise ValueError(f"{path}: expected a saved JSON report from --json --audit")
    return saved


def explain_mismatch(saved, recomputed):
    """Use only fixed input roles; do not print report data or paths."""
    recorded = saved["audit"].get("sha256")
    actual = recomputed["audit"]["sha256"]
    if (not isinstance(recorded, dict)
            or not recorded.keys() <= set(AUDIT_INPUT_ROLES)
            or (recorded.keys() & {"baseline", "candidate", "paired"}) not in ({"baseline", "candidate"}, {"paired"})
            or any(not isinstance(digest, str) or len(digest) != 64
                   or any(ch not in "0123456789abcdef" for ch in digest)
                   for digest in recorded.values())):
        return "saved input fingerprints are missing or invalid"
    differing = [role for role in AUDIT_INPUT_ROLES
                 if recorded.get(role) != actual.get(role)]
    if differing:
        return ("input fingerprints differ for: " + ", ".join(differing)
                + "; check the input files and input options")
    return "input fingerprints match, but the report differs; check replay options and report edits"


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("baseline", type=Path, nargs="?")
    parser.add_argument("candidate", type=Path, nargs="?")
    parser.add_argument("--paired", type=Path, action="append", metavar="FILE",
                        help="read id, baseline and candidate together from one JSONL file instead of two runs")
    parser.add_argument("--deny", nargs=2, action="append", default=[], metavar=("FROM", "TO"),
                        help="fail on this directed change (repeatable)")
    parser.add_argument("--labels", type=Path, action="append", metavar="FILE",
                        help="restrict both runs and rules to a JSON array of labels")
    parser.add_argument("--policy", type=Path, action="append", metavar="FILE",
                        help="read both labels and deny rules from a JSON file")
    parser.add_argument("--best-first", type=Path, action="append", metavar="FILE",
                        help="fail on downgrades using a reviewed JSON array of labels, best to worst (64 KiB max)")
    parser.add_argument("--cases", type=Path, action="append", metavar="FILE",
                        help="require both runs to match a JSON array of case IDs")
    parser.add_argument("--max-changed", type=change_limit, action="append", metavar="N",
                        help="fail if more than N matched cases change labels")
    parser.add_argument("--json", action="store_true", help="print JSON instead of text")
    parser.add_argument("--counts-only", action="store_true", help="report counts without case IDs")
    parser.add_argument("--label-counts", action="store_true",
                        help="include per-label counts for both exports and unchanged cases")
    parser.add_argument("--audit", action="store_true",
                        help="include input SHA-256 digests and explicit deny rules in JSON")
    parser.add_argument("--verify", type=Path, action="append", metavar="REPORT",
                        help="compare a saved audit report against this recomputation")
    args = parser.parse_intermixed_args()
    if args.paired:
        if len(args.paired) != 1:
            parser.error("provide --paired only once")
        if args.baseline or args.candidate:
            parser.error("--paired cannot be combined with positional runs")
    elif not (args.baseline and args.candidate):
        parser.error("provide baseline and candidate or --paired FILE")
    if args.verify:
        if len(args.verify) != 1:
            parser.error("provide --verify only once")
        if not args.json or not args.audit:
            parser.error("--verify requires --json --audit")
    if args.audit and not args.json:
        parser.error("--audit requires --json")
    if args.max_changed and len(args.max_changed) != 1:
        parser.error("provide --max-changed only once")
    if args.policy and (args.labels or args.deny):
        parser.error("--policy cannot be combined with --labels or --deny")
    if args.best_first:
        if len(args.best_first) != 1:
            parser.error("provide --best-first only once")
        if args.policy or args.labels or args.deny:
            parser.error("--best-first cannot be combined with --policy, --labels or --deny")
    digests = {}

    def digest_for(role):
        if not args.audit:
            return None
        digests[role] = sha256()
        return digests[role]

    try:
        saved = read_saved_report(args.verify[0]) if args.verify else None
        ranks = None
        if args.best_first:
            ranks = read_best_first(args.best_first[0], digest_for("best_first"))
            allowed, forbidden = set(ranks), set()
        elif args.policy:
            if len(args.policy) != 1:
                parser.error("provide --policy only once")
            allowed, forbidden = read_policy(args.policy[0], digest_for("policy"))
        else:
            allowed = None
            if args.labels:
                if len(args.labels) != 1:
                    parser.error("provide --labels only once")
                path = args.labels[0]
                allowed = checked_labels(read_json(path, digest=digest_for("labels")), path)
            forbidden = checked_rules(args.deny, "--deny", allowed)
        cases = None
        if args.cases:
            if len(args.cases) != 1:
                parser.error("provide --cases only once")
            cases = read_cases(args.cases[0], digest_for("cases"))
        if args.paired:
            before, after = _read_runs(args.paired[0], ("baseline", "candidate"), allowed, digest_for("paired"))
        else:
            before = read_run(args.baseline, allowed, digest_for("baseline"))
            after = read_run(args.candidate, allowed, digest_for("candidate"))
        report = compare(before, after, forbidden, cases,
                         max_changed=args.max_changed[0] if args.max_changed else None, best_first=ranks)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    if args.audit:
        report["audit"] = {
            "schema": AUDIT_SCHEMA,
            "sha256": {role: digest.hexdigest() for role, digest in digests.items()},
            "cli_deny": sorted(forbidden) if not args.policy else [],
        }
    if args.label_counts:
        report["label_counts"] = label_breakdown(before, after)
    if args.counts_only:
        report = counts_report(report)
    if args.json:
        serialized = json.dumps(report, sort_keys=True)
        # Compare JSON types as well as values: in Python True == 1.
        if saved is not None and json.dumps(saved, sort_keys=True) != serialized:
            print("verification mismatch: " + explain_mismatch(saved, report), file=sys.stderr)
            return 1
        print(serialized)
    else:
        render(report, counts_only=args.counts_only)
    return int(report["gate"] == "fail")


if __name__ == "__main__":
    sys.exit(main())
