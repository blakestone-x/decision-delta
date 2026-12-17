"""Compare two recorded sets of categorical decisions. No model calls."""

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path


def valid(value):
    return (isinstance(value, str) and bool(value)
            and value.isprintable() and value == value.strip())


def unique_fields(pairs):
    record = dict(pairs)
    if len(record) != len(pairs):
        raise ValueError("duplicate field")
    return record


def read_run(path):
    labels = {}
    with path.open("rb") as stream:
        for n, line in enumerate(stream, 1):
            where = f"{path}:{n}"
            try:
                row = json.loads(line.decode("utf-8"), object_pairs_hook=unique_fields)
            except (ValueError, RecursionError) as exc:
                raise ValueError(f"{where}: invalid UTF-8 JSON or duplicate field") from exc
            if (not isinstance(row, dict) or set(row) != {"id", "label"}
                    or not all(map(valid, row.values()))):
                raise ValueError(f"{where}: expected printable, trimmed nonempty strings: id, label")
            if row["id"] in labels:
                raise ValueError(f"{where}: duplicate id")
            labels[row["id"]] = row["label"]
    if not labels:
        raise ValueError(f"{path}: empty run")
    return labels


def compare(before, after, forbidden):
    missing = sorted(before.keys() - after.keys())
    added = sorted(after.keys() - before.keys())
    shared = before.keys() & after.keys()
    groups = defaultdict(list)
    for key in sorted(shared):
        if before[key] != after[key]:
            groups[before[key], after[key]].append(key)
    transitions = [
        {"from": a, "to": b, "count": len(ids), "ids": ids,
         "blocked": (a, b) in forbidden}
        for (a, b), ids in sorted(groups.items())
    ]
    changed = sum(t["count"] for t in transitions)
    failed = bool(missing or added or any(t["blocked"] for t in transitions))
    return {
        "gate": "fail" if failed else "pass",
        "matched": len(shared), "unchanged": len(shared) - changed,
        "changed": changed, "missing": missing, "added": added,
        "transitions": transitions,
    }


def render(report):
    print("{gate} | matched {matched} | unchanged {unchanged} | changed {changed}".format(**report))
    for kind in ("missing", "added"):
        if report[kind]:
            print(f"{kind}: {json.dumps(report[kind])}")
    for t in report["transitions"]:
        flag = "BLOCK" if t["blocked"] else "allow"
        print(f'{flag} {json.dumps(t["from"])} -> {json.dumps(t["to"])}'
              f' ({t["count"]}): {json.dumps(t["ids"])}')


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--deny", nargs=2, action="append", default=[], metavar=("FROM", "TO"),
                        help="fail on this directed change (repeatable)")
    parser.add_argument("--json", action="store_true", help="print JSON instead of text")
    args = parser.parse_args()
    forbidden = set()
    for a, b in args.deny:
        if not valid(a) or not valid(b) or a == b:
            parser.error("--deny requires two distinct, printable, trimmed nonempty labels")
        forbidden.add((a, b))
    try:
        report = compare(read_run(args.baseline), read_run(args.candidate), forbidden)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    if args.json:
        print(json.dumps(report, sort_keys=True))
    else:
        render(report)
    return int(report["gate"] == "fail")


if __name__ == "__main__":
    sys.exit(main())
