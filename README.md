# Decision Delta

Both OCR runs accepted 2 of 4 scans. Did the same two scans get through?

Decision Delta compares categorical outputs **already recorded** by any two systems.
It joins on case ID and reports which decisions changed. Use a directional rule to
block a specific change without blocking the reverse. No eval runner, model,
credentials, network access, or dependencies beyond Python 3.9+.

## Try it

From the repository root:

```sh
python3 decision_delta.py examples/baseline.jsonl examples/candidate.jsonl --deny review accept
```

```text
fail | matched 4 | unchanged 2 | changed 2
allow "accept" -> "review" (1): ["crop-03"]
BLOCK "review" -> "accept" (1): ["smudge-02"]
```

The **exit code is 1 on purpose**. The synthetic candidate sends a cropped scan
for review but lets a smudged scan skip review. Aggregate acceptance hides the swap.

For a machine-readable comparison without a transition rule:

```sh
python3 decision_delta.py examples/baseline.jsonl examples/candidate.jsonl --json
```

## Input

One UTF-8 JSON object per line, with exactly these fields:

```json
{"id":"smudge-02","label":"review"}
```

- Use stable, unique IDs within each file. Row order doesn't matter.
- Both values must be printable, nonempty strings without surrounding whitespace.
  Matching is exact and case-sensitive. No Unicode normalization.
- Empty files, blank lines, duplicate fields, and repeated IDs are errors.
- Use opaque IDs. Reports include changed, missing and added IDs and changed
  labels, so keep stdout private when working with sensitive records.

## Freeze the gate in CI

Check the baseline and policy into version control together. Keep the reviewed
label list and transition rules in one file so a CI command can't omit a
`--deny` argument. For example, `examples/policy.json` contains:

```json
{
  "labels": ["accept", "review"],
  "deny": [["review", "accept"]]
}
```

Run this as a CI step that stops on any nonzero exit (the example exits 1):

```sh
python3 decision_delta.py examples/baseline.jsonl examples/candidate.jsonl \
  --policy examples/policy.json --json
```

Use the comparator, baseline and policy from the reviewed revision. Only the
candidate JSONL should come from the revision you are evaluating. Letting that
revision supply its own policy or comparator makes this a self-check, not a gate.

The UTF-8 JSON policy can be at most 64 KiB and must have exactly `labels` and
`deny`. `labels` is a nonempty
list of distinct strings. `deny` is a list of distinct `[from, to]` pairs;
use `[]` explicitly if you don't want to deny any changes. The same trimming
and exact-match rules apply as for run input.

Both runs and every rule must use listed labels. For example, `review` →
`accpet` is an input error, not an allowed transition. Unknown labels, invalid
policy files, or combining `--policy` with `--labels` or `--deny` exit 2
without a report. Listed labels don't need to appear in a run.

To supply a label list separately from your `--deny` rules, pass
`--labels examples/labels.json` (a UTF-8 JSON array of strings). Without
`--policy` or `--labels`, any valid label is accepted.

## Gate behavior

| Exit | Meaning |
| --- | --- |
| 0 | Same ID set and no denied changes. Other changes are allowed. |
| 1 | Missing IDs, added IDs, or at least one denied change. |
| 2 | Invalid arguments, invalid records, or unreadable file. Error on stderr, no report. |

Repeat `--deny FROM TO` for multiple rules. Use distinct labels and quote
multiword values. Avoid leading hyphens in rule labels (command-line options).
Rules are literal, not patterns. An unused rule doesn't fail the gate.

`--json` returns one object: `gate` (pass/fail), `matched`, `unchanged`, `changed`,
`missing` (baseline only), `added` (candidate only), and `transitions`.
Only matched IDs count toward unchanged or changed. Each transition groups
one changed label pair with its count, IDs and blocked flag. Pairs and ID lists
sort lexically. Both runs must fit in memory.

A pass doesn't establish accuracy. This checks decision changes against your
policy, not against ground truth.

## Tests

```sh
python3 -m unittest -v
```

MIT licensed. All examples are synthetic.
