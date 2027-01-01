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

For separate runs, use one UTF-8 JSON object per line with exactly these fields:

```json
{"id":"smudge-02","label":"review"}
```

- Use stable, unique IDs within each file. Row order doesn't matter.
- Both values must be printable, nonempty strings without surrounding whitespace.
  Matching is exact and case-sensitive. No Unicode normalization.
- Empty files, blank lines, duplicate fields, and repeated IDs are errors.
- Use opaque IDs. Reports include changed, missing and added IDs and changed
  labels, so keep stdout private when working with sensitive records.

### Compare a paired export

Both runs overrode the first transcript. Did they pick the same alternative?
With a fixed candidate list, compare rank IDs instead of the action. From the
repository root, use a new filename for this example:

```sh
printf '%s\n' '{"id":"case-01","baseline":"h2","candidate":"h3"}' > ranks.jsonl
python3 decision_delta.py --paired ranks.jsonl --max-changed 0
```

The gate exits **1**: two overrides, one rank change (`h2` → `h3`). This
doesn't tell you which transcript is correct.

Use `--paired FILE` **instead of** both positional runs. Each UTF-8 JSONL
row must contain exactly `id`, `baseline` and `candidate`, with both labels
present. The same validation rules apply. Options such as
`--deny h2 h3`, `--policy` and `--max-changed` work as for separate runs.
Both sides necessarily have the same IDs. Use an independently reviewed
`--cases` list to catch cases missing from both.

## Block a downgrade

Both synthetic runs have one clip with one word edit and one with two or
more. A rule like `--deny exact inexact` on binary labels would miss the
swap: neither clip was exact. Use the producer's more detailed labels
and a reviewed order, best first: `["exact", "one-edit", "two-plus"]`.

```sh
python3 decision_delta.py --paired examples/edit-bands.jsonl --best-first examples/best-first.json
```

```text
fail | matched 2 | unchanged 0 | changed 2
rank changes: improved 1 | worsened 1
BLOCK "one-edit" -> "two-plus" (1): ["clip-01"]
allow "two-plus" -> "one-edit" (1): ["clip-02"]
```

Any move to a later label blocks (exit **1**). Improvements are allowed
but cannot offset a downgrade. Decision Delta never scores transcripts.
For Jev's binary export, use a separate order `["exact", "inexact"]`,
not this three-band file.

Supply `--best-first` once: a nonempty UTF-8 JSON array of distinct valid
labels (64 KiB maximum). Both runs must use listed labels. Don't combine
it with `--policy`, `--deny` or `--labels`. You can still use `--cases` and
`--max-changed`; improvements count toward the change budget. JSON adds
`rank_changes` with `improved` and `worsened` counts for matched IDs.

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
If you use a paired export, assemble it in a trusted step so the candidate
cannot supply its own baseline.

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
`--policy`, `--labels` or `--best-first`, any valid label is accepted.

## Check both exports against a reviewed case list

Two exports can omit the same case and still agree with each other. To catch
that, keep an independently reviewed case list. For example, check in
`examples/cases.json` alongside the policy and run:

```sh
python3 decision_delta.py examples/baseline.jsonl examples/candidate.jsonl \
  --policy examples/policy.json --cases examples/cases.json --json
```

The case list is a UTF-8 JSON array (at most 64 KiB) of distinct, valid case IDs.
It cannot be empty. Order doesn't matter. Use the reviewed file, not a list
generated from either export. Both exports must match the list exactly.

A mismatch on either side fails the gate (exit 1). With `--cases`, JSON adds
`inventory.baseline` and `inventory.candidate`, each with sorted `missing`
and `unexpected` ID lists relative to the case list. The top-level `missing`
and `added` still compare the two exports to each other. Text mode lists any
inventory mismatches. Invalid inventory files exit 2 with no report.

This checks ID coverage only. It can't verify where the files came from or
whether the recorded decisions are accurate.

## Gate behavior

| Exit | Meaning |
| --- | --- |
| 0 | Same ID set, no inventory mismatch (if supplied), no denied changes, and within the change budget (if supplied). |
| 1 | Missing IDs, added IDs, an inventory mismatch, a denied change, or a change budget exceeded. |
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

## Limit overall decision churn

A directed rule says which moves are forbidden. If the allowed moves still
need a limit, add `--max-changed N` to the reviewed CI command. In this
example both moves are allowed, but two changed decisions exceed a budget of
one (exit 1):

```sh
python3 decision_delta.py examples/baseline.jsonl examples/candidate.jsonl \
  --max-changed 1 --counts-only
```

The limit counts matched IDs whose label changed, not transition groups.
Missing and added IDs still fail the gate separately. A count equal to the
limit passes this check; zero requires no matched label changes. A budget
cannot override denied transitions or coverage failures. Supply the option
once with a nonnegative integer (up to 20 decimal digits). Omit it for the
original behavior and output.

Text reports the observed count and limit. JSON adds
`change_budget: {"max_changed": N, "exceeded": true|false}` only when requested,
including in counts-only output. Use the same limit when verifying a saved
report; the full report comparison includes it even when the verdict is
unchanged.

## Report counts without case IDs

If logs should not contain case IDs, add `--counts-only`. It works in text and
JSON and leaves the comparison and exit code unchanged:

```sh
python3 decision_delta.py examples/baseline.jsonl examples/candidate.jsonl \
  --policy examples/policy.json --cases examples/cases.json --counts-only
```

JSON replaces the `missing` and `added` arrays with `missing_count` and
`added_count`, and inventory arrays (if present) with `missing_count` and
`unexpected_count` on each side. Transitions keep their labels, count and blocked
flag, but omit the `ids` array. Text shows counts instead of populated ID lists.

This omits IDs from report fields only. It does not remove sensitive labels,
paths from error messages, or audit fingerprints (if requested). Review what
you log separately.

## See how many cases each label represents

A transition shows that a case changed, but not how common its starting
label was. Add `--label-counts` to see how often each label appears, including
cases whose decision didn't change:

```sh
python3 decision_delta.py examples/baseline.jsonl examples/candidate.jsonl \
  --policy examples/policy.json --counts-only --label-counts
```

Text adds one line per observed label. JSON adds `label_counts`, an array sorted
by label with `label`, `baseline`, `candidate`, and `unchanged` fields. Baseline
and candidate counts include all rows in their respective exports, even
unmatched cases. `unchanged` counts only matched IDs with the same label in
both. Labels absent from both files are omitted. The comparison and exit
status do not change.

## Record which inputs were reviewed

Two comparisons can yield identical verdicts and transition lists even when the
unchanged decisions came from different exports. Add `--audit` to a JSON
comparison to tell which bytes produced the report:

```sh
python3 decision_delta.py examples/baseline.jsonl examples/candidate.jsonl \
  --policy examples/policy.json --cases examples/cases.json --json --audit
```

The additional `audit` object contains:

- `schema`: `decision-delta/audit-v1`.
- `sha256`: lowercase hex digests of the exact bytes read and parsed, keyed by
  role. Separate runs use `baseline` and `candidate`; a paired export uses
  one `paired` digest for the entire file. `policy`, `labels`, `best_first` and
  `cases` appear only when those files were supplied. Omitted inputs have no
  entry; an empty file is still an error.
- `cli_deny`: the distinct, lexically sorted directional pairs supplied via
  `--deny`. Rules from `--policy` are accounted for by that file's digest instead.

File names and paths are not included. Whitespace, line-ending or row-order
changes alter the digest even if the verdict stays the same. The audit object
does not alter exit codes or gate policy. Keep the files and a trusted copy of
the JSON if you want to verify the comparison later.

## Verify a saved report

For a review handoff without case IDs, start with:

```sh
python3 examples/review_handoff.py
```

The synthetic example makes a counts-only audit, verifies the original, then
changes the saved verdict and verifies the edited copy. Both verifications
exit 1: the original returns a **matching blocked report** on stdout, while
the edited copy returns **only a mismatch diagnostic** on stderr. It uses a
temporary directory and leaves no reports in your project.

Re-run the same comparison and options, plus `--verify REPORT`. This requires
`--json --audit`; the saved report must be valid UTF-8 JSON and at most 16 MiB.
For a paired audit, repeat `--paired FILE` with the exact original bytes.
Two equivalent separate runs won't match `audit.sha256.paired`.
For larger reports, consider saving with `--counts-only` in the first place.

```sh
# From the repository root, choose a new output filename and keep options identical.
# The fictional comparison blocks (exit 1) but still produces JSON.
python3 decision_delta.py examples/baseline.jsonl examples/candidate.jsonl \
  --policy examples/policy.json --json --audit --counts-only > review.json
python3 decision_delta.py examples/baseline.jsonl examples/candidate.jsonl \
  --policy examples/policy.json --json --audit --counts-only --verify review.json
```

Keep the reviewed inputs and options available to the reviewer through your
normal private workflow; the counts-only report alone cannot be verified.
It still contains labels and input digests. Omitting case IDs does not make
it safe to share publicly.

Verification compares the entire recomputed report, not just the hashes.
JSON whitespace and object-key order don't matter; field names, value types,
and array order do. A match prints the recomputed report and returns its
ordinary gate exit code: 0 for pass, 1 for block. A mismatch also returns 1,
but prints only a diagnostic on stderr. The diagnostic identifies which
input roles have different fingerprints, including omitted or newly supplied
policy, labels, best-first order, or cases files. If all input fingerprints match, check the
replay flags and whether the saved report was edited. The diagnostic doesn't
print paths, fingerprints, labels, or case IDs. Invalid inputs, unreadable or
invalid JSON, and unsupported audit schemas return 2. Verification doesn't
write files or authenticate who ran the comparison or where the inputs came
from.

## Tests

```sh
python3 -m unittest -v
```

MIT licensed. All examples are synthetic.
