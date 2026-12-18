"""Replay a counts-only review handoff with the repository's fictional inputs."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile


EXAMPLES = Path(__file__).resolve().parent
COMMAND = [
    sys.executable, EXAMPLES.parent / "decision_delta.py",
    EXAMPLES / "baseline.jsonl", EXAMPLES / "candidate.jsonl",
    "--policy", EXAMPLES / "policy.json", "--cases", EXAMPLES / "cases.json",
    "--json", "--audit", "--counts-only",
]


def run(cwd, *options):
    return subprocess.run(COMMAND + list(options), cwd=cwd, capture_output=True,
                          encoding="utf-8", timeout=10)


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def main():
    with tempfile.TemporaryDirectory(prefix="decision-delta-review-") as folder:
        directory = Path(folder)
        recorded = run(directory)
        require(recorded.returncode == 1 and recorded.stdout and not recorded.stderr,
                "Expected a blocked comparison with a JSON report.")
        report = json.loads(recorded.stdout)
        require(report["gate"] == "fail" and report["matched"] == 4 and report["changed"] == 2,
                "Unexpected synthetic comparison.")
        require(all("ids" not in move for move in report["transitions"])
                and all(set(side) == {"missing_count", "unexpected_count"}
                        for side in report["inventory"].values())
                and {"missing_count", "added_count"} <= report.keys(),
                "Expected counts-only fields.")
        saved = directory / "review.json"
        saved.write_text(recorded.stdout, encoding="utf-8")
        print("Recorded: 4 cases, 2 changed, gate blocked; case IDs omitted.")

        verified = run(directory, "--verify", saved)
        require(verified.returncode == 1 and verified.stdout == recorded.stdout
                and not verified.stderr, "Expected the same blocked report after verification.")
        print("Verified original: matching blocked report (exit 1, JSON returned).")

        edited = directory / "edited-review.json"
        report["gate"] = "pass"
        edited.write_text(json.dumps(report), encoding="utf-8")
        mismatch = run(directory, "--verify", edited)
        require(mismatch.returncode == 1 and not mismatch.stdout
                and "verification mismatch:" in mismatch.stderr,
                "Expected a verification mismatch with no JSON.")
        print("Verified edited copy: mismatch (exit 1, no JSON returned).")


if __name__ == "__main__":
    main()
