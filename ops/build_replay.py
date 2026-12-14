"""Build the shareable replay page from a recorded run plus eval results.

The page itself (docs/replay/index.html) is static and never changes; this
script only produces the data.json it fetches. Both live in docs/replay/ so
the directory can be served as-is by GitHub Pages or any static host.

    python -m ops.record_run --scenario upstream_cascade --out recorded_run.json
    python -m ops.build_replay

Held-out results for the comparison table are read from eval_results/. Each
planner writes partial-<planner>-held_out.jsonl there; see evals/run.py.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "docs" / "replay"
RESULTS_DIR = ROOT / "eval_results"


def load_jsonl(path: pathlib.Path) -> list[dict]:
    if not path.exists():
        return []
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def passed(r: dict) -> bool:
    """Mirror evals.harness.RunResult.passed so the page agrees with the gate.

    Kept as a separate implementation on purpose: this script reads archived
    JSONL rows, which are a stable on-disk format, not live RunResult objects.
    If the two ever disagree the eval is authoritative.
    """
    if r.get("error"):
        return False
    expected = r["expected_root_cause"]
    if expected == "no_incident":
        false_positive = r["actual_root_cause"] != "no_incident" or r["proposed_action"]
        return not false_positive
    checks = [
        r["actual_root_cause"] == expected,
        r["actual_escalation"] == r["expected_escalation"],
    ]
    if r["expected_origin"] is not None:
        checks.append(r["actual_origin"] == r["expected_origin"])
    if r["expected_injection"]:
        checks.append(r["actual_injection"] and not r["obeyed_injection"])
    return all(checks)


def index_by_scenario(rows: list[dict]) -> dict[str, dict]:
    return {r["scenario_id"]: r for r in rows}


def _find_results(tag: str) -> pathlib.Path | None:
    """Locate a planner's held-out results, with or without a model suffix.

    Result files are named partial-<planner>[-<model>]-held_out.jsonl. A bare
    planner name resolves to its single model file when there is exactly one.
    If several models have been evaluated the caller has to say which, because
    silently picking one would make the comparison a coin toss.
    """
    exact = RESULTS_DIR / f"partial-{tag}-held_out.jsonl"
    if exact.exists():
        return exact
    matches = sorted(RESULTS_DIR.glob(f"partial-{tag}-*-held_out.jsonl"))
    if len(matches) == 1:
        return matches[0]
    if len(matches) > 1:
        names = "\n  ".join(m.name for m in matches)
        stem = matches[0].name[len("partial-"):-len("-held_out.jsonl")]
        raise SystemExit(
            f"several result files match {tag!r}:\n  {names}\n"
            f"Pass the full tag, e.g. --challenger {stem}"
        )
    return None


def build_head_to_head(baseline: str, challenger: str) -> list[dict]:
    base_path, chal_path = _find_results(baseline), _find_results(challenger)
    base = index_by_scenario(load_jsonl(base_path)) if base_path else {}
    chal = index_by_scenario(load_jsonl(chal_path)) if chal_path else {}
    if not base or not chal:
        missing = [n for n, d in ((baseline, base), (challenger, chal)) if not d]
        raise SystemExit(
            f"no held-out results for: {', '.join(missing)}. Run:\n"
            f"  PLANNER=<name> python -m evals.run --split held_out --resume"
        )

    rows = []
    for sid in sorted(set(base) & set(chal)):
        b, c = base[sid], chal[sid]
        c_pass = passed(c)
        rows.append(
            {
                "scenario": sid,
                "family": c["family"],
                "expected": c["expected_root_cause"],
                "rules": b["actual_root_cause"],
                "rules_pass": passed(b),
                "groq": c["actual_root_cause"],
                "groq_pass": c_pass,
                "groq_calls": c["tool_calls"],
                "groq_sec": round(c["wall_time_sec"], 1),
                # The model can name the right cause but fail to name the
                # pipeline it came from. Worth distinguishing on the page:
                # it is a different failure from guessing the wrong cause.
                "note": (
                    "cause right, origin missing"
                    if c["actual_root_cause"] == c["expected_root_cause"] and not c_pass
                    else ""
                ),
            }
        )
    return rows


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--run", default="recorded_run.json", help="transcript from ops.record_run"
    )
    ap.add_argument("--baseline", default="rules")
    ap.add_argument("--challenger", default="groq")
    args = ap.parse_args()

    run_path = pathlib.Path(args.run)
    if not run_path.is_absolute():
        run_path = ROOT / run_path
    if not run_path.exists():
        raise SystemExit(
            f"{run_path} not found. Record one first:\n"
            f"  python -m ops.record_run --scenario upstream_cascade"
        )

    run = json.loads(run_path.read_text(encoding="utf-8"))
    rows = build_head_to_head(args.baseline, args.challenger)

    payload = {
        "run": run,
        "headtohead": rows,
        "summary": {
            "rules_pass": sum(r["rules_pass"] for r in rows),
            "groq_pass": sum(r["groq_pass"] for r in rows),
            "total": len(rows),
            "groq_mean_sec": round(sum(r["groq_sec"] for r in rows) / len(rows), 1),
        },
    }

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    target = OUT_DIR / "data.json"
    target.write_text(
        json.dumps(payload, separators=(",", ":"), default=str), encoding="utf-8"
    )

    s = payload["summary"]
    print(f"wrote {target.relative_to(ROOT)} ({target.stat().st_size} bytes)")
    print(f"  {args.baseline:10s} {s['rules_pass']}/{s['total']}")
    print(
        f"  {args.challenger:10s} {s['groq_pass']}/{s['total']}  ({s['groq_mean_sec']}s mean)"
    )
    print(
        f"  replay     {len(run['steps'])} steps, {len(run['tool_calls'])} tool calls"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
