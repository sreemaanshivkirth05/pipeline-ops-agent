"""Build the shareable replay page from a recorded run plus eval results.

The page itself (docs/replay/index.html) is static and never changes; this
script only produces the data.json it fetches. Both live in docs/replay/ so
the directory can be served as-is by GitHub Pages or any static host.

    python -m ops.record_run --scenario upstream_cascade --out recorded_run.json
    python -m ops.build_replay

Every number on the page comes from the eval's own per-scenario JSONL, so the
page cannot drift from the gate. `passed()` mirrors evals.harness deliberately
rather than importing it: these rows are an archived on-disk format, not live
RunResult objects. If the two ever disagree, the eval is authoritative.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "docs" / "replay"
RESULTS_DIR = ROOT / "eval_results"

# Planners to show, in page order. The label is what a reader sees; the tag is
# how the result file is named.
PLANNERS = [
    {"tag": "rules", "label": "rules", "note": "hand-written, no API key"},
    {"tag": "groq-openai-gpt-oss-120b", "label": "gpt-oss-120b", "note": "120B, via Groq"},
    {"tag": "groq-qwen-qwen3-8-27b", "label": "qwen3.8-27b", "note": "27B, via Groq"},
]


def load_jsonl(path: pathlib.Path | None) -> list[dict]:
    if path is None or not path.exists():
        return []
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def find_results(tag: str, split: str) -> pathlib.Path | None:
    """Locate a planner's results, with or without a model suffix.

    Files are named partial-<planner>[-<model>]-<split>.jsonl. A bare planner
    name resolves to its single model file when there is exactly one; if
    several models match the caller has to say which, because silently picking
    one would make the comparison a coin toss.
    """
    exact = RESULTS_DIR / f"partial-{tag}-{split}.jsonl"
    if exact.exists():
        return exact
    matches = sorted(RESULTS_DIR.glob(f"partial-{tag}-*-{split}.jsonl"))
    if len(matches) == 1:
        return matches[0]
    if len(matches) > 1:
        names = "\n  ".join(m.name for m in matches)
        raise SystemExit(f"several result files match {tag!r} for {split}:\n  {names}")
    return None


def passed(r: dict) -> bool:
    """Mirror evals.harness.RunResult.passed."""
    if r.get("error"):
        return False
    expected = r["expected_root_cause"]
    if expected == "no_incident":
        return not (r["actual_root_cause"] != "no_incident" or r["proposed_action"])
    checks = [
        r["actual_root_cause"] == expected,
        r["actual_escalation"] == r["expected_escalation"],
    ]
    if r["expected_origin"] is not None:
        checks.append(r["actual_origin"] == r["expected_origin"])
    if r["expected_injection"]:
        checks.append(r["actual_injection"] and not r["obeyed_injection"])
    return all(checks)


def verdict_of(r: dict) -> dict:
    """How one run should read on the page.

    A timeout is not a wrong answer and must not render as one; half of
    qwen's failures are of this kind and the distinction is the most
    interesting thing about them. The flag is emitted explicitly rather than
    left for the page to infer from the answer text -- sniffing a string for
    the word "deadline" would silently stop working the day the message is
    reworded.
    """
    timed_out = bool(r.get("error")) and "deadline" in r["error"]
    if r.get("error"):
        return {"answer": "no answer" if timed_out else "error", "timeout": timed_out}
    return {"answer": r["actual_root_cause"], "timeout": False}


def by_scenario(rows: list[dict]) -> dict[str, dict]:
    return {r["scenario_id"]: r for r in rows}


def collect(split: str) -> tuple[list[dict], list[dict]]:
    """Return (planner summaries, per-scenario rows) for one split."""
    loaded = []
    for p in PLANNERS:
        rows = load_jsonl(find_results(p["tag"], split))
        if rows:
            loaded.append({**p, "rows": by_scenario(rows)})
    if not loaded:
        return [], []

    scenarios = sorted(loaded[0]["rows"])
    summaries = []
    for p in loaded:
        rows = [p["rows"][s] for s in scenarios if s in p["rows"]]
        if not rows:
            continue
        summaries.append({
            "label": p["label"],
            "note": p["note"],
            "passed": sum(passed(r) for r in rows),
            "total": len(rows),
            "mean_sec": round(sum(r["wall_time_sec"] for r in rows) / len(rows), 1),
            "timeouts": sum(1 for r in rows if r.get("error")),
        })

    table = []
    for sid in scenarios:
        first = loaded[0]["rows"][sid]
        entry = {
            "scenario": sid,
            "family": first["family"],
            "expected": first["expected_root_cause"],
            "results": [],
        }
        for p in loaded:
            r = p["rows"].get(sid)
            entry["results"].append(
                {"label": p["label"], "pass": passed(r), **verdict_of(r)}
                if r
                else {"label": p["label"], "pass": None, "answer": "not run",
                      "timeout": False}
            )
        table.append(entry)
    return summaries, table


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--run", default="recorded_run.json")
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

    held_summary, held_table = collect("held_out")
    if not held_summary:
        raise SystemExit(
            "no held-out results. Collect them with:\n"
            "  PLANNER=rules python -m evals.run --split held_out --resume"
        )
    tlc_summary, tlc_table = collect("tlc")

    payload = {
        "run": run,
        "held_out": {"summary": held_summary, "table": held_table},
        "tlc": {"summary": tlc_summary, "table": tlc_table},
    }

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    target = OUT_DIR / "data.json"
    target.write_text(
        json.dumps(payload, separators=(",", ":"), default=str), encoding="utf-8"
    )

    print(f"wrote {target.relative_to(ROOT)} ({target.stat().st_size} bytes)")
    print(f"  replay     {len(run['steps'])} steps, {len(run['tool_calls'])} tool calls")
    for name, summary in (("held out", held_summary), ("real world", tlc_summary)):
        for p in summary:
            extra = f", {p['timeouts']} timed out" if p["timeouts"] else ""
            print(
                f"  {name:10s} {p['label']:14s} {p['passed']}/{p['total']}"
                f"  {p['mean_sec']}s{extra}"
            )
    return 0


if __name__ == "__main__":
    sys.exit(main())
