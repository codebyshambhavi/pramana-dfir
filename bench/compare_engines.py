"""Link precision/recall of the registry engine on the synthetic benchmark.

Usage:  python bench/compare_engines.py [--misses]

The old engine's figures are read from bench/results/results.json (regenerate
with ``make bench``). Synthetic data: this is not real-world accuracy. Tune on
the ``dev`` split only; ``held-out`` is for reporting.
"""
from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for path in (ROOT, ROOT / "evidence-engine", ROOT / "backend"):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

from bench.gen.simulator import SCENARIO_DIR, generate
from bench.metrics import _pairs
from bench.run import _parse_scenario_events
from intelligence.correlation import correlate_relationships, evaluate_anchors, load_registry, score_pair


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--misses", action="store_true", help="explain missed true links (dev split only)")
    args = parser.parse_args()
    registry = load_registry()
    totals: dict[str, list[int]] = {}
    with tempfile.TemporaryDirectory() as temp:
        truth = generate(SCENARIO_DIR, Path(temp), ground_truth_path=None)
        for scenario in truth["scenarios"]:
            name, split = scenario["scenario_id"], scenario["split"]
            events = _parse_scenario_events(name, Path(temp), scenario["evidence_files"])
            # Freshly generated, untampered files.
            context = {e["evidence_id"]: {"status": "ACTIVE", "verify_state": "VERIFIED"} for e in events}
            result = correlate_relationships(events, registry, evidence_context=context)
            ref = {e["event_id"]: e["artifact_ref"] for e in events}
            found = _pairs((ref[r["source_event_id"]], ref[r["target_event_id"]]) for r in result.relationships)
            expected = _pairs(scenario["true_links"])
            total = totals.setdefault(split, [0, 0, 0])
            total[0] += len(found & expected)
            total[1] += len(found)
            total[2] += len(expected)
            if args.misses and split == "dev":
                by_ref = {e["artifact_ref"]: e for e in events}
                for a, b in sorted(expected - found):
                    x, y = by_ref[a], by_ref[b]
                    anchors = [z.status for z in evaluate_anchors(x, y, registry, evidence_context=context)]
                    scored = score_pair(x, y, registry, events=events, evidence_context=context)
                    signals = {c["parameter_id"]: round(c["contribution"], 3)
                               for c in scored["feature_contributions"] if c.get("contribution")}
                    print(f"{name} MISSED {a} <-> {b}: score={scored['score']:.3f} anchors={anchors} {signals}")

    results = json.loads((ROOT / "bench" / "results" / "results.json").read_text(encoding="utf-8"))
    print(f"{'split':10} {'engine':8} {'precision':>12} {'recall':>10}")
    for split, (hits, found, expected) in sorted(totals.items()):
        old = results["aggregate"][split]["PRAMANA"]["metrics"]
        fmt = lambda n, d: f"{n}/{d}"
        p, r = old["link_precision"], old["link_recall"]
        print(f"{split:10} {'old':8} {fmt(p['numerator'], p['denominator']):>12} {fmt(r['numerator'], r['denominator']):>10}")
        print(f"{split:10} {'new':8} {fmt(hits, found):>12} {fmt(hits, expected):>10}")


if __name__ == "__main__":
    main()
