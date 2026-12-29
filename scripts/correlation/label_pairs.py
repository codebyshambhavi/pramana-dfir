"""Label event pairs from real evidence, then measure and tune the engine.

    python scripts/correlation/label_pairs.py sample mail.pst conn.log -o pairs.csv
    #   open pairs.csv, fill the "label" column: 1 = linked, 0 = not linked
    python scripts/correlation/label_pairs.py tune   pairs.csv mail.pst conn.log
    python scripts/correlation/label_pairs.py report pairs.csv mail.pst conn.log --t-review 0.30

Pass the same evidence files to every command. ``tune`` only reads the ``dev``
half; ``report`` only reads the ``test`` half. Run ``report`` once, at the end.

Pairs are sampled by group (both engines, one engine, neither) so that there are
enough linked examples to learn from. Each row stores how many real pairs it
stands for, and precision/recall are weighted by that.

pairs.csv contains message text: never commit it.
"""
from __future__ import annotations

import argparse
import copy
import csv
import json
import random
import sys
from itertools import combinations
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for path in (ROOT, ROOT / "evidence-engine"):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

from intelligence.correlate import correlate_events
from intelligence.correlation import correlate_relationships, load_registry, load_registry_from_dict

REGISTRY_JSON = ROOT / "intelligence" / "correlation" / "registry_v1.json"
CASE_ID = "LABELLING"
COLUMNS = ["pair_id", "split", "label", "a_time", "a_source", "a_who", "a_what",
           "b_time", "b_source", "b_who", "b_what", "stratum", "weight", "event_a", "event_b"]


def load_events(files: list[str]) -> tuple[list[dict], dict]:
    from parsers import parse_evidence

    events, context, seen = [], {}, set()
    for number, name in enumerate(files, 1):
        evidence_id = f"EVID-{number:03d}"
        for event in parse_evidence(name, CASE_ID):
            # The same mail sits in the sender's and every recipient's export. Keep one copy,
            # or "is this message linked to itself" would fill the labels and inflate recall.
            message_id = str((event.get("raw") or {}).get("message_id") or "").strip("<> ").casefold()
            if message_id:
                if message_id in seen:
                    continue
                seen.add(message_id)
            event["evidence_id"] = evidence_id
            events.append(event)
        # You are labelling your own untampered files.
        context[evidence_id] = {"status": "ACTIVE", "verify_state": "VERIFIED"}
    return events, context


def key(a: str, b: str) -> tuple[str, str]:
    return (a, b) if a < b else (b, a)


def new_links(events, context, registry) -> set[tuple[str, str]]:
    result = correlate_relationships(events, registry, evidence_context=context)
    return {key(r["source_event_id"], r["target_event_id"]) for r in result.relationships}


def old_links(events) -> set[tuple[str, str]]:
    return {key(c.source_event_id, c.target_event_id) for c in correlate_events(events)[1]}


def describe(event: dict) -> dict[str, str]:
    raw = event.get("raw") or {}
    what = " | ".join(str(x) for x in (
        event.get("action"), raw.get("subject") or event.get("object"),
        "to " + ", ".join(str(r.get("address") or r.get("name")) for r in raw.get("to") or [] if isinstance(r, dict)) if raw.get("to") else None,
        " ".join(str(raw.get("body_plain") or "").split())[:120],
        ", ".join(str(a.get("filename") or a.get("name")) for a in raw.get("attachments") or [] if isinstance(a, dict)),
    ) if x)
    return {"time": str(event.get("timestamp")), "source": str(event.get("source")),
            "who": str(event.get("actor") or ""), "what": what[:400]}


def sample(args) -> None:
    events, context = load_events(args.files)
    by_id = {e["event_id"]: e for e in events}
    every = {key(a, b) for a, b in combinations(by_id, 2)}
    new, old = new_links(events, context, load_registry()), old_links(events)
    strata = {"both": new & old, "new_only": new - old, "old_only": old - new, "neither": every - new - old}
    rng = random.Random(args.seed)
    # Equal share per group; a small group gives its unused share to the others.
    order = sorted(strata, key=lambda s: len(strata[s]))
    left, rows = args.n, []
    for index, name in enumerate(order):
        pool = sorted(strata[name])
        take = min(len(pool), left // (len(order) - index))
        left -= take
        for number, (a, b) in enumerate(rng.sample(pool, take)):
            if rng.random() < 0.5:
                a, b = b, a
            left_side, right_side = describe(by_id[a]), describe(by_id[b])
            rows.append({"split": "dev" if number % 2 == 0 else "test", "label": "",
                         **{f"a_{k}": v for k, v in left_side.items()},
                         **{f"b_{k}": v for k, v in right_side.items()},
                         "stratum": name, "weight": round(len(pool) / take, 4), "event_a": a, "event_b": b})
        print(f"{name:9} {len(pool):>8} pairs, sampled {take}")
    rng.shuffle(rows)  # so the labeller cannot guess the group from the order
    with open(args.output, "x", newline="", encoding="utf-8") as stream:  # never overwrite labels
        writer = csv.DictWriter(stream, COLUMNS)
        writer.writeheader()
        for number, row in enumerate(rows, 1):
            writer.writerow({"pair_id": number, **row})
    print(f"wrote {len(rows)} pairs to {args.output}. Label without looking at the stratum column.")


def read_labels(name: str, split: str, event_ids: set[str]) -> list[tuple[tuple[str, str], bool, float]]:
    out = []
    with open(name, newline="", encoding="utf-8-sig") as stream:
        for row in csv.DictReader(stream):
            if row["split"] != split:
                continue
            if row["label"].strip() not in {"0", "1"}:
                raise SystemExit(f"pair_id {row['pair_id']}: label must be 0 or 1, got {row['label']!r}")
            if not {row["event_a"], row["event_b"]} <= event_ids:
                raise SystemExit("event IDs do not match: pass the same evidence files used for 'sample'")
            out.append((key(row["event_a"], row["event_b"]), row["label"].strip() == "1", float(row["weight"])))
    return out


def score(labels, predicted: set) -> str:
    tp = sum(w for pair, truth, w in labels if truth and pair in predicted)
    fp = sum(w for pair, truth, w in labels if not truth and pair in predicted)
    fn = sum(w for pair, truth, w in labels if truth and pair not in predicted)
    raw = [sum(1 for pair, truth, _ in labels if truth == t and (pair in predicted) == p)
           for t, p in ((True, True), (False, True), (True, False))]
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    show = lambda x: "  n/a" if x is None else f"{x:5.0%}"
    return f"precision {show(precision)}  recall {show(recall)}   (sampled: tp={raw[0]} fp={raw[1]} fn={raw[2]})"


def registry_with(t_review: float | None):
    if t_review is None:
        return load_registry()
    document = json.loads(REGISTRY_JSON.read_text(encoding="utf-8"))
    document = copy.deepcopy(document)
    document["thresholds"]["T_REVIEW"]["value"] = t_review
    return load_registry_from_dict(document)


def tune(args) -> None:
    events, context = load_events(args.files)
    labels = read_labels(args.pairs, "dev", {e["event_id"] for e in events})
    print(f"dev half: {len(labels)} pairs, {sum(t for _, t, _ in labels)} linked")
    print(f"old engine      {score(labels, old_links(events))}")
    for value in (0.15, 0.20, 0.25, 0.30, 0.35, 0.40, 0.45, 0.50):
        print(f"T_REVIEW={value:.2f}   {score(labels, new_links(events, context, registry_with(value)))}")


def report(args) -> None:
    events, context = load_events(args.files)
    labels = read_labels(args.pairs, "test", {e["event_id"] for e in events})
    registry = registry_with(args.t_review)
    print(f"test half: {len(labels)} pairs, {sum(t for _, t, _ in labels)} linked, T_REVIEW={registry.t_review}")
    print(f"old engine   {score(labels, old_links(events))}")
    print(f"new engine   {score(labels, new_links(events, context, registry))}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    one = commands.add_parser("sample")
    one.add_argument("files", nargs="+")
    one.add_argument("-o", "--output", default="pairs.csv")
    one.add_argument("-n", type=int, default=100)
    one.add_argument("--seed", type=int, default=7)
    one.set_defaults(run=sample)
    for name, function in (("tune", tune), ("report", report)):
        one = commands.add_parser(name)
        one.add_argument("pairs")
        one.add_argument("files", nargs="+")
        one.set_defaults(run=function)
        if name == "report":
            one.add_argument("--t-review", type=float)
    args = parser.parse_args()
    args.run(args)


if __name__ == "__main__":
    main()
