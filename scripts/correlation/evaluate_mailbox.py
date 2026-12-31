"""Tune on half of a labelled mailbox and report on the other half.

    python scripts/correlation/evaluate_mailbox.py mailbox.mbox answer_key_pairs.csv

The key has columns message_id_1, message_id_2, linked (1 or 0). Pairs are split
in half at random, separately for linked and unlinked pairs. The review cut-off
is chosen on the dev half only.

"direct" counts a pair as linked when the engine links those two events.
"grouped" also counts pairs joined through other events (A-B and B-C gives A-C),
which is how an incident is assembled. One wrong link can merge two groups.

The two halves share emails, so this is not a test on unseen mail.
"""
from __future__ import annotations

import argparse
import csv
import random
import sys
from itertools import combinations
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from label_pairs import key, load_events, new_links, old_links, registry_with  # noqa: E402

CUTOFFS = (0.15, 0.20, 0.25, 0.30, 0.35, 0.40, 0.45, 0.50)


def read_key(path: str, events: list[dict]) -> dict[tuple[str, str], bool]:
    ids = {str(e["raw"].get("message_id") or "").strip("<> ").casefold(): e["event_id"] for e in events}
    labels = {}
    with open(path, newline="", encoding="utf-8-sig") as stream:
        for row in csv.DictReader(stream):
            a, b = (row[c].strip("<> ").casefold() for c in ("message_id_1", "message_id_2"))
            if a not in ids or b not in ids:
                raise SystemExit(f"the key names a message that is not in the mailbox: {a} / {b}")
            if row["linked"].strip() not in {"0", "1"}:
                raise SystemExit(f"linked must be 0 or 1, got {row['linked']!r}")
            labels[key(ids[a], ids[b])] = row["linked"].strip() == "1"
    return labels


def split(labels: dict, seed: int) -> tuple[list, list]:
    rng, dev, test = random.Random(seed), [], []
    for wanted in (True, False):
        pairs = sorted(p for p, linked in labels.items() if linked == wanted)
        rng.shuffle(pairs)
        dev += pairs[::2]
        test += pairs[1::2]
    return dev, test


def grouped(links: set) -> set:
    parent: dict[str, str] = {}

    def root(x: str) -> str:
        while parent.setdefault(x, x) != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for a, b in links:
        parent[root(a)] = root(b)
    groups: dict[str, list[str]] = {}
    for x in list(parent):
        groups.setdefault(root(x), []).append(x)
    return {key(a, b) for members in groups.values() for a, b in combinations(members, 2)}


def counts(pairs: list, labels: dict, predicted: set) -> tuple[int, int, int]:
    hits = sum(labels[p] and p in predicted for p in pairs)
    return hits, sum(p in predicted for p in pairs), sum(labels[p] for p in pairs)


def f1(c: tuple[int, int, int]) -> float:
    return 2 * c[0] / (c[1] + c[2]) if c[1] + c[2] else 0.0


def show(c: tuple[int, int, int]) -> str:
    hits, found, expected = c
    precision = f"{hits / found:.0%}" if found else "n/a"
    return f"precision {precision:>4} ({hits}/{found})   recall {hits / max(expected, 1):>4.0%} ({hits}/{expected})"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("mailbox")
    parser.add_argument("answer_key")
    parser.add_argument("--seed", type=int, default=7)
    args = parser.parse_args()

    events, context = load_events([args.mailbox])
    labels = read_key(args.answer_key, events)
    dev, test = split(labels, args.seed)
    links = {c: new_links(events, context, registry_with(c)) for c in CUTOFFS}
    old = old_links(events)
    print(f"{len(events)} messages, {len(labels)} labelled pairs, {sum(labels.values())} linked; "
          f"dev {len(dev)}, test {len(test)}")

    modes = {"direct": lambda x: x, "grouped": grouped}
    for name, mode in modes.items():
        predicted = {c: mode(links[c]) for c in CUTOFFS}
        # Best F1 on dev; among ties keep the cut-off closest to the registry default.
        best = max(CUTOFFS, key=lambda c: (f1(counts(dev, labels, predicted[c])), -abs(c - 0.35)))
        print(f"\n{name}")
        for c in CUTOFFS:
            print(f"  dev  cut-off {c:.2f}  {show(counts(dev, labels, predicted[c]))}")
        print(f"  chosen on dev: {best:.2f}")
        print(f"  TEST new engine, default 0.35   {show(counts(test, labels, predicted[0.35]))}")
        print(f"  TEST new engine, chosen {best:.2f}    {show(counts(test, labels, predicted[best]))}")
        print(f"  TEST old engine                 {show(counts(test, labels, mode(old)))}")
    primary_only = new_links(events, context, registry_with(0.50))
    print(f"\nall pairs, links at 0.50 cut-off: {show(counts(dev + test, labels, primary_only))}")


if __name__ == "__main__":
    main()
