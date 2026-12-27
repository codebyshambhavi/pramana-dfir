"""Unverified leads: weaker than a contradiction claim, never an accusation.

``intelligence.claims`` only reports an attribution conflict when a content hash
or session ID proves both records describe the same archive. This lists the
cases that share only a file name, so an analyst can go and check.
"""
from __future__ import annotations

from typing import Any, Mapping, Sequence

from ..claims import ARCHIVE_CREATION_ACTIONS, _instance_keys, _safe_interval, observed_identity
from ..entities import normalize_actor, normalize_device, normalize_file_object


def possible_attribution_conflicts(events: Sequence[Mapping[str, Any]], *, window_seconds: float = 1800,
                                   source_clocks=None) -> list[dict[str, Any]]:
    """Same archive name, created close together, by a different actor AND device."""
    clocks = source_clocks or {}
    groups: dict[tuple[str, str], list] = {}
    for event in events:
        if event.get("action") not in ARCHIVE_CREATION_ACTIONS or not event.get("object"):
            continue
        interval = _safe_interval(event, clocks)
        actor = observed_identity(event.get("actor"), normalize_actor)
        device = observed_identity(event.get("device"), normalize_device)
        if interval is None or actor is None or device is None:
            continue
        name = normalize_file_object(event["object"], action=event["action"])
        groups.setdefault((str(event.get("case_id")), name), []).append((interval.lo, event, actor, device))

    leads = []
    for (case_id, name), items in sorted(groups.items()):
        items.sort(key=lambda x: (x[0], str(x[1]["event_id"])))
        for index, (start, first, actor, device) in enumerate(items):
            for later, second, other_actor, other_device in items[index + 1:]:
                if (later - start).total_seconds() > window_seconds:
                    break
                if actor == other_actor or device == other_device:
                    continue
                if set(_instance_keys(first, allow_session=True)) & set(_instance_keys(second, allow_session=True)):
                    continue  # proven same instance: claims.py already reports it
                leads.append({
                    "case_id": case_id, "status": "UNVERIFIED_LEAD",
                    "event_ids": [first["event_id"], second["event_id"]],
                    "reason": f"'{name}' was created by '{actor}' on '{device}' and by '{other_actor}' on "
                              f"'{other_device}'. Only the name matches, so these may be different files. "
                              "Compare their hashes.",
                })
    return leads
