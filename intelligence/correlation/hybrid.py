"""Primary links from the registry engine, secondary links from the older engine.

On the synthetic benchmark the older engine (``intelligence.correlate``) finds far
more true links than the registry score does. It requires several conditions at
once (shared object, time gate, compatible order), which an additive score does
not express. Until the registry weights are validated on real data, this keeps
the older engine's decisions and attaches the parameter breakdown to each.
"""
from __future__ import annotations

from typing import Any, Mapping, Sequence

from ..correlate import correlate_events
from .explain import explain_secondary
from .orchestration import correlate_relationships
from .registry import Registry
from .scorer import score_pair


def hybrid_relationships(events: Sequence[Mapping[str, Any]], registry: Registry, *,
                         clocks=None, evidence_context=None) -> list[dict[str, Any]]:
    """Links for ONE case. Each has ``decided_by``: which engine asserted it."""
    result = correlate_relationships(events, registry, source_clocks=clocks, evidence_context=evidence_context)
    links = [{**r, "decided_by": "registry_anchor"} for r in result.relationships
             if r["relationship_type"] == "PRIMARY"]
    taken = {frozenset((r["source_event_id"], r["target_event_id"])) for r in links}
    by_id = {e["event_id"]: e for e in events}
    for link in correlate_events(events)[1]:
        pair = frozenset((link.source_event_id, link.target_event_id))
        if pair in taken:
            continue
        taken.add(pair)
        first, second = sorted((link.source_event_id, link.target_event_id))
        scored = score_pair(by_id[first], by_id[second], registry, events=events,
                            clocks=clocks, evidence_context=evidence_context)
        links.append({
            "case_id": by_id[first].get("case_id"), "source_event_id": first, "target_event_id": second,
            "relationship_type": "SECONDARY", "status": "ANALYST_REVIEW", "decided_by": "rule_engine",
            "rule_reasons": list(link.reason_codes), "rule_score": link.score,
            "score": scored["score"], "feature_contributions": scored["feature_contributions"],
            "explanation": "Rule engine link (" + ", ".join(link.reason_codes) + "). Parameter view: "
                           + explain_secondary(scored),
        })
    return sorted(links, key=lambda r: (str(r["source_event_id"]), str(r["target_event_id"])))
