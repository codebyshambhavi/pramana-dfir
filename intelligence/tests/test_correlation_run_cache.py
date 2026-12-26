"""The per-run cache must change speed only, never results."""
from intelligence.correlation import cache, correlate_relationships, load_registry
from intelligence.correlation import orchestration


def _events():
    digest = "b" * 64
    events = []
    for case in ("C1", "C2"):
        for i in range(40):
            source = ("outlook", "gmail", "pcap", "log")[i % 4]
            raw = {"sender": f"p{i % 3}@demo.test", "recipients": [f"p{(i + 1) % 3}@demo.test"],
                   "subject": f"budget plan {i % 5}", "src_ip": "10.0.0.1", "dst_ip": f"203.0.113.{i % 4}",
                   "attachments": [{"filename": "a.zip", "sha256": digest}] if i % 13 == 0 else []}
            events.append({"case_id": case, "event_id": f"e{i:02d}", "evidence_id": f"ev-{source}",
                           "source": source, "timestamp": f"2027-01-05T10:{i:02d}:00+00:00",
                           "actor": f"p{i % 3}@demo.test", "device": "lt-1", "action": "message_sent", "raw": raw})
    return events


def test_cached_run_matches_uncached_run():
    registry, events = load_registry(), _events()
    context = {f"ev-{s}": {"status": "ACTIVE", "verify_state": "VERIFIED"} for s in ("outlook", "gmail", "pcap", "log")}
    uncached = orchestration._correlate(events, registry, None, context)
    assert cache.current() is None
    cached = correlate_relationships(events, registry, evidence_context=context)
    assert cached.to_dict() == uncached.to_dict()
    assert cached.relationship_count > 0


def test_cache_does_not_outlive_the_run():
    registry, events = load_registry(), _events()
    correlate_relationships(events, registry)
    assert cache.current() is None
    # An edit made between runs must be seen by the next run.
    for event in events:
        event["timestamp"] = None
        event["raw"] = {}
        event["actor"] = event["device"] = None
    assert correlate_relationships(events, registry).relationship_count == 0
