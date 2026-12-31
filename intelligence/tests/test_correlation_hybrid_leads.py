from intelligence.correlation import generate_candidate_pairs, load_registry
from intelligence.correlation.hybrid import hybrid_relationships
from intelligence.correlation.leads import possible_attribution_conflicts


def _event(event_id, **extra):
    base = {"case_id": "C", "event_id": event_id, "evidence_id": "ev", "source": "log",
            "timestamp": "2027-01-05T10:00:00+00:00", "actor": "asha", "device": "lt-1",
            "action": "archive_create", "object": "payroll.zip", "raw": {}}
    return {**base, **extra}


def test_long_mail_thread_keeps_its_direct_identifier_pairs():
    events = [_event(f"e{i:03d}", source="outlook", timestamp=None, actor=None, device=None, object=None,
                     raw={"conversationId": "t1"}) for i in range(60)]
    pairs, meta = generate_candidate_pairs(events, load_registry())
    assert len(pairs) == 60 * 59 // 2
    assert not [b for b in meta["skipped_buckets"] if b["index"] == "thread_id"]


def test_name_only_conflict_is_an_unverified_lead():
    events = [_event("a"), _event("b", actor="ravi", device="lt-2")]
    [lead] = possible_attribution_conflicts(events)
    assert lead["status"] == "UNVERIFIED_LEAD"
    assert lead["event_ids"] == ["a", "b"]


def test_no_lead_without_both_actor_and_device_differing():
    assert not possible_attribution_conflicts([_event("a"), _event("b", actor="ravi")])
    assert not possible_attribution_conflicts([_event("a"), _event("b", actor="ravi", device=None)])
    late = _event("b", actor="ravi", device="lt-2", timestamp="2027-01-06T10:00:00+00:00")
    assert not possible_attribution_conflicts([_event("a"), late])


def test_hybrid_primary_wins_and_every_link_says_who_decided():
    digest = "c" * 64
    events = [_event("a", raw={"file_sha256": digest}), _event("b", raw={"file_sha256": digest})]
    context = {"ev": {"status": "ACTIVE", "verify_state": "VERIFIED"}}
    links = hybrid_relationships(events, load_registry(), evidence_context=context)
    assert [(x["relationship_type"], x["decided_by"]) for x in links] == [("PRIMARY", "registry_anchor")]


def test_lead_reaches_app_findings_marked_unverified():
    from intelligence import analyze

    events = [_event("a"), _event("b", actor="ravi", device="lt-2")]
    [lead] = [f for f in analyze(events) if f["claim"].startswith("Unverified lead")]
    assert lead["type"] == "contradiction" and lead["confidence"] == 0.3 and lead["needs_human_review"]
