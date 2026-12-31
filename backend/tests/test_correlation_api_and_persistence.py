"""Integration tests for 45-parameter correlation engine orchestration,
evidence-status propagation, write-once CorrelationLink persistence,
GET /correlation/parameters, GET /cases/{case_id}/correlations, and hypothesis linkage.
"""
from __future__ import annotations

from datetime import datetime
import hashlib
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.db.models import (
    Case,
    CorrelationLink,
    EventModel,
    Evidence,
    ImmutableRecordError,
)
from app.services.runs import execute_analysis_run, get_run_details


def _seed_mail_and_log_case(db: Session, case_id: str, *, verify_state_a: str | None = None) -> dict[str, str]:
    """Seed a case with two evidence items sharing an exact RFC Message-ID & attachment SHA-256,
    plus a third contextual event for a SECONDARY link."""
    db.add(Case(case_id=case_id, name=f"Correlation API Test {case_id}"))
    attach_sha = hashlib.sha256(b"confidential-board-deck-v1").hexdigest()

    ev_a = Evidence(
        evidence_id=f"{case_id}-EV-GMAIL",
        case_id=case_id,
        filename="gmail_export.json",
        sha256="a" * 64,
        size_bytes=512,
        stored_path=f"/tmp/{case_id}_gmail.json",
        source_type="gmail",
        parser_name="gmail_json",
        parser_version="gmail_json@1.1.0",
        status="ACTIVE",
        verify_state=verify_state_a,
    )
    ev_b = Evidence(
        evidence_id=f"{case_id}-EV-PST",
        case_id=case_id,
        filename="mailbox.pst",
        sha256="b" * 64,
        size_bytes=1024,
        stored_path=f"/tmp/{case_id}_mailbox.pst",
        source_type="pst",
        parser_name="pst_parser",
        parser_version="pst_parser@1.1.0",
        status="ACTIVE",
        verify_state="MATCH",
    )
    ev_c = Evidence(
        evidence_id=f"{case_id}-EV-LOG",
        case_id=case_id,
        filename="endpoint.csv",
        sha256="c" * 64,
        size_bytes=256,
        stored_path=f"/tmp/{case_id}_endpoint.csv",
        source_type="system_log",
        parser_name="log_csv",
        parser_version="log_csv@1.1.0",
        status="ACTIVE",
        verify_state=None,
    )
    db.add_all([ev_a, ev_b, ev_c])
    db.flush()

    db.add_all([
        EventModel(
            event_id=f"{case_id}:EV-1",
            case_id=case_id,
            evidence_id=ev_a.evidence_id,
            artifact_ref="gmail#msg=1",
            sha256=ev_a.sha256,
            timestamp=datetime(2026, 10, 18, 2, 0, 0),
            source="gmail",
            device="wks-07",
            actor="mira.chen@corp.example",
            action="email_sent",
            object="board-deck.pdf",
            ip="198.51.100.42",
            parser_version="gmail_json@1.1.0",
            tz_assumption="explicit_offset",
            family="gmail",
            raw={
                "internetMessageId": "<exfil-42@corp.example>",
                "sender": "mira.chen@corp.example",
                "recipients": ["drop@external.example"],
                "subject": "Q4 Board Deck",
                "attachments": [{"filename": "board-deck.pdf", "sha256": attach_sha}],
            },
        ),
        EventModel(
            event_id=f"{case_id}:EV-2",
            case_id=case_id,
            evidence_id=ev_b.evidence_id,
            artifact_ref="pst:/Sent#item=9",
            sha256=ev_b.sha256,
            timestamp=datetime(2026, 10, 18, 2, 0, 5),
            source="pst",
            device="wks-07",
            actor="mira.chen@corp.example",
            action="email_sent",
            object="board-deck.pdf",
            ip="198.51.100.42",
            parser_version="pst_parser@1.1.0",
            tz_assumption="explicit_offset",
            family="pst",
            raw={
                "internetMessageId": "<exfil-42@corp.example>",
                "sender": "mira.chen@corp.example",
                "recipients": ["drop@external.example"],
                "subject": "Q4 Board Deck",
                "attachments": [{"filename": "board-deck.pdf", "sha256": attach_sha}],
            },
        ),
        EventModel(
            event_id=f"{case_id}:EV-3",
            case_id=case_id,
            evidence_id=ev_c.evidence_id,
            artifact_ref="endpoint.csv#row=2",
            sha256=ev_c.sha256,
            timestamp=datetime(2026, 10, 18, 2, 1, 0),
            source="log",
            device="wks-07",
            actor="mira.chen@corp.example",
            action="file_access",
            object="board-deck.pdf",
            ip="198.51.100.42",
            parser_version="log_csv@1.1.0",
            tz_assumption="explicit_offset",
            family="system_log",
            raw={"filename": "board-deck.pdf"},
        ),
    ])
    db.commit()
    return {
        "ev_gmail": ev_a.evidence_id,
        "ev_pst": ev_b.evidence_id,
        "ev_log": ev_c.evidence_id,
        "attach_sha": attach_sha,
    }


def test_api1_correlation_parameters_returns_live_45_registry(client: TestClient):
    """API 1: GET /correlation/parameters exposes all 45 parameters (44 enabled, USER_AGENT disabled)."""
    res = client.get("/correlation/parameters")
    assert res.status_code == 200, res.text
    body = res.json()

    assert body["counts"]["total_registered"] == 45
    assert body["counts"]["enabled"] == 44
    assert body["counts"]["disabled"] == 1
    assert len(body["parameters"]) == 45
    assert body["returned_count"] == 45

    families = {p["family"] for p in body["parameters"]}
    assert families == {"ARTIFACT", "CONTENT", "CONTRADICTION", "IDENTITY", "NETWORK", "PROVENANCE", "TEMPORAL"}

    disabled = [p for p in body["parameters"] if not p["enabled"]]
    assert len(disabled) == 1
    assert disabled[0]["parameter_id"] == "USER_AGENT"
    assert disabled[0]["status"] == "DISABLED"

    # Family filter
    res_art = client.get("/correlation/parameters?family=ARTIFACT")
    assert res_art.status_code == 200
    assert all(p["family"] == "ARTIFACT" for p in res_art.json()["parameters"])

    # Enabled-only filter
    res_en = client.get("/correlation/parameters?enabled_only=true")
    assert res_en.status_code == 200
    assert res_en.json()["returned_count"] == 44
    assert all(p["enabled"] is True for p in res_en.json()["parameters"])


def test_engine_runs_on_every_analysis_run_and_persists_primary_and_secondary_links(
    client: TestClient, db_session: Session
):
    """Tasks 2.1-2.4 & API 2: 45-parameter engine runs, persists PRIMARY & SECONDARY links,
    feeds hypotheses, and is served by GET /cases/{case_id}/correlations."""
    case_id = "CASE-CORR-E2E"
    _seed_mail_and_log_case(db_session, case_id, verify_state_a=None)

    # Trigger analysis via POST /cases/{id}/analyze
    res_analyze = client.post(f"/cases/{case_id}/analyze")
    assert res_analyze.status_code == 200, res_analyze.text
    analyze_body = res_analyze.json()
    run_id = analyze_body["run_id"]
    assert run_id is not None
    assert analyze_body["primary_links_count"] >= 1
    assert analyze_body["secondary_links_count"] >= 1
    assert analyze_body["relationships_count"] == (
        analyze_body["primary_links_count"] + analyze_body["secondary_links_count"]
    )

    # Verify rows persisted in correlation_link table
    db_rows = db_session.query(CorrelationLink).filter(CorrelationLink.run_id == run_id).all()
    assert len(db_rows) == analyze_body["relationships_count"]
    primary_rows = [r for r in db_rows if r.relationship_type == "PRIMARY"]
    secondary_rows = [r for r in db_rows if r.relationship_type == "SECONDARY"]
    assert len(primary_rows) >= 1
    assert len(secondary_rows) >= 1
    assert primary_rows[0].score is None
    assert "ANCHOR_SHA256" in primary_rows[0].parameters_responsible or "ANCHOR_MESSAGE_ID" in primary_rows[0].parameters_responsible
    assert secondary_rows[0].score is not None and 0.0 <= secondary_rows[0].score <= 1.0
    assert len(secondary_rows[0].parameters_responsible) >= 1

    # Verify API 2: GET /cases/{case_id}/correlations (defaults to latest run)
    res_links = client.get(f"/cases/{case_id}/correlations")
    assert res_links.status_code == 200, res_links.text
    links_body = res_links.json()
    assert links_body["case_id"] == case_id
    assert links_body["run_id"] == run_id
    assert links_body["total"] == len(db_rows)
    assert links_body["primary_count"] == len(primary_rows)
    assert links_body["secondary_count"] == len(secondary_rows)
    assert f"{case_id}:EV-1" in links_body["events"]

    # Filter by relationship_type=PRIMARY
    res_prim = client.get(f"/cases/{case_id}/correlations?relationship_type=PRIMARY")
    assert res_prim.status_code == 200
    assert res_prim.json()["total"] == len(primary_rows)
    assert all(r["relationship_type"] == "PRIMARY" for r in res_prim.json()["relationships"])

    # Filter by relationship_type=SECONDARY and pagination
    res_sec = client.get(f"/cases/{case_id}/correlations?relationship_type=SECONDARY&limit=1&offset=0")
    assert res_sec.status_code == 200
    assert len(res_sec.json()["relationships"]) == 1
    assert res_sec.json()["relationships"][0]["relationship_type"] == "SECONDARY"

    # Invalid relationship_type rejected with 422
    assert client.get(f"/cases/{case_id}/correlations?relationship_type=BOGUS").status_code == 422
    # Unknown case returns 404
    assert client.get("/cases/CASE-DOES-NOT-EXIST/correlations").status_code == 404

    # Verify links fed into hypotheses in GET /runs/{run_id}
    run_details = get_run_details(db_session, run_id)
    assert run_details["relationships_count"] == len(db_rows)
    all_hyp_primary = {
        rid for h in run_details["ranked_hypotheses"] for rid in h.get("primary_relationship_ids", [])
    }
    assert primary_rows[0].relationship_id in all_hyp_primary

    # Verify write-once immutability of correlation_link rows (ORM + SQL trigger)
    with pytest.raises(ImmutableRecordError):
        primary_rows[0].explanation = "tampered"
        db_session.flush()
    db_session.rollback()

    with pytest.raises(DBAPIError, match="PRAMANA"):
        db_session.execute(
            text("DELETE FROM correlation_link WHERE run_id = :r"),
            {"r": run_id},
        )
    db_session.rollback()


def test_evidence_integrity_mismatch_blocks_primary_anchor_without_bypass(db_session: Session):
    """Task 2.2: Evidence with verify_state='MISMATCH' must block hash/ID primary anchors."""
    case_id = "CASE-INTEGRITY-BLOCK"
    _seed_mail_and_log_case(db_session, case_id, verify_state_a="MISMATCH")

    run_res = execute_analysis_run(db_session, case_id)
    db_session.commit()

    primary_links = [r for r in run_res["relationships"] if r["relationship_type"] == "PRIMARY"]
    assert primary_links == [], "MISMATCH evidence must block primary anchor links, never fabricate them"


def test_45_param_engine_runs_for_non_mail_log_and_browser_cases(client: TestClient, db_session: Session):
    """Task 2.1: 45-parameter engine executes even on standard log + browser CSV cases."""
    case_id = "CASE-CSV-ONLY"
    assert client.post("/cases", json={"name": "CSV Only", "case_id": case_id}).status_code == 201
    log_csv = (
        b"timestamp,action,actor,device,ip,object\n"
        b"2026-10-18T10:00:00Z,archive_create,mira,laptop-01,10.0.0.1,archive.tar.gz\n"
    )
    browser_csv = (
        b"timestamp,action,url,actor,device,ip\n"
        b"2026-10-18T10:02:00Z,upload,https://vault.test/archive.tar.gz,mira,laptop-01,10.0.0.1\n"
    )
    assert client.post(f"/cases/{case_id}/evidence", files={"file": ("sys.csv", log_csv)}).status_code == 201
    assert client.post(f"/cases/{case_id}/evidence", files={"file": ("hist.csv", browser_csv)}).status_code == 201

    res_run = client.post(f"/cases/{case_id}/runs")
    assert res_run.status_code == 201, res_run.text
    run_id = res_run.json()["run_id"]

    res_links = client.get(f"/cases/{case_id}/correlations?run_id={run_id}")
    assert res_links.status_code == 200
    body = res_links.json()
    assert body["run_id"] == run_id
    assert body["total"] >= 1
    assert body["secondary_count"] >= 1


def test_api1_family_time_alias_resolves_to_temporal(client: TestClient):
    """API 1 supports family=TIME as an alias for TEMPORAL without losing authoritative naming."""
    res_time = client.get("/correlation/parameters?family=TIME")
    res_temp = client.get("/correlation/parameters?family=TEMPORAL")
    assert res_time.status_code == 200
    assert res_temp.status_code == 200
    assert res_time.json()["returned_count"] == res_temp.json()["returned_count"] > 0
    assert [p["parameter_id"] for p in res_time.json()["parameters"]] == [
        p["parameter_id"] for p in res_temp.json()["parameters"]
    ]


def test_integrity_scenarios_hash_message_id_quarantined_and_removed(db_session: Session):
    """Phase 3 integrity matrix:
    - Exact file hash match alone produces PRIMARY (ANCHOR_SHA256).
    - Exact Message-ID match alone produces PRIMARY (ANCHOR_MESSAGE_ID).
    - Quarantined evidence is excluded from active run manifest and cannot anchor.
    """
    case_id = "CASE-INTEGRITY-MATRIX"
    db_session.add(Case(case_id=case_id, name="Integrity Matrix"))
    file_hash = hashlib.sha256(b"exact-artifact-bytes-123").hexdigest()

    ev_active_1 = Evidence(
        evidence_id=f"{case_id}-EV-1",
        case_id=case_id,
        filename="mail1.json",
        sha256="1" * 64,
        size_bytes=128,
        stored_path="/tmp/m1.json",
        source_type="gmail",
        parser_version="gmail_json@1.1.0",
        status="ACTIVE",
        verify_state=None,
    )
    ev_active_2 = Evidence(
        evidence_id=f"{case_id}-EV-2",
        case_id=case_id,
        filename="mail2.json",
        sha256="2" * 64,
        size_bytes=128,
        stored_path="/tmp/m2.json",
        source_type="outlook",
        parser_version="outlook_json@1.1.0",
        status="ACTIVE",
        verify_state="MATCH",
    )
    ev_active_3 = Evidence(
        evidence_id=f"{case_id}-EV-3",
        case_id=case_id,
        filename="disk.csv",
        sha256="3" * 64,
        size_bytes=128,
        stored_path="/tmp/d3.csv",
        source_type="system_log",
        parser_version="log_csv@1.1.0",
        status="ACTIVE",
        verify_state=None,
    )
    ev_quarantined = Evidence(
        evidence_id=f"{case_id}-EV-QUAR",
        case_id=case_id,
        filename="quarantined.json",
        sha256="4" * 64,
        size_bytes=128,
        stored_path="/tmp/q4.json",
        source_type="pst",
        parser_version="pst_parser@1.1.0",
        status="QUARANTINED",
        verify_state="MISMATCH",
    )
    db_session.add_all([ev_active_1, ev_active_2, ev_active_3, ev_quarantined])
    db_session.flush()

    db_session.add_all([
        # EV-1 and EV-2 share ONLY RFC Message-ID (no file hash)
        EventModel(
            event_id=f"{case_id}:MSG-1",
            case_id=case_id,
            evidence_id=ev_active_1.evidence_id,
            artifact_ref="gmail#1",
            sha256=ev_active_1.sha256,
            timestamp=datetime(2026, 10, 18, 3, 0, 0),
            source="gmail",
            actor="alice@corp.example",
            action="email_sent",
            object="memo.txt",
            raw={"internetMessageId": "<unique-msg-77@corp.example>"},
        ),
        EventModel(
            event_id=f"{case_id}:MSG-2",
            case_id=case_id,
            evidence_id=ev_active_2.evidence_id,
            artifact_ref="outlook#1",
            sha256=ev_active_2.sha256,
            timestamp=datetime(2026, 10, 18, 3, 0, 2),
            source="outlook",
            actor="bob@corp.example",
            action="email_received",
            object="memo.txt",
            raw={"internetMessageId": "<unique-msg-77@corp.example>"},
        ),
        # EV-3 shares exact content SHA-256 with EV-1 (via attachment hash vs content hash)
        EventModel(
            event_id=f"{case_id}:HASH-1",
            case_id=case_id,
            evidence_id=ev_active_1.evidence_id,
            artifact_ref="gmail#2",
            sha256=ev_active_1.sha256,
            timestamp=datetime(2026, 10, 18, 4, 0, 0),
            source="gmail",
            actor="alice@corp.example",
            action="email_sent",
            object="secret.bin",
            raw={"attachments": [{"filename": "secret.bin", "sha256": file_hash}]},
        ),
        EventModel(
            event_id=f"{case_id}:HASH-2",
            case_id=case_id,
            evidence_id=ev_active_3.evidence_id,
            artifact_ref="disk.csv#row=1",
            sha256=ev_active_3.sha256,
            timestamp=datetime(2026, 10, 18, 4, 0, 10),
            source="log",
            actor="alice@corp.example",
            action="file_create",
            object="secret.bin",
            raw={"content_hash": file_hash},
        ),
        # Quarantined event sharing the same exact hash — MUST NOT appear in run links
        EventModel(
            event_id=f"{case_id}:QUAR-1",
            case_id=case_id,
            evidence_id=ev_quarantined.evidence_id,
            artifact_ref="pst#quar",
            sha256=ev_quarantined.sha256,
            timestamp=datetime(2026, 10, 18, 4, 0, 12),
            source="pst",
            actor="alice@corp.example",
            action="email_sent",
            object="secret.bin",
            raw={"attachments": [{"filename": "secret.bin", "sha256": file_hash}]},
        ),
    ])
    db_session.commit()

    run_res = execute_analysis_run(db_session, case_id)
    db_session.commit()

    primaries = [r for r in run_res["relationships"] if r["relationship_type"] == "PRIMARY"]
    anchor_params = {p for r in primaries for p in r.get("parameters_responsible", [])}
    assert "ANCHOR_MESSAGE_ID" in anchor_params
    assert "ANCHOR_SHA256" in anchor_params
    # Quarantined event must never appear in any relationship
    all_event_ids = {
        eid for r in run_res["relationships"] for eid in (r["source_event_id"], r["target_event_id"])
    }
    assert f"{case_id}:QUAR-1" not in all_event_ids


def test_api2_filters_empty_case_cross_case_isolation_legacy_snapshot_and_optional_auth(
    client: TestClient, db_session: Session, monkeypatch: pytest.MonkeyPatch
):
    """Phase 4 & 8: Thorough API 2 edge cases (filters, empty case, cross-case 404,
    legacy snapshot fallback normalization, and PRAMANA_REQUIRE_API_AUTH enforcement)."""
    # 1. Empty case (0 runs)
    assert client.post("/cases", json={"case_id": "CASE-EMPTY-CORR", "name": "Empty"}).status_code == 201
    empty_res = client.get("/cases/CASE-EMPTY-CORR/correlations")
    assert empty_res.status_code == 200
    assert empty_res.json()["run_id"] is None
    assert empty_res.json()["total"] == 0
    assert empty_res.json()["relationships"] == []

    # 2. Seed real case and run analysis
    case_id = "CASE-API2-FILTERS"
    _seed_mail_and_log_case(db_session, case_id)
    an = client.post(f"/cases/{case_id}/analyze").json()
    run_id = an["run_id"]

    # Cross-case run_id isolation -> 404
    assert client.get(f"/cases/CASE-EMPTY-CORR/correlations?run_id={run_id}").status_code == 404

    # Filter by status=VALIDATED_DIRECT
    r_status = client.get(f"/cases/{case_id}/correlations?status=VALIDATED_DIRECT")
    assert r_status.status_code == 200
    assert r_status.json()["total"] >= 1
    assert all(x["status"] == "VALIDATED_DIRECT" for x in r_status.json()["relationships"])

    # Filter by parameter_id=ANCHOR_SHA256
    r_param = client.get(f"/cases/{case_id}/correlations?parameter_id=ANCHOR_SHA256")
    assert r_param.status_code == 200
    assert r_param.json()["total"] >= 1

    # Filter by event_id
    r_ev = client.get(f"/cases/{case_id}/correlations?event_id={case_id}:EV-3")
    assert r_ev.status_code == 200
    assert r_ev.json()["total"] >= 1
    assert all(
        f"{case_id}:EV-3" in (x["source_event_id"], x["target_event_id"])
        for x in r_ev.json()["relationships"]
    )

    # Filter by min_score=0.0 excludes PRIMARY (score=None) and returns scored SECONDARY
    r_score = client.get(f"/cases/{case_id}/correlations?min_score=0.0")
    assert r_score.status_code == 200
    assert r_score.json()["total"] >= 1
    assert all(x["relationship_type"] == "SECONDARY" and x["score"] is not None for x in r_score.json()["relationships"])

    # 3. Legacy snapshot-only run fallback (no rows in correlation_link table)
    from app.db.runs import create_analysis_run
    legacy_run = create_analysis_run(
        db_session,
        case_id=case_id,
        engine_version="pramana-engine@1.0.0",
        assumptions={"case_timezone": "UTC"},
        snapshot_data={
            "relationships": [
                {
                    "relationship_id": "rel_legacy_snap_001",
                    "case_id": case_id,
                    "source_event_id": f"{case_id}:EV-1",
                    "target_event_id": f"{case_id}:EV-2",
                    "relationship_type": "PRIMARY",
                    "status": "VALIDATED_DIRECT",
                    "score": None,
                    "anchors": [{"parameter_id": "ANCHOR_MESSAGE_ID", "status": "ANCHORED"}],
                    "feature_contributions": [],
                    "counter_signals": [],
                    "evidence_pointers": {"source": {"evidence_id": f"{case_id}-EV-GMAIL"}, "target": {"evidence_id": f"{case_id}-EV-PST"}},
                    "explanation": "Legacy snapshot primary link",
                }
            ]
        },
    )
    db_session.commit()
    r_leg = client.get(f"/cases/{case_id}/correlations?run_id={legacy_run.run_id}")
    assert r_leg.status_code == 200
    leg_rel = r_leg.json()["relationships"][0]
    assert leg_rel["relationship_id"] == "rel_legacy_snap_001"
    assert leg_rel["run_id"] == legacy_run.run_id
    assert leg_rel["parameters_responsible"] == ["ANCHOR_MESSAGE_ID"]
    assert set(leg_rel["evidence_refs"]) == {f"{case_id}-EV-GMAIL", f"{case_id}-EV-PST"}

    # 4. Optional bearer-token auth enforcement when PRAMANA_REQUIRE_API_AUTH=1
    monkeypatch.setenv("PRAMANA_REQUIRE_API_AUTH", "1")
    monkeypatch.setenv("PRAMANA_API_BEARER_TOKEN", "secret-audit-token")
    monkeypatch.setenv("PRAMANA_AUTHORIZED_CASE_IDS", f'["{case_id}"]')

    assert client.get(f"/cases/{case_id}/correlations").status_code == 401
    assert client.get(
        "/cases/CASE-EMPTY-CORR/correlations",
        headers={"Authorization": "Bearer secret-audit-token"},
    ).status_code == 403
    assert client.get(
        f"/cases/{case_id}/correlations",
        headers={"Authorization": "Bearer secret-audit-token"},
    ).status_code == 200


def test_duplicate_relationship_id_in_single_run_rejected_and_snapshot_divergence_detected(db_session: Session):
    """Phase 5: Duplicate relationship_id within one run fails closed, while same deterministic
    relationship_id across separate runs succeeds; snapshot vs relational divergence is caught."""
    from app.db.runs import RunValidationError, create_analysis_run
    from app.services.runs import verify_run_reproducibility

    case_id = "CASE-DUP-AND-DIVERGE"
    _seed_mail_and_log_case(db_session, case_id)

    dup_link = {
        "relationship_id": "rel_dup_test_01",
        "case_id": case_id,
        "source_event_id": f"{case_id}:EV-1",
        "target_event_id": f"{case_id}:EV-2",
        "relationship_type": "PRIMARY",
        "status": "VALIDATED_DIRECT",
        "score": None,
        "explanation": "Duplicate test",
    }
    with pytest.raises(RunValidationError, match="duplicate correlation link"):
        create_analysis_run(
            db_session,
            case_id=case_id,
            engine_version="pramana-engine@1.0.0",
            assumptions={"case_timezone": "UTC"},
            correlation_links=[dup_link, dup_link],
        )
    db_session.rollback()

    # Two separate runs can persist the same deterministic relationship_ids cleanly
    r1 = execute_analysis_run(db_session, case_id)
    db_session.commit()
    r2 = execute_analysis_run(db_session, case_id)
    db_session.commit()

    ids_1 = {r.relationship_id for r in db_session.query(CorrelationLink).filter_by(run_id=r1["run_id"]).all()}
    ids_2 = {r.relationship_id for r in db_session.query(CorrelationLink).filter_by(run_id=r2["run_id"]).all()}
    assert ids_1 and ids_1 == ids_2

    # Clean run passes verify_run_reproducibility with correlation_links_match=True
    ver = verify_run_reproducibility(db_session, r1["run_id"])
    assert ver["verified"] is True
    assert ver["historical_replay"]["correlation_links_match"] is True

    # A run whose RunSnapshot relationships diverge from its persisted correlation_link rows
    # MUST fail historical replay verification (correlation_links_match=False).
    from app.db.models import RunSnapshot
    snap_r1 = db_session.get(RunSnapshot, r1["run_id"])
    assert snap_r1 is not None
    divergent_snap = dict(snap_r1.snapshot)
    divergent_snap["relationships"] = []
    divergent_run = create_analysis_run(
        db_session,
        case_id=case_id,
        engine_version="pramana-engine@1.0.0",
        assumptions={"case_timezone": "UTC"},
        correlation_links=[dup_link],
        ranking_hash=r1["ranking_hash"],
        snapshot_data=divergent_snap,
    )
    db_session.commit()

    ver_div = verify_run_reproducibility(db_session, divergent_run.run_id)
    assert ver_div["historical_replay"]["correlation_links_match"] is False
    assert ver_div["historical_replay"]["verified"] is False
    assert any("diverge from RunSnapshot" in d for d in ver_div["historical_replay"]["discrepancies"])

