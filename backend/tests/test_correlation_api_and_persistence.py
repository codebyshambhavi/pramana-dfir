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
