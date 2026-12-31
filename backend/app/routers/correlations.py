"""Role 4 / Niharika: Correlation Engine Parameters & Persisted Case Links API.

Endpoints:
- GET /correlation/parameters: Live 45-parameter correlation registry configuration
- GET /cases/{case_id}/correlations: Persisted PRIMARY and SECONDARY correlation links
  for a case (latest run by default or a specific run_id), with filtering and paging.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.db.models import AnalysisRun, Case, CorrelationLink, EventModel, RunSnapshot
from app.db.session import get_db
from intelligence.correlation.registry import load_registry
from intelligence.correlation.service import registry_description

router = APIRouter(tags=["correlation"])

_VALID_REL_TYPES = frozenset({"PRIMARY", "SECONDARY"})


def _load_run_links(db: Session, run: AnalysisRun) -> list[dict[str, Any]]:
    """Return persisted correlation links for a run, with snapshot fallback for legacy runs."""
    rows = (
        db.query(CorrelationLink)
        .filter(CorrelationLink.run_id == run.run_id)
        .order_by(
            CorrelationLink.relationship_type.asc(),
            CorrelationLink.score.desc().nullsfirst(),
            CorrelationLink.relationship_id.asc(),
        )
        .all()
    )
    if rows:
        return [row.to_dict() for row in rows]

    snap = db.get(RunSnapshot, run.run_id)
    if snap and isinstance(snap.snapshot, dict):
        rels = snap.snapshot.get("relationships")
        if isinstance(rels, list):
            return [dict(r, run_id=run.run_id) for r in rels if isinstance(r, dict)]
    return []


@router.get(
    "/correlation/parameters",
    summary="List all 45 correlation engine parameters and live registry configuration",
)
def list_correlation_parameters(
    family: str | None = Query(
        None,
        description="Optional parameter family filter (ARTIFACT, NETWORK, IDENTITY, PROVENANCE, TEMPORAL, CONTENT, CONTRADICTION)",
    ),
    enabled_only: bool = Query(
        False,
        description="If true, return only currently ENABLED parameters",
    ),
) -> dict[str, Any]:
    """Return the authoritative 45-parameter registry directly from the correlation engine."""
    desc = registry_description(load_registry())
    raw_params = desc.get("parameters") or []

    params: list[dict[str, Any]] = []
    for p in raw_params:
        item = dict(p)
        item["enabled"] = item.get("status") == "ENABLED"
        if family and str(item.get("family") or "").upper() != family.strip().upper():
            continue
        if enabled_only and not item["enabled"]:
            continue
        params.append(item)

    result = dict(desc)
    result["parameters"] = params
    result["returned_count"] = len(params)
    return result


@router.get(
    "/cases/{case_id}/correlations",
    summary="List persisted correlation links for a case",
)
def list_case_correlations(
    case_id: str,
    run_id: str | None = Query(
        None,
        description="Analysis run ID (defaults to the case's latest analysis run)",
    ),
    relationship_type: str | None = Query(
        None,
        description="Filter by link type: PRIMARY or SECONDARY",
    ),
    link_status: str | None = Query(
        None,
        alias="status",
        description="Filter by link status (e.g. VALIDATED_DIRECT, HIGH_CONFIDENCE, ANALYST_REVIEW)",
    ),
    min_score: float | None = Query(
        None,
        ge=0.0,
        le=1.0,
        description="Minimum correlation score (applies to scored SECONDARY links)",
    ),
    parameter_id: str | None = Query(
        None,
        description="Filter links where this parameter_id contributed",
    ),
    event_id: str | None = Query(
        None,
        description="Filter links involving this event_id as source or target",
    ),
    limit: int = Query(100, ge=1, le=1000, description="Maximum number of links to return"),
    offset: int = Query(0, ge=0, description="Pagination offset"),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Return persisted PRIMARY and SECONDARY correlation links for a case."""
    case = db.query(Case).filter(Case.case_id == case_id).first()
    if not case:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Case '{case_id}' not found",
        )

    if relationship_type is not None:
        norm_type = relationship_type.strip().upper()
        if norm_type not in _VALID_REL_TYPES:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"Invalid relationship_type '{relationship_type}'; expected PRIMARY or SECONDARY",
            )
    else:
        norm_type = None

    if run_id is not None:
        run = db.query(AnalysisRun).filter(AnalysisRun.run_id == run_id).first()
        if not run or run.case_id != case_id:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Run '{run_id}' not found for case '{case_id}'",
            )
    else:
        run = (
            db.query(AnalysisRun)
            .filter(AnalysisRun.case_id == case_id)
            .order_by(AnalysisRun.created_at.desc(), AnalysisRun.run_id.desc())
            .first()
        )
        if not run:
            return {
                "case_id": case_id,
                "run_id": None,
                "total": 0,
                "primary_count": 0,
                "secondary_count": 0,
                "limit": limit,
                "offset": offset,
                "registry_version": None,
                "config_version": None,
                "relationships": [],
                "events": {},
            }

    all_links = _load_run_links(db, run)

    filtered: list[dict[str, Any]] = []
    norm_param = parameter_id.strip().upper() if parameter_id else None
    norm_status = link_status.strip().upper() if link_status else None

    for link in all_links:
        if norm_type and str(link.get("relationship_type") or "").upper() != norm_type:
            continue
        if norm_status and str(link.get("status") or "").upper() != norm_status:
            continue
        if min_score is not None:
            sc = link.get("score")
            if sc is None or float(sc) < min_score:
                continue
        if norm_param:
            params_resp = {str(p).upper() for p in (link.get("parameters_responsible") or ())}
            if not params_resp:
                for grp in ("anchors", "feature_contributions", "counter_signals"):
                    for entry in link.get(grp) or ():
                        if isinstance(entry, dict) and entry.get("parameter_id"):
                            params_resp.add(str(entry["parameter_id"]).upper())
            if norm_param not in params_resp:
                continue
        if event_id and event_id not in (link.get("source_event_id"), link.get("target_event_id")):
            continue
        filtered.append(link)

    primary_count = sum(1 for l in filtered if l.get("relationship_type") == "PRIMARY")
    secondary_count = sum(1 for l in filtered if l.get("relationship_type") == "SECONDARY")
    page = filtered[offset : offset + limit]

    # Attach lightweight event lookup for referenced source/target events on this page
    referenced_event_ids = sorted({
        eid
        for link in page
        for eid in (link.get("source_event_id"), link.get("target_event_id"))
        if isinstance(eid, str) and eid
    })
    events_map: dict[str, dict[str, Any]] = {}
    if referenced_event_ids:
        ev_rows = (
            db.query(EventModel)
            .filter(EventModel.case_id == case_id, EventModel.event_id.in_(referenced_event_ids))
            .all()
        )
        for ev in ev_rows:
            events_map[ev.event_id] = {
                "event_id": ev.event_id,
                "evidence_id": ev.evidence_id,
                "artifact_ref": ev.artifact_ref,
                "timestamp": ev.timestamp.isoformat() if ev.timestamp else None,
                "source": ev.source,
                "family": ev.family,
                "actor": ev.actor,
                "device": ev.device,
                "action": ev.action,
                "object": ev.object,
                "ip": ev.ip,
            }

    reg_version = page[0].get("registry_version") if page else (all_links[0].get("registry_version") if all_links else None)
    cfg_version = page[0].get("config_version") if page else (all_links[0].get("config_version") if all_links else None)
    if reg_version is None or cfg_version is None:
        snap = db.get(RunSnapshot, run.run_id)
        if snap and isinstance(snap.snapshot, dict):
            reg_version = reg_version or snap.snapshot.get("correlation_registry_version")
            cfg_version = cfg_version or snap.snapshot.get("correlation_config_version")

    return {
        "case_id": case_id,
        "run_id": run.run_id,
        "total": len(filtered),
        "primary_count": primary_count,
        "secondary_count": secondary_count,
        "limit": limit,
        "offset": offset,
        "registry_version": reg_version,
        "config_version": cfg_version,
        "relationships": page,
        "events": events_map,
    }
