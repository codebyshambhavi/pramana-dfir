"""Role 3: SQLAlchemy database models for Pramana DFIR.

Tables:
- cases: Case metadata
- evidence: Uploaded forensic artifacts with SHA-256 and intake times
- events: Normalized parsed events adhering to contracts/event.schema.json
- findings: Intelligence claims adhering to contracts/finding.schema.json
- custody_entries: Append-only hash-chained custody log with tamper detection

T3 (run foundation, PRAMANA H″):
- analysis_run: write-once analysis execution with manifest and provenance hashes
- claim: content-addressed claim produced by a run
- claim_edge: lineage from a claim to events or other claims of the same run
- hypothesis_eval, source_coverage: stubs for T7 (no fields defined by H″ yet)
- schema_migrations: applied data-migration steps

Role 3 reporting:
- case_report: write-once PDF report generated from one completed analysis run
- case_report_decision: append-only reviewer decisions (APPROVE / REJECT / INCONCLUSIVE) on a report

Integrity rules (ORM guards at the end of this file; database triggers in db_guards):
- evidence and custody_entries rows are never deleted; evidence.sha256 never changes
- run data is write-once: no UPDATE/DELETE, and no child rows after the run row exists
- case_report rows are write-once: no UPDATE/DELETE; the run must belong to the same case
- case_report_decision rows are append-only: no UPDATE/DELETE; the report must belong to the same case
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import (
    Boolean,
    Column,
    CheckConstraint,
    DateTime,
    Enum,
    Float,
    ForeignKey,
    ForeignKeyConstraint,
    Integer,
    JSON,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
    event,
    inspect,
    select,
)
from sqlalchemy.orm import Session, declarative_base, relationship

Base = declarative_base()

# Evidence lifecycle (H″). Evidence rows are never deleted; removal is a status.
EVIDENCE_ACTIVE = "ACTIVE"
EVIDENCE_QUARANTINED = "QUARANTINED"
EVIDENCE_REMOVED = "REMOVED"
EVIDENCE_STATUSES = (EVIDENCE_ACTIVE, EVIDENCE_QUARANTINED, EVIDENCE_REMOVED)

# Result of the most recent re-verification (H″ `verify_state`). NULL = never verified.
# The value set is a team decision pending contract approval (see PR notes).
VERIFY_MATCH = "MATCH"
VERIFY_MISMATCH = "MISMATCH"
VERIFY_MISSING = "MISSING"
VERIFY_CUSTODY_BROKEN = "CUSTODY_BROKEN"
VERIFY_STATES = (VERIFY_MATCH, VERIFY_MISMATCH, VERIFY_MISSING, VERIFY_CUSTODY_BROKEN)

# Case workflow status (Role 3 plan, section 6.3). A workflow summary, not proof of a forensic conclusion.
# Only OPEN and CLOSED are set by the API today; the remaining states are reserved for the automatic
# transitions (evidence collected, analysis, report, review) that follow.
CASE_STATUS_DRAFT = "DRAFT"
CASE_STATUS_OPEN = "OPEN"
CASE_STATUS_CLOSED = "CLOSED"
CASE_STATUSES = (
    CASE_STATUS_DRAFT,
    CASE_STATUS_OPEN,
    "EVIDENCE_COLLECTED",
    "ANALYSIS_IN_PROGRESS",
    "ANALYSIS_COMPLETE",
    "REPORT_GENERATED",
    "REVIEWED",
    CASE_STATUS_CLOSED,
    "INGESTION_FAILED",
    "ANALYSIS_FAILED",
    "REPORT_FAILED",
    "REOPENED",
)

class ImmutableRecordError(RuntimeError):
    """Raised when a write would delete evidence/custody, change an intake hash or alter run data."""


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


def utc_now() -> datetime:
    """Return current UTC timestamp without timezone offset issues."""
    return datetime.now(timezone.utc)


def compute_entry_hash(
    prev_hash: str,
    evidence_id: str,
    actor: str,
    action: str,
    time_iso: str,
    sha256: str,
) -> str:
    """Compute deterministic SHA-256 hash for a custody chain entry."""
    payload = f"{prev_hash}|{evidence_id}|{actor}|{action}|{time_iso}|{sha256}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class Case(Base):
    """Forensic investigation case."""

    __tablename__ = "cases"

    case_id = Column(String(64), primary_key=True, index=True)
    name = Column(String(255), nullable=False)
    created_at = Column(DateTime, default=utc_now, nullable=False)

    # Case workflow metadata (Role 3). All nullable or server-defaulted so migrate() can add them to an
    # existing cases table without rewriting it.
    description = Column(Text, nullable=True)
    scope = Column(Text, nullable=True)
    tags = Column(JSON, nullable=True)
    owner = Column(String(255), nullable=True)
    status = Column(String(32), nullable=False, server_default=CASE_STATUS_OPEN, default=CASE_STATUS_OPEN)
    updated_at = Column(DateTime, nullable=True)
    closed_at = Column(DateTime, nullable=True)

    # No delete cascade: evidence rows must outlive any ORM delete attempt.
    evidence_items = relationship("Evidence", back_populates="case", cascade="save-update, merge")
    events = relationship("EventModel", back_populates="case", cascade="all, delete-orphan")
    findings = relationship("FindingModel", back_populates="case", cascade="all, delete-orphan")

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "name": self.name,
            "description": self.description,
            "scope": self.scope,
            "tags": list(self.tags or []),
            "owner": self.owner,
            "status": self.status or CASE_STATUS_OPEN,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
            "closed_at": self.closed_at.isoformat() if self.closed_at else None,
        }


class Evidence(Base):
    """Forensic evidence source file."""

    __tablename__ = "evidence"

    evidence_id = Column(String(64), primary_key=True, index=True)
    case_id = Column(String(64), ForeignKey("cases.case_id"), nullable=False, index=True)
    filename = Column(String(255), nullable=False)
    sha256 = Column(String(64), nullable=False, index=True)
    size_bytes = Column(Integer, default=0, nullable=False)
    intake_time = Column(DateTime, default=utc_now, nullable=False)
    stored_path = Column(String(1024), nullable=True)
    # T3: lifecycle status, last verification result, and time of the last successful
    # re-hash of the stored file. `sha256` above is the intake hash and is never rewritten.
    status = Column(String(16), nullable=False, default=EVIDENCE_ACTIVE, server_default=EVIDENCE_ACTIVE)
    verified_at = Column(DateTime, nullable=True)
    verify_state = Column(String(16), nullable=True)
    source_type = Column(String(64), nullable=True)
    source_identifier = Column(String(255), nullable=True)
    acquisition_method = Column(String(64), nullable=True)
    acquired_by = Column(String(128), nullable=True)
    parser_name = Column(String(64), nullable=True)
    parser_version = Column(String(64), nullable=True)
    parse_status = Column(String(32), nullable=True)
    parser_warnings = Column(JSON, nullable=True)
    covered_time_range = Column(JSON, nullable=True)
    source_locator = Column(String(1024), nullable=True)
    parent_evidence_id = Column(String(64), nullable=True)
    mime_type = Column(String(255), nullable=True)
    source_metadata = Column(JSON, nullable=True)

    case = relationship("Case", back_populates="evidence_items")
    events = relationship("EventModel", back_populates="evidence", cascade="all, delete-orphan")
    # No delete cascade: the custody chain is append-only.
    custody_entries = relationship(
        "CustodyEntry",
        back_populates="evidence",
        order_by="CustodyEntry.id",
        cascade="save-update, merge",
    )

    def to_dict(self) -> dict[str, Any]:
        return {
            "evidence_id": self.evidence_id,
            "filename": self.filename,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
            "intake_time": (
                self.intake_time.isoformat()
                if self.intake_time
                else utc_now().isoformat()
            ),
            "status": self.status or EVIDENCE_ACTIVE,
            "verified_at": _iso(self.verified_at),
            "verify_state": self.verify_state,
            "custody": [entry.to_dict() for entry in self.custody_entries],
            "source_type": self.source_type,
            "source_identifier": self.source_identifier,
            "acquisition_method": self.acquisition_method,
            "acquired_by": self.acquired_by,
            "parser_name": self.parser_name,
            "parser_version": self.parser_version,
            "parse_status": self.parse_status,
            "parser_warnings": self.parser_warnings or [],
            "covered_time_range": self.covered_time_range,
            "source_locator": self.source_locator,
            "parent_evidence_id": self.parent_evidence_id,
            "mime_type": self.mime_type,
            "source_metadata": self.source_metadata,
        }


class EventModel(Base):
    """Forensic event conforming to contracts/event.schema.json."""

    __tablename__ = "events"

    event_id = Column(String(64), primary_key=True, index=True)
    case_id = Column(String(64), ForeignKey("cases.case_id"), nullable=False, index=True)
    evidence_id = Column(String(64), ForeignKey("evidence.evidence_id"), nullable=False, index=True)
    artifact_ref = Column(String(512), nullable=False)
    sha256 = Column(String(64), nullable=False, index=True)
    timestamp = Column(DateTime, nullable=False, index=True)
    source = Column(String(32), nullable=False, index=True)  # browser, chat, log, pcap, image
    device = Column(String(255), nullable=True)
    actor = Column(String(255), nullable=True)
    action = Column(String(128), nullable=False)
    object = Column(String(512), nullable=True)
    ip = Column(String(64), nullable=True)
    location = Column(JSON, nullable=True)  # {"lat": float, "lon": float}
    raw = Column(JSON, nullable=True)
    # T3: Event v1.1 provenance fields (optional in contracts/event.schema.json).
    parser_version = Column(String(64), nullable=True)
    tz_assumption = Column(String(32), nullable=True)
    family = Column(String(64), nullable=True)

    case = relationship("Case", back_populates="events")
    evidence = relationship("Evidence", back_populates="events")

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "event_id": self.event_id,
            "case_id": self.case_id,
            "evidence_id": self.evidence_id,
            "artifact_ref": self.artifact_ref,
            "sha256": self.sha256,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "source": self.source,
            "action": self.action,
        }
        if self.device is not None:
            data["device"] = self.device
        if self.actor is not None:
            data["actor"] = self.actor
        if self.object is not None:
            data["object"] = self.object
        if self.ip is not None:
            data["ip"] = self.ip
        if self.location is not None:
            data["location"] = self.location
        if self.raw is not None:
            data["raw"] = self.raw
        if self.parser_version is not None:
            data["parser_version"] = self.parser_version
        if self.tz_assumption is not None:
            data["tz_assumption"] = self.tz_assumption
        if self.family is not None:
            data["family"] = self.family
        return data


class FindingModel(Base):
    """Intelligence finding conforming to contracts/finding.schema.json."""

    __tablename__ = "findings"

    finding_id = Column(String(64), primary_key=True, index=True)
    case_id = Column(String(64), ForeignKey("cases.case_id"), nullable=False, index=True)
    type = Column(String(32), nullable=False)  # contradiction, anomaly, correlation, hypothesis
    claim = Column(Text, nullable=False)
    confidence = Column(Float, nullable=False)
    evidence_event_ids = Column(JSON, nullable=False)  # list of strings
    reasoning = Column(Text, nullable=True)
    alternatives = Column(JSON, nullable=True)  # list of {claim, confidence, needed_evidence}
    needs_human_review = Column(Boolean, default=True, nullable=False)
    status = Column(String(32), default="pending", nullable=False)  # pending, approved, rejected
    created_at = Column(DateTime, default=utc_now, nullable=False)

    case = relationship("Case", back_populates="findings")

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "finding_id": self.finding_id,
            "case_id": self.case_id,
            "type": self.type,
            "claim": self.claim,
            "confidence": self.confidence,
            "evidence_event_ids": self.evidence_event_ids or [],
            "needs_human_review": self.needs_human_review,
            "status": self.status,
        }
        if self.reasoning is not None:
            data["reasoning"] = self.reasoning
        if self.alternatives is not None:
            data["alternatives"] = self.alternatives
        return data


class FindingReviewDecision(Base):
    """Append-only record of a human review decision; reviewer is self-declared until auth exists."""

    __tablename__ = "finding_review_decisions"
    __table_args__ = (
        CheckConstraint("decision IN ('approved', 'rejected')", name="ck_review_decision"),
        CheckConstraint("reviewer_identity_type = 'self_declared'", name="ck_review_identity_type"),
    )

    review_id = Column(String(64), primary_key=True)
    finding_id = Column(String(64), ForeignKey("findings.finding_id"), nullable=False, index=True)
    decision = Column(String(16), nullable=False)  # approved or rejected
    reviewer_label = Column(String(120), nullable=False)
    reviewer_identity_type = Column(String(32), nullable=False, default="self_declared", server_default="self_declared")
    rationale = Column(Text, nullable=False)
    decided_at = Column(DateTime, default=utc_now, nullable=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "review_id": self.review_id,
            "finding_id": self.finding_id,
            "decision": self.decision,
            "reviewer_label": self.reviewer_label,
            "reviewer_identity_type": self.reviewer_identity_type,
            "rationale": self.rationale,
            "decided_at": (
                self.decided_at.replace(tzinfo=timezone.utc).isoformat()
                if self.decided_at is not None and self.decided_at.tzinfo is None
                else _iso(self.decided_at)
            ),
        }


class CustodyEntry(Base):
    """Append-only, hash-chained custody record with cryptographic tamper detection."""

    __tablename__ = "custody_entries"

    id = Column(Integer, primary_key=True, autoincrement=True)
    evidence_id = Column(String(64), ForeignKey("evidence.evidence_id"), nullable=False, index=True)
    actor = Column(String(128), nullable=False)
    action = Column(String(128), nullable=False)
    time = Column(DateTime, default=utc_now, nullable=False)
    sha256 = Column(String(64), nullable=False)
    prev_hash = Column(String(64), nullable=False)
    entry_hash = Column(String(64), nullable=False)

    evidence = relationship("Evidence", back_populates="custody_entries")
    custody_metadata = relationship("CustodyMetadata", uselist=False, back_populates="custody_entry", cascade="all, delete-orphan")

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "evidence_id": self.evidence_id,
            "actor": self.actor,
            "action": self.action,
            "time": self.time.isoformat() if self.time else None,
            "sha256": self.sha256,
            "prev_hash": self.prev_hash,
            "entry_hash": self.entry_hash,
            "metadata": self.custody_metadata.to_dict() if self.custody_metadata else None,
        }


class CustodyMetadata(Base):
    """Additive custody-event metadata; separated to preserve the existing ledger shape."""

    __tablename__ = "custody_metadata"

    custody_event_id = Column(Integer, ForeignKey("custody_entries.id"), primary_key=True)
    previous_state = Column(String(128), nullable=True)
    new_state = Column(String(128), nullable=True)
    reason = Column(Text, nullable=True)
    request_id = Column(String(128), nullable=True)
    correlation_id = Column(String(128), nullable=True)

    custody_entry = relationship("CustodyEntry", back_populates="custody_metadata")

    def to_dict(self) -> dict[str, Any]:
        return {
            "custody_event_id": self.custody_event_id,
            "previous_state": self.previous_state,
            "new_state": self.new_state,
            "reason": self.reason,
            "request_id": self.request_id,
            "correlation_id": self.correlation_id,
        }


class Entity(Base):
    """Case-scoped normalized entity extracted from evidence."""

    __tablename__ = "entities"

    entity_id = Column(String(64), primary_key=True, index=True)
    case_id = Column(String(64), ForeignKey("cases.case_id"), nullable=False, index=True)
    evidence_id = Column(String(64), ForeignKey("evidence.evidence_id"), nullable=False, index=True)
    entity_type = Column(String(32), nullable=False, index=True)
    canonical_value = Column(String(512), nullable=False, index=True)
    aliases = Column(JSON, nullable=False, default=list)
    normalisation_method = Column(String(64), nullable=False)
    confidence = Column(Float, nullable=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "entity_id": self.entity_id,
            "case_id": self.case_id,
            "evidence_id": self.evidence_id,
            "entity_type": self.entity_type,
            "canonical_value": self.canonical_value,
            "aliases": self.aliases or [],
            "normalisation_method": self.normalisation_method,
            "confidence": self.confidence,
        }


class ConnectorSync(Base):
    """Last mailbox/network connector sync state and parser warnings."""

    __tablename__ = "connector_sync"

    sync_id = Column(String(64), primary_key=True, index=True)
    case_id = Column(String(64), ForeignKey("cases.case_id"), nullable=False, index=True)
    connector = Column(String(32), nullable=False, index=True)
    connected_account = Column(String(255), nullable=True)
    status = Column(String(32), nullable=False)
    started_at = Column(DateTime, default=utc_now, nullable=False)
    completed_at = Column(DateTime, nullable=True)
    last_successful_sync = Column(DateTime, nullable=True)
    next_page_token = Column(String(255), nullable=True)
    evidence_ids = Column(JSON, nullable=False, default=list)
    warnings = Column(JSON, nullable=False, default=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "sync_id": self.sync_id,
            "case_id": self.case_id,
            "connector": self.connector,
            "connected_account": self.connected_account,
            "status": self.status,
            "started_at": _iso(self.started_at),
            "completed_at": _iso(self.completed_at),
            "last_successful_sync": _iso(self.last_successful_sync),
            "next_page_token": self.next_page_token,
            "evidence_ids": self.evidence_ids or [],
            "warnings": self.warnings or [],
        }


class ConnectorCredential(Base):
    """Backend-owned OAuth credential; refresh/access tokens are application-encrypted."""

    __tablename__ = "connector_credentials"

    credential_id = Column(String(64), primary_key=True, index=True)
    case_id = Column(String(64), ForeignKey("cases.case_id"), nullable=False, index=True)
    connector = Column(String(32), nullable=False, index=True)
    account_identifier = Column(String(255), nullable=True)
    access_token_encrypted = Column(Text, nullable=True)
    refresh_token_encrypted = Column(Text, nullable=True)
    expires_at = Column(DateTime, nullable=True)
    scopes = Column(JSON, nullable=False, default=list)
    updated_at = Column(DateTime, default=utc_now, nullable=False)


class OAuthState(Base):
    """One-time OAuth state bound to a case and connector."""

    __tablename__ = "oauth_state"

    state = Column(String(128), primary_key=True)
    case_id = Column(String(64), ForeignKey("cases.case_id"), nullable=False, index=True)
    connector = Column(String(32), nullable=False, index=True)
    actor = Column(String(255), nullable=True)
    expires_at = Column(DateTime, nullable=False)
    consumed_at = Column(DateTime, nullable=True)

# -------------------------------------------------------------------------
# T3: analysis runs and their outputs (H″)
# -------------------------------------------------------------------------
#
# Write-once runs, with no lifecycle column. A run and all of its child rows are
# written in ONE transaction by app.db.runs.create_analysis_run: children first,
# the analysis_run row last. Foreign keys from children to their run are
# DEFERRABLE INITIALLY DEFERRED, so that order is legal and a missing run row
# fails the commit. After the run row exists:
#   - database triggers (app.db.db_guards) reject any child INSERT for it, and
#     any UPDATE or DELETE of run, claim, claim_edge and stub rows;
#   - the ORM guards below reject the same operations earlier, with clearer errors.
# A trigger cannot tell which transaction created a row, so the rule it enforces
# is "a child may not be inserted once its run row exists", not "only inside the
# creating transaction". See db_guards for the one residual PostgreSQL race.

CLAIM_TYPES = (
    "SAME_OBJECT_FLOW",
    "OFFHOURS_SESSION",
    "ACTOR_DEVICE_CONSISTENT",
    "LOCATION_CONFLICT",
    "NO_RECORD_IN_COVERED_WINDOW",
    "SESSION_ORIGIN_MISMATCH",
)
CLAIM_STATUSES = ("ASSERTED", "CORROBORATED", "CONTESTED", "REFUTED", "ASSUMED")
CLAIM_GRADES = ("A", "B", "C")
EDGE_REF_KINDS = ("event", "claim")
EDGE_ROLES = ("SUPPORTS", "CONTRADICTS")

_DEFERRED = {"deferrable": True, "initially": "DEFERRED"}


def _enum(name: str, values: tuple[str, ...], length: int) -> Enum:
    """Portable enum: VARCHAR + CHECK constraint on SQLite and PostgreSQL."""
    return Enum(*values, name=name, native_enum=False, create_constraint=True,
                length=length, validate_strings=True)


class AnalysisRun(Base):
    """One analysis execution (H″ fields only).

    manifest = {"evidence": [{"evidence_id", "sha256"}, ...] (ACTIVE evidence at
    creation, sorted), "assumptions": {...}}. assumptions_hash = H(assumptions).
    parser_versions is derived from the stored events of the manifest evidence.
    """

    __tablename__ = "analysis_run"

    run_id = Column(String(64), primary_key=True)
    case_id = Column(String(64), ForeignKey("cases.case_id"), nullable=False, index=True)
    parent_run_id = Column(String(64), ForeignKey("analysis_run.run_id"), nullable=True, index=True)
    manifest = Column(JSON, nullable=False)
    assumptions_hash = Column(String(64), nullable=False)
    engine_version = Column(String(64), nullable=False)
    parser_versions = Column(JSON, nullable=False)
    ranking_hash = Column(String(64), nullable=True)
    created_at = Column(DateTime, default=utc_now, nullable=False)

    claims = relationship("Claim", viewonly=True, order_by="Claim.claim_id")

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "case_id": self.case_id,
            "parent_run_id": self.parent_run_id,
            "manifest": self.manifest,
            "assumptions_hash": self.assumptions_hash,
            "engine_version": self.engine_version,
            "parser_versions": self.parser_versions,
            "ranking_hash": self.ranking_hash,
            "created_at": _iso(self.created_at),
        }


class Claim(Base):
    """A content-addressed claim within a run (H″ fields).

    claim_key = H(type, canonical params)
    claim_id  = H(claim_key, sorted input event IDs, sorted input evidence SHA-256s,
                  rule_id@rule_version, assumptions_hash)
    See app.db.claims. DEVIATION from the literal H″ key: the primary key is
    (run_id, claim_id), not claim_id alone, because claim_id excludes run_id and
    the same claim legitimately recurs in later runs (pending team approval).
    """

    __tablename__ = "claim"

    run_id = Column(String(64), ForeignKey("analysis_run.run_id", **_DEFERRED), primary_key=True)
    claim_id = Column(String(64), primary_key=True)
    claim_key = Column(String(64), nullable=False, index=True)
    case_id = Column(String(64), ForeignKey("cases.case_id"), nullable=False, index=True)
    type = Column(_enum("ck_claim_type", CLAIM_TYPES, 32), nullable=False)
    params = Column(JSON, nullable=False)
    status = Column(_enum("ck_claim_status", CLAIM_STATUSES, 16), nullable=False)
    grade = Column(_enum("ck_claim_grade", CLAIM_GRADES, 1), nullable=False)
    rule_id = Column(String(128), nullable=False)
    rule_version = Column(String(64), nullable=False)
    assumptions_hash = Column(String(64), nullable=False)

    edges = relationship(
        "ClaimEdge",
        viewonly=True,
        primaryjoin="and_(Claim.run_id == foreign(ClaimEdge.run_id), Claim.claim_id == foreign(ClaimEdge.claim_id))",
        order_by="(ClaimEdge.ref_kind, ClaimEdge.ref_id, ClaimEdge.role)",
    )

    def to_dict(self) -> dict[str, Any]:
        return {
            "claim_id": self.claim_id,
            "claim_key": self.claim_key,
            "run_id": self.run_id,
            "case_id": self.case_id,
            "type": self.type,
            "params": self.params,
            "status": self.status,
            "grade": self.grade,
            "rule_id": self.rule_id,
            "rule_version": self.rule_version,
            "assumptions_hash": self.assumptions_hash,
        }


class ClaimEdge(Base):
    """Lineage edge from a claim to an event or another claim of the same run (H″ fields).

    DEVIATION from the literal H″ key: `run_id` is added (key: run_id, claim_id,
    ref_kind, ref_id, role) because claim_id alone no longer identifies a claim
    row (see Claim). ref_id is polymorphic (event_id or claim_id), so it has no
    foreign key; it is validated by the ORM guard and by the run-insert trigger.
    """

    __tablename__ = "claim_edge"
    __table_args__ = (
        ForeignKeyConstraint(["run_id", "claim_id"], ["claim.run_id", "claim.claim_id"], **_DEFERRED),
    )

    run_id = Column(String(64), ForeignKey("analysis_run.run_id", **_DEFERRED), primary_key=True)
    claim_id = Column(String(64), primary_key=True)
    ref_kind = Column(_enum("ck_edge_ref_kind", EDGE_REF_KINDS, 8), primary_key=True)
    ref_id = Column(String(128), primary_key=True)
    role = Column(_enum("ck_edge_role", EDGE_ROLES, 16), primary_key=True)
    weight = Column(Float, nullable=True)
    reason_code = Column(String(64), nullable=True)
    family = Column(String(64), nullable=True)

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "claim_id": self.claim_id,
            "ref_kind": self.ref_kind,
            "ref_id": self.ref_id,
            "role": self.role,
            "weight": self.weight,
            "reason_code": self.reason_code,
            "family": self.family,
        }


class HypothesisEval(Base):
    """STUB. Hypothesis evaluation results of a run (T7).

    H″ requires evaluation and ranking with required/expected/forbidden items and
    coverage-aware MISSING vs UNOBSERVABLE, but defines no persistence fields.
    Only the run link exists; columns are added additively once the schema is agreed.
    """

    __tablename__ = "hypothesis_eval"

    id = Column(Integer, primary_key=True, autoincrement=True)
    run_id = Column(String(64), ForeignKey("analysis_run.run_id", **_DEFERRED), nullable=False, index=True)


class SourceCoverage(Base):
    """STUB. Source / witness-family coverage of a run (T7).

    H″ requires coverage-aware MISSING vs UNOBSERVABLE and witness families, but
    defines no persistence fields. Only the run link exists for now.
    """

    __tablename__ = "source_coverage"

    id = Column(Integer, primary_key=True, autoincrement=True)
    run_id = Column(String(64), ForeignKey("analysis_run.run_id", **_DEFERRED), nullable=False, index=True)


class CorrelationLink(Base):
    """Write-once persisted correlation link generated by the 45-parameter engine.

    Composite PK (run_id, relationship_id) preserves immutable per-run history
    while allowing the same deterministic relationship_id to be recorded across
    multiple runs of the same case.
    """

    __tablename__ = "correlation_link"

    run_id = Column(String(64), ForeignKey("analysis_run.run_id", **_DEFERRED), primary_key=True)
    relationship_id = Column(String(128), primary_key=True)
    case_id = Column(String(64), ForeignKey("cases.case_id"), nullable=False, index=True)
    source_event_id = Column(String(128), nullable=False, index=True)
    target_event_id = Column(String(128), nullable=False, index=True)
    relationship_type = Column(String(16), nullable=False, index=True)  # PRIMARY | SECONDARY
    status = Column(String(32), nullable=False)  # VALIDATED_DIRECT | HIGH_CONFIDENCE | ANALYST_REVIEW
    confidence = Column(String(32), nullable=True)
    score = Column(Float, nullable=True)  # null for PRIMARY; 0..1 for SECONDARY
    anchor_type = Column(JSON, nullable=False, default=list)
    anchors = Column(JSON, nullable=False, default=list)
    feature_contributions = Column(JSON, nullable=False, default=list)
    counter_signals = Column(JSON, nullable=False, default=list)
    parameters_responsible = Column(JSON, nullable=False, default=list)
    evidence_refs = Column(JSON, nullable=False, default=list)
    evidence_pointers = Column(JSON, nullable=True)
    explanation = Column(Text, nullable=False)
    registry_version = Column(String(64), nullable=True)
    registry_hash = Column(String(64), nullable=True)
    config_version = Column(String(64), nullable=True)
    calibration_status = Column(String(32), nullable=True)
    thresholds = Column(JSON, nullable=True)
    created_at = Column(DateTime, default=utc_now, nullable=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "relationship_id": self.relationship_id,
            "run_id": self.run_id,
            "case_id": self.case_id,
            "source_event_id": self.source_event_id,
            "target_event_id": self.target_event_id,
            "relationship_type": self.relationship_type,
            "status": self.status,
            "confidence": self.confidence,
            "score": self.score,
            "anchor_type": list(self.anchor_type or []),
            "anchors": list(self.anchors or []),
            "feature_contributions": list(self.feature_contributions or []),
            "counter_signals": list(self.counter_signals or []),
            "parameters_responsible": list(self.parameters_responsible or []),
            "evidence_refs": list(self.evidence_refs or []),
            "evidence_pointers": self.evidence_pointers,
            "explanation": self.explanation,
            "registry_version": self.registry_version,
            "registry_hash": self.registry_hash,
            "config_version": self.config_version,
            "calibration_status": self.calibration_status,
            "thresholds": self.thresholds,
            "created_at": _iso(self.created_at),
        }


class RunSnapshot(Base):
    """Immutable snapshot of complete run results (T7/T8).

    Guarantees deterministic, reproducible historical retrieval even if
    events, parser versions, or hypothesis templates change later.
    """

    __tablename__ = "run_snapshots"

    run_id = Column(String(64), ForeignKey("analysis_run.run_id", **_DEFERRED), primary_key=True)
    case_id = Column(String(64), ForeignKey("cases.case_id"), nullable=False, index=True)
    ranking_hash = Column(String(64), nullable=True)
    template_hash = Column(String(64), nullable=False)
    snapshot = Column(JSON, nullable=False)
    created_at = Column(DateTime, default=utc_now, nullable=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "case_id": self.case_id,
            "ranking_hash": self.ranking_hash,
            "template_hash": self.template_hash,
            "snapshot": self.snapshot,
            "created_at": _iso(self.created_at),
        }


class CaseReport(Base):
    """Write-once PDF report built from one completed, authoritative analysis run (Role 3).

    The PDF is immutable: reviewer decisions are separate append-only records that point at
    report_id, so the document itself always reads "Pending review".

    content_hash = SHA-256 of the canonical JSON content the PDF was rendered from (no report_id
    or timestamp in it, so two reports of the same run share it). sha256 = SHA-256 of the PDF
    bytes; it cannot be printed inside the PDF, so it lives here and in API responses.
    """

    __tablename__ = "case_report"
    __table_args__ = (UniqueConstraint("run_id", "report_version", name="uq_case_report_run_version"),)

    report_id = Column(String(64), primary_key=True)
    case_id = Column(String(64), ForeignKey("cases.case_id"), nullable=False, index=True)
    run_id = Column(String(64), ForeignKey("analysis_run.run_id"), nullable=False, index=True)
    report_version = Column(Integer, nullable=False)
    report_format = Column(String(16), nullable=False, default="pdf", server_default="pdf")
    generator_version = Column(String(64), nullable=False)
    generated_at = Column(DateTime, default=utc_now, nullable=False)
    generated_by = Column(String(255), nullable=True)  # self-declared until authentication exists
    content_hash = Column(String(64), nullable=False)
    sha256 = Column(String(64), nullable=False)
    size_bytes = Column(Integer, nullable=False)
    storage_ref = Column(String(255), nullable=False)
    pdf_bytes = Column(LargeBinary, nullable=False)

    def to_dict(self) -> dict[str, Any]:
        """Metadata only; the PDF bytes are served by the download endpoint."""
        return {
            "report_id": self.report_id,
            "case_id": self.case_id,
            "run_id": self.run_id,
            "report_version": self.report_version,
            "report_format": self.report_format,
            "generator_version": self.generator_version,
            # Stored as UTC; SQLite hands it back naive, so the offset is restored here.
            "generated_at": (
                self.generated_at.replace(tzinfo=timezone.utc).isoformat()
                if self.generated_at is not None and self.generated_at.tzinfo is None
                else _iso(self.generated_at)
            ),
            "generated_by": self.generated_by,
            "content_hash": self.content_hash,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
            "storage_ref": self.storage_ref,
            "review_status": "PENDING_REVIEW",
        }


REPORT_DECISIONS = ("APPROVE", "REJECT", "INCONCLUSIVE")


class CaseReportDecision(Base):
    """Append-only reviewer decision on one immutable report (Role 3).

    A new decision never replaces an earlier one; the history is the record. The reviewer is
    self-declared (reviewer_identity_type = 'self_declared') until authentication exists, so the
    name is a label typed by the reviewer, not a verified identity.
    """

    __tablename__ = "case_report_decision"
    __table_args__ = (
        CheckConstraint("decision IN ('APPROVE', 'REJECT', 'INCONCLUSIVE')", name="ck_report_decision"),
        CheckConstraint("reviewer_identity_type = 'self_declared'", name="ck_report_decision_identity"),
        CheckConstraint("length(trim(rationale)) > 0", name="ck_report_decision_rationale"),
    )

    decision_id = Column(String(64), primary_key=True)
    case_id = Column(String(64), ForeignKey("cases.case_id"), nullable=False, index=True)
    report_id = Column(String(64), ForeignKey("case_report.report_id"), nullable=False, index=True)
    decision = Column(String(16), nullable=False)
    rationale = Column(Text, nullable=False)
    reviewer_label = Column(String(120), nullable=False)
    reviewer_identity_type = Column(String(32), nullable=False, default="self_declared", server_default="self_declared")
    decided_at = Column(DateTime, default=utc_now, nullable=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision_id": self.decision_id,
            "case_id": self.case_id,
            "report_id": self.report_id,
            "decision": self.decision,
            "rationale": self.rationale,
            "reviewer_label": self.reviewer_label,
            "reviewer_identity_type": self.reviewer_identity_type,
            "identity_verified": False,
            "decided_at": (
                self.decided_at.replace(tzinfo=timezone.utc).isoformat()
                if self.decided_at is not None and self.decided_at.tzinfo is None
                else _iso(self.decided_at)
            ),
        }


class SchemaMigration(Base):
    """Data migration steps already applied (infrastructure, see app.db.migrate)."""

    __tablename__ = "schema_migrations"

    version = Column(String(64), primary_key=True)
    applied_at = Column(DateTime, default=utc_now, nullable=False)


# -------------------------------------------------------------------------
# ORM-level integrity guards. Database-level equivalents: app.db.db_guards.
# -------------------------------------------------------------------------

RUN_TABLE_MODELS = (AnalysisRun, Claim, ClaimEdge, HypothesisEval, SourceCoverage, CorrelationLink, RunSnapshot)
RUN_CHILD_MODELS = (Claim, ClaimEdge, HypothesisEval, SourceCoverage, CorrelationLink, RunSnapshot)
# Write-once models that are not part of a run's own records.
WRITE_ONCE_MODELS = RUN_TABLE_MODELS + (CaseReport, CaseReportDecision)


def _run_row_exists(session: Session, run_id: str | None) -> bool:
    """True if the run row is already in the database (or flushed in this transaction)."""
    if run_id is None:
        return False
    for obj in session.new:
        if isinstance(obj, AnalysisRun) and obj.run_id == run_id:
            return False  # pending in this flush; the run row goes in after its children
    with session.no_autoflush:
        return session.execute(select(AnalysisRun.run_id).where(AnalysisRun.run_id == run_id)).first() is not None


@event.listens_for(Session, "before_flush")
def _enforce_integrity(session: Session, flush_context, instances) -> None:
    for obj in session.deleted:
        if isinstance(obj, (Evidence, CustodyEntry)):
            raise ImmutableRecordError(
                f"{type(obj).__name__} rows are never deleted; change evidence status instead"
            )
        if isinstance(obj, WRITE_ONCE_MODELS):
            raise ImmutableRecordError(f"{type(obj).__tablename__} rows are immutable and never deleted")

    for obj in session.dirty:
        if not session.is_modified(obj, include_collections=False):
            continue
        if isinstance(obj, Evidence) and inspect(obj).attrs.sha256.history.deleted:
            raise ImmutableRecordError("evidence.sha256 is the intake hash and cannot be changed")
        if isinstance(obj, WRITE_ONCE_MODELS):
            raise ImmutableRecordError(f"{type(obj).__tablename__} rows are write-once")

    for obj in session.new:
        if isinstance(obj, RUN_CHILD_MODELS) and _run_row_exists(session, obj.run_id):
            raise ImmutableRecordError(
                f"run {obj.run_id} already exists; records can only be written with the run itself"
            )


@event.listens_for(Session, "do_orm_execute")
def _block_bulk_writes(state) -> None:
    """Bulk ORM UPDATE/DELETE skips before_flush, so it is checked here."""
    if not (state.is_update or state.is_delete):
        return
    for mapper in state.all_mappers:
        cls = mapper.class_
        if cls is Evidence:
            raise ImmutableRecordError(
                "bulk UPDATE/DELETE of evidence is not allowed; use the evidence services, which write custody"
            )
        if cls is CustodyEntry and state.is_delete:
            raise ImmutableRecordError("custody_entries rows are never deleted")
        if cls in WRITE_ONCE_MODELS:
            raise ImmutableRecordError(f"{cls.__tablename__} rows are write-once")
