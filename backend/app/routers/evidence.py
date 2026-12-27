"""Role 3: Evidence and Events router.

Endpoints:
- POST /cases/{id}/evidence: Upload file, compute SHA-256, record custody, parse events
- GET /cases/{id}/evidence: List evidence items with SHA-256 hashes and custody log
- GET /cases/{id}/events: Filterable query of events by time range and source
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile, status
from sqlalchemy.orm import Session

from app.db.models import CASE_STATUS_CLOSED, Case, Entity, EventModel, Evidence, utc_now
from app.db.session import append_custody_record, get_db
from app.services.pipeline import execute_parse_evidence, execute_parse_evidence_with_report

router = APIRouter(tags=["evidence"])

UPLOAD_DIR = Path(os.getenv("UPLOAD_DIR", "./data/uploads"))
_MAX_FILENAME_LENGTH = 255
_MAX_SOURCE_LOCATOR_LENGTH = 1024


def _bounded_filename(value: str, max_length: int = _MAX_FILENAME_LENGTH) -> str:
    basename = Path(value.replace("\\", "/")).name or "evidence.bin"
    safe = re.sub(r"[^a-zA-Z0-9_.-]", "_", basename) or "evidence.bin"
    if len(safe) <= max_length:
        return safe
    extension = Path(safe).suffix
    if len(extension) > max_length // 3:
        extension = ""
    digest = hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()[:12]
    prefix_length = max_length - len(extension) - len(digest) - 1
    return f"{safe[:prefix_length]}-{digest}{extension}"


def _hash_file(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def _safe_error_type(value: object) -> str:
    name = str(value or "ParserError")
    return name if re.fullmatch(r"[A-Za-z][A-Za-z0-9_.]{0,79}", name) else "ParserError"


def _persist_email_attachments(
    db: Session,
    parent: Evidence,
    attachments: list[dict[str, Any]],
    attachment_dir: Path,
    source_format: str,
    parser_name: str,
    parser_version: str,
) -> dict[str, Any]:
    """Persist verified mail attachment files idempotently for one parent intake."""
    root = attachment_dir.resolve()
    result: dict[str, Any] = {
        "attachments_found": len(attachments),
        "attachments_acquired": 0,
        "attachment_failures": 0,
        "warnings": [],
        "attachment_keys": [],
        "acquired_attachment_keys": [],
        "failed_attachment_keys": [],
    }

    for fallback_index, attachment in enumerate(attachments):
        index = attachment.get("attachment_index", fallback_index)
        locator = str(
            attachment.get("message_locator")
            or attachment.get("source_locator")
            or ""
        )
        key = f"{locator}\0{index}"
        result["attachment_keys"].append(key)
        status_value = str(attachment.get("status") or "FAILED").upper()
        if status_value not in {"ACQUIRED", "EMPTY"}:
            result["attachment_failures"] += 1
            result["failed_attachment_keys"].append(key)
            result["warnings"].append(
                f"Attachment {index} extraction failed."
            )
            continue

        stored_path_value = attachment.get("stored_path")
        expected_hash = str(attachment.get("sha256") or "").lower()
        expected_size = attachment.get("byte_size")
        try:
            if not isinstance(stored_path_value, str) or not stored_path_value:
                raise ValueError("missing storage reference")
            stored_path = Path(stored_path_value)
            if stored_path.is_symlink():
                raise ValueError("attachment storage path is a symlink")
            resolved_path = stored_path.resolve(strict=True)
            if not resolved_path.is_relative_to(root) or not resolved_path.is_file():
                raise ValueError("attachment storage path is outside the evidence directory")
            observed_hash, observed_size = _hash_file(resolved_path)
            if observed_hash != expected_hash or observed_size != expected_size:
                raise ValueError("attachment storage verification failed")
        except (OSError, ValueError):
            result["attachment_failures"] += 1
            result["failed_attachment_keys"].append(key)
            result["warnings"].append(
                f"Attachment {index} could not be verified in evidence storage."
            )
            continue

        original_filename = str(attachment.get("filename") or "")
        original_attachment_id = str(attachment.get("attachment_id") or "")
        attachment_index = int(index)
        mime_type_value = attachment.get("mime_type")
        mime_type = str(mime_type_value) if mime_type_value is not None else None
        if mime_type is not None and len(mime_type) > 255:
            result["attachment_failures"] += 1
            result["failed_attachment_keys"].append(key)
            result["warnings"].append(
                f"Attachment {index} MIME metadata exceeds the supported field length."
            )
            continue

        identity = [
            source_format,
            parent.evidence_id,
            parent.sha256,
            locator,
            attachment_index,
            original_attachment_id,
            original_filename,
        ]
        identity_text = json.dumps(identity, ensure_ascii=True, separators=(",", ":"))
        identity_hash = hashlib.sha256(identity_text.encode("ascii")).hexdigest()
        child_id = f"ATT-{identity_hash[:60]}"
        source_identifier = f"{source_format}-attachment:{identity_hash}"
        source_metadata = {
            "evidence_kind": "email_attachment",
            "source_format": source_format,
            "original_filename": original_filename,
            "original_attachment_id": original_attachment_id,
            "message_locator": locator,
            "attachment_locator": original_attachment_id or f"{locator}#attachment={attachment_index}",
            "message_id": str(attachment.get("message_id") or ""),
            "attachment_index": attachment_index,
            "parent_evidence_id": parent.evidence_id,
            "parent_sha256": parent.sha256,
            "content_id": str(attachment.get("content_id") or ""),
            "mime_type": mime_type,
        }
        source_locator = (
            locator
            if len(locator) <= _MAX_SOURCE_LOCATOR_LENGTH
            else None
        )
        display_filename = _bounded_filename(
            original_filename,
            _MAX_FILENAME_LENGTH,
        )

        existing = db.get(Evidence, child_id)
        if existing is not None:
            try:
                existing_path = Path(existing.stored_path or "")
                existing_resolved = existing_path.resolve(strict=True)
                if (
                    existing_path.is_symlink()
                    or not existing_resolved.is_relative_to(root)
                    or not existing_resolved.is_file()
                ):
                    raise OSError("stored attachment path is invalid")
                existing_hash, existing_size = _hash_file(existing_resolved)
            except OSError:
                existing_hash, existing_size = "", -1
            if (
                existing.parent_evidence_id != parent.evidence_id
                or existing.sha256 != expected_hash
                or existing.size_bytes != expected_size
                or existing.filename != display_filename
                or existing.source_identifier != source_identifier
                or existing.mime_type != mime_type
                or existing.source_metadata != source_metadata
                or existing_hash != expected_hash
                or existing_size != expected_size
                or not existing.custody_entries
            ):
                result["attachment_failures"] += 1
                result["failed_attachment_keys"].append(key)
                result["warnings"].append(
                    f"Attachment {index} conflicts with previously persisted evidence."
                )
                continue
            result["attachments_acquired"] += 1
            result["acquired_attachment_keys"].append(key)
            continue

        child = Evidence(
            evidence_id=child_id,
            case_id=parent.case_id,
            filename=display_filename,
            sha256=expected_hash,
            size_bytes=expected_size,
            intake_time=utc_now(),
            stored_path=str(resolved_path),
            source_type=f"{source_format}_attachment",
            source_identifier=source_identifier,
            acquisition_method=f"{source_format}_attachment_extraction",
            acquired_by="Investigator (System Intake)",
            parser_name=parser_name,
            parser_version=parser_version,
            parse_status=status_value,
            parser_warnings=[],
            source_locator=source_locator,
            parent_evidence_id=parent.evidence_id,
            mime_type=mime_type,
            source_metadata=source_metadata,
        )
        db.add(child)
        db.flush()
        append_custody_record(
            db=db,
            evidence_id=child_id,
            actor="Investigator (System Intake)",
            action=f"{source_format.upper()} Attachment Acquisition & SHA-256 Verification",
            sha256=expected_hash,
            time_val=utc_now(),
            previous_state=None,
            new_state="ACTIVE",
            reason=(
                f"Parent evidence={parent.evidence_id}; "
                f"message locator={locator}; "
                f"attachment index={attachment_index}"
            ),
        )
        result["attachments_acquired"] += 1
        result["acquired_attachment_keys"].append(key)

    return result


def _mail_parse_status(
    report: dict[str, Any] | None,
    attachment_failures: int,
    parser_error: str | None,
    attachment_extraction_error: bool,
) -> str:
    if parser_error or report is None:
        return "FAILED"
    total = report.get("found")
    parsed = report.get("parsed")
    failed = report.get("failed")
    if not isinstance(total, int) or not isinstance(parsed, int) or not isinstance(failed, int):
        return "FAILED"
    if total == 0:
        return "EMPTY"
    if parsed == 0:
        return "FAILED"
    if failed > 0 or attachment_failures > 0 or attachment_extraction_error:
        return "PARTIAL"
    return "SUCCESS"


def _mail_report_response(
    report: dict[str, Any] | None,
    parser_error: str | None,
    attachment_result: dict[str, Any],
    parsed_events: list[dict[str, Any]],
) -> dict[str, Any]:
    rows = report.get("message_results", []) if report else []
    message_results = [
        {
            "index": row.get("index"),
            "status": row.get("status"),
            **(
                {"error_type": _safe_error_type(row.get("error_type"))}
                if row.get("status") == "failed"
                else {}
            ),
        }
        for row in rows
        if isinstance(row, dict)
    ]
    report_failures = report.get("failure_rows", []) if report else []
    failures = [
        {
            "index": row.get("index"),
            "error_type": _safe_error_type(row.get("error_type")),
        }
        for row in report_failures
        if isinstance(row, dict)
    ]
    if not failures:
        failures = [
            row for row in message_results if row.get("status") == "failed"
        ]
    warnings = [
        f"Message {row.get('index')} parsing failed ({row.get('error_type')})."
        for row in failures
    ]
    if parser_error:
        warnings.append(
            f"Mailbox parsing failed ({_safe_error_type(parser_error)}); message totals are unavailable."
        )
    warnings.extend(attachment_result.get("warnings", []))
    warning_count = attachment_result.get("parser_warning_count", 0)
    if isinstance(warning_count, int) and warning_count > 0:
        warnings.append(f"Attachment extraction reported {warning_count} additional warning(s).")
    parser_attachment_keys: set[str] = set()
    parser_failed_attachment_keys: set[str] = set()
    for event in parsed_events:
        artifact_ref = str(event.get("artifact_ref") or "")
        raw = event.get("raw")
        if not isinstance(raw, dict):
            continue
        for fallback_index, attachment in enumerate(raw.get("attachments", [])):
            if not isinstance(attachment, dict):
                continue
            index = attachment.get("attachment_index", fallback_index)
            key = f"{artifact_ref}\0{index}"
            parser_attachment_keys.add(key)
            if attachment.get("extraction_status") == "FAILED":
                parser_failed_attachment_keys.add(key)

    extractor_keys = set(attachment_result.get("attachment_keys", []))
    failed_keys = set(attachment_result.get("failed_attachment_keys", []))
    if attachment_result.get("extraction_error"):
        failed_keys.update(parser_attachment_keys)
    failed_keys.update(parser_failed_attachment_keys)
    all_attachment_keys = parser_attachment_keys | extractor_keys
    acquired_keys = set(attachment_result.get("acquired_attachment_keys", []))
    attachments_found = (
        len(all_attachment_keys)
        if all_attachment_keys
        else attachment_result.get("attachments_found", 0)
    )
    attachments_acquired = (
        len(acquired_keys)
        if attachment_result.get("acquired_attachment_keys") is not None
        else attachment_result.get("attachments_acquired", 0)
    )
    attachment_failures = (
        len(failed_keys)
        if failed_keys
        else attachment_result.get("attachment_failures", 0)
    )
    return {
        "total_messages": report.get("found") if report else None,
        "parsed_messages": report.get("parsed", 0) if report else 0,
        "failed_messages": report.get("failed") if report else None,
        "message_results": message_results,
        "message_failures": failures,
        "warnings": warnings,
        "attachments_found": attachments_found,
        "attachments_acquired": attachments_acquired,
        "attachment_failures": attachment_failures,
    }


@router.post(
    "/cases/{id}/evidence",
    status_code=status.HTTP_201_CREATED,
    summary="Upload a file, hash it, parse it, return its evidence ID",
)
async def upload_evidence(
    id: str,
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Upload evidence file, compute cryptographic hash, log custody, and parse events."""
    case = db.query(Case).filter(Case.case_id == id).with_for_update().first()
    if not case:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Case '{id}' not found",
        )
    if case.status == CASE_STATUS_CLOSED:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Case '{id}' is closed; reopen it before adding evidence",
        )

    # Read uploaded content and calculate SHA-256
    content = await file.read()
    sha256 = hashlib.sha256(content).hexdigest()
    size_bytes = len(content)

    # Keep a bounded display/storage name and retain the upload filename in structured metadata.
    original_filename = file.filename or "unknown"
    is_mail_archive = Path(original_filename).suffix.lower() in {".pst", ".mbox"}
    safe_basename = _bounded_filename(original_filename)
    if is_mail_archive:
        source_format = Path(original_filename).suffix.lower().lstrip(".")
        previous = (
            db.query(Evidence)
            .filter(
                Evidence.case_id == id,
                Evidence.sha256 == sha256,
                Evidence.source_type == source_format,
                Evidence.parent_evidence_id.is_(None),
            )
            .order_by(Evidence.intake_time.asc())
            .first()
        )
        if previous is not None:
            append_custody_record(
                db=db,
                evidence_id=previous.evidence_id,
                actor="Investigator (System Intake)",
                action="Repeated upload of identical mailbox evidence",
                sha256=sha256,
                time_val=utc_now(),
                reason=f"Same SHA-256 received again; submitted filename={original_filename}",
            )
            db.commit()
            stored_report = (previous.source_metadata or {}).get("mail_ingestion", {})
            existing_attachments = (
                db.query(Evidence)
                .filter(Evidence.parent_evidence_id == previous.evidence_id)
                .count()
            )
            return {
                "evidence_id": previous.evidence_id,
                "filename": previous.filename,
                "sha256": previous.sha256,
                "events_created": len(previous.events),
                "duplicate_upload": True,
                "parse_status": previous.parse_status or "FAILED",
                "parser_warnings": previous.parser_warnings or [],
                "attachment_count": stored_report.get("attachments_found", existing_attachments),
                "total_messages": stored_report.get("total_messages"),
                "parsed_messages": stored_report.get("parsed_messages"),
                "failed_messages": stored_report.get("failed_messages"),
                "message_results": stored_report.get("message_results", []),
                "message_failures": stored_report.get("message_failures", []),
                "warnings": previous.parser_warnings or [],
                "attachments_found": stored_report.get("attachments_found", existing_attachments),
                "attachments_acquired": stored_report.get("attachments_acquired", existing_attachments),
                "attachment_failures": stored_report.get("attachment_failures", 0),
            }

    # Persist file to storage directory safely
    target_dir = UPLOAD_DIR.resolve()
    target_dir.mkdir(parents=True, exist_ok=True)
    stored_prefix = f"{id}_{uuid.uuid4().hex[:6]}_"
    safe_basename = _bounded_filename(
        original_filename,
        min(_MAX_FILENAME_LENGTH, 255 - len(stored_prefix)),
    )
    stored_filename = f"{stored_prefix}{safe_basename}"
    stored_path = target_dir / stored_filename
    if stored_path.parent != target_dir:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid filename: potential path traversal detected",
        )
    stored_file_created = False
    try:
        with stored_path.open("xb") as handle:
            stored_file_created = True
            handle.write(content)
        stored_sha256, stored_size = _hash_file(stored_path)
    except OSError as exc:
        if stored_file_created:
            stored_path.unlink(missing_ok=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Could not persist uploaded evidence safely",
        ) from exc
    if stored_sha256 != sha256 or stored_size != size_bytes:
        stored_path.unlink(missing_ok=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Stored evidence did not match the uploaded SHA-256 and size",
        )

    # Generate sequential or unique evidence ID (globally unique)
    existing_ids = [row[0] for row in db.query(Evidence.evidence_id).all()]
    numeric_ids = []
    for existing_id in existing_ids:
        match = re.fullmatch(r"EVID-(\d+)", existing_id or "")
        if match:
            numeric_ids.append(int(match.group(1)))
    next_number = max(numeric_ids, default=0) + 1
    evidence_id = f"EVID-{next_number:03d}"
    while db.query(Evidence).filter(Evidence.evidence_id == evidence_id).first() is not None:
        next_number += 1
        evidence_id = f"EVID-{next_number:03d}"

    intake_time = utc_now()
    evidence_record = Evidence(
        evidence_id=evidence_id,
        case_id=id,
        filename=safe_basename,
        sha256=sha256,
        size_bytes=size_bytes,
        intake_time=intake_time,
        stored_path=str(stored_path),
        source_type=(safe_basename.rsplit(".", 1)[-1].lower() if "." in safe_basename else "unknown"),
        source_identifier=safe_basename,
        acquisition_method="uploaded_file",
        acquired_by="Investigator (System Intake)",
        parse_status=None,
        parser_warnings=[],
        source_metadata=(
            {
                "evidence_kind": "mail_archive",
                "original_filename": original_filename,
            }
            if is_mail_archive
            else None
        ),
    )

    try:
        db.add(evidence_record)
        # Append acquisition record to custody chain
        append_custody_record(
            db=db,
            evidence_id=evidence_id,
            actor="Investigator (System Intake)",
            action="Evidence Acquisition & SHA-256 Hash Verification",
            sha256=sha256,
            time_val=intake_time,
        )

        parser_report: dict[str, Any] | None = None
        parser_error: str | None = None
        mail_attachment_summary: dict[str, Any] | None = None
        if is_mail_archive:
            try:
                parsed_events, parser_report = execute_parse_evidence_with_report(
                    path=str(stored_path),
                    case_id=id,
                    evidence_id=evidence_id,
                    sha256=sha256,
                )
            except ValueError as exc:
                parsed_events = []
                parser_error = type(exc).__name__

            if parser_report is not None:
                source_format = stored_path.suffix.lower().lstrip(".")
                attachment_dir = (
                    UPLOAD_DIR.resolve()
                    / id
                    / f"{source_format}-attachments"
                    / evidence_id
                )
                try:
                    if source_format == "pst":
                        from parsers.pst import extract_pst_attachments

                        extraction_result = extract_pst_attachments(
                            str(stored_path),
                            str(attachment_dir),
                            parent_evidence_id=evidence_id,
                        )
                    else:
                        from parsers.mail import extract_mbox_attachments

                        extraction_result = extract_mbox_attachments(
                            str(stored_path),
                            str(attachment_dir),
                            parent_evidence_id=evidence_id,
                            parent_sha256=sha256,
                        )
                except ValueError as exc:
                    reported_attachment_count = sum(
                        len((event.get("raw") or {}).get("attachments", []))
                        for event in parsed_events
                        if isinstance(event.get("raw"), dict)
                    )
                    if reported_attachment_count == 0:
                        reported_attachment_count = sum(
                            row.get("attachment_count", 0)
                            for row in parser_report.get("message_results", [])
                            if isinstance(row, dict)
                            and isinstance(row.get("attachment_count", 0), int)
                        )
                    extraction_result = {
                        "attachments": [],
                        "warnings": [],
                        "parser_name": source_format,
                        "parser_version": "",
                    }
                    mail_attachment_summary = {
                        "attachments_found": reported_attachment_count,
                        "attachments_acquired": 0,
                        "attachment_failures": reported_attachment_count,
                        "warnings": [
                            f"Attachment extraction failed ({type(exc).__name__})."
                        ],
                        "parser_warning_count": 0,
                        "extraction_error": True,
                    }
                if mail_attachment_summary is None:
                    mail_attachment_summary = _persist_email_attachments(
                        db=db,
                        parent=evidence_record,
                        attachments=extraction_result.get("attachments", []),
                        attachment_dir=attachment_dir,
                        source_format=source_format,
                        parser_name=extraction_result.get("parser_name", source_format),
                        parser_version=extraction_result.get("parser_version", ""),
                    )
                    mail_attachment_summary["parser_warning_count"] = len(
                        extraction_result.get("warnings", [])
                    )

                response_report = _mail_report_response(
                    parser_report,
                    parser_error,
                    mail_attachment_summary,
                    parsed_events,
                )
                parse_status = _mail_parse_status(
                    parser_report,
                    response_report["attachment_failures"],
                    parser_error,
                    bool(mail_attachment_summary.get("extraction_error")),
                )
                evidence_record.parse_status = parse_status
                evidence_record.parser_warnings = response_report["warnings"]
                evidence_record.parser_name = extraction_result.get("parser_name", source_format)
                evidence_record.parser_version = extraction_result.get("parser_version", "")
                evidence_record.source_locator = (
                    safe_basename
                    if len(safe_basename) <= _MAX_SOURCE_LOCATOR_LENGTH
                    else None
                )
            else:
                parsed_events = []
                response_report = _mail_report_response(
                    None,
                    parser_error or "ParserReportUnavailable",
                    {
                        "attachments_found": 0,
                        "attachments_acquired": 0,
                        "attachment_failures": 0,
                        "warnings": [],
                    },
                    parsed_events,
                )
                parse_status = "FAILED"
                evidence_record.parse_status = parse_status
                evidence_record.parser_warnings = response_report["warnings"]
                evidence_record.parser_name = "pst" if stored_path.suffix.lower() == ".pst" else "gmail_mbox"
                evidence_record.source_locator = safe_basename
        else:
            parsed_events = execute_parse_evidence(
                path=str(stored_path),
                case_id=id,
                evidence_id=evidence_id,
                sha256=sha256,
            )
            response_report = {
                "total_messages": None,
                "parsed_messages": None,
                "failed_messages": None,
                "message_results": [],
                "message_failures": [],
                "warnings": [],
                "attachments_found": 0,
                "attachments_acquired": 0,
                "attachment_failures": 0,
            }
            parse_status = "SUCCESS"

        if is_mail_archive:
            evidence_record.source_metadata = {
                **(evidence_record.source_metadata or {}),
                "mail_ingestion": response_report,
            }

        # Store parsed events
        seen_entity_ids: set[str] = set()
        for ev in parsed_events:
            # Events are schema-validated, so "timestamp" is always present and
            # RFC 3339. An unparseable value is an error, never replaced by the
            # intake time (that would silently invent an event time).
            ts_dt = datetime.fromisoformat(ev["timestamp"].replace("Z", "+00:00"))

            stored_event_id = (
                hashlib.sha256(
                    f"{id}|{evidence_id}|{ev['event_id']}".encode()
                ).hexdigest()[:16]
                + f":{ev['event_id']}"
            )

            event_row = EventModel(
                event_id=stored_event_id,
                case_id=id,
                evidence_id=evidence_id,
                artifact_ref=ev["artifact_ref"],
                sha256=sha256,
                timestamp=ts_dt,
                source=ev["source"],
                device=ev.get("device"),
                actor=ev.get("actor"),
                action=ev["action"],
                object=ev.get("object"),
                ip=ev.get("ip"),
                location=ev.get("location"),
                raw=ev.get("raw"),
                parser_version=ev.get("parser_version"),
                tz_assumption=ev.get("tz_assumption"),
                family=ev.get("family"),
            )
            db.add(event_row)

            import sys
            evidence_engine_dir = str(Path(__file__).resolve().parents[3] / "evidence-engine")
            if evidence_engine_dir not in sys.path:
                sys.path.insert(0, evidence_engine_dir)
            from parsers.normalization import extract_entities
            entity_values = [
                ev.get("actor"),
                ev.get("object"),
                ev.get("ip"),
                ev.get("raw"),
            ]
            for entity in extract_entities(*entity_values):
                entity_id = hashlib.sha256(
                    f"{id}|{evidence_id}|{entity['entity_type']}|{entity['canonical_value']}".encode()
                ).hexdigest()[:16]
                if entity_id in seen_entity_ids:
                    continue
                seen_entity_ids.add(entity_id)
                db.add(Entity(
                    entity_id=entity_id,
                    case_id=id,
                    evidence_id=evidence_id,
                    entity_type=entity["entity_type"],
                    canonical_value=entity["canonical_value"],
                    aliases=entity["aliases"],
                    normalisation_method=entity["normalisation_method"],
                    confidence=entity["confidence"],
                ))

        # If we got here without exception, commit the transaction
        db.commit()

    except ValueError as exc:
        # The evidence is unsupported or malformed. Nothing is stored: roll back
        # the database and remove only the newly created stored copy.
        db.rollback()
        if stored_file_created:
            stored_path.unlink(missing_ok=True)
        raise HTTPException(
            status_code=422,
            detail=f"Evidence rejected: {exc}",
        ) from exc
    except Exception:
        # Any other failure: roll back all pending changes (atomicity), drop the
        # newly created stored copy, and re-raise unchanged.
        db.rollback()
        if stored_file_created:
            stored_path.unlink(missing_ok=True)
        raise

    return {
        "evidence_id": evidence_id,
        "filename": safe_basename,
        "sha256": sha256,
        "events_created": len(parsed_events),
        "parse_status": parse_status,
        "parser_warnings": response_report["warnings"],
        "attachment_count": response_report["attachments_found"],
        "total_messages": response_report["total_messages"],
        "parsed_messages": response_report["parsed_messages"],
        "failed_messages": response_report["failed_messages"],
        "message_results": response_report["message_results"],
        "message_failures": response_report["message_failures"],
        "warnings": response_report["warnings"],
        "attachments_found": response_report["attachments_found"],
        "attachments_acquired": response_report["attachments_acquired"],
        "attachment_failures": response_report["attachment_failures"],
    }


@router.get(
    "/cases/{id}/evidence",
    summary="List evidence with hashes and custody log",
)
def list_case_evidence(id: str, db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    """Retrieve all evidence registered for a case including custody logs."""
    case = db.query(Case).filter(Case.case_id == id).first()
    if not case:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Case '{id}' not found",
        )

    evidence_items = (
        db.query(Evidence)
        .filter(Evidence.case_id == id)
        .order_by(Evidence.intake_time.asc())
        .all()
    )
    return [ev.to_dict() for ev in evidence_items]


@router.get(
    "/cases/{id}/events",
    summary="Events, filterable by time range and source",
)
def list_case_events(
    id: str,
    from_time: str | None = Query(None, alias="from"),
    to_time: str | None = Query(None, alias="to"),
    source: str | None = Query(None),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    """Retrieve events for a case, with optional timestamp and source filtering."""
    case = db.query(Case).filter(Case.case_id == id).first()
    if not case:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Case '{id}' not found",
        )

    query = db.query(EventModel).filter(EventModel.case_id == id)

    if source:
        query = query.filter(EventModel.source == source)

    if from_time:
        try:
            from_dt = datetime.fromisoformat(from_time.replace("Z", "+00:00"))
            query = query.filter(EventModel.timestamp >= from_dt)
        except ValueError:
            pass

    if to_time:
        try:
            to_dt = datetime.fromisoformat(to_time.replace("Z", "+00:00"))
            query = query.filter(EventModel.timestamp <= to_dt)
        except ValueError:
            pass

    events = query.order_by(EventModel.timestamp.asc()).all()
    return [ev.to_dict() for ev in events]
