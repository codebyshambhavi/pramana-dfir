import hashlib
import io
import logging
import mailbox
from email.message import EmailMessage
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session


def _write_mbox(path: Path, messages: list[EmailMessage]) -> None:
    archive = mailbox.mbox(str(path))
    for message in messages:
        archive.add(message)
    archive.close()


def _message(subject: str = "Synthetic message", body: str = "synthetic body") -> EmailMessage:
    message = EmailMessage()
    message["Date"] = "Sun, 18 Oct 2026 10:40:00 +0000"
    message["From"] = "Synthetic Sender <sender@example.test>"
    message["To"] = "Synthetic Investigator <investigator@example.test>"
    message["Subject"] = subject
    message.set_content(body)
    return message


def test_mbox_attachment_and_uploaded_copy_share_sha256(
    client: TestClient,
    db_session: Session,
    tmp_path: Path,
):
    from app.routers import evidence as evidence_router
    from app.db.models import CustodyEntry, EventModel, Evidence
    from app.db.session import verify_custody_log

    case_id = "CASE-MBOX-ATTACHMENT"
    assert client.post("/cases", json={"name": "MBOX intake", "case_id": case_id}).status_code == 201

    attachment_bytes = (
        b"timestamp,action\n"
        b"2026-10-18T10:40:00Z,file_access\n"
    )
    message = _message("Synthetic evidence file", "The attachment is also uploaded separately.")
    message.add_attachment(
        attachment_bytes,
        maintype="text",
        subtype="csv",
        filename="incident.csv",
    )
    mbox_path = tmp_path / "synthetic.mbox"
    _write_mbox(mbox_path, [message])
    source_hash = hashlib.sha256(mbox_path.read_bytes()).hexdigest()

    mbox_response = client.post(
        f"/cases/{case_id}/evidence",
        files={"file": ("synthetic.mbox", mbox_path.read_bytes(), "application/mbox")},
    )
    assert mbox_response.status_code == 201, mbox_response.text
    response = mbox_response.json()
    assert response["events_created"] == 1
    assert response["parse_status"] == "SUCCESS"
    assert response["total_messages"] == 1
    assert response["parsed_messages"] == 1
    assert response["failed_messages"] == 0
    assert response["attachments_found"] == response["attachment_count"] == 1
    assert response["attachments_acquired"] == 1
    assert response["attachment_failures"] == 0

    mail_event = db_session.query(EventModel).filter(
        EventModel.case_id == case_id,
        EventModel.source == "gmail",
    ).one()
    mail_attachment_hash = mail_event.raw["attachments"][0]["sha256"]
    parent = db_session.get(Evidence, response["evidence_id"])
    child = db_session.query(Evidence).filter_by(parent_evidence_id=parent.evidence_id).one()

    copy_response = client.post(
        f"/cases/{case_id}/evidence",
        files={"file": ("incident-copy.csv", io.BytesIO(attachment_bytes), "text/csv")},
    )
    assert copy_response.status_code == 201, copy_response.text
    uploaded_copy = db_session.query(Evidence).filter(
        Evidence.case_id == case_id,
        Evidence.filename == "incident-copy.csv",
    ).one()

    expected_hash = hashlib.sha256(attachment_bytes).hexdigest()
    assert mail_attachment_hash == expected_hash
    assert uploaded_copy.sha256 == expected_hash
    assert child.sha256 == expected_hash
    assert Path(child.stored_path).read_bytes() == attachment_bytes
    assert child.mime_type == "text/csv"
    assert child.size_bytes == len(attachment_bytes)
    assert child.to_dict()["mime_type"] == "text/csv"
    assert child.to_dict()["size_bytes"] == len(attachment_bytes)
    assert child.to_dict()["source_metadata"]["original_filename"] == "incident.csv"
    assert child.filename == "incident.csv"
    assert child.source_metadata["original_filename"] == "incident.csv"
    assert child.source_metadata["parent_evidence_id"] == parent.evidence_id
    assert child.source_metadata["parent_sha256"] == source_hash
    assert child.parent_evidence_id == parent.evidence_id
    assert Path(parent.stored_path).read_bytes() == mbox_path.read_bytes()
    assert hashlib.sha256(Path(parent.stored_path).read_bytes()).hexdigest() == parent.sha256 == source_hash
    assert len(child.custody_entries) == 1
    assert child.custody_entries[0].sha256 == expected_hash
    assert verify_custody_log(db_session, parent.evidence_id)[0]
    assert verify_custody_log(db_session, child.evidence_id)[0]

    before = db_session.query(CustodyEntry).filter_by(evidence_id=child.evidence_id).count()
    repeated = evidence_router._persist_email_attachments(
        db=db_session,
        parent=parent,
        attachments=[{
            "status": child.parse_status,
            "filename": child.source_metadata["original_filename"],
            "attachment_id": child.source_metadata["original_attachment_id"],
            "attachment_index": child.source_metadata["attachment_index"],
            "message_locator": child.source_metadata["message_locator"],
            "message_id": child.source_metadata["message_id"],
            "content_id": child.source_metadata["content_id"],
            "mime_type": child.mime_type,
            "byte_size": child.size_bytes,
            "sha256": child.sha256,
            "stored_path": child.stored_path,
        }],
        attachment_dir=Path(child.stored_path).parent,
        source_format="mbox",
        parser_name=child.parser_name,
        parser_version=child.parser_version,
    )
    assert repeated["attachments_acquired"] == 1
    assert repeated["attachment_failures"] == 0
    assert db_session.query(Evidence).filter_by(parent_evidence_id=parent.evidence_id).count() == 1
    assert db_session.query(CustodyEntry).filter_by(evidence_id=child.evidence_id).count() == before

    duplicate_response = client.post(
        f"/cases/{case_id}/evidence",
        files={"file": ("synthetic.mbox", mbox_path.read_bytes(), "application/mbox")},
    )
    assert duplicate_response.status_code == 201
    assert duplicate_response.json()["duplicate_upload"] is True
    assert duplicate_response.json()["evidence_id"] == parent.evidence_id
    assert db_session.query(Evidence).filter_by(case_id=case_id, parent_evidence_id=None).count() == 2
    assert db_session.query(Evidence).filter_by(parent_evidence_id=parent.evidence_id).count() == 1
    assert db_session.query(CustodyEntry).filter_by(evidence_id=parent.evidence_id).count() == 2


def test_mbox_partial_message_report_is_returned_without_body_content(
    client: TestClient,
    db_session: Session,
    tmp_path: Path,
    caplog,
):
    from app.db.models import EventModel, Evidence

    case_id = "CASE-MBOX-PARTIAL"
    assert client.post("/cases", json={"name": "MBOX partial", "case_id": case_id}).status_code == 201
    marker = "SYNTHETIC-BODY-PRIVATE-CANARY"
    raw_mbox = (
        b"From sender@example.test not-a-date\n"
        b"From: sender@example.test\nTo: receiver@example.test\n"
        b"Subject: malformed synthetic item\n\n" + marker.encode() + b"\n\n"
        b"From receiver@example.test Tue Oct 18 10:40:00 2026\n"
        b"Date: Sun, 18 Oct 2026 10:40:00 +0000\n"
        b"From: receiver@example.test\nTo: sender@example.test\n"
        b"Subject: valid synthetic item\n\nsynthetic valid body\n"
    )
    caplog.set_level(logging.WARNING, logger="parsers.mail")
    response = client.post(
        f"/cases/{case_id}/evidence",
        files={"file": ("partial.mbox", raw_mbox, "application/mbox")},
    )

    assert response.status_code == 201, response.text
    body = response.json()
    assert body["parse_status"] == "PARTIAL"
    assert (body["total_messages"], body["parsed_messages"], body["failed_messages"]) == (2, 1, 1)
    assert body["message_failures"] == [{"index": 1, "error_type": "ValueError"}]
    assert [row["status"] for row in body["message_results"]] == ["failed", "parsed"]
    assert body["events_created"] == 1
    assert marker not in response.text
    assert marker not in "\n".join(body["warnings"])
    assert marker not in caplog.text
    assert db_session.query(EventModel).filter_by(case_id=case_id).count() == 1
    parent = db_session.get(Evidence, body["evidence_id"])
    assert parent.parse_status == "PARTIAL"
    assert parent.parser_warnings == body["warnings"]
    assert hashlib.sha256(Path(parent.stored_path).read_bytes()).hexdigest() == parent.sha256


def test_mbox_all_message_failures_are_reported_and_evidence_is_retained(
    client: TestClient,
    db_session: Session,
    tmp_path: Path,
    monkeypatch,
):
    from app.db.models import CustodyEntry, EventModel, Evidence
    from app.routers import evidence as evidence_router

    case_id = "CASE-MBOX-FAILED"
    assert client.post("/cases", json={"name": "MBOX failed", "case_id": case_id}).status_code == 201
    path = tmp_path / "all-failed.mbox"
    _write_mbox(path, [_message()])
    monkeypatch.setattr(
        evidence_router,
        "execute_parse_evidence_with_report",
        lambda **kwargs: (
            [],
            {
                "found": 2,
                "parsed": 0,
                "failed": 2,
                "failure_rows": [
                    {"index": 1, "error_type": "ValueError"},
                    {"index": 2, "error_type": "ValueError"},
                ],
                "message_results": [
                    {"index": 1, "status": "failed", "error_type": "ValueError"},
                    {"index": 2, "status": "failed", "error_type": "ValueError"},
                ],
            },
        ),
    )
    response = client.post(
        f"/cases/{case_id}/evidence",
        files={"file": ("all-failed.mbox", path.read_bytes(), "application/mbox")},
    )
    assert response.status_code == 201
    body = response.json()
    assert body["parse_status"] == "FAILED"
    assert (body["total_messages"], body["parsed_messages"], body["failed_messages"]) == (2, 0, 2)
    assert len(body["message_failures"]) == 2
    assert db_session.query(EventModel).filter_by(case_id=case_id).count() == 0
    parent = db_session.get(Evidence, body["evidence_id"])
    assert parent is not None
    assert parent.parse_status == "FAILED"
    assert db_session.query(CustodyEntry).filter_by(evidence_id=parent.evidence_id).count() == 1


def test_mbox_duplicate_empty_and_long_filename_attachments_are_preserved(
    client: TestClient,
    db_session: Session,
    tmp_path: Path,
):
    from app.db.models import CustodyEntry, Evidence
    from app.routers import evidence as evidence_router

    case_id = "CASE-MBOX-MULTI-ATTACH"
    assert client.post("/cases", json={"name": "MBOX attachments", "case_id": case_id}).status_code == 201
    duplicate_first = b"first attachment bytes"
    duplicate_second = b"second attachment bytes"
    empty_bytes = b""
    long_name = "long-" + ("x" * 280) + ".dat"
    message = _message("Multiple attachments")
    message.add_attachment(duplicate_first, maintype="application", subtype="octet-stream", filename="same.bin")
    message.add_attachment(duplicate_second, maintype="application", subtype="octet-stream", filename="same.bin")
    message.add_attachment(empty_bytes, maintype="text", subtype="plain", filename="empty.txt")
    message.add_attachment(b"long-name contents", maintype="application", subtype="octet-stream", filename=long_name)
    path = tmp_path / "multiple.mbox"
    _write_mbox(path, [message])

    response = client.post(
        f"/cases/{case_id}/evidence",
        files={"file": ("multiple.mbox", path.read_bytes(), "application/mbox")},
    )
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["parse_status"] == "SUCCESS"
    assert body["attachments_found"] == body["attachments_acquired"] == 4
    assert body["attachment_failures"] == 0
    parent = db_session.get(Evidence, body["evidence_id"])
    children = db_session.query(Evidence).filter_by(parent_evidence_id=parent.evidence_id).all()
    assert len(children) == 4

    by_index = {child.source_metadata["attachment_index"]: child for child in children}
    first, second = by_index[0], by_index[1]
    assert first.filename == second.filename == "same.bin"
    assert first.evidence_id != second.evidence_id
    assert first.stored_path != second.stored_path
    assert first.sha256 == hashlib.sha256(duplicate_first).hexdigest()
    assert second.sha256 == hashlib.sha256(duplicate_second).hexdigest()
    assert Path(first.stored_path).read_bytes() == duplicate_first
    assert Path(second.stored_path).read_bytes() == duplicate_second
    empty_child = by_index[2]
    assert empty_child.parse_status == "EMPTY"
    assert empty_child.size_bytes == 0
    assert empty_child.sha256 == hashlib.sha256(empty_bytes).hexdigest()
    assert Path(empty_child.stored_path).read_bytes() == empty_bytes
    assert body["attachments_acquired"] == 4
    long_child = by_index[3]
    assert len(long_child.filename) <= 255
    assert long_child.source_metadata["original_filename"] == long_name
    assert len(Path(long_child.stored_path).name) <= 255
    assert long_child.mime_type == "application/octet-stream"
    assert len(long_child.source_identifier) <= 255
    assert all(
        child.parent_evidence_id == parent.evidence_id
        and child.source_metadata["parent_sha256"] == parent.sha256
        for child in children
    )
    assert all(
        db_session.query(CustodyEntry).filter_by(evidence_id=child.evidence_id).count() == 1
        for child in children
    )

    long_locator_bytes = b"long locator attachment"
    long_locator_file = tmp_path / "long-locator.bin"
    long_locator_file.write_bytes(long_locator_bytes)
    long_locator = "synthetic.mbox#mbox-message=" + ("x" * 1100)
    long_attachment_id = "attachment-id-" + ("y" * 300)
    metadata = {
        "status": "ACQUIRED",
        "filename": "locator.bin",
        "attachment_id": long_attachment_id,
        "attachment_index": 9,
        "message_locator": long_locator,
        "message_id": "",
        "mime_type": "application/octet-stream",
        "byte_size": len(long_locator_bytes),
        "sha256": hashlib.sha256(long_locator_bytes).hexdigest(),
        "stored_path": str(long_locator_file),
    }
    persisted = evidence_router._persist_email_attachments(
        db=db_session,
        parent=parent,
        attachments=[metadata],
        attachment_dir=tmp_path,
        source_format="mbox",
        parser_name="gmail_mbox",
        parser_version="test",
    )
    assert persisted["attachments_acquired"] == 1
    long_locator_child = next(
        child
        for child in db_session.query(Evidence).filter_by(parent_evidence_id=parent.evidence_id).all()
        if child.source_metadata["original_attachment_id"] == long_attachment_id
    )
    assert long_locator_child.source_locator is None
    assert long_locator_child.source_metadata["message_locator"] == long_locator
    assert len(long_locator_child.source_identifier) <= 255


def test_mbox_corrupt_or_unverifiable_attachment_is_not_persisted(
    client: TestClient,
    db_session: Session,
    tmp_path: Path,
    monkeypatch,
):
    from app.db.models import Evidence
    from app.routers import evidence as evidence_router

    case_id = "CASE-MBOX-CORRUPT-ATTACH"
    assert client.post("/cases", json={"name": "MBOX corrupt attachment", "case_id": case_id}).status_code == 201
    message = _message("Corrupt attachment", "SYNTHETIC-ATTACHMENT-CANARY")
    message.add_attachment(b"source bytes", maintype="application", subtype="octet-stream", filename="bad.bin")
    path = tmp_path / "corrupt-attachment.mbox"
    _write_mbox(path, [message])

    def fake_extract(path_value, output_dir, parent_evidence_id=None, parent_sha256=None):
        output = Path(output_dir)
        output.mkdir(parents=True, exist_ok=True)
        wrong_path = output / "wrong-hash.bin"
        wrong_path.write_bytes(b"tampered bytes")
        return {
            "attachments": [
                {
                    "status": "ACQUIRED",
                    "filename": "bad.bin",
                    "attachment_id": "loc#attachment=0",
                    "attachment_index": 0,
                    "message_locator": f"{Path(path_value).name}#mbox-message=1",
                    "message_id": "",
                    "mime_type": "application/octet-stream",
                    "byte_size": len(b"source bytes"),
                    "sha256": hashlib.sha256(b"source bytes").hexdigest(),
                    "stored_path": str(wrong_path),
                },
                {
                    "status": "FAILED",
                    "filename": "read-failed.bin",
                    "attachment_id": "loc#attachment=1",
                    "attachment_index": 1,
                    "message_locator": f"{Path(path_value).name}#mbox-message=1",
                    "message_id": "",
                    "mime_type": "application/octet-stream",
                    "byte_size": None,
                    "sha256": "",
                    "stored_path": None,
                },
            ],
            "warnings": ["synthetic failure"],
            "parser_name": "gmail_mbox",
            "parser_version": "test",
        }

    monkeypatch.setattr("parsers.mail.extract_mbox_attachments", fake_extract)
    response = client.post(
        f"/cases/{case_id}/evidence",
        files={"file": ("corrupt-attachment.mbox", path.read_bytes(), "application/mbox")},
    )
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["parse_status"] == "PARTIAL"
    assert body["attachments_found"] == 2
    assert body["attachments_acquired"] == 0
    assert body["attachment_failures"] == 2
    assert "SYNTHETIC-ATTACHMENT-CANARY" not in response.text
    assert db_session.query(Evidence).filter_by(parent_evidence_id=body["evidence_id"]).count() == 0
    assert all("SYNTHETIC-ATTACHMENT-CANARY" not in warning for warning in body["warnings"])


def test_empty_mbox_is_not_reported_as_success(
    client: TestClient,
    db_session: Session,
    tmp_path: Path,
):
    from app.db.models import Evidence

    case_id = "CASE-MBOX-EMPTY"
    assert client.post("/cases", json={"name": "MBOX empty", "case_id": case_id}).status_code == 201
    path = tmp_path / "empty.mbox"
    mailbox.mbox(str(path)).close()
    response = client.post(
        f"/cases/{case_id}/evidence",
        files={"file": ("empty.mbox", path.read_bytes(), "application/mbox")},
    )
    assert response.status_code == 201
    body = response.json()
    assert body["parse_status"] == "EMPTY"
    assert body["total_messages"] == 0
    assert body["parsed_messages"] == body["failed_messages"] == 0
    assert db_session.get(Evidence, body["evidence_id"]).parse_status == "EMPTY"


def test_parser_reported_attachment_failure_is_not_lost_after_persistence():
    from app.routers.evidence import _mail_parse_status, _mail_report_response

    locator = "synthetic.mbox#mbox-message=1"
    key = f"{locator}\0{0}"
    response = _mail_report_response(
        {
            "found": 1,
            "parsed": 1,
            "failed": 0,
            "message_results": [{"index": 1, "status": "parsed"}],
            "failure_rows": [],
        },
        None,
        {
            "attachments_found": 1,
            "attachments_acquired": 1,
            "attachment_failures": 0,
            "attachment_keys": [key],
            "acquired_attachment_keys": [key],
            "failed_attachment_keys": [],
            "warnings": [],
        },
        [
            {
                "artifact_ref": locator,
                "raw": {
                    "attachments": [
                        {
                            "attachment_index": 0,
                            "extraction_status": "FAILED",
                        }
                    ]
                },
            }
        ],
    )

    assert response["attachments_found"] == 1
    assert response["attachments_acquired"] == 1
    assert response["attachment_failures"] == 1
    assert _mail_parse_status(
        {"found": 1, "parsed": 1, "failed": 0},
        response["attachment_failures"],
        None,
        False,
    ) == "PARTIAL"
