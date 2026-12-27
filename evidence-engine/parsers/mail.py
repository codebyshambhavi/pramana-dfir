"""Gmail, Microsoft Graph JSON, and Google Takeout MBOX parsers."""
from __future__ import annotations

import hashlib
import json
import logging
import mailbox
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any

from parsers.mail_common import (
    decode_header_value,
    normalize_email_event,
    safe_attachment_filename,
)
from parsers.normalization import stable_event_id, utc_timestamp
from parsers.provenance import provenance_fields

PARSER_NAME = "mail_json"
PARSER_VERSION = "1.0.0"
MBOX_PARSER_NAME = "gmail_mbox"
MBOX_PARSER_VERSION = "1.2.0"
LOGGER = logging.getLogger(__name__)


def _message_text(message: dict[str, Any]) -> str:
    payload = message.get("payload")
    if isinstance(payload, dict):
        body = payload.get("body")
        if isinstance(body, dict) and isinstance(body.get("data"), str):
            import base64
            return base64.urlsafe_b64decode(body["data"] + "===").decode("utf-8", "replace")
    if isinstance(message.get("body"), dict) and isinstance(message["body"].get("content"), str):
        return message["body"]["content"]
    return message.get("bodyPreview") or message.get("snippet") or ""


def parse_gmail(path: str, case_id: str, evidence_id: str, sha256: str) -> list[dict[str, Any]]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(data, list):
        messages = data
    elif isinstance(data, dict):
        messages = data.get("messages", [])
    else:
        raise ValueError("Invalid Gmail export: root must be an object or list")
    if not isinstance(messages, list):
        raise ValueError("Invalid Gmail export: messages must be a list")
    events: list[dict[str, Any]] = []
    for index, message in enumerate(messages, start=1):
        if not isinstance(message, dict):
            continue
        headers = {}
        if isinstance(message.get("payload"), dict):
            raw_headers = message["payload"].get("headers", [])
            if isinstance(raw_headers, list):
                headers = {
                    h.get("name", "").lower(): h.get("value", "")
                    for h in raw_headers
                    if isinstance(h, dict) and isinstance(h.get("name"), str)
                }
        sender = headers.get("from") or message.get("sender", "")
        recipients = headers.get("to") or message.get("toRecipients", "")
        timestamp = headers.get("date")
        if timestamp:
            try:
                parsed = parsedate_to_datetime(timestamp)
            except (TypeError, ValueError, OverflowError):
                parsed = None
            if parsed is not None:
                timestamp = parsed
        if not timestamp and message.get("internalDate"):
            from datetime import datetime, timezone
            try:
                timestamp = datetime.fromtimestamp(int(message["internalDate"]) / 1000, tz=timezone.utc)
            except (TypeError, ValueError, OverflowError):
                timestamp = None
        if not timestamp:
            continue
        timestamp_iso, assumption = utc_timestamp(timestamp)
        locator = f"{Path(path).name}#gmail-message={message.get('id', index)}"
        labels = message.get("labelIds", [])
        action = "EMAIL_RECEIVED" if "INBOX" in labels or not labels else "EMAIL_SENT"
        event = {
            "event_id": stable_event_id("EV-GMAIL", case_id, evidence_id, locator),
            "case_id": case_id,
            "evidence_id": evidence_id,
            "artifact_ref": locator,
            "sha256": sha256,
            "timestamp": timestamp_iso,
            "source": "gmail",
            "actor": sender or None,
            "action": action,
            "object": headers.get("subject") or message.get("subject"),
            "raw": {
                "id": message.get("id"),
                "threadId": message.get("threadId"),
                "sender": sender,
                "recipients": recipients,
                "cc": headers.get("cc"),
                "bcc": headers.get("bcc"),
                "subject": headers.get("subject") or message.get("subject"),
                "raw_headers": headers,
                "labels": labels,
                "mimeType": message.get("mimeType"),
                "body": _message_text(message),
                "attachments": message.get("attachments", []),
            },
            **provenance_fields(parser=PARSER_NAME, version=PARSER_VERSION, family="gmail_mailbox", tz_assumption=assumption),
        }
        events.append(event)
    return events


def parse_outlook(path: str, case_id: str, evidence_id: str, sha256: str) -> list[dict[str, Any]]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(data, list):
        messages = data
    elif isinstance(data, dict):
        messages = data.get("value", data.get("messages", []))
    else:
        raise ValueError("Invalid Outlook export: root must be an object or list")
    if not isinstance(messages, list):
        raise ValueError("Invalid Outlook export: messages must be a list")
    events: list[dict[str, Any]] = []
    for index, message in enumerate(messages, start=1):
        if not isinstance(message, dict):
            continue
        timestamp = message.get("sentDateTime") or message.get("receivedDateTime")
        if not timestamp:
            continue
        timestamp_iso, assumption = utc_timestamp(timestamp)
        locator = f"{Path(path).name}#outlook-message={message.get('id', index)}"
        sender_data = message.get("from")
        sender = sender_data.get("emailAddress", {}).get("address") if isinstance(sender_data, dict) else None
        recipient_data = message.get("toRecipients", [])
        recipients = [
            r.get("emailAddress", {}).get("address")
            for r in recipient_data
            if isinstance(r, dict)
        ] if isinstance(recipient_data, list) else []
        event = {
            "event_id": stable_event_id("EV-OUTLOOK", case_id, evidence_id, locator),
            "case_id": case_id,
            "evidence_id": evidence_id,
            "artifact_ref": locator,
            "sha256": sha256,
            "timestamp": timestamp_iso,
            "source": "outlook",
            "actor": sender,
            "action": "EMAIL_RECEIVED" if message.get("receivedDateTime") else "EMAIL_SENT",
            "object": message.get("subject"),
            "raw": {
                "id": message.get("id"),
                "conversationId": message.get("conversationId"),
                "internetMessageId": message.get("internetMessageId"),
                "sender": sender,
                "recipients": recipients,
                "subject": message.get("subject"),
                "body": message.get("body"),
                "attachments": message.get("attachments", []),
                "sentDateTime": message.get("sentDateTime"),
                "receivedDateTime": message.get("receivedDateTime"),
            },
            **provenance_fields(parser=PARSER_NAME, version=PARSER_VERSION, family="outlook", tz_assumption=assumption),
        }
        events.append(event)
    return events


def _decode_mime_part(part: Any) -> str:
    payload = part.get_payload(decode=True)
    if payload is None:
        payload = part.get_payload()
        if isinstance(payload, str):
            charset = part.get_content_charset() or "utf-8"
            try:
                payload = payload.encode(charset, errors="replace")
            except (LookupError, UnicodeError):
                payload = payload.encode("utf-8", errors="replace")
        elif not isinstance(payload, bytes):
            return ""
    charset = part.get_content_charset() or "utf-8"
    try:
        return payload.decode(charset, errors="replace")
    except (LookupError, UnicodeError):
        return payload.decode("utf-8", errors="replace")


def _attachment_payload(part: Any) -> bytes:
    payload = part.get_payload(decode=True)
    if payload is not None:
        return bytes(payload)
    raw_payload = part.get_payload()
    if isinstance(raw_payload, str):
        charset = part.get_content_charset() or "utf-8"
        try:
            return raw_payload.encode(charset, errors="replace")
        except (LookupError, UnicodeError):
            return raw_payload.encode("utf-8", errors="replace")
    if isinstance(raw_payload, bytes):
        return raw_payload
    return b""


def _mbox_attachment_parts(message: Any) -> list[tuple[int, Any, str, bytes | None, str | None]]:
    parts = message.walk() if message.is_multipart() else [message]
    attachments: list[tuple[int, Any, str, bytes | None, str | None]] = []
    for part in parts:
        if part.is_multipart():
            continue
        filename = part.get_filename()
        if filename:
            filename = decode_header_value(filename)
        if not filename and part.get_content_disposition() != "attachment":
            continue
        try:
            payload = _attachment_payload(part)
        except Exception as exc:
            attachments.append((
                len(attachments), part, filename or "", None, type(exc).__name__
            ))
        else:
            attachments.append((len(attachments), part, filename or "", payload, None))
    return attachments


def _mbox_message_content(message: Any) -> tuple[str, str, list[dict[str, Any]]]:
    plain_parts: list[str] = []
    html_parts: list[str] = []
    attachment_parts = _mbox_attachment_parts(message)
    attachments: list[dict[str, Any]] = []
    attachments_by_part = {id(item[1]): item for item in attachment_parts}
    parts = message.walk() if message.is_multipart() else [message]

    for part in parts:
        if part.is_multipart():
            continue
        attachment = attachments_by_part.get(id(part))
        if attachment is not None:
            attachment_index, _, filename, payload, failure = attachment
            if failure:
                attachments.append({
                    "filename": filename,
                    "size_bytes": None,
                    "sha256": "",
                    "extraction_status": "FAILED",
                    "content_type": part.get_content_type(),
                    "content_id": str(part.get("Content-ID") or ""),
                    "attachment_index": attachment_index,
                    "failure": failure,
                })
                continue
            payload = payload or b""
            attachments.append({
                "filename": filename or "",
                "size_bytes": len(payload),
                "sha256": hashlib.sha256(payload).hexdigest(),
                "extraction_status": "ACQUIRED" if payload else "EMPTY",
                "content_type": part.get_content_type(),
                "content_id": str(part.get("Content-ID") or ""),
                "attachment_index": attachment_index,
            })
            continue

        if part.get_content_maintype().lower() != "text":
            continue
        text = _decode_mime_part(part)
        if part.get_content_subtype().lower() == "html":
            html_parts.append(text)
        elif part.get_content_subtype().lower() == "plain":
            plain_parts.append(text)
    return "\n".join(plain_parts), "\n".join(html_parts), attachments


def _sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def extract_mbox_attachments(
    path: str,
    output_dir: str,
    parent_evidence_id: str | None = None,
    parent_sha256: str | None = None,
) -> dict[str, Any]:
    """Extract MBOX MIME attachment bytes to safe files with source provenance."""
    source_sha256 = _sha256_file(path)
    if parent_sha256 and parent_sha256.casefold() != source_sha256:
        raise ValueError("MBOX source hash does not match parent evidence SHA-256")
    destination = Path(output_dir)
    destination.mkdir(parents=True, exist_ok=True)
    destination = destination.resolve()
    try:
        archive = _open_mbox_read_only(path)
    except (OSError, mailbox.Error) as exc:
        raise ValueError(f"Cannot open MBOX archive: {type(exc).__name__}") from exc

    result: dict[str, Any] = {
        "found": 0,
        "parsed": 0,
        "failed": 0,
        "attachments_found": 0,
        "attachments_acquired": 0,
        "attachments_failed": 0,
        "failure_rows": [],
        "message_results": [],
        "attachments": [],
        "warnings": [],
        "parser_name": MBOX_PARSER_NAME,
        "parser_version": MBOX_PARSER_VERSION,
    }

    try:
        keys = archive.keys()
        result["found"] = len(keys)
        for message_index, key in enumerate(keys, start=1):
            message_locator = f"{Path(path).name}#mbox-message={message_index}"
            try:
                message = archive.get_message(key)
                if message is None:
                    raise ValueError("MBOX entry is empty")
                message_id = str(message.get("Message-ID") or "")
                attachment_failures = 0
                message_attachments = _mbox_attachment_parts(message)
                result["attachments_found"] += len(message_attachments)
                for attachment_index, part, filename, payload, read_failure in message_attachments:
                    content_type = part.get_content_type()
                    content_id = str(part.get("Content-ID") or "")
                    attachment_id = (
                        f"{message_locator}#attachment={attachment_index}"
                    )
                    digest = hashlib.sha256(payload).hexdigest() if payload is not None else ""
                    status_value = (
                        "FAILED" if read_failure
                        else "EMPTY" if not payload
                        else "ACQUIRED"
                    )
                    stored_path: str | None = None
                    failure = read_failure

                    if not failure:
                        safe_name = safe_attachment_filename(
                            filename,
                            f"attachment-{message_index}-{attachment_index}.bin",
                        )
                        locator_hash = hashlib.sha256(
                            message_locator.encode("utf-8")
                        ).hexdigest()[:12]
                        target = destination / (
                            f"{locator_hash}-{attachment_index:06d}-"
                            f"{digest[:12]}-{safe_name}"
                        )
                        try:
                            with open(target, "xb") as handle:
                                handle.write(payload or b"")
                            stored_path = str(target)
                        except FileExistsError:
                            if target.is_symlink():
                                failure = "existing extracted path is a symbolic link"
                            else:
                                try:
                                    existing_digest = _sha256_file(str(target))
                                except OSError as exc:
                                    failure = f"existing file verification failed: {type(exc).__name__}"
                                else:
                                    if existing_digest == digest:
                                        stored_path = str(target)
                                    else:
                                        failure = "existing extracted file hash does not match"
                        except OSError as exc:
                            failure = f"attachment storage failed: {type(exc).__name__}"
                            try:
                                target.unlink(missing_ok=True)
                            except OSError:
                                LOGGER.warning(
                                    "MBOX partial attachment cleanup failed message=%d attachment=%d",
                                    message_index,
                                    attachment_index,
                                )

                    if failure:
                        status_value = "FAILED"
                        digest = ""
                        stored_path = None
                        attachment_failures += 1
                        result["attachments_failed"] += 1
                        result["warnings"].append(
                            f"message={message_index} attachment={attachment_index} failed: {failure}"
                        )
                    else:
                        result["attachments_acquired"] += 1

                    result["attachments"].append({
                        "status": status_value,
                        "filename": filename,
                        "attachment_id": attachment_id,
                        "attachment_index": attachment_index,
                        "mime_type": content_type,
                        "content_id": content_id,
                        "byte_size": len(payload) if payload is not None and not failure else None,
                        "sha256": digest,
                        "stored_path": stored_path,
                        "message_id": message_id,
                        "message_locator": message_locator,
                        "source_locator": message_locator,
                        "parent_evidence_id": parent_evidence_id,
                        "parent_sha256": source_sha256,
                        **({"failure": failure} if failure else {}),
                    })

                result["parsed"] += 1
                result["message_results"].append({
                    "index": message_index,
                    "status": "parsed",
                    "artifact_ref": message_locator,
                    "message_id": message_id,
                    "attachment_count": len(message_attachments),
                    "attachment_failures": attachment_failures,
                })
            except Exception as exc:
                result["failed"] += 1
                failure_row = {
                    "index": message_index,
                    "error_type": type(exc).__name__,
                }
                result["failure_rows"].append(failure_row)
                result["message_results"].append({
                    **failure_row,
                    "status": "failed",
                })
                result["warnings"].append(
                    f"message={message_index} extraction failed: {type(exc).__name__}"
                )
                LOGGER.warning(
                    "MBOX attachment extraction failed index=%d error=%s",
                    message_index,
                    type(exc).__name__,
                )
    finally:
        archive.close()

    return result


def _gmail_labels(message: Any) -> list[str]:
    labels: list[str] = []
    for value in message.get_all("X-Gmail-Labels", []):
        labels.extend(
            label.strip()
            for label in decode_header_value(value).split(",")
            if label.strip()
        )
    return labels


def _mbox_envelope_fields(message: Any) -> dict[str, Any]:
    get_from = getattr(message, "get_from", None)
    envelope = str(get_from() or "") if callable(get_from) else ""
    _, separator, date_text = envelope.partition(" ")
    delivery_time = None
    if separator:
        try:
            delivery_time = parsedate_to_datetime(date_text)
        except (TypeError, ValueError, OverflowError):
            delivery_time = None
    return {
        "delivery_time": delivery_time,
        "mbox_envelope": envelope,
    }


def _open_mbox_read_only(path: str) -> Any:
    archive = mailbox.mbox(path, create=False)
    writable_handle = getattr(archive, "_file", None)
    try:
        read_only_handle = open(path, "rb")
    except OSError:
        archive.close()
        raise
    if writable_handle is not None:
        writable_handle.close()
        archive._file = read_only_handle
    else:
        read_only_handle.close()
    return archive


def _raw_transport_headers(archive: Any, key: Any, message: Any) -> str:
    get_file = getattr(archive, "get_file", None)
    if not callable(get_file):
        return "\r\n".join(
            f"{name}: {value}" for name, value in message.raw_items()
        )
    raw_message = get_file(key).read()
    header_block, separator, _ = raw_message.partition(b"\r\n\r\n")
    if not separator:
        header_block, separator, _ = raw_message.partition(b"\n\n")
    if not separator:
        header_block = raw_message
    return header_block.decode("latin-1")


def parse_mbox_with_report(
    path: str,
    case_id: str,
    evidence_id: str,
    sha256: str,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Parse messages independently and return Events plus found/parsed/failed totals."""
    events: list[dict[str, Any]] = []
    totals: dict[str, Any] = {
        "found": 0,
        "parsed": 0,
        "failed": 0,
        "failure_rows": [],
        "message_results": [],
    }
    try:
        archive = _open_mbox_read_only(path)
    except (OSError, mailbox.Error) as exc:
        raise ValueError(f"Cannot open MBOX archive: {type(exc).__name__}") from exc

    try:
        keys = archive.keys()
        totals["found"] = len(keys)
        for index, key in enumerate(keys, start=1):
            try:
                message = archive.get_message(key)
                if message is None:
                    raise ValueError("MBOX entry is empty")
                headers = [(str(name), str(value)) for name, value in message.raw_items()]
                transport_headers = _raw_transport_headers(archive, key, message)
                body_plain, body_html, attachments = _mbox_message_content(message)
                labels = _gmail_labels(message)
                fallback = _mbox_envelope_fields(message)
                locator = f"{Path(path).name}#mbox-message={index}"
                event = normalize_email_event(
                    source="gmail",
                    parser=MBOX_PARSER_NAME,
                    version=MBOX_PARSER_VERSION,
                    family="gmail_mbox",
                    id_prefix="EV-MBOX",
                    case_id=case_id,
                    evidence_id=evidence_id,
                    evidence_sha256=sha256,
                    locator=locator,
                    transport_headers=transport_headers,
                    header_items=headers,
                    fallback=fallback,
                    body_plain=body_plain,
                    body_html=body_html,
                    attachments=attachments,
                    labels=labels,
                )
                events.append(event)
                totals["parsed"] += 1
                totals["message_results"].append({
                    "index": index,
                    "status": "parsed",
                    "artifact_ref": locator,
                    "event_id": event["event_id"],
                    "message_id": event["raw"]["message_id"],
                    "attachment_count": len(attachments),
                    "attachment_failures": sum(
                        attachment["extraction_status"] == "FAILED"
                        for attachment in attachments
                    ),
                })
            except Exception as exc:
                totals["failed"] += 1
                failure_row = {
                    "index": index,
                    "error_type": type(exc).__name__,
                }
                totals["failure_rows"].append(failure_row)
                totals["message_results"].append({
                    **failure_row,
                    "status": "failed",
                })
                LOGGER.warning(
                    "MBOX message parse failed index=%d error=%s",
                    index,
                    type(exc).__name__,
                )
    finally:
        archive.close()

    LOGGER.info(
        "MBOX parse totals: found=%d parsed=%d failed=%d",
        totals["found"],
        totals["parsed"],
        totals["failed"],
    )
    return events, totals


def parse_mbox(path: str, case_id: str, evidence_id: str, sha256: str) -> list[dict[str, Any]]:
    return parse_mbox_with_report(path, case_id, evidence_id, sha256)[0]
