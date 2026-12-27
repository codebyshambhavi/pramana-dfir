"""Read-only Outlook PST parser using the verified libpff-python binding."""
from __future__ import annotations

import hashlib
import importlib
import logging
import re
from pathlib import Path
from typing import Any, Iterable

from email.parser import Parser
from email.policy import default

from parsers.mail_common import (
    normalize_email_event,
    parse_address_list,
    safe_attachment_filename,
    safe_message_locator,
)

PARSER_NAME = "pst"
PARSER_VERSION = "1.2.0"
LOGGER = logging.getLogger(__name__)

_MAPI_SUBJECT = 0x0037
_MAPI_CLIENT_SUBMIT_TIME = 0x0039
_MAPI_SENT_REPRESENTING_NAME = 0x0042
_MAPI_SENT_REPRESENTING_ADDRESS = 0x0065
_MAPI_CONVERSATION_INDEX = 0x0071
_MAPI_TRANSPORT_HEADERS = 0x007D
_MAPI_MESSAGE_DELIVERY_TIME = 0x0E06
_MAPI_DISPLAY_BCC = 0x0E02
_MAPI_DISPLAY_CC = 0x0E03
_MAPI_DISPLAY_TO = 0x0E04
_MAPI_SENDER_NAME = 0x0C1A
_MAPI_SENDER_ADDRESS = 0x0C1F
_MAPI_INTERNET_MESSAGE_ID = 0x1035
_MAPI_INTERNET_REFERENCES = 0x1039
_MAPI_IN_REPLY_TO_ID = 0x1042
_MAPI_DISPLAY_NAME = 0x3001
_MAPI_EMAIL_ADDRESS = 0x3003
_MAPI_SMTP_ADDRESS = 0x39FE
_MAPI_RECIPIENT_TYPE = 0x0C15
_MAPI_BODY = 0x1000
_MAPI_HTML = 0x1013
_MAPI_ATTACH_FILENAME = 0x3704
_MAPI_ATTACH_LONG_FILENAME = 0x3707
_MAPI_ATTACH_MIME_TAG = 0x370E


def _read_property(obj: Any, property_name: str, getter_name: str | None = None) -> Any:
    value = getattr(obj, property_name, None)
    if value is not None:
        return value
    getter = getattr(obj, getter_name or f"get_{property_name}", None)
    if callable(getter):
        return getter()
    return None


def _collection(obj: Any, property_name: str, count_name: str, getter_name: str) -> list[Any]:
    values = getattr(obj, property_name, None)
    if values is not None:
        try:
            return list(values)
        except TypeError:
            pass
    count = _read_property(obj, count_name)
    if count is None:
        return []
    return [
        getattr(obj, getter_name)(index)
        for index in range(int(count))
    ]


def _collection_items(
    obj: Any,
    property_name: str,
    count_name: str,
    getter_name: str,
) -> list[tuple[int, Any | None, Exception | None]]:
    try:
        getter = getattr(obj, getter_name, None)
        count = _read_property(obj, count_name)
    except Exception as exc:
        return [(0, None, exc)]
    if count is not None and callable(getter):
        try:
            item_count = int(count)
        except (TypeError, ValueError, OverflowError) as exc:
            return [(0, None, exc)]
        items = []
        for index in range(item_count):
            try:
                items.append((index, getter(index), None))
            except Exception as exc:
                items.append((index, None, exc))
        return items

    try:
        values = getattr(obj, property_name, None)
        return [] if values is None else [
            (index, value, None) for index, value in enumerate(values)
        ]
    except Exception as exc:
        return [(0, None, exc)]


def _entry_value(entry: Any, value_kind: str = "string") -> Any:
    if value_kind == "data":
        return _read_property(entry, "data", "get_data")
    attribute = f"data_as_{value_kind}"
    value = getattr(entry, attribute, None)
    if value is not None:
        return value
    getter = getattr(entry, f"get_{attribute}", None)
    if callable(getter):
        return getter()
    if value_kind == "string":
        raw = _read_property(entry, "data")
        if isinstance(raw, bytes):
            return raw.decode("utf-8", errors="replace")
        return raw
    return None


def _entry_tag(entry: Any) -> int | None:
    value = _read_property(entry, "entry_type")
    if value is None:
        return None
    try:
        tag = int(value)
    except (TypeError, ValueError):
        return None
    return tag >> 16 if tag > 0xFFFF else tag


def _record_sets(item: Any) -> list[dict[int, Any]]:
    sets: list[dict[int, Any]] = []
    for record_set in _collection(item, "record_sets", "number_of_record_sets", "get_record_set"):
        entries: dict[int, Any] = {}
        for entry in _collection(
            record_set, "entries", "number_of_entries", "get_entry"
        ):
            tag = _entry_tag(entry)
            if tag is None:
                continue
            kind = "datetime" if tag in {_MAPI_CLIENT_SUBMIT_TIME, _MAPI_MESSAGE_DELIVERY_TIME} else "string"
            value = (
                _entry_value(entry, "data")
                if tag == _MAPI_CONVERSATION_INDEX
                else _entry_value(entry, kind)
            )
            if value is None and kind == "datetime":
                value = _entry_value(entry, "string")
            if value is None:
                value = _entry_value(entry, "integer")
            if value is None:
                value = _entry_value(entry, "data")
            if isinstance(value, (bytes, bytearray)):
                value = value.hex() if tag == _MAPI_CONVERSATION_INDEX else value.decode("utf-8", errors="replace")
            entries[tag] = value
        if entries:
            sets.append(entries)
    return sets


def _record_sets_recursive(item: Any, seen: set[int] | None = None) -> list[dict[int, Any]]:
    seen = seen or set()
    if id(item) in seen:
        return []
    seen.add(id(item))
    result = _record_sets(item)
    for child in _collection(item, "sub_items", "number_of_sub_items", "get_sub_item"):
        result.extend(_record_sets_recursive(child, seen))
    return result


def _first_value(records: Iterable[dict[int, Any]], *tags: int) -> Any:
    for record in records:
        for tag in tags:
            value = record.get(tag)
            if value not in (None, ""):
                return value
    return None


def _mapi_recipients(records: Iterable[dict[int, Any]]) -> dict[str, list[dict[str, str]]]:
    recipients: dict[str, list[dict[str, str]]] = {"to": [], "cc": [], "bcc": []}
    kind_names = {1: "to", 2: "cc", 3: "bcc"}
    for record in records:
        recipient_kind = record.get(_MAPI_RECIPIENT_TYPE)
        if isinstance(recipient_kind, str):
            try:
                recipient_kind = int(recipient_kind, 0)
            except ValueError:
                continue
        category = kind_names.get(recipient_kind)
        if category is None:
            continue
        name = str(record.get(_MAPI_DISPLAY_NAME) or "")
        address = str(
            record.get(_MAPI_SMTP_ADDRESS)
            or record.get(_MAPI_EMAIL_ADDRESS)
            or ""
        )
        if name or address:
            recipients[category].append({"name": name, "address": address})
    return recipients


def _mapi_fallbacks(message: Any) -> tuple[dict[str, Any], str]:
    records = _record_sets_recursive(message)
    recipient_values = _mapi_recipients(records)
    sender_name = (
        _read_property(message, "sender_name")
        or _first_value(records, _MAPI_SENDER_NAME, _MAPI_SENT_REPRESENTING_NAME)
        or ""
    )
    sender_address = _first_value(
        records, _MAPI_SENDER_ADDRESS, _MAPI_SENT_REPRESENTING_ADDRESS
    ) or ""
    display_recipients = {
        "to": _first_value(records, _MAPI_DISPLAY_TO),
        "cc": _first_value(records, _MAPI_DISPLAY_CC),
        "bcc": _first_value(records, _MAPI_DISPLAY_BCC),
    }
    for category in ("to", "cc", "bcc"):
        if not recipient_values[category] and display_recipients[category]:
            recipient_values[category] = parse_address_list(display_recipients[category])

    conversation_index = _first_value(records, _MAPI_CONVERSATION_INDEX) or ""
    fallback = {
        "subject": _read_property(message, "subject") or _first_value(records, _MAPI_SUBJECT) or "",
        "sender": {"name": str(sender_name), "address": str(sender_address)},
        "to": recipient_values["to"],
        "cc": recipient_values["cc"],
        "bcc": recipient_values["bcc"],
        "sent_time": (
            _read_property(message, "client_submit_time")
            or _first_value(records, _MAPI_CLIENT_SUBMIT_TIME)
        ),
        "delivery_time": (
            _read_property(message, "delivery_time")
            or _first_value(records, _MAPI_MESSAGE_DELIVERY_TIME)
        ),
        "message_id": _first_value(records, _MAPI_INTERNET_MESSAGE_ID) or "",
        "in_reply_to": _first_value(records, _MAPI_IN_REPLY_TO_ID) or "",
        "references": _first_value(records, _MAPI_INTERNET_REFERENCES) or "",
        "thread_id": str(conversation_index),
    }
    transport_headers = (
        _read_property(message, "transport_headers")
        or _first_value(records, _MAPI_TRANSPORT_HEADERS)
        or ""
    )
    return fallback, str(transport_headers)


def _header_items(value: str) -> list[tuple[str, str]]:
    if not value:
        return []
    parsed = Parser(policy=default).parsestr(value)
    return [(name, item) for name, item in parsed.raw_items()]


def _attachment_bytes(attachment: Any) -> tuple[bytes, str | None]:
    for method_name in ("get_data", "read"):
        method = getattr(attachment, method_name, None)
        if callable(method):
            try:
                content = method()
            except Exception as exc:
                return b"", f"{method_name} failed: {type(exc).__name__}"
            if isinstance(content, bytes):
                return content, None
            if isinstance(content, bytearray):
                return bytes(content), None

    read_buffer = getattr(attachment, "read_buffer", None)
    if not callable(read_buffer):
        return b"", "attachment data API is unsupported"
    size = _read_property(attachment, "size")
    if size is None:
        return b"", "attachment size is unavailable"
    try:
        remaining = int(size)
        chunks: list[bytes] = []
        while remaining > 0:
            chunk = read_buffer(min(1024 * 1024, remaining))
            if isinstance(chunk, str):
                chunk = chunk.encode("latin-1")
            if not chunk:
                break
            chunks.append(bytes(chunk))
            remaining -= len(chunk)
        data = b"".join(chunks)
        return data, None if remaining == 0 else "read_buffer returned truncated data"
    except Exception as exc:
        return b"", f"read_buffer failed: {type(exc).__name__}"


def _attachment_name(attachment: Any) -> str:
    records = _record_sets(attachment)
    name = (
        _first_value(records, _MAPI_ATTACH_LONG_FILENAME)
        or _first_value(records, _MAPI_ATTACH_FILENAME)
    )
    if name:
        return str(name)
    return str(_read_property(attachment, "name") or "")


def _attachment_mime_type(attachment: Any) -> str | None:
    try:
        value = _first_value(_record_sets(attachment), _MAPI_ATTACH_MIME_TAG)
    except Exception as exc:
        LOGGER.warning(
            "PST attachment MIME metadata access failed error=%s",
            type(exc).__name__,
        )
        return None
    return str(value) if value not in (None, "") else None


def _attachment_metadata(attachment: Any, index: int) -> tuple[dict[str, Any], str | None]:
    filename = ""
    declared_size: int | None = None
    content = b""
    warning: str | None = None
    read_failed = False
    try:
        filename = _attachment_name(attachment)
        declared_value = _read_property(attachment, "size")
        if declared_value is not None:
            try:
                declared_size = max(0, int(declared_value))
            except (TypeError, ValueError, OverflowError):
                warning = "declared attachment size is invalid"
        content, read_warning = _attachment_bytes(attachment)
        if read_warning:
            warning = read_warning
            read_failed = True
    except Exception as exc:
        warning = f"attachment metadata failed: {type(exc).__name__}"
        read_failed = True
    metadata = {
        "filename": filename,
        "size_bytes": len(content) if not read_failed else None,
        "declared_size_bytes": declared_size,
        "sha256": hashlib.sha256(content).hexdigest() if not read_failed else "",
        "extraction_status": "FAILED" if read_failed else ("EMPTY" if not content else "ACQUIRED"),
        "content_type": _attachment_mime_type(attachment),
        "content_id": "",
        "attachment_index": index,
    }
    return metadata, warning


def _failed_attachment_metadata(index: int, reason: str) -> dict[str, Any]:
    return {
        "filename": "",
        "size_bytes": None,
        "declared_size_bytes": None,
        "sha256": "",
        "extraction_status": "FAILED",
        "content_type": "",
        "content_id": "",
        "attachment_index": index,
        "failure": reason,
    }


def _message_event(
    path: str,
    folder_path: str,
    message: Any,
    index: int,
    case_id: str,
    evidence_id: str,
    sha256: str,
) -> tuple[dict[str, Any], list[str]]:
    identifier = _read_property(message, "identifier")
    locator = safe_message_locator(path, folder_path, identifier, index)
    fallback, transport_headers = _mapi_fallbacks(message)
    header_items = _header_items(transport_headers)

    attachments: list[dict[str, Any]] = []
    warnings: list[str] = []
    for attachment_index, attachment, access_error in _collection_items(
        message, "attachments", "number_of_attachments", "get_attachment"
    ):
        if access_error is not None or attachment is None:
            error_name = type(access_error).__name__ if access_error else "MissingAttachment"
            warning = f"attachment access failed: {error_name}"
            attachments.append(_failed_attachment_metadata(attachment_index, warning))
            warnings.append(f"attachment {attachment_index}: {warning}")
            continue
        metadata, warning = _attachment_metadata(attachment, attachment_index)
        attachments.append(metadata)
        if warning:
            warnings.append(f"attachment {attachment_index}: {warning}")

    plain_body = _read_property(message, "plain_text_body") or _first_value(_record_sets_recursive(message), _MAPI_BODY) or ""
    html_body = _read_property(message, "html_body") or _first_value(_record_sets_recursive(message), _MAPI_HTML) or ""
    if isinstance(plain_body, bytes):
        plain_body = plain_body.decode("utf-8", errors="replace")
    if isinstance(html_body, bytes):
        html_body = html_body.decode("utf-8", errors="replace")
    folder_path = folder_path.strip("/")
    event = normalize_email_event(
        source="pst",
        parser=PARSER_NAME,
        version=PARSER_VERSION,
        family="outlook_pst",
        id_prefix="EV-PST",
        case_id=case_id,
        evidence_id=evidence_id,
        evidence_sha256=sha256,
        locator=locator,
        transport_headers=transport_headers,
        header_items=header_items,
        fallback=fallback,
        body_plain=str(plain_body),
        body_html=str(html_body),
        attachments=attachments,
        folder_path=folder_path,
    )
    return event, warnings


def validate_pst(path: str) -> None:
    with open(path, "rb") as handle:
        magic = handle.read(4)
    if magic != b"!BDN":
        raise ValueError("Invalid PST: missing !BDN archive signature")


def _open_archive(path: str) -> Any:
    try:
        pypff = importlib.import_module("pypff")
    except ImportError as exc:
        raise RuntimeError("PST parsing requires libpff-python==20231205") from exc
    archive = pypff.file()
    try:
        archive.open(path, mode="r")
    except (IOError, OSError) as exc:
        raise ValueError(f"Cannot open PST archive: {exc}") from exc
    return archive


def _folder_path(parent: str, folder: Any) -> str:
    name = str(_read_property(folder, "name") or "")
    return f"{parent}/{name}".strip("/")


def _walk_folders(root: Any) -> Iterable[tuple[Any, str]]:
    stack = [(root, "")]
    while stack:
        folder, parent = stack.pop()
        folder_path = _folder_path(parent, folder)
        yield folder, folder_path
        children = _collection(folder, "sub_folders", "number_of_sub_folders", "get_sub_folder")
        stack.extend((child, folder_path) for child in reversed(children))


def parse_with_report(
    path: str,
    case_id: str,
    evidence_id: str,
    sha256: str,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Parse messages independently and return Events plus found/parsed/failed totals."""
    validate_pst(path)
    archive = _open_archive(path)
    events: list[dict[str, Any]] = []
    totals: dict[str, Any] = {
        "found": 0,
        "parsed": 0,
        "failed": 0,
        "failure_rows": [],
        "message_results": [],
    }
    try:
        root = archive.get_root_folder()
        for folder, folder_path in _walk_folders(root):
            messages = _collection_items(
                folder, "sub_messages", "number_of_sub_messages", "get_sub_message"
            )
            totals["found"] += len(messages)
            for message_index, message, access_error in messages:
                index = message_index + 1
                if access_error is not None or message is None:
                    totals["failed"] += 1
                    error_name = type(access_error).__name__ if access_error else "MissingMessage"
                    totals["failure_rows"].append({
                        "folder_path": folder_path,
                        "index": index,
                        "error_type": error_name,
                    })
                    LOGGER.warning(
                        "PST message access failed index=%d error=%s",
                        index,
                        error_name,
                    )
                    totals["message_results"].append({
                        "folder_path": folder_path,
                        "index": index,
                        "status": "failed",
                        "error_type": error_name,
                    })
                    continue
                try:
                    event, attachment_warnings = _message_event(
                        path, folder_path, message, index, case_id, evidence_id, sha256
                    )
                    events.append(event)
                    totals["parsed"] += 1
                    totals["message_results"].append({
                        "folder_path": folder_path,
                        "index": index,
                        "status": "parsed",
                        "artifact_ref": event["artifact_ref"],
                        "event_id": event["event_id"],
                        "message_id": event["raw"]["message_id"],
                        "attachment_count": len(event["raw"]["attachments"]),
                        "attachment_failures": sum(
                            attachment["extraction_status"] == "FAILED"
                            for attachment in event["raw"]["attachments"]
                        ),
                    })
                    for warning in attachment_warnings:
                        LOGGER.warning("PST attachment read failed message=%d: %s", index, warning)
                except Exception as exc:
                    totals["failed"] += 1
                    failure_row = {
                        "folder_path": folder_path,
                        "index": index,
                        "error_type": type(exc).__name__,
                    }
                    totals["failure_rows"].append(failure_row)
                    totals["message_results"].append({
                        **failure_row,
                        "status": "failed",
                    })
                    LOGGER.warning(
                        "PST message parse failed index=%d error=%s",
                        index,
                        type(exc).__name__,
                    )
    finally:
        archive.close()
    LOGGER.info(
        "PST parse totals: found=%d parsed=%d failed=%d",
        totals["found"],
        totals["parsed"],
        totals["failed"],
    )
    return events, totals


def parse(path: str, case_id: str, evidence_id: str, sha256: str) -> list[dict[str, Any]]:
    return parse_with_report(path, case_id, evidence_id, sha256)[0]


def extract_pst_attachments(
    path: str,
    output_dir: str,
    parent_evidence_id: str | None = None,
) -> dict[str, Any]:
    """Extract PST attachment bytes and return source filename and custody metadata."""
    validate_pst(path)
    archive = _open_archive(path)
    destination = Path(output_dir)
    destination.mkdir(parents=True, exist_ok=True)
    attachments: list[dict[str, Any]] = []
    warnings: list[str] = []
    try:
        root = archive.get_root_folder()
        for folder, folder_path in _walk_folders(root):
            messages = _collection_items(
                folder, "sub_messages", "number_of_sub_messages", "get_sub_message"
            )
            for message_position, message, message_error in messages:
                message_index = message_position + 1
                if message_error is not None or message is None:
                    error_name = type(message_error).__name__ if message_error else "MissingMessage"
                    warnings.append(
                        f"folder={folder_path} message={message_index} access failed: {error_name}"
                    )
                    continue
                try:
                    identifier = _read_property(message, "identifier")
                except Exception as exc:
                    identifier = None
                    warnings.append(
                        f"folder={folder_path} message={message_index} identifier read failed: {type(exc).__name__}"
                    )
                locator = safe_message_locator(path, folder_path, identifier, message_index)
                message_id = ""
                try:
                    fallback, transport_headers = _mapi_fallbacks(message)
                    message_id = next(
                        (
                            value
                            for name, value in _header_items(transport_headers)
                            if name.casefold() == "message-id"
                        ),
                        "",
                    ) or str(fallback.get("message_id") or "")
                except Exception as exc:
                    warnings.append(
                        f"folder={folder_path} message={message_index} Message-ID read failed: {type(exc).__name__}"
                    )
                message_attachments = _collection_items(
                    message,
                    "attachments",
                    "number_of_attachments",
                    "get_attachment",
                )
                for attachment_index, attachment, attachment_error in message_attachments:
                    if attachment_error is not None or attachment is None:
                        error_name = type(attachment_error).__name__ if attachment_error else "MissingAttachment"
                        warnings.append(
                            f"message={message_index} attachment={attachment_index} access failed: {error_name}"
                        )
                        attachments.append({
                            "status": "FAILED",
                            "filename": "",
                            "attachment_id": "",
                            "attachment_index": attachment_index,
                            "mime_type": _attachment_mime_type(attachment),
                            "declared_size": None,
                            "byte_size": None,
                            "sha256": "",
                            "folder_path": folder_path,
                            "message_id": message_id,
                            "message_locator": locator,
                            "parent_evidence_id": parent_evidence_id,
                            "stored_path": None,
                        })
                        continue
                    name = ""
                    content = b""
                    read_warning: str | None = None
                    try:
                        name = _attachment_name(attachment)
                        content, read_warning = _attachment_bytes(attachment)
                    except Exception as exc:
                        read_warning = f"attachment metadata failed: {type(exc).__name__}"
                    digest = hashlib.sha256(content).hexdigest() if not read_warning else ""
                    status = "FAILED" if read_warning else ("EMPTY" if not content else "ACQUIRED")
                    if read_warning:
                        warnings.append(
                            f"message={message_index} attachment={attachment_index} extraction failed: {read_warning}"
                        )
                    elif not name:
                        warnings.append(
                            f"message={message_index} attachment={attachment_index} has no filename in MAPI"
                        )
                    elif not content:
                        warnings.append(
                            f"message={message_index} attachment={attachment_index} is empty"
                        )

                    stored_path: str | None = None
                    if not read_warning:
                        safe_name = safe_attachment_filename(
                            name,
                            f"attachment-{message_index}-{attachment_index}.bin",
                        )
                        locator_hash = hashlib.sha256(locator.encode("utf-8")).hexdigest()[:12]
                        stored_path = str(
                            destination
                            / f"{locator_hash}-{attachment_index:06d}-{digest[:12]}-{safe_name}"
                        )
                        try:
                            with open(stored_path, "xb") as handle:
                                handle.write(content)
                        except FileExistsError:
                            try:
                                existing_digest = hashlib.sha256(
                                    Path(stored_path).read_bytes()
                                ).hexdigest()
                            except OSError as exc:
                                read_warning = (
                                    "existing extracted file verification failed: "
                                    f"{type(exc).__name__}"
                                )
                                stored_path = None
                            else:
                                if existing_digest != digest:
                                    read_warning = "existing extracted file hash does not match"
                                    stored_path = None
                        except OSError as exc:
                            read_warning = f"attachment storage failed: {type(exc).__name__}"
                            try:
                                Path(stored_path).unlink(missing_ok=True)
                            except OSError as cleanup_exc:
                                warnings.append(
                                    f"message={message_index} attachment={attachment_index} partial file cleanup failed: {type(cleanup_exc).__name__}"
                                )
                            stored_path = None
                        if read_warning:
                            status = "FAILED"
                            digest = ""
                            warnings.append(
                                f"message={message_index} attachment={attachment_index} extraction failed: {read_warning}"
                            )
                    try:
                        declared_size = _read_property(attachment, "size")
                    except Exception as exc:
                        declared_size = None
                        warnings.append(
                            f"message={message_index} attachment={attachment_index} size metadata failed: {type(exc).__name__}"
                        )
                    try:
                        attachment_id = _read_property(attachment, "identifier")
                    except Exception as exc:
                        attachment_id = None
                        warnings.append(
                            f"message={message_index} attachment={attachment_index} identifier metadata failed: {type(exc).__name__}"
                        )
                    attachment_id = attachment_id or ""
                    attachments.append({
                        "status": status,
                        "filename": name,
                        "attachment_id": str(attachment_id or ""),
                        "attachment_index": attachment_index,
                        "mime_type": _attachment_mime_type(attachment),
                        "declared_size": declared_size,
                        "byte_size": len(content) if status != "FAILED" else None,
                        "sha256": digest,
                        "folder_path": folder_path,
                        "message_id": message_id,
                        "message_locator": locator,
                        "parent_evidence_id": parent_evidence_id,
                        "stored_path": stored_path,
                    })
    finally:
        archive.close()

    return {
        "status": "PARTIAL" if warnings else "SUCCESS",
        "attachments": attachments,
        "warnings": warnings,
        "parser_name": PARSER_NAME,
        "parser_version": PARSER_VERSION,
    }
