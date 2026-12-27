"""Shared mail-field normalization for PST and MBOX parsers."""
from __future__ import annotations

import hashlib
import ipaddress
import re
from datetime import datetime
from email.header import decode_header
from email.utils import getaddresses, parsedate_to_datetime
from pathlib import Path
from typing import Any, Iterable, Mapping

from parsers.normalization import stable_event_id, utc_timestamp
from parsers.provenance import provenance_fields

_IP_CANDIDATE = re.compile(r"\[([^\]]+)\]|(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])|(?<![\w:])[0-9a-fA-F:]{3,}(?![\w:])")
_FROM_PART = re.compile(r"(?:^|\s)from\s+(.+?)(?=\s+by\s+|\s+via\s+|\s+with\s+|\s+id\s+|\s+for\s+|$)", re.IGNORECASE)
_BY_PART = re.compile(r"(?:^|\s)by\s+(.+?)(?=\s+from\s+|\s+via\s+|\s+with\s+|\s+id\s+|\s+for\s+|$)", re.IGNORECASE)
_AUTH_RESULT = re.compile(r"(?:^|[;\s])(?:smtp\.)?(spf|dkim|dmarc)=([a-z0-9_-]+)", re.IGNORECASE)
_SPF_RESULT = re.compile(r"^\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b", re.IGNORECASE)


def decode_header_value(value: object) -> str:
    """Decode RFC 2047 header fragments without dropping undecodable bytes."""
    if value is None:
        return ""
    text = str(value)
    try:
        chunks = decode_header(text)
    except (LookupError, UnicodeError, ValueError):
        return text

    decoded: list[str] = []
    for chunk, charset in chunks:
        if isinstance(chunk, str):
            decoded.append(chunk)
            continue
        try:
            decoded.append(chunk.decode(charset or "ascii", errors="replace"))
        except (LookupError, UnicodeError):
            decoded.append(chunk.decode("utf-8", errors="replace"))
    return "".join(decoded)


def safe_attachment_filename(filename: str, fallback: str, max_length: int = 222) -> str:
    """Return a filesystem-safe bounded name; callers retain the original separately."""
    basename = Path(filename.replace("\\", "/")).name if filename else fallback
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", basename) or fallback
    if len(safe) <= max_length:
        return safe

    extension = Path(safe).suffix
    if len(extension) > max_length // 3:
        extension = ""
    digest = hashlib.sha256(filename.encode("utf-8", errors="replace")).hexdigest()[:12]
    prefix_length = max_length - len(extension) - len(digest) - 1
    return f"{safe[:prefix_length]}-{digest}{extension}"


def _header_values(headers: Iterable[tuple[str, str]], name: str) -> list[str]:
    lower_name = name.casefold()
    return [
        decode_header_value(value)
        for header_name, value in headers
        if header_name.casefold() == lower_name
    ]


def _first_header(headers: Iterable[tuple[str, str]], name: str) -> str:
    return next(iter(_header_values(headers, name)), "")


def _email_datetime(value: object) -> datetime | None:
    if isinstance(value, datetime):
        return value
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        return parsedate_to_datetime(value.strip())
    except (TypeError, ValueError, OverflowError):
        try:
            return datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        except ValueError:
            return None


def _normalized_time(value: object) -> tuple[str, str] | None:
    parsed = _email_datetime(value)
    if parsed is None:
        return None
    try:
        return utc_timestamp(parsed)
    except (TypeError, ValueError, OverflowError):
        return None


def parse_address_list(value: object) -> list[dict[str, str]]:
    if not value:
        return []
    text = decode_header_value(value)
    result: list[dict[str, str]] = []
    for name, address in getaddresses([text]):
        name = decode_header_value(name).strip()
        address = address.strip()
        if name or address:
            result.append({"name": name, "address": address})
    return result


def _candidate_ip(value: str) -> str | None:
    candidate = value.strip().strip("[](){}<>,;")
    if candidate.lower().startswith("ipv6:"):
        candidate = candidate[5:]
    try:
        return ipaddress.ip_address(candidate).compressed
    except ValueError:
        return None


def _ip_from_text(value: str) -> str | None:
    return next(iter(_ips_from_text(value)), None)


def _ips_from_text(value: str) -> list[str]:
    addresses: list[str] = []
    for match in _IP_CANDIDATE.finditer(value):
        candidate = _candidate_ip(match.group(1) or match.group(0))
        if candidate and candidate not in addresses:
            addresses.append(candidate)
    return addresses


def _host_from_clause(value: str) -> str:
    if not value:
        return ""
    host = value.split()[0].strip("[](),;")
    if _candidate_ip(host):
        return ""
    if host.count(":") == 1:
        host = host.rsplit(":", 1)[0]
    return host.rstrip(".")


def _utc_header_time(value: str) -> str:
    if not value:
        return ""
    parsed = _email_datetime(value)
    if parsed is None:
        return ""
    try:
        return utc_timestamp(parsed)[0]
    except (TypeError, ValueError, OverflowError):
        return ""


def parse_received_hops(received_headers: Iterable[str]) -> list[dict[str, Any]]:
    """Keep Received hops in original header order (normally newest first)."""
    hops: list[dict[str, Any]] = []
    for index, value in enumerate(received_headers, start=1):
        route, separator, date_text = value.rpartition(";")
        from_match = _FROM_PART.search(route if separator else value)
        by_match = _BY_PART.search(route if separator else value)
        from_value = from_match.group(1).strip() if from_match else ""
        by_value = by_match.group(1).strip() if by_match else ""
        ips = _ips_from_text(route if separator else value)
        hops.append({
            "from": from_value,
            "by": by_value,
            "from_host": _host_from_clause(from_value),
            "by_host": _host_from_clause(by_value),
            "ip": ips[0] if ips else "",
            "ips": ips,
            "timestamp": _utc_header_time(date_text.strip()) if separator else "",
            "header_index": index,
            "header_value": value,
        })
    return hops


def _public_ip(value: str) -> bool:
    try:
        return ipaddress.ip_address(value).is_global
    except ValueError:
        return False


def _probable_sender_ip(
    hops: list[dict[str, Any]],
    originating_ip: str,
    originating_header_index: int | None,
) -> dict[str, Any] | None:
    for hop in reversed(hops):
        for address_index, address in enumerate(hop.get("ips") or [hop["ip"]], start=1):
            if address and _public_ip(address):
                return {
                    "ip": address,
                    "header": "Received",
                    "header_index": hop.get("source_header_index"),
                    "hop_index": hop["header_index"],
                    "ip_index": address_index,
                    "assessment": "inferred_unverified_header_claim",
                }
    origin = _ip_from_text(originating_ip)
    if origin and _public_ip(origin):
        return {
            "ip": origin,
            "header": "X-Originating-IP",
            "header_index": originating_header_index,
            "assessment": "inferred_unverified_header_claim",
        }
    return None


def _authentication_data(
    headers: list[tuple[str, str]],
) -> dict[str, Any]:
    authentication_headers: list[dict[str, Any]] = []
    claims: list[dict[str, Any]] = []
    selected_names = {
        "authentication-results",
        "received-spf",
        "dkim-signature",
    }
    for header_index, (name, value) in enumerate(headers, start=1):
        lower_name = name.casefold()
        if lower_name not in selected_names:
            continue
        decoded_value = decode_header_value(value)
        authentication_headers.append({
            "name": name,
            "value": decoded_value,
            "header_index": header_index,
        })
        if lower_name == "authentication-results":
            claims.extend({
                "mechanism": match.group(1).lower(),
                "result": match.group(2).lower(),
                "header": name,
                "header_index": header_index,
                "value": decoded_value,
                "assessment": "reported_header_claim",
            } for match in _AUTH_RESULT.finditer(decoded_value))
        elif lower_name == "received-spf":
            match = _SPF_RESULT.search(decoded_value)
            if match:
                claims.append({
                    "mechanism": "spf",
                    "result": match.group(1).lower(),
                    "header": name,
                    "header_index": header_index,
                    "value": decoded_value,
                    "assessment": "reported_header_claim",
                })
    return {
        "headers": authentication_headers,
        "claims": claims,
        "authentication_results": _header_values(headers, "Authentication-Results"),
        "received_spf": _header_values(headers, "Received-SPF"),
        "dkim_signature": _header_values(headers, "DKIM-Signature"),
    }


def _recipients_from_headers(
    headers: Iterable[tuple[str, str]],
    header_name: str,
    fallback: object,
) -> list[dict[str, str]]:
    values = _header_values(headers, header_name)
    if values:
        return parse_address_list(", ".join(values))
    if isinstance(fallback, list):
        return [
            {"name": str(item.get("name") or ""), "address": str(item.get("address") or "")}
            for item in fallback
            if isinstance(item, Mapping) and (item.get("name") or item.get("address"))
        ]
    return parse_address_list(fallback)


def normalize_email_event(
    *,
    source: str,
    parser: str,
    version: str,
    family: str,
    id_prefix: str,
    case_id: str,
    evidence_id: str,
    evidence_sha256: str,
    locator: str,
    transport_headers: str,
    header_items: Iterable[tuple[str, str]],
    fallback: Mapping[str, Any] | None = None,
    body_plain: str = "",
    body_html: str = "",
    attachments: list[dict[str, Any]] | None = None,
    labels: list[str] | None = None,
    folder_path: str = "",
) -> dict[str, Any]:
    """Build the same normalized event shape from PST and MBOX source fields."""
    fallback = fallback or {}
    headers = list(header_items)
    header_map = [(str(name), str(value)) for name, value in headers]

    from_values = _header_values(header_map, "From")
    sender = parse_address_list(from_values[0]) if from_values else []
    fallback_sender = fallback.get("sender")
    sender_info = sender[0] if sender else (
        dict(fallback_sender) if isinstance(fallback_sender, Mapping) else {"name": "", "address": ""}
    )
    sender_name = str(sender_info.get("name") or "")
    sender_address = str(sender_info.get("address") or "")

    recipients = {
        "to": _recipients_from_headers(header_map, "To", fallback.get("to")),
        "cc": _recipients_from_headers(header_map, "Cc", fallback.get("cc")),
        "bcc": _recipients_from_headers(header_map, "Bcc", fallback.get("bcc")),
    }

    subject = _first_header(header_map, "Subject") or str(fallback.get("subject") or "")
    sent_value = _first_header(header_map, "Date") or fallback.get("sent_time")
    delivery_value = fallback.get("delivery_time")
    sent_time = _normalized_time(sent_value)
    delivery_time = _normalized_time(delivery_value)
    event_time = sent_time or delivery_time
    if event_time is None:
        raise ValueError("email has no source timestamp required by the Event schema")

    received_values = _header_values(header_map, "Received")
    hops = parse_received_hops(received_values)
    received_header_indexes = [
        index
        for index, header in enumerate(header_map, start=1)
        if header[0].casefold() == "received"
    ]
    for hop, source_index in zip(hops, received_header_indexes):
        hop["source_header_index"] = source_index
    originating_ip = _first_header(header_map, "X-Originating-IP")
    originating_header_index = next(
        (
            index
            for index, header in enumerate(header_map, start=1)
            if header[0].casefold() == "x-originating-ip"
        ),
        None,
    )
    probable_ip = _probable_sender_ip(hops, originating_ip, originating_header_index)
    header_ip_claims: list[dict[str, Any]] = []
    for header_index, (name, value) in enumerate(header_map, start=1):
        if name.casefold() not in {"received", "x-originating-ip"}:
            continue
        for address in _ips_from_text(value):
            header_ip_claims.append({
                "ip": address,
                "header": name,
                "header_index": header_index,
                "public_candidate": _public_ip(address),
                "assessment": "observed_in_header_claim",
            })
    authentication = _authentication_data(header_map)

    message_id = _first_header(header_map, "Message-ID") or str(fallback.get("message_id") or "")
    in_reply_to = " ".join(_header_values(header_map, "In-Reply-To")) or str(fallback.get("in_reply_to") or "")
    references = " ".join(_header_values(header_map, "References")) or str(fallback.get("references") or "")
    thread_id = (
        _first_header(header_map, "Thread-Index")
        or str(fallback.get("thread_id") or "")
    )
    conversation_id = (
        _first_header(header_map, "X-GM-THRID")
        or str(fallback.get("conversation_id") or thread_id)
    )
    labels = labels or []
    label_upper = {label.upper() for label in labels}
    if "SENT" in label_upper or any(part.strip().casefold() in {"sent", "sent items", "sent mail"} for part in folder_path.split("/")):
        action = "EMAIL_SENT"
    elif "INBOX" in label_upper or any(part.strip().casefold() == "inbox" for part in folder_path.split("/")):
        action = "EMAIL_RECEIVED"
    else:
        action = "EMAIL_MESSAGE"

    normalized_attachments = attachments or []
    raw_headers = [
        {"name": str(name), "value": str(value), "header_index": index}
        for index, (name, value) in enumerate(header_map, start=1)
    ]
    event = {
        "event_id": stable_event_id(id_prefix, case_id, evidence_id, locator),
        "case_id": case_id,
        "evidence_id": evidence_id,
        "artifact_ref": locator,
        "sha256": evidence_sha256,
        "timestamp": event_time[0],
        "source": source,
        "actor": sender_address or sender_name or None,
        "action": action,
        "object": subject or None,
        "raw": {
            "subject": subject,
            "sender_name": sender_name,
            "sender_address": sender_address,
            "to": recipients["to"],
            "cc": recipients["cc"],
            "bcc": recipients["bcc"],
            "sent_time": sent_time[0] if sent_time else "",
            "delivery_time": delivery_time[0] if delivery_time else "",
            "transport_headers": transport_headers or "",
            "mbox_envelope": str(fallback.get("mbox_envelope") or ""),
            "raw_headers": raw_headers,
            "body_plain": body_plain or "",
            "body_html": body_html or "",
            "message_id": message_id,
            "in_reply_to": in_reply_to,
            "references": references,
            "thread_id": thread_id,
            "conversation_id": conversation_id,
            "folder_path": folder_path or "",
            "labels": labels,
            "attachments": normalized_attachments,
            "received_hops": hops,
            "header_ip_claims": header_ip_claims,
            "x_originating_ip": originating_ip,
            "probable_sender_ip": probable_ip,
            "sender_ip_assessment": (
                "inferred_unverified_header_claim" if probable_ip else ""
            ),
            "sender_ip_caveat": "Mail headers can be forged; Gmail and Outlook webmail often hide the sender's own IP.",
            "authentication": authentication,
            "authentication_headers": authentication["headers"],
            "authentication_results": authentication["authentication_results"],
            "received_spf": authentication["received_spf"],
            "dkim_signatures": authentication["dkim_signature"],
            "spf_results": [
                claim["result"]
                for claim in authentication["claims"]
                if claim["mechanism"] == "spf"
            ],
            "dkim_results": [
                claim["result"]
                for claim in authentication["claims"]
                if claim["mechanism"] == "dkim"
            ],
            "dmarc_results": [
                claim["result"]
                for claim in authentication["claims"]
                if claim["mechanism"] == "dmarc"
            ],
            "ip_provenance": (
                "inferred_from_unverified_email_header" if probable_ip else ""
            ),
        },
        **provenance_fields(
            parser=parser,
            version=version,
            family=family,
            tz_assumption=event_time[1],
        ),
    }
    if probable_ip:
        event["ip"] = probable_ip["ip"]
    return event


def format_recipients(values: object) -> str:
    if not isinstance(values, list):
        return ""
    return ", ".join(
        recipient.get("address") or recipient.get("name") or ""
        for recipient in values
        if isinstance(recipient, Mapping) and (recipient.get("address") or recipient.get("name"))
    )


def safe_message_locator(path: str, folder_path: str, message_identifier: object, index: int) -> str:
    identifier = str(message_identifier) if message_identifier not in (None, "") else str(index)
    return f"{Path(path).name}#{folder_path}#{identifier}"
