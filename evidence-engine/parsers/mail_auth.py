"""Explainable analysis of email authentication and routing-header claims."""
from __future__ import annotations

import re
from datetime import datetime
from email.utils import parseaddr
from typing import Any, Mapping

_DKIM_DOMAIN = re.compile(r"(?:^|;)\s*d\s*=\s*([^;\s]+)", re.IGNORECASE)


def _domain(value: str) -> str:
    address = parseaddr(value)[1]
    if "@" not in address:
        return ""
    return address.rsplit("@", 1)[1].strip(".>").casefold()


def _address(value: str) -> str:
    return parseaddr(value)[1].casefold()


def _as_headers(raw: Mapping[str, Any]) -> list[dict[str, Any]]:
    headers = raw.get("raw_headers")
    if not isinstance(headers, list):
        return []
    return [header for header in headers if isinstance(header, dict)]


def _header_refs(
    headers: list[dict[str, Any]],
    *names: str,
) -> list[dict[str, Any]]:
    wanted = {name.casefold() for name in names}
    return [
        {
            "header": str(item.get("name") or ""),
            "header_index": item.get("header_index"),
            "value": str(item.get("value") or ""),
        }
        for item in headers
        if str(item.get("name") or "").casefold() in wanted
    ]


def _finding(
    event: Mapping[str, Any],
    check: str,
    classification: str,
    explanation: str,
    references: list[dict[str, Any]],
) -> dict[str, Any]:
    return {
        "event_id": event.get("event_id"),
        "check": check,
        "classification": classification,
        "explanation": explanation,
        "evidence_references": {
            "evidence_id": event.get("evidence_id"),
            "artifact_ref": event.get("artifact_ref"),
            "sha256": event.get("sha256"),
            "headers": references,
        },
    }


def _authentication_finding(
    event: Mapping[str, Any],
    raw: Mapping[str, Any],
    headers: list[dict[str, Any]],
) -> dict[str, Any]:
    authentication = raw.get("authentication")
    claims = authentication.get("claims", []) if isinstance(authentication, Mapping) else []
    claims = [claim for claim in claims if isinstance(claim, Mapping)]
    references = _header_refs(
        headers,
        "Authentication-Results",
        "Received-SPF",
        "DKIM-Signature",
    )
    results = [
        (
            str(claim.get("mechanism") or "").casefold(),
            str(claim.get("result") or "").casefold(),
        )
        for claim in claims
    ]
    failures = [
        (mechanism, result)
        for mechanism, result in results
        if result in {"fail", "softfail", "permerror", "temperror"}
    ]
    dmarc_results = [
        result for mechanism, result in results if mechanism == "dmarc"
    ]
    if "fail" in dmarc_results or "permerror" in dmarc_results:
        classification = "suspicious"
        explanation = (
            "Authentication headers report a DMARC failure. This is a recorded "
            "claim that warrants review, not independent verification."
        )
    elif dmarc_results and all(result == "pass" for result in dmarc_results):
        classification = "authenticated"
        detail = (
            "; other reported results: "
            + ", ".join(f"{key}={value}" for key, value in sorted(failures))
            if failures else ""
        )
        explanation = (
            "An Authentication-Results header reports DMARC pass"
            f"{detail}. This is a receiving-system header claim and is not independently verified here."
        )
    elif failures:
        classification = "suspicious"
        detail = ", ".join(f"{key}={value}" for key, value in sorted(failures))
        explanation = (
            f"Authentication headers report {detail}; these are recorded claims, "
            "not an independent verification."
        )
    else:
        classification = "inconclusive"
        explanation = (
            "No conclusive DMARC pass or authentication failure was recorded; "
            "a DKIM signature alone is not proof that signature verification succeeded."
        )
    return _finding(event, "email-authentication", classification, explanation, references)


def _domain_alignment_finding(
    event: Mapping[str, Any],
    raw: Mapping[str, Any],
    headers: list[dict[str, Any]],
) -> dict[str, Any]:
    domains = {
        name: _domain(next(
            (str(item.get("value") or "") for item in headers
             if str(item.get("name") or "").casefold() == header_name),
            "",
        ))
        for name, header_name in (
            ("from", "from"),
            ("return_path", "return-path"),
            ("reply_to", "reply-to"),
        )
    }
    if not domains["from"]:
        domains["from"] = _domain(str(raw.get("sender_address") or ""))
    addresses = {
        name: _address(next(
            (str(item.get("value") or "") for item in headers
             if str(item.get("name") or "").casefold() == header_name),
            "",
        ))
        for name, header_name in (
            ("from", "from"),
            ("return_path", "return-path"),
            ("reply_to", "reply-to"),
        )
    }
    if not addresses["from"]:
        addresses["from"] = _address(str(raw.get("sender_address") or ""))
    mismatches = [
        name
        for name in ("return_path", "reply_to")
        if domains["from"] and domains[name] and domains["from"] != domains[name]
    ]
    address_mismatches = [
        name
        for name in ("return_path", "reply_to")
        if addresses["from"] and addresses[name] and addresses["from"] != addresses[name]
    ]
    dkim_domains = [
        match.group(1).strip(".>").casefold()
        for item in headers
        if str(item.get("name") or "").casefold() == "dkim-signature"
        for match in [_DKIM_DOMAIN.search(str(item.get("value") or ""))]
        if match
    ]
    dkim_mismatch = bool(
        domains["from"]
        and any(domain != domains["from"] for domain in dkim_domains)
    )
    references = _header_refs(
        headers,
        "From",
        "Return-Path",
        "Reply-To",
        "DKIM-Signature",
    )
    if mismatches:
        fields = ", ".join(mismatches)
        explanation = (
            f"The {fields} domain differs from the From domain. This can occur "
            "for legitimate forwarding or mailing-list behavior and does not prove spoofing."
        )
        classification = "suspicious"
    elif address_mismatches:
        fields = ", ".join(address_mismatches)
        explanation = (
            f"The {fields} address differs from the From address, although no "
            "domain mismatch was detected. Bounce handling and forwarding can cause this."
        )
        classification = "inconclusive"
    elif dkim_mismatch:
        explanation = (
            "The DKIM signing domain differs from the From domain. Third-party "
            "mail services can legitimately sign for another domain."
        )
        classification = "inconclusive"
    else:
        explanation = (
            "No differing From, Return-Path, Reply-To, or DKIM signing domains "
            "were observed, or one or more comparison fields were unavailable."
        )
        classification = "inconclusive"
    return _finding(event, "sender-domain-alignment", classification, explanation, references)


def _received_finding(
    event: Mapping[str, Any],
    raw: Mapping[str, Any],
    headers: list[dict[str, Any]],
) -> dict[str, Any]:
    hops = raw.get("received_hops")
    hops = [hop for hop in hops if isinstance(hop, Mapping)] if isinstance(hops, list) else []
    references = _header_refs(headers, "Received")
    if not hops:
        return _finding(
            event,
            "received-chain",
            "inconclusive",
            "No Received headers are available to compare.",
            references,
        )

    time_inconsistency = False
    host_mismatch = False
    timestamps: list[datetime | None] = []
    for hop in hops:
        value = hop.get("timestamp")
        try:
            timestamps.append(datetime.fromisoformat(str(value).replace("Z", "+00:00")))
        except (TypeError, ValueError):
            timestamps.append(None)
    for newer, older in zip(timestamps, timestamps[1:]):
        if newer is not None and older is not None and newer < older:
            time_inconsistency = True
    for newer, older in zip(hops, hops[1:]):
        from_host = str(newer.get("from_host") or "").casefold()
        by_host = str(older.get("by_host") or "").casefold()
        if from_host and by_host and from_host != by_host:
            host_mismatch = True

    if time_inconsistency:
        classification = "suspicious"
        explanation = (
            "The newest-first Received timestamps are not in descending order. "
            "This is an inconsistency to investigate, not proof of manipulation."
        )
    elif host_mismatch:
        classification = "inconclusive"
        explanation = (
            "Adjacent Received host names do not form an exact chain. Aliases, "
            "forwarders, or different naming conventions can explain this."
        )
    elif any(value is None for value in timestamps):
        classification = "inconclusive"
        explanation = (
            "The Received chain is present, but one or more timestamps could not "
            "be parsed; no chronology conclusion is made."
        )
    else:
        classification = "inconclusive"
        explanation = (
            "No chronology inconsistency was detected. Received headers remain "
            "unverified claims and may be incomplete or forged."
        )
    return _finding(event, "received-chain", classification, explanation, references)


def analyze_email_headers(event: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Return explainable, evidence-linked observations without asserting spoofing."""
    raw = event.get("raw")
    if not isinstance(raw, Mapping):
        raise ValueError("email Event must contain a raw mapping")
    headers = _as_headers(raw)
    return [
        _authentication_finding(event, raw, headers),
        _domain_alignment_finding(event, raw, headers),
        _received_finding(event, raw, headers),
    ]
