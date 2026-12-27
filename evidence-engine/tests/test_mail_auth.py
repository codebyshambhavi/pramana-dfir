from parsers.mail_auth import analyze_email_headers
from parsers.mail_common import normalize_email_event


def _event(headers):
    transport_headers = "\r\n".join(f"{name}: {value}" for name, value in headers)
    return normalize_email_event(
        source="gmail",
        parser="gmail_mbox",
        version="1.1.0",
        family="gmail_mbox",
        id_prefix="EV-MBOX",
        case_id="CASE-AUTH",
        evidence_id="EVID-AUTH",
        evidence_sha256="a" * 64,
        locator="synthetic.mbox#mbox-message=1",
        transport_headers=transport_headers,
        header_items=headers,
        fallback={"delivery_time": "Sun, 18 Oct 2026 10:40:00 +0000"},
    )


def test_authentication_headers_create_evidence_linked_authenticated_claim():
    auth_value = (
        "mx.example.test; spf=pass smtp.mailfrom=example.test; "
        "dkim=pass header.d=example.test; dmarc=pass header.from=example.test"
    )
    event = _event([
        ("From", "sender@example.test"),
        ("Authentication-Results", auth_value),
        ("Received-SPF", "pass (mx.example.test: sender SPF authorized)"),
        ("DKIM-Signature", "v=1; a=rsa-sha256; d=example.test; s=demo"),
    ])

    findings = analyze_email_headers(event)
    authentication = next(item for item in findings if item["check"] == "email-authentication")

    assert event["raw"]["spf_results"] == ["pass", "pass"]
    assert event["raw"]["dkim_results"] == ["pass"]
    assert event["raw"]["dmarc_results"] == ["pass"]
    assert authentication["classification"] == "authenticated"
    assert "not independently verified" in authentication["explanation"]
    assert authentication["evidence_references"]["evidence_id"] == "EVID-AUTH"
    assert authentication["evidence_references"]["artifact_ref"] == event["artifact_ref"]
    assert any(reference["value"] == auth_value for reference in authentication["evidence_references"]["headers"])


def test_authentication_failure_is_suspicious_but_not_proof():
    event = _event([
        ("From", "sender@example.test"),
        ("Authentication-Results", "mx.example.test; spf=fail; dkim=fail; dmarc=fail"),
    ])

    authentication = analyze_email_headers(event)[0]

    assert authentication["classification"] == "suspicious"
    assert "not independent verification" in authentication["explanation"]


def test_dmarc_pass_is_not_overruled_by_an_unaligned_spf_failure():
    event = _event([
        ("From", "sender@example.test"),
        ("Authentication-Results", "mx.example.test; spf=fail; dkim=pass; dmarc=pass"),
    ])

    authentication = analyze_email_headers(event)[0]

    assert authentication["classification"] == "authenticated"
    assert "spf=fail" in authentication["explanation"]


def test_return_path_and_reply_to_domain_mismatches_are_explained():
    event = _event([
        ("From", "sender@example.test"),
        ("Return-Path", "<bounce@other.test>"),
        ("Reply-To", "reply@different.test"),
    ])

    alignment = next(
        item for item in analyze_email_headers(event)
        if item["check"] == "sender-domain-alignment"
    )

    assert alignment["classification"] == "suspicious"
    assert "does not prove spoofing" in alignment["explanation"]
    assert {item["header"] for item in alignment["evidence_references"]["headers"]} >= {
        "From",
        "Return-Path",
        "Reply-To",
    }


def test_received_timestamp_inconsistency_is_flagged_with_raw_references():
    event = _event([
        ("From", "sender@example.test"),
        ("Received", "from relay.example.test by mx.example.test; Sun, 18 Oct 2026 10:39:00 +0000"),
        ("Received", "from client.example.test by relay.example.test; Sun, 18 Oct 2026 10:40:00 +0000"),
    ])

    chain = next(
        item for item in analyze_email_headers(event)
        if item["check"] == "received-chain"
    )

    assert chain["classification"] == "suspicious"
    assert len(chain["evidence_references"]["headers"]) == 2
    assert all(item["value"].startswith("from ") for item in chain["evidence_references"]["headers"])


def test_missing_authentication_and_received_headers_are_inconclusive():
    event = _event([("From", "sender@example.test")])

    findings = analyze_email_headers(event)

    assert all(item["classification"] == "inconclusive" for item in findings)
    assert all(item["evidence_references"]["evidence_id"] == "EVID-AUTH" for item in findings)
