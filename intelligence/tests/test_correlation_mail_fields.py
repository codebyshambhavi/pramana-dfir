"""The engine must understand what the real mail parser emits."""
import mailbox
import sys
from email.message import EmailMessage
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "evidence-engine"))

from parsers import parse_evidence  # noqa: E402

from intelligence.correlation import correlate_relationships, load_registry  # noqa: E402
from intelligence.correlation.fields import resolve_field  # noqa: E402


def _mbox(path):
    box = mailbox.mbox(path)
    for number, reply_to in ((1, None), (2, 1), (3, None)):
        message = EmailMessage()
        message["From"], message["To"] = "mira@demo.test", "dev@demo.test"
        message["Subject"] = "same subject"
        message["Date"] = f"Tue, 29 Dec 2026 10:0{number}:00 +0530"
        message["Message-ID"] = f"<m{number}@demo.test>"
        if reply_to:
            message["In-Reply-To"] = f"<m{reply_to}@demo.test>"
        message.set_content(f"body {number}")
        box.add(message)
    box.close()
    return parse_evidence(str(path), "C")


def test_parser_fields_are_resolved(tmp_path):
    reply = _mbox(tmp_path / "a.mbox")[1]
    assert resolve_field(reply, "message.id").value == "m2@demo.test"
    assert resolve_field(reply, "message.references").value == ("m1@demo.test",)
    assert resolve_field(reply, "content.body").value == "body 2"
    assert resolve_field(reply, "recipients.emails").value == ("dev@demo.test",)
    assert not resolve_field(reply, "file.name").present  # a subject is not a file name


def test_only_the_real_reply_is_primary(tmp_path):
    events = _mbox(tmp_path / "a.mbox")
    for event in events:
        event["evidence_id"] = "ev"
    result = correlate_relationships(events, load_registry(),
                                     evidence_context={"ev": {"status": "ACTIVE", "verify_state": "VERIFIED"}})
    by_id = {e["event_id"]: e["raw"]["message_id"] for e in events}
    primary = [{by_id[r["source_event_id"]], by_id[r["target_event_id"]]}
               for r in result.relationships if r["relationship_type"] == "PRIMARY"]
    assert primary == [{"<m1@demo.test>", "<m2@demo.test>"}]


def test_reply_hours_later_from_another_sender_is_still_primary():
    def event(name, hour, **raw):
        return {"case_id": "C", "event_id": name, "evidence_id": "ev", "source": "gmail",
                "timestamp": f"2027-01-05T{hour:02d}:00:00+00:00", "actor": f"{name}@demo.test",
                "action": "EMAIL_MESSAGE", "raw": raw}

    events = [event("a", 1, message_id="<a@demo.test>"),
              event("b", 9, message_id="<b@demo.test>", in_reply_to="<a@demo.test>")]
    result = correlate_relationships(events, load_registry(),
                                     evidence_context={"ev": {"status": "ACTIVE", "verify_state": "VERIFIED"}})
    assert [r["relationship_type"] for r in result.relationships] == ["PRIMARY"]


def test_header_ip_claims_are_read():
    event = {"event_id": "a", "source": "gmail", "raw": {"header_ip_claims": [{"ip": "203.0.113.66"}]}}
    assert resolve_field(event, "net.ip").value == ("203.0.113.66",)
