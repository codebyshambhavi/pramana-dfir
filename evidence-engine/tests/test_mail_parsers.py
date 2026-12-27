import hashlib
import mailbox
import os
import sys
from datetime import datetime, timezone
from email.message import EmailMessage
from pathlib import Path
from types import SimpleNamespace

import pytest

from intake.hashing import sha256_file
from parsers import mail, mail_common, pst, parse_evidence, parse_evidence_with_report


ATTACHMENT = b"synthetic attachment bytes\n"


def _write_mbox(path, messages):
    archive = mailbox.mbox(str(path))
    for message in messages:
        archive.add(message)
    archive.flush()
    archive.close()


def _mail_message(with_headers=True):
    message = EmailMessage()
    message["Date"] = "Sun, 18 Oct 2026 10:40:00 +0000"
    message["From"] = "=?UTF-8?B?U3ludGhldGljIFNlbmRlcg==?= <sender@example.test>"
    message["To"] = "To Person <to@example.test>, second@example.test"
    message["Cc"] = "cc@example.test"
    message["Bcc"] = "Bcc Person <bcc@example.test>"
    message["Subject"] = "=?UTF-8?B?U3ludGhldGljIFJlcG9ydA==?="
    message["Message-ID"] = "<synthetic-1@example.test>"
    message["In-Reply-To"] = "<synthetic-parent@example.test>"
    message["References"] = "<synthetic-root@example.test> <synthetic-parent@example.test>"
    message["Thread-Index"] = "AQHsynthetic"
    message["X-Gmail-Labels"] = "Inbox,Important"
    message["Authentication-Results"] = (
        "mx.example.test; spf=pass smtp.mailfrom=example.test; "
        "dkim=pass header.d=example.test; dmarc=pass header.from=example.test"
    )
    message["Received-SPF"] = "pass (mx.example.test: domain of sender@example.test)"
    message["DKIM-Signature"] = "v=1; a=rsa-sha256; d=example.test; s=demo"
    if with_headers:
        message["Received"] = "from relay.example.test ([10.1.2.3]) by mx.example.test ([10.2.3.4]); Sun, 18 Oct 2026 10:40:02 +0000"
        message["Received"] = "from client.example.test ([203.0.113.8]) by relay.example.test; Sun, 18 Oct 2026 10:39:58 +0000"
        message["X-Originating-IP"] = "[192.168.10.8]"
    message.set_content("synthetic caf\u00e9 body", charset="iso-8859-1")
    message.add_alternative("<p>synthetic html body</p>", subtype="html")
    message.add_attachment(
        ATTACHMENT,
        maintype="application",
        subtype="octet-stream",
        filename="evidence-copy.bin",
    )
    return message


def test_mbox_decodes_recipients_headers_bodies_and_attachment_hash(tmp_path, monkeypatch):
    monkeypatch.setattr(mail_common, "_public_ip", lambda address: address == "203.0.113.8")
    path = tmp_path / "takeout.mbox"
    _write_mbox(path, [_mail_message()])

    events, totals = mail.parse_mbox_with_report(
        str(path), "CASE-MBOX", "EVID-MBOX", "a" * 64
    )

    assert totals["found"] == totals["parsed"] == 1
    assert totals["failed"] == 0
    assert totals["failure_rows"] == []
    assert totals["message_results"] == [{
        "index": 1,
        "status": "parsed",
        "artifact_ref": events[0]["artifact_ref"],
        "event_id": events[0]["event_id"],
        "message_id": "<synthetic-1@example.test>",
        "attachment_count": 1,
        "attachment_failures": 0,
    }]
    event = events[0]
    raw = event["raw"]
    assert event["source"] == "gmail"
    assert event["actor"] == "sender@example.test"
    assert event["object"] == "Synthetic Report"
    assert raw["sender_name"] == "Synthetic Sender"
    assert raw["to"] == [
        {"name": "To Person", "address": "to@example.test"},
        {"name": "", "address": "second@example.test"},
    ]
    assert raw["cc"] == [{"name": "", "address": "cc@example.test"}]
    assert raw["bcc"] == [{"name": "Bcc Person", "address": "bcc@example.test"}]
    assert raw["message_id"] == "<synthetic-1@example.test>"
    assert raw["in_reply_to"] == "<synthetic-parent@example.test>"
    assert raw["references"].startswith("<synthetic-root@example.test>")
    assert raw["thread_id"] == "AQHsynthetic"
    assert raw["labels"] == ["Inbox", "Important"]
    assert raw["body_plain"] == "synthetic caf\u00e9 body\n"
    assert "synthetic html body" in raw["body_html"]
    assert "Received: from relay.example.test" in raw["transport_headers"]
    assert [hop["ip"] for hop in raw["received_hops"]] == ["10.1.2.3", "203.0.113.8"]
    assert raw["received_hops"][0]["ips"] == ["10.1.2.3", "10.2.3.4"]
    assert raw["received_hops"][0]["from_host"] == "relay.example.test"
    assert raw["received_hops"][0]["by_host"] == "mx.example.test"
    assert [hop["header_index"] for hop in raw["received_hops"]] == [1, 2]
    assert event["ip"] == "203.0.113.8"
    assert raw["probable_sender_ip"]["header"] == "Received"
    assert raw["probable_sender_ip"]["assessment"] == "inferred_unverified_header_claim"
    assert raw["probable_sender_ip"]["header_index"] == 16
    assert raw["header_ip_claims"][0]["assessment"] == "observed_in_header_claim"
    assert raw["header_ip_claims"][0]["public_candidate"] is False
    assert any(
        claim["ip"] == "203.0.113.8" and claim["public_candidate"]
        for claim in raw["header_ip_claims"]
    )
    assert raw["spf_results"] == ["pass", "pass"]
    assert raw["dkim_results"] == ["pass"]
    assert raw["dmarc_results"] == ["pass"]
    assert raw["authentication_results"]
    source_archive = mailbox.mbox(str(path), create=False)
    source_message = source_archive.get_file(source_archive.keys()[0]).read()
    source_archive.close()
    source_headers = source_message.partition(b"\r\n\r\n")[0]
    if b"\r\n\r\n" not in source_message:
        source_headers = source_message.partition(b"\n\n")[0]
    assert raw["transport_headers"].encode("latin-1") == source_headers
    assert raw["attachments"][0]["filename"] == "evidence-copy.bin"
    assert raw["attachments"][0]["size_bytes"] == len(ATTACHMENT)
    assert raw["attachments"][0]["sha256"] == hashlib.sha256(ATTACHMENT).hexdigest()


def test_mbox_private_only_and_missing_headers_leave_claim_fields_empty(tmp_path):
    message = EmailMessage()
    message["Date"] = "Sun, 18 Oct 2026 10:40:00 +0000"
    message["Received"] = "from device ([192.168.1.9]) by mx.example.test"
    message["X-Originating-IP"] = "127.0.0.1"
    message.set_content("body")
    path = tmp_path / "minimal.mbox"
    _write_mbox(path, [message])

    event = mail.parse_mbox(str(path), "CASE-MBOX", "EVID-MBOX", "b" * 64)[0]
    raw = event["raw"]

    assert raw["received_hops"][0]["ip"] == "192.168.1.9"
    assert raw["x_originating_ip"] == "127.0.0.1"
    assert raw["probable_sender_ip"] is None
    assert "ip" not in event
    assert raw["sender_address"] == ""
    assert raw["subject"] == ""
    assert raw["to"] == []
    assert raw["body_plain"] == "body\n"


def test_mbox_without_date_header_uses_recorded_envelope_time(tmp_path):
    message = EmailMessage()
    message.set_content("synthetic message with no Date header")
    path = tmp_path / "no-date.mbox"
    _write_mbox(path, [message])

    event = mail.parse_mbox(str(path), "CASE-MBOX", "EVID-MBOX", "b" * 64)[0]
    raw = event["raw"]

    assert not any(
        header["name"].casefold() in {"date", "from", "to", "subject"}
        for header in raw["raw_headers"]
    )
    assert raw["sent_time"] == ""
    assert raw["mbox_envelope"]
    assert raw["delivery_time"]
    assert event["timestamp"] == raw["delivery_time"]
    assert event["tz_assumption"] == "assumed_utc"


def test_mbox_uses_x_originating_claim_when_received_hops_are_not_candidates(tmp_path, monkeypatch):
    monkeypatch.setattr(mail_common, "_public_ip", lambda address: address == "203.0.113.20")
    message = EmailMessage()
    message["Date"] = "Sun, 18 Oct 2026 10:40:00 +0000"
    message["Received"] = "from device ([192.168.1.9]) by mx.example.test"
    message["X-Originating-IP"] = "[203.0.113.20]"
    message.set_content("synthetic message")
    path = tmp_path / "origin-ip.mbox"
    _write_mbox(path, [message])

    event = mail.parse_mbox(str(path), "CASE-MBOX", "EVID-MBOX", "b" * 64)[0]

    assert event["ip"] == "203.0.113.20"
    assert event["raw"]["probable_sender_ip"]["header"] == "X-Originating-IP"
    assert event["raw"]["probable_sender_ip"]["header_index"] == 3


def test_mbox_public_mail_server_ip_in_received_hop_is_retained_as_claim(tmp_path, monkeypatch):
    monkeypatch.setattr(mail_common, "_public_ip", lambda address: address == "203.0.113.21")
    message = EmailMessage()
    message["Date"] = "Sun, 18 Oct 2026 10:40:00 +0000"
    message["Received"] = (
        "from client ([10.1.1.1]) by relay.example.test ([203.0.113.21]); "
        "Sun, 18 Oct 2026 10:39:58 +0000"
    )
    message["X-Originating-IP"] = "10.1.1.2"
    message.set_content("synthetic message")
    path = tmp_path / "received-server-ip.mbox"
    _write_mbox(path, [message])

    event = mail.parse_mbox(str(path), "CASE-MBOX", "EVID-MBOX", "b" * 64)[0]

    assert event["ip"] == "203.0.113.21"
    assert event["raw"]["probable_sender_ip"]["header"] == "Received"
    assert event["raw"]["probable_sender_ip"]["ip_index"] == 2
    assert event["raw"]["received_hops"][0]["ips"] == ["10.1.1.1", "203.0.113.21"]


class _FakeMbox:
    def __init__(self, path, create=False):
        self.messages = {1: _mail_message(with_headers=False)}

    def keys(self):
        return [1, 2]

    def get_message(self, key):
        if key == 2:
            raise ValueError("synthetic corrupt entry")
        return self.messages[key]

    def close(self):
        pass


def test_mbox_corrupt_message_does_not_stop_later_messages(monkeypatch, tmp_path):
    path = tmp_path / "corrupt.mbox"
    path.write_bytes(b"synthetic mailbox bytes")
    monkeypatch.setattr(mail.mailbox, "mbox", _FakeMbox)

    events, totals = mail.parse_mbox_with_report(
        str(path), "CASE-MBOX", "EVID-MBOX", "c" * 64
    )

    assert len(events) == 1
    assert totals == {
        "found": 2,
        "parsed": 1,
        "failed": 1,
        "failure_rows": [{"index": 2, "error_type": "ValueError"}],
        "message_results": [
            {
                "index": 1,
                "status": "parsed",
                "artifact_ref": events[0]["artifact_ref"],
                "event_id": events[0]["event_id"],
                "message_id": "<synthetic-1@example.test>",
                "attachment_count": 1,
                "attachment_failures": 0,
            },
            {"index": 2, "error_type": "ValueError", "status": "failed"},
        ],
    }


def test_mbox_duplicate_messages_are_preserved_with_distinct_provenance(tmp_path):
    path = tmp_path / "duplicates.mbox"
    repeated = _mail_message(with_headers=False)
    _write_mbox(path, [repeated, repeated])

    events, totals = mail.parse_mbox_with_report(
        str(path), "CASE-MBOX", "EVID-MBOX", "c" * 64
    )

    assert totals["found"] == totals["parsed"] == 2
    assert totals["failed"] == 0
    assert events[0]["raw"]["message_id"] == events[1]["raw"]["message_id"]
    assert events[0]["event_id"] != events[1]["event_id"]
    assert events[0]["artifact_ref"] != events[1]["artifact_ref"]


def test_mbox_large_mailbox_keeps_each_message(tmp_path):
    path = tmp_path / "many-messages.mbox"
    messages = []
    for index in range(256):
        message = EmailMessage()
        message["Date"] = f"Sun, 18 Oct 2026 10:{index % 60:02d}:00 +0000"
        message["From"] = "sender@example.test"
        message["Message-ID"] = f"<message-{index}@example.test>"
        message.set_content(f"message {index}")
        messages.append(message)
    _write_mbox(path, messages)

    events, totals = mail.parse_mbox_with_report(
        str(path), "CASE-LARGE", "EVID-LARGE", "d" * 64
    )

    assert totals["found"] == totals["parsed"] == 256
    assert totals["failed"] == 0
    assert totals["failure_rows"] == []
    assert len(totals["message_results"]) == 256
    assert all(item["status"] == "parsed" for item in totals["message_results"])
    assert len({event["raw"]["message_id"] for event in events}) == 256


def test_mbox_converts_offset_date_and_counts_malformed_timestamp(tmp_path):
    path = tmp_path / "timezone-and-malformed.mbox"
    path.write_bytes(
        b"From valid@example.test Sun Oct 18 05:40:00 2026\n"
        b"From: valid@example.test\n"
        b"Date: Sun, 18 Oct 2026 05:40:00 -0500\n"
        b"Message-ID: <offset@example.test>\n"
        b"\nbody\n"
        b"From invalid@example.test not-a-date\n"
        b"From: invalid@example.test\n"
        b"Date: not a date\n"
        b"Message-ID: <invalid@example.test>\n"
        b"\nbody\n"
    )

    events, totals = mail.parse_mbox_with_report(
        str(path), "CASE-TIME", "EVID-TIME", "e" * 64
    )

    assert len(events) == 1
    assert events[0]["timestamp"] == "2026-10-18T10:40:00Z"
    assert totals == {
        "found": 2,
        "parsed": 1,
        "failed": 1,
        "failure_rows": [{"index": 2, "error_type": "ValueError"}],
        "message_results": [
            {
                "index": 1,
                "status": "parsed",
                "artifact_ref": events[0]["artifact_ref"],
                "event_id": events[0]["event_id"],
                "message_id": "<offset@example.test>",
                "attachment_count": 0,
                "attachment_failures": 0,
            },
            {"index": 2, "error_type": "ValueError", "status": "failed"},
        ],
    }


def test_mbox_read_handle_is_read_only_and_source_hash_is_unchanged(tmp_path):
    path = tmp_path / "read-only.mbox"
    _write_mbox(path, [_mail_message()])
    before_hash = sha256_file(str(path))
    archive = mail._open_mbox_read_only(str(path))
    assert archive._file.mode == "rb"
    archive.close()

    events = mail.parse_mbox(str(path), "CASE-READONLY", "EVID-READONLY", before_hash)

    assert len(events) == 1
    assert sha256_file(str(path)) == before_hash


def test_mbox_attachment_extraction_preserves_contents_and_provenance(tmp_path):
    message = EmailMessage()
    message["Date"] = "Sun, 18 Oct 2026 10:40:00 +0000"
    message["From"] = "sender@example.test"
    message["Message-ID"] = "<two-attachments@example.test>"
    message.set_content("synthetic message with duplicate attachment names")
    message.add_attachment(
        b"first attachment bytes",
        maintype="text",
        subtype="plain",
        filename="duplicate.txt",
    )
    message.add_attachment(
        b"second attachment bytes",
        maintype="text",
        subtype="plain",
        filename="duplicate.txt",
    )
    source = tmp_path / "attachments.mbox"
    _write_mbox(source, [message])
    source_sha256 = sha256_file(str(source))
    output = tmp_path / "extracted"

    report = mail.extract_mbox_attachments(
        str(source),
        str(output),
        parent_evidence_id="EVID-MBOX-PARENT",
        parent_sha256=source_sha256,
    )

    assert (report["found"], report["parsed"], report["failed"]) == (1, 1, 0)
    assert report["failure_rows"] == []
    assert (
        report["attachments_found"],
        report["attachments_acquired"],
        report["attachments_failed"],
    ) == (2, 2, 0)
    assert report["message_results"][0]["attachment_count"] == 2
    attachments = report["attachments"]
    assert [item["filename"] for item in attachments] == [
        "duplicate.txt",
        "duplicate.txt",
    ]
    assert [item["mime_type"] for item in attachments] == [
        "text/plain",
        "text/plain",
    ]
    assert [item["byte_size"] for item in attachments] == [
        len(b"first attachment bytes"),
        len(b"second attachment bytes"),
    ]
    assert [item["sha256"] for item in attachments] == [
        hashlib.sha256(b"first attachment bytes").hexdigest(),
        hashlib.sha256(b"second attachment bytes").hexdigest(),
    ]
    assert len({item["stored_path"] for item in attachments}) == 2
    assert [Path(item["stored_path"]).read_bytes() for item in attachments] == [
        b"first attachment bytes",
        b"second attachment bytes",
    ]
    assert all(item["status"] == "ACQUIRED" for item in attachments)
    assert all(item["parent_evidence_id"] == "EVID-MBOX-PARENT" for item in attachments)
    assert all(item["parent_sha256"] == source_sha256 for item in attachments)
    assert all(item["message_id"] == "<two-attachments@example.test>" for item in attachments)
    assert all(item["message_locator"] == "attachments.mbox#mbox-message=1" for item in attachments)
    assert [item["attachment_index"] for item in attachments] == [0, 1]
    assert [item["attachment_id"] for item in attachments] == [
        "attachments.mbox#mbox-message=1#attachment=0",
        "attachments.mbox#mbox-message=1#attachment=1",
    ]
    assert sha256_file(str(source)) == source_sha256

    event = mail.parse_mbox(str(source), "CASE-MBOX", "EVID-MBOX", source_sha256)[0]
    assert [item["sha256"] for item in event["raw"]["attachments"]] == [
        item["sha256"] for item in attachments
    ]


def test_mbox_attachment_extraction_rejects_mismatched_parent_hash(tmp_path):
    source = tmp_path / "source.mbox"
    _write_mbox(source, [_mail_message()])

    with pytest.raises(ValueError, match="does not match parent evidence SHA-256"):
        mail.extract_mbox_attachments(
            str(source),
            str(tmp_path / "extracted"),
            parent_evidence_id="EVID-PARENT",
            parent_sha256="0" * 64,
        )


class _FakeEntry:
    def __init__(self, tag, value):
        self.entry_type = tag
        self.value = value
        self.data_as_string = str(value) if isinstance(value, str) else None
        self.data_as_datetime = value if isinstance(value, datetime) else None
        self.data_as_integer = value if isinstance(value, int) else None
        self.data = value if isinstance(value, bytes) else None


class _FakeRecordSet:
    def __init__(self, values):
        self.entries = [_FakeEntry(tag, value) for tag, value in values.items()]
        self.number_of_entries = len(self.entries)

    def get_entry(self, index):
        return self.entries[index]


class _FakePSTAttachment:
    def __init__(self, content, filename=None, short_filename=None, identifier="att-1", mime_type=None):
        self.identifier = identifier
        self.size = len(content)
        values = {}
        if filename is not None:
            values[0x3707] = filename
        if short_filename is not None:
            values[0x3704] = short_filename
        if mime_type is not None:
            values[0x370E] = mime_type
        self.record_sets = [_FakeRecordSet(values)] if values else []
        self.number_of_record_sets = len(self.record_sets)
        self._content = content
        self._offset = 0

    def get_record_set(self, index):
        return self.record_sets[index]

    def read_buffer(self, size):
        chunk = self._content[self._offset:self._offset + size]
        self._offset += len(chunk)
        return chunk


class _FakePSTMessage:
    def __init__(self, identifier, headers="", bad=False, attachments=(), fallback=True):
        self.identifier = identifier
        if not bad:
            self.subject = "MAPI subject" if fallback else ""
        self.sender_name = "MAPI Sender" if fallback else ""
        self.transport_headers = headers
        self.client_submit_time = datetime(2026, 10, 18, 10, 39, tzinfo=timezone.utc)
        self.delivery_time = datetime(2026, 10, 18, 10, 40, tzinfo=timezone.utc)
        self.plain_text_body = "MAPI plain body"
        self.html_body = "<p>MAPI html body</p>"
        self.attachments = list(attachments)
        self.number_of_attachments = len(self.attachments)
        self.number_of_sub_items = 0
        self.sub_items = []
        values = {
            0x0C1F: "mapi-sender@example.test",
            0x1035: "<mapi-message@example.test>",
            0x1042: "<mapi-parent@example.test>",
            0x1039: "<mapi-root@example.test>",
            0x0071: b"\x01\x02thread",
        }
        self.record_sets = [_FakeRecordSet(values)]
        for recipient_type, name, address in (
            (1, "To Person", "to@example.test"),
            (2, "Cc Person", "cc@example.test"),
            (3, "Bcc Person", "bcc@example.test"),
        ):
            self.record_sets.append(_FakeRecordSet({
                0x0C15: recipient_type,
                0x3001: name,
                0x39FE: address,
            }))
        self.number_of_record_sets = len(self.record_sets)
        self.bad = bad

    def get_record_set(self, index):
        return self.record_sets[index]

    def get_number_of_record_sets(self):
        return self.number_of_record_sets

    def get_attachment(self, index):
        return self.attachments[index]

    def get_number_of_attachments(self):
        return self.number_of_attachments

    def get_number_of_sub_items(self):
        return self.number_of_sub_items

    def get_sub_item(self, index):
        return self.sub_items[index]

    def get_subject(self):
        if self.bad:
            raise RuntimeError("synthetic corrupt message")
        return self.subject


class _FakeFolder:
    def __init__(self, name, messages=(), children=()):
        self.name = name
        self.sub_messages = list(messages)
        self.sub_folders = list(children)
        self.number_of_sub_messages = len(self.sub_messages)
        self.number_of_sub_folders = len(self.sub_folders)


class _FakeArchive:
    def __init__(self, root):
        self.root = root
        self.open_modes = []

    def open(self, path, mode="r"):
        self.open_modes.append(mode)

    def get_root_folder(self):
        return self.root

    def close(self):
        pass


def _install_fake_pypff(monkeypatch, root):
    archive = _FakeArchive(root)
    monkeypatch.setitem(sys.modules, "pypff", SimpleNamespace(file=lambda: archive))
    return archive


def _pst_file(tmp_path):
    path = tmp_path / "synthetic.pst"
    path.write_bytes(b"!BDN" + b"\x00" * 64)
    return path


def test_pst_mapi_fallback_recursive_folders_and_attachment_names(tmp_path, monkeypatch):
    path = _pst_file(tmp_path)
    attachment = _FakePSTAttachment(
        ATTACHMENT,
        filename="long-name.bin",
        short_filename="SHORT.BIN",
        mime_type="application/x-synthetic",
    )
    short_only = _FakePSTAttachment(
        ATTACHMENT,
        short_filename="FALLBACK.BIN",
        identifier="att-2",
    )
    long_name_in_later_record = _FakePSTAttachment(
        ATTACHMENT,
        short_filename="SHORT.BIN",
        identifier="att-3",
    )
    long_name_in_later_record.record_sets = [
        _FakeRecordSet({0x3704: "SHORT.BIN"}),
        _FakeRecordSet({0x3707: "LONG-IN-LATER-RECORD.BIN"}),
    ]
    long_name_in_later_record.number_of_record_sets = 2
    message = _FakePSTMessage(
        "message-1",
        attachments=[attachment, short_only, long_name_in_later_record],
    )
    root = _FakeFolder("Root", children=[
        _FakeFolder("Inbox", children=[
            _FakeFolder("Nested", messages=[message]),
        ]),
    ])
    archive = _install_fake_pypff(monkeypatch, root)

    events, totals = pst.parse_with_report(
        str(path), "CASE-PST", "EVID-PST", "d" * 64
    )

    event = events[0]
    assert totals["found"] == totals["parsed"] == 1
    assert totals["failed"] == 0
    assert totals["message_results"][0]["status"] == "parsed"
    assert totals["message_results"][0]["artifact_ref"] == event["artifact_ref"]
    assert totals["message_results"][0]["event_id"] == event["event_id"]
    assert archive.open_modes == ["r"]
    raw = event["raw"]
    assert event["artifact_ref"].endswith("#Root/Inbox/Nested#message-1")
    assert event["sha256"] == "d" * 64
    assert raw["subject"] == "MAPI subject"
    assert raw["sender_name"] == "MAPI Sender"
    assert raw["sender_address"] == "mapi-sender@example.test"
    assert [item["address"] for item in raw["to"]] == ["to@example.test"]
    assert [item["address"] for item in raw["cc"]] == ["cc@example.test"]
    assert [item["address"] for item in raw["bcc"]] == ["bcc@example.test"]
    assert raw["message_id"] == "<mapi-message@example.test>"
    assert raw["in_reply_to"] == "<mapi-parent@example.test>"
    assert raw["references"] == "<mapi-root@example.test>"
    assert raw["thread_id"] == "0102746872656164"
    assert raw["transport_headers"] == ""
    assert raw["body_plain"] == "MAPI plain body"
    assert raw["body_html"] == "<p>MAPI html body</p>"
    assert raw["sent_time"] == "2026-10-18T10:39:00Z"
    assert raw["delivery_time"] == "2026-10-18T10:40:00Z"
    assert raw["attachments"][0]["filename"] == "long-name.bin"
    assert raw["attachments"][0]["size_bytes"] == len(ATTACHMENT)
    assert raw["attachments"][0]["sha256"] == hashlib.sha256(ATTACHMENT).hexdigest()
    assert raw["attachments"][0]["content_type"] == "application/x-synthetic"
    assert raw["attachments"][1]["filename"] == "FALLBACK.BIN"
    assert raw["attachments"][2]["filename"] == "LONG-IN-LATER-RECORD.BIN"


def test_pst_dispatcher_returns_namespaced_per_message_report(tmp_path, monkeypatch):
    path = _pst_file(tmp_path)
    root = _FakeFolder("Root", children=[
        _FakeFolder("Inbox", messages=[_FakePSTMessage("message-1")]),
    ])
    _install_fake_pypff(monkeypatch, root)

    events, report = parse_evidence_with_report(str(path), "CASE-PST-REPORT")

    assert len(events) == 1
    assert report is not None
    assert (report["found"], report["parsed"], report["failed"]) == (1, 1, 0)
    message_result = report["message_results"][0]
    assert message_result["status"] == "parsed"
    assert message_result["artifact_ref"] == events[0]["artifact_ref"]
    assert message_result["event_id"] == events[0]["event_id"]
    assert message_result["event_id"].startswith(f"{events[0]['sha256'][:12]}:")
    assert message_result["message_id"] == "<mapi-message@example.test>"


def test_pst_attachment_extraction_uses_event_locator_and_message_id(tmp_path, monkeypatch):
    path = _pst_file(tmp_path)
    message = _FakePSTMessage(
        None,
        attachments=[_FakePSTAttachment(ATTACHMENT, filename="preserved.bin")],
    )
    root = _FakeFolder("Root", children=[
        _FakeFolder("Inbox", messages=[message]),
    ])
    _install_fake_pypff(monkeypatch, root)
    digest = sha256_file(str(path))

    events, totals = pst.parse_with_report(
        str(path), "CASE-PST", "EVID-PST", digest
    )
    extraction_message = _FakePSTMessage(
        None,
        attachments=[_FakePSTAttachment(
            ATTACHMENT,
            filename="preserved.bin",
            mime_type="application/x-synthetic",
        )],
    )
    _install_fake_pypff(monkeypatch, _FakeFolder("Root", children=[
        _FakeFolder("Inbox", messages=[extraction_message]),
    ]))
    extracted = pst.extract_pst_attachments(
        str(path), str(tmp_path / "attachments"), "EVID-PST"
    )

    assert totals["parsed"] == 1
    attachment = extracted["attachments"][0]
    assert attachment["message_locator"] == events[0]["artifact_ref"]
    assert attachment["message_id"] == "<mapi-message@example.test>"
    assert attachment["attachment_id"] == "att-1"
    assert attachment["mime_type"] == "application/x-synthetic"
    assert attachment["sha256"] == events[0]["raw"]["attachments"][0]["sha256"]


def test_pst_received_hop_order_and_private_ip_filter(tmp_path, monkeypatch):
    monkeypatch.setattr(mail_common, "_public_ip", lambda address: address == "203.0.113.44")
    path = _pst_file(tmp_path)
    headers = (
        "From: Sender <sender@example.test>\r\n"
        "Date: Sun, 18 Oct 2026 10:40:00 +0000\r\n"
        "Received: from relay ([10.0.0.8]) by mx.example.test; Sun, 18 Oct 2026 10:40:02 +0000\r\n"
        "Received: from client ([203.0.113.44]) by relay.example.test; Sun, 18 Oct 2026 10:39:58 +0000\r\n"
        "X-Originating-IP: 172.16.0.3\r\n"
    )
    root = _FakeFolder("Root", children=[
        _FakeFolder("Inbox", messages=[
            _FakePSTMessage("message-2", headers=headers, fallback=False),
        ]),
    ])
    _install_fake_pypff(monkeypatch, root)

    event = pst.parse(str(path), "CASE-PST", "EVID-PST", "e" * 64)[0]
    raw = event["raw"]

    assert "Received:" in raw["transport_headers"]
    assert [hop["ip"] for hop in raw["received_hops"]] == ["10.0.0.8", "203.0.113.44"]
    assert raw["received_hops"][0]["timestamp"] == "2026-10-18T10:40:02Z"
    assert event["ip"] == "203.0.113.44"
    assert raw["probable_sender_ip"]["header"] == "Received"
    assert raw["x_originating_ip"] == "172.16.0.3"
    assert raw["sender_ip_assessment"] == "inferred_unverified_header_claim"


def test_pst_corrupt_message_is_counted_and_does_not_stop_parsing(tmp_path, monkeypatch):
    path = _pst_file(tmp_path)
    root = _FakeFolder("Root", children=[
        _FakeFolder("Inbox", messages=[
            _FakePSTMessage("bad", bad=True),
            _FakePSTMessage("good"),
        ]),
    ])
    _install_fake_pypff(monkeypatch, root)

    events, totals = pst.parse_with_report(
        str(path), "CASE-PST", "EVID-PST", "f" * 64
    )

    assert totals == {
        "found": 2,
        "parsed": 1,
        "failed": 1,
        "failure_rows": [{
            "folder_path": "Root/Inbox",
            "index": 1,
            "error_type": "RuntimeError",
        }],
        "message_results": [
            {
                "folder_path": "Root/Inbox",
                "index": 1,
                "error_type": "RuntimeError",
                "status": "failed",
            },
            {
                "folder_path": "Root/Inbox",
                "index": 2,
                "status": "parsed",
                "artifact_ref": events[0]["artifact_ref"],
                "event_id": events[0]["event_id"],
                "message_id": "<mapi-message@example.test>",
                "attachment_count": 0,
                "attachment_failures": 0,
            },
        ],
    }
    assert events[0]["artifact_ref"].endswith("#Root/Inbox#good")


def test_pst_bad_attachment_does_not_discard_message_or_later_attachment(tmp_path, monkeypatch):
    path = _pst_file(tmp_path)

    class BrokenRecordSets:
        @property
        def record_sets(self):
            raise RuntimeError("synthetic corrupt attachment metadata")

        def get_data(self):
            return b"unreadable metadata attachment"

    message = _FakePSTMessage(
        "message-with-bad-attachment",
        attachments=[
            BrokenRecordSets(),
            _FakePSTAttachment(ATTACHMENT, filename="good.bin"),
        ],
    )
    root = _FakeFolder("Root", children=[
        _FakeFolder("Inbox", messages=[message]),
    ])
    _install_fake_pypff(monkeypatch, root)

    events, totals = pst.parse_with_report(
        str(path), "CASE-PST", "EVID-PST", "f" * 64
    )

    assert totals["found"] == totals["parsed"] == 1
    assert totals["failed"] == 0
    assert events[0]["raw"]["attachments"][0]["extraction_status"] == "FAILED"
    assert events[0]["raw"]["attachments"][0]["sha256"] == ""
    assert events[0]["raw"]["attachments"][0]["size_bytes"] is None
    assert events[0]["raw"]["attachments"][1]["sha256"] == hashlib.sha256(ATTACHMENT).hexdigest()


def test_pst_attachment_accessor_failure_isolated_by_index(tmp_path, monkeypatch):
    path = _pst_file(tmp_path)
    message = _FakePSTMessage(
        "message-with-broken-attachment-slot",
        attachments=[
            _FakePSTAttachment(ATTACHMENT, filename="unused.bin"),
            _FakePSTAttachment(ATTACHMENT, filename="usable.bin"),
        ],
    )

    def get_attachment(index):
        if index == 0:
            raise RuntimeError("synthetic unreadable attachment slot")
        return message.attachments[index]

    message.get_attachment = get_attachment
    root = _FakeFolder("Root", children=[
        _FakeFolder("Inbox", messages=[message]),
    ])
    _install_fake_pypff(monkeypatch, root)

    events, totals = pst.parse_with_report(
        str(path), "CASE-PST", "EVID-PST", "f" * 64
    )

    assert totals["parsed"] == 1
    assert totals["failed"] == 0
    assert events[0]["raw"]["attachments"][0]["extraction_status"] == "FAILED"
    assert events[0]["raw"]["attachments"][1]["filename"] == "usable.bin"


def test_mbox_attachment_hash_matches_separately_intaken_copy(tmp_path):
    path = tmp_path / "same-file.mbox"
    _write_mbox(path, [_mail_message()])
    attachment_copy = tmp_path / "uploaded-copy.bin"
    attachment_copy.write_bytes(ATTACHMENT)
    event = parse_evidence(str(path), "CASE-MBOX")[0]

    assert event["raw"]["attachments"][0]["sha256"] == sha256_file(str(attachment_copy))


@pytest.mark.skipif(not os.environ.get("PRAMANA_TEST_PST"), reason="set PRAMANA_TEST_PST to a local PST")
def test_real_pst_integration_when_configured():
    path = os.environ["PRAMANA_TEST_PST"]
    digest = sha256_file(path)
    events, totals = pst.parse_with_report(path, "CASE-LOCAL-PST", "EVID-LOCAL-PST", digest)

    assert totals["found"] == totals["parsed"] + totals["failed"]
    assert totals["parsed"] > 0
    assert events
    assert all(event["evidence_id"] == "EVID-LOCAL-PST" for event in events)
