#!/usr/bin/env python3
"""Print message and attachment summaries for one local PST or MBOX."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPOSITORY_ROOT / "evidence-engine"))

from intake.hashing import sha256_file
from parsers import mail, pst
from parsers.mail_common import format_recipients


def _clean(value: object) -> str:
    return str(value or "").replace("\t", " ").replace("\r", " ").replace("\n", " ")


def _message_row(event: dict[str, Any]) -> list[str]:
    raw = event["raw"]
    sender = raw.get("sender_address") or raw.get("sender_name") or ""
    recipients = ", ".join(
        recipient
        for recipient in (
            format_recipients(raw.get("to")),
            format_recipients(raw.get("cc")),
            format_recipients(raw.get("bcc")),
        )
        if recipient
    )
    attachment_names = ", ".join(
        str(item.get("filename") or "")
        for item in raw.get("attachments", [])
        if isinstance(item, dict)
    )
    probable = raw.get("probable_sender_ip")
    probable_ip = probable.get("ip", "") if isinstance(probable, dict) else ""
    return [
        _clean(raw.get("sent_time") or raw.get("delivery_time") or ""),
        _clean(sender),
        _clean(recipients),
        _clean(raw.get("subject") or ""),
        _clean(attachment_names),
        _clean(probable_ip),
    ]


def inspect_mailbox(path: Path) -> int:
    digest = sha256_file(str(path))
    if path.suffix.casefold() == ".pst":
        events, totals = pst.parse_with_report(
            str(path), "CASE-MAIL-INSPECT", "EVID-MAIL-INSPECT", digest
        )
    elif path.suffix.casefold() == ".mbox":
        events, totals = mail.parse_mbox_with_report(
            str(path), "CASE-MAIL-INSPECT", "EVID-MAIL-INSPECT", digest
        )
    else:
        raise ValueError("Input must have a .pst or .mbox extension")

    print(f"Messages found: {totals['found']}")
    print(f"Attachments: {sum(len(event['raw'].get('attachments', [])) for event in events)}")
    print(f"Failures: {totals['failed']}")
    print("Date\tSender\tRecipients\tSubject\tAttachments\tProbable sender IP")
    for event in events:
        print("\t".join(_message_row(event)))
    for failure in totals.get("failure_rows", []):
        locator = failure.get("folder_path", "")
        print("\t".join([
            "",
            "",
            "",
            f"[FAILED message {locator}#{failure.get('index', '')}]",
            "",
            "",
        ]))
    return 1 if totals["failed"] else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=Path, help="Local .pst or .mbox path")
    args = parser.parse_args()
    try:
        if not args.path.is_file():
            raise ValueError("Input file does not exist")
        return inspect_mailbox(args.path)
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"Mailbox inspection failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        print("Messages found: 0\nAttachments: 0\nFailures: 1")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
