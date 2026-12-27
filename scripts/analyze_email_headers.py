#!/usr/bin/env python3
"""Analyze stored email header claims without printing message bodies."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPOSITORY_ROOT / "evidence-engine"))

from intake.hashing import sha256_file
from parsers import mail, pst
from parsers.mail_auth import analyze_email_headers


def analyze_mailbox(path: Path) -> dict[str, Any]:
    digest = sha256_file(str(path))
    if path.suffix.casefold() == ".pst":
        events, totals = pst.parse_with_report(
            str(path), "CASE-MAIL-AUTH", "EVID-MAIL-AUTH", digest
        )
    elif path.suffix.casefold() == ".mbox":
        events, totals = mail.parse_mbox_with_report(
            str(path), "CASE-MAIL-AUTH", "EVID-MAIL-AUTH", digest
        )
    else:
        raise ValueError("Input must have a .pst or .mbox extension")

    return {
        "source_sha256": digest,
        "totals": totals,
        "messages": [
            {
                "event_id": event["event_id"],
                "evidence_id": event["evidence_id"],
                "artifact_ref": event["artifact_ref"],
                "findings": analyze_email_headers(event),
            }
            for event in events
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=Path, help="Local .pst or .mbox path")
    args = parser.parse_args()
    try:
        if not args.path.is_file():
            raise ValueError("Input file does not exist")
        report = analyze_mailbox(args.path)
    except (OSError, RuntimeError, ValueError) as exc:
        print(
            f"Email header analysis failed: {type(exc).__name__}: {exc}",
            file=sys.stderr,
        )
        return 1
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return int(report["totals"]["failed"] > 0)


if __name__ == "__main__":
    raise SystemExit(main())
