# PST/MBOX backend integration contract

The email-specific backend integration is implemented on
`anupriya/mail-evidence-ingestion`. This note documents the live parser-to-API
contract, persistence rules and verification commands. It is not a request for
the backend owner to implement the integration again. Real exported PST/MBOX
validation remains pending.

## Flow and boundaries

1. `evidence-engine/parsers/pst.py::parse_with_report` and
   `mail.py::parse_mbox_with_report` return `(events, report)`.
2. `evidence-engine/parsers/__init__.py::parse_evidence_with_report` dispatches
   PST/MBOX, validates source-linked events, and returns `(events, report)`.
   The existing list-returning `parse_evidence()` interface remains available.
3. `backend/app/services/pipeline.py::execute_parse_evidence_with_report`
   binds the persisted evidence ID/hash, validates events, and returns the
   report. The legacy `execute_parse_evidence()` remains for other formats.
4. `backend/app/routers/evidence.py::upload_evidence` chooses the report-aware
   path for `.pst` and `.mbox`, extracts attachments, verifies bytes, creates
   child Evidence and custody records, and returns the sanitized report.
5. Other evidence formats keep their previous parse path. The route imports
   the existing `CASE_STATUS_CLOSED` model constant; its closed-case behavior
   is unchanged.

## Parser report and API response

The parser report has aggregate `found`, `parsed`, and `failed` counts,
`failure_rows`, and one `message_results` row per message. A successful row
includes its index/status, artifact and event identifiers, attachment count,
and attachment failure count. A failed row exposes only index, status and
exception type (PST rows may include folder path internally). Raw exception
text, message bodies, headers, and private message contents are not surfaced.

The upload response keeps its previous fields (`evidence_id`, `filename`,
`sha256`, `events_created`, `parse_status`, `parser_warnings`, and
`attachment_count`) and adds:

```json
{
  "total_messages": 2,
  "parsed_messages": 1,
  "failed_messages": 1,
  "message_results": [
    {"index": 1, "status": "parsed"},
    {"index": 2, "status": "failed", "error_type": "ValueError"}
  ],
  "message_failures": [{"index": 2, "error_type": "ValueError"}],
  "warnings": ["Message 2 parsing failed (ValueError)."],
  "attachments_found": 1,
  "attachments_acquired": 1,
  "attachment_failures": 0
}
```

`message_results` and warnings are deliberately sanitized in the public
response. No raw message identifiers, headers, body text, attachment names,
filesystem paths, or exception messages are included.

`parse_status` meanings:

- `SUCCESS`: at least one message parsed and there were no message or
  attachment failures.
- `PARTIAL`: at least one message parsed, but one or more messages or
  attachments failed.
- `FAILED`: parsing/report validation failed, or messages were found but none
  parsed.
- `EMPTY`: a valid mailbox had zero messages.

`total_messages` is the found count; parsed/failed are message counts. A
parser-level failure makes totals unavailable (`null`). `attachment_count` and
`attachments_found` count discovered attachments, including failed reads.
`attachments_acquired` counts successfully extracted and stored/hash-verified
attachments, including zero-byte (`EMPTY`) attachments. It does not mean
non-empty bytes. `attachment_failures` is the unique union of parser,
extraction, and persistence failures and is separate from failed messages.

## MBOX attachment extraction and child Evidence

`evidence-engine/parsers/mail.py::extract_mbox_attachments(path, output_dir,
parent_evidence_id, parent_sha256)` returns message results, warnings and an
`attachments` list. Each attachment includes its status, decoded original
filename, MIME type, size, SHA-256, stored path, stable attachment identity and
index, Message-ID, message/source locator, and parent evidence ID/hash. The
extractor validates the source mailbox hash and does not overwrite existing
files; duplicate filenames remain distinct by attachment index and collision-
safe stored name.

The route creates one child Evidence record for each successfully extracted
attachment (`ACQUIRED` or `EMPTY`). It verifies that the file exists under the
evidence storage root and that its bytes match the reported size and SHA-256
before persistence. A child carries:

- `parent_evidence_id` and the parent mailbox hash in `source_metadata`;
- attachment SHA-256 and exact byte size (zero is valid);
- `source_type` and `acquisition_method` identifying MBOX/PST extraction;
- MIME type, exact decoded original filename, full attachment ID, message ID,
  attachment index, message locator, and attachment locator;
- a custody record with its own SHA-256 and parent/message/attachment
  provenance.

Failed attachments do not create children. Empty attachments are preserved as
zero-byte child Evidence with SHA-256 of the empty byte string and a custody
record. Re-extraction/retry verifies and reuses a matching child without
adding duplicate custody. A conflicting existing child or file/hash mismatch
is reported as an attachment failure; existing bytes are not silently
overwritten. Re-upload of identical mailbox bytes to the same case and format
reuses the parent and records repeat acquisition in custody.

## Schema and lossless metadata rules

`Evidence` previously had no MIME column. It now has nullable, queryable
`mime_type` and nullable structured `source_metadata`, exposed by
`Evidence.to_dict()`. The repository does not use Alembic:
`backend/app/db/migrate.py::migrate()` applies missing nullable columns
additively in its existing transaction. No production database was migrated.

The legacy filename/source-identifier fields are limited to 255 characters;
the legacy source-locator field is limited to 1024. The route:

1. Stores a bounded display filename and bounded deterministic source
   identifier where needed.
2. Retains the exact original filename, complete parser attachment ID,
   complete message/attachment locators, and identity components in structured
   `source_metadata`; it does not silently truncate the forensic values.
3. Uses `source_locator` only when the full locator fits; otherwise it is
   `null`, while the complete locator remains in `source_metadata`.
4. Fails explicitly on invalid/missing required provenance rather than
   creating apparently complete evidence with truncated locators.

For PST MIME, `PR_ATTACH_MIME_TAG` (`0x370E`) is read from MAPI if present.
Missing MIME information remains null; it is not guessed from a filename.

Rollback is non-destructive: leave nullable columns in place because older
application code ignores them. Do not drop columns or use `drop_all()` against
production. Any later removal requires a separately reviewed, backup-tested
migration. Existing migration tests use isolated SQLite databases.

## Tests and exact commands

The implemented tests cover report propagation, partial/failed/empty statuses,
MBOX child Evidence, duplicate filenames, multiple/empty attachments,
long-name/locator preservation, attachment hashes, custody, retry/idempotency,
corrupt/unverifiable extraction, body-canary log redaction, PST child custody,
and additive model migration.

Run the focused checks from the repository root:

```bash
cd backend
/tmp/pramana-validation/bin/python -m pytest -q \
  tests/test_mbox_intake.py tests/test_pst_attachment_intake.py

cd ../evidence-engine
/tmp/pramana-validation/bin/python -m pytest -q \
  tests/test_mail_parsers.py tests/test_mail_zeek_pst.py \
  tests/test_dispatcher.py tests/test_mail_auth.py
```

Most recent results: backend intake **9 passed**; focused parser suite
**54 passed, 1 skipped** (opt-in real PST). Full backend suite:
**223 passed, 9 skipped**. Full evidence-engine suite: **137 passed,
1 failed, 1 skipped**; its single failure is the existing stale sample-case
ground-truth event-ID expectation in
`evidence-engine/tests/test_sample_case.py`, unrelated to email intake.
`compileall` and `git diff --check` passed.

Before real-evidence acceptance, upload authorized Outlook PST and Gmail
Takeout MBOX exports through the actual API and verify the response counts,
parent/child hashes, independently reproduced attachment bytes, custody
records, malformed-message behavior, and unchanged original mailbox hashes.
See `docs/outlook_pst_validation.md` and `docs/evidence_acquisition.md` for
export and preservation steps. No actual exported mailbox was available for
this validation run.
