# Anupriya — email evidence ingestion completion report

**Branch:** `anupriya/mail-evidence-ingestion`
**Commit/push:** None
**Real mailbox validation:** Pending; no PST or MBOX was found in the repository, Downloads, or Desktop.

## Status

The PST/MBOX parser and email-specific backend ingestion path are implemented and pass the focused synthetic tests. The backend now preserves parser failure reports, reports partial/empty/failed states, persists extracted mail attachments as child Evidence, verifies their stored bytes and hashes, records custody, and retries idempotently. This is **not fully accepted**: no real Outlook PST or Gmail Takeout MBOX was available for end-to-end validation.

| Requirement | Status |
|---|---|
| Recursive PST and MBOX parsing, normalized message events and per-message reports | Implemented; synthetic tests pass |
| Message headers, sender-IP claims, Received hops and auth-result claims | Implemented; synthetic tests pass; no live mailbox verification |
| PST and MBOX attachment extraction, filename/MIME/hash/provenance | Implemented; synthetic tests pass |
| Report-aware email upload response and partial/empty/failure statuses | Implemented; backend test suite passes |
| Child Evidence and custody for PST/MBOX attachments | Implemented; synthetic backend tests pass |
| Additive MIME/provenance schema support | Implemented; migration tests pass; no production DB migration performed |
| Real Outlook PST and Gmail Takeout MBOX through upload | Pending provision of authorized real exports |
| Docker image build, Windows support and live Wireshark/Zeek capture | Not verified |

## Implemented backend contract

The route dispatches PST/MBOX through `parse_evidence_with_report()` via `execute_parse_evidence_with_report()` while non-mail formats retain their legacy parser path. The response retains existing keys and adds `total_messages`, `parsed_messages`, `failed_messages`, `message_results`, `message_failures`, `warnings`, `attachments_found`, `attachments_acquired`, and `attachment_failures`.

`parse_status` is:

- `SUCCESS`: at least one message parsed, no message or attachment failure.
- `PARTIAL`: one or more messages parsed, but a message or attachment failed.
- `FAILED`: parsing/report validation failed, or messages were found but none parsed.
- `EMPTY`: a valid mailbox contained no messages.

Warnings and failure rows contain only safe indices and exception types, not raw exception strings, message bodies, headers, or attachment content. `attachments_acquired` counts successfully extracted and hash-verified files, including zero-byte attachments; `attachment_failures` includes unique parser/extraction/persistence failures. `attachment_count` remains the discovered-attachment count.

MBOX attachment files are hash/size-verified before child Evidence creation. Children retain MIME type, size, SHA-256, parent evidence ID/hash, exact original filename, message/attachment locators and attachment identity in structured metadata. Display filenames and database identifiers are bounded without discarding the original values. Repeated extraction verifies existing files instead of overwriting them; deterministic child identity prevents duplicate children/custody on retry.

`Evidence` now has nullable `mime_type` and structured `source_metadata` fields. The repository's additive `migrate()` path adds them transactionally and idempotently. Rollback leaves nullable columns in place; no destructive migration or production database migration was run. The route's missing `CASE_STATUS_CLOSED` import was fixed by importing the existing model constant; its closed-case behavior was not otherwise changed.

## Validation results

Commands used the existing `/tmp/pramana-validation` Python environment:

```bash
cd evidence-engine
/tmp/pramana-validation/bin/python -m pytest -q \
  tests/test_mail_parsers.py tests/test_mail_zeek_pst.py \
  tests/test_dispatcher.py tests/test_mail_auth.py
# 54 passed, 1 skipped (opt-in real PST)

cd ../backend
/tmp/pramana-validation/bin/python -m pytest -q \
  tests/test_mbox_intake.py tests/test_pst_attachment_intake.py
# 9 passed
/tmp/pramana-validation/bin/python -m pytest -q
# 223 passed, 9 skipped

cd ../evidence-engine
/tmp/pramana-validation/bin/python -m pytest -q
# 137 passed, 1 failed, 1 skipped

cd ..
/tmp/pramana-validation/bin/python -m compileall -q \
  backend/app backend/tests evidence-engine/parsers evidence-engine/tests scripts
git diff --check
# Both passed
```

The sole full evidence-engine failure is the existing
`test_sample_case_events_are_valid_and_contain_three_planted_items`: it expects
an event ID absent from `datasets/sample_case_001/GROUND_TRUTH.md`. The same
stale-ground-truth failure was recorded before this backend integration. It is
unrelated to email ingestion and was not changed. The 9 backend skips are
existing opt-in tests. Both full-suite commands emitted only existing Scapy DNS
deprecation warnings.

The default terminal Python is 3.9 and is not the validated test environment:
its installed Pydantic cannot evaluate the project's `str | None` annotations.
The test environment was already present at `/tmp/pramana-validation`; no
packages were installed. The full backend run now passes, including the route
constant fix. No real mailbox, Docker build, Windows test, or live packet
capture was run.

## Changed and added files

The branch worktree contains these changed/new files; no commit was made:

- Backend: `backend/app/db/models.py`, `backend/app/routers/evidence.py`,
  `backend/app/services/pipeline.py`, `backend/tests/test_mbox_intake.py`,
  `backend/tests/test_pst_attachment_intake.py`,
  `backend/tests/test_t3_migrate.py`.
- Parsers and engine tests: `evidence-engine/parsers/__init__.py`,
  `mail.py`, `mail_auth.py`, `mail_common.py`, `pst.py`, `zeek.py`;
  `evidence-engine/tests/test_dispatcher.py`, `test_mail_auth.py`,
  `test_mail_parsers.py`, `test_mail_zeek_pst.py`.
- Dependencies/runtime and supporting tools: `.gitignore`, `README.md`,
  `backend/Dockerfile`, `evidence-engine/requirements.txt`,
  `scripts/analyze_email_headers.py`, `scripts/inspect_mailbox.py`.
- Documentation: `docs/ANUPRIYA_BACKEND_HANDOFF.md`,
  `docs/ANUPRIYA_COMPLETION_REPORT.md`, `docs/evidence_acquisition.md`,
  `docs/network_acquisition.md`, `docs/outlook_pst_validation.md`,
  `docs/test_mailbox_plan.md`.

## Remaining validation checklist

### Outlook PST

1. Use an authorized synthetic/demo mailbox in Outlook for Windows. Outlook for
   Mac exports `.olm`, not `.pst`; use Outlook on Windows to export a PST.
2. Preserve the original PST read-only and record its SHA-256 before testing.
3. Set `PRAMANA_TEST_PST` to its path and run:

   ```bash
   cd evidence-engine
   PRAMANA_TEST_PST=/path/to/demo.pst \
     /tmp/pramana-validation/bin/python -m pytest -q tests/test_mail_parsers.py
   ```

4. Compare message/failure and attachment counts and sample headers, dates,
   recipients, bodies, filenames and hashes with Outlook. Upload the unchanged
   PST through the backend; verify parent/child Evidence, API report fields,
   custody entries and unchanged source hash.

### Gmail Takeout MBOX

1. Export Mail from an authorized Gmail test account with Google Takeout and
   download the archive. Preserve both archive and extracted MBOX read-only;
   record SHA-256 for each.
2. Parse the MBOX, compare message and attachment counts/fields against the
   export, and independently recompute attachment hashes.
3. Upload the unchanged MBOX through the backend. Verify parser report fields,
   parent/child Evidence, MIME/filename/locator metadata, custody, duplicate
   Message-ID behavior, malformed-message behavior, and equality of stored and
   source attachment hashes.

No real PST or MBOX was processed, so neither format is yet validated against
real-world exported data or accepted through a real-evidence API upload.

## Handoffs and completion

- **Real evidence:** provide authorized unchanged `.pst` and Google Takeout
  `.mbox` files, their original SHA-256 values, and mailbox-side message and
  attachment counts for reconciliation.
- **Platform:** run the documented Docker build and validate `libpff-python`
  on the target Windows environment; those checks remain unverified.
- **Network:** perform a controlled Wireshark capture and Zeek processing as
  documented in `docs/network_acquisition.md`; no live capture was performed.
- **Unrelated baseline:** the sample-case owner should reconcile the stale
  event IDs in `GROUND_TRUTH.md`; no sample-case or correlation code was
  changed.
- **Frontend:** the UI upload control remains with its owner; this work covers
  parser and backend ingestion only.

**Completion estimate: 80%.** Parser/backend implementation and synthetic
automated verification are complete. Real PST and MBOX validation and platform
checks remain hard acceptance blockers, so the assigned work is not genuinely
complete yet.
