# Manual four-account Outlook PST and Gmail Takeout validation

## Status and evidence boundary

No real PST or MBOX was found in the accessible project tree, Downloads, or Desktop during this validation pass. This document is a reproducible procedure, not a claim that real Outlook or Google Takeout validation has succeeded. The scenario below is a controlled demo. The attachment named `browser_history.csv` is the repository's existing synthetic fixture, not real case evidence. Do not copy real addresses or mailbox contents into source code or tests.

## Prepare the four demo accounts

Create four accounts in an authorized test mail system and record their account labels and operator-controlled addresses in a local case worksheet only:

| Account label | Role |
|---|---|
| Mira | Account/device actor in the synthetic demo |
| Anika | Investigator who requests preservation |
| Dev | Network operator who performs the matching upload |
| Ravi | Reviewer who asks about the location conflict |

Use the system's normal mail interface and do not edit raw message timestamps or headers. Enable saving to Sent Items and keep the messages in Inbox/Sent Items until export. Export from Outlook classic for Windows; Outlook for Mac exports `.olm`, not `.pst`.

## Exchange the demo messages

From the repository root, copy the existing fixture once. Attach this exact copy to the messages indicated below and upload the same bytes separately in message 4:

```bash
mkdir -p /tmp/pramana-outlook-validation
cp bench/scenarios/CASE-DEMO-IST/evidence/browser_history.csv \
  /tmp/pramana-outlook-validation/browser_history.csv
shasum -a 256 /tmp/pramana-outlook-validation/browser_history.csv
```

The current fixture hash is `0e79bb58b309a825cb75088e4beeefbefb9ae799e5b8633b67a8d37e00c8cae2`. Recompute it before the test; if the fixture changes, record the newly measured value instead. This is a hash of synthetic repository data, not a real investigation artifact.

Send these six messages in one session, preserving the resulting Message-ID values:

| Order | Sender → recipients | Action |
|---|---|---|
| 1 | Mira → Anika, Dev | Subject “CASE-DEMO-IST: browser evidence”. Explain that the synthetic file is being preserved and attach `browser_history.csv`. |
| 2 | Anika → Mira, Dev | Use **Reply All** to message 1. Ask Dev to hash the exact attachment before upload. |
| 3 | Dev → Ravi | **Forward** message 1. Keep the original attachment; if the mail client removes it, attach the same copied file and note that behavior in the worksheet. |
| 4 | Dev → Mira, Anika, Ravi | Send “Upload and capture record”. Attach the same `browser_history.csv`, upload that file to the demo case, and record the upload time and capture filename. |
| 5 | Ravi → Mira, Anika, Dev | Use **Reply All** to ask whether the synthetic photo-location mismatch is consistent with the browser/network timeline. State that a header IP is not identity proof. |
| 6 | Mira → Anika, Dev, Ravi | Use **Reply All** to identify the original case reference and confirm preservation without changing the source file. |

Use a mix of plain-text and HTML messages if the mail client permits both; do not insert personal data. Record local account labels, message order, observed Message-IDs, and any client-generated forwarding differences in the worksheet, not in this repository.

## Export each account as PST

On a Windows machine with Outlook classic and the four test accounts configured, export each mailbox separately:

1. Select **File → Open & Export → Import/Export**.
2. Select **Export to a file → Outlook Data File (.pst)**.
3. Select the mailbox root and enable **Include subfolders**, including Inbox and Sent Items.
4. Choose a new destination file per account, such as a locally labelled `mira-demo.pst`; do not overwrite a prior export.
5. Finish the export, record the account label, operator, machine, date/time/timezone, Outlook version, and export path.
6. Preserve each original PST unchanged, calculate SHA-256, and make a separately hashed working copy if needed.

Do not upload PSTs containing unrelated mail. Verify the selected account and folder scope before export.

## Run PRAMANA extraction

Run the local comparison helper on each original or verified working copy:

```bash
python3 scripts/inspect_mailbox.py /path/to/mira-demo.pst
python3 scripts/analyze_email_headers.py /path/to/mira-demo.pst
```

For the optional real-PST integration test:

```bash
cd evidence-engine
PRAMANA_TEST_PST=/path/to/mira-demo.pst \
  python -m pytest tests/test_mail_parsers.py -q
```

For backend import, start the local demo backend as in `docs/demo-script.md` and use the evidence upload route:

```bash
curl -F 'file=@/path/to/mira-demo.pst' \
  http://localhost:8000/cases/CASE-DEMO-IST/evidence
```

The route returns `total_messages`, `parsed_messages`, `failed_messages`, `message_results`, `message_failures`, `warnings`, `attachments_found`, `attachments_acquired`, `attachment_failures`, and `parse_status`, while retaining the existing response keys. Verify the parent and child Evidence/custody records in the database and that stored mailbox/attachment hashes match the source. The UI PST/MBOX upload control remains a separate frontend task; this procedure uses the backend HTTP route.

## Gmail Takeout MBOX validation

For each authorized demo account, export Mail using Google Takeout, retain the downloaded archive unchanged, and extract the `.mbox` to a separate working directory. Record SHA-256 for both archive and MBOX before import. Do not rename `.mbox` into another format. Compare the helper's totals and message details with Gmail/Takeout, and verify duplicate Message-IDs remain distinct mailbox entries.

```bash
shasum -a 256 /path/to/takeout.zip /path/to/mailbox.mbox
python3 scripts/inspect_mailbox.py /path/to/mailbox.mbox
curl -F 'file=@/path/to/mailbox.mbox' \
  http://localhost:8000/cases/CASE-DEMO-IST/evidence
```

Verify the response totals and status, parent Evidence SHA-256, one child Evidence/custody record per successfully extracted attachment, original filename/MIME/source metadata, and independent attachment hashes. Re-uploading identical bytes to the same case/format should return the existing parent and append a repeat-upload custody entry rather than duplicate child Evidence.

## Expected extraction and verification checklist

- [ ] Each PST report's `found` total equals `parsed + failed`; failures are visible and do not stop later messages.
- [ ] Upload response's `total_messages` equals parser `found`; parsed plus failed equals total; malformed entries do not produce `SUCCESS`.
- [ ] Any attachment failure makes an otherwise parsed mailbox at least `PARTIAL`; a mailbox with no parsed messages is `FAILED`, and an empty archive is `EMPTY`.
- [ ] With all messages present in Inbox/Sent Items, expected message-copy counts are approximately Mira 5, Anika 5, Dev 6, Ravi 4. Client folder behavior may vary; reconcile by Message-ID and folder path rather than silently accepting a count mismatch.
- [ ] Six unique Message-IDs are present across the generated exchange; replies retain In-Reply-To/References where Outlook provides them, and the forward has its own Message-ID.
- [ ] Sender, recipients, subject, plain/HTML content where stored, sent/delivery timestamps, folder paths, and available conversation IDs are populated from PST/MAPI data. Missing source values remain empty.
- [ ] The attached `browser_history.csv` bytes hash to the measured fixture SHA-256 in every message copy that contains it; the separately uploaded evidence item has the same SHA-256.
- [ ] Full transport headers remain available. Authentication-Results, Received-SPF, DKIM, DMARC, Received, and X-Originating-IP values are shown only when actually present in that exported message.
- [ ] Private/reserved addresses remain in the hop/claim list but are not selected as public sender candidates. Any selected IP is labelled an inferred, unverified header claim.
- [ ] Each event points to its PST evidence ID, PST source SHA-256, and message/folder artifact reference.
- [ ] Attachment Evidence records retain exact original name/full locator in metadata, MIME type when available, size and independently verified SHA-256; child custody records reference the parent evidence and locator.
- [ ] The original PST hash before and after the test is identical; preserve the export, worksheet, test output, and custody record.

The expected PST counts, content, and authentication headers are not guarantees about Outlook's storage behavior. Record observed results; do not change the export to make it match this checklist.

**Pending:** obtain an authorized real Outlook PST and a real Gmail Takeout MBOX, record their original hashes, run the helper and actual backend route, and attach the resulting redacted counts/hash verification to the completion report. Do not provide mail bodies, credentials, or personal account addresses in this repository.
