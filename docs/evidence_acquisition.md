# Acquiring email and network evidence

Use an authorized account or device, record who collected each item and when, and keep the original unchanged. Store a working copy separately. Calculate SHA-256 for the acquired file and again after transfer; record both values with the case notes and preserve the original file and custody record.

## Supported formats and installation

The evidence engine accepts Outlook `.pst`, Gmail Takeout `.mbox`, PCAP/PCAPNG, and Zeek `conn.log`, `dns.log`, `http.log`, and `ssl.log` files. MBOX parsing uses Python's standard `mailbox` and `email` modules. PST parsing uses `libpff-python==20231205`.

From the repository root, install the evidence-engine dependencies in the project's Python environment:

```bash
python3 -m pip install -r evidence-engine/requirements.txt
```

The PST binding includes a native extension. On macOS, install the Xcode command-line tools first if no compiler is available (`xcode-select --install`); on Debian/Ubuntu, install `build-essential` and Python development headers. The backend Docker image installs `build-essential` in [Dockerfile](../backend/Dockerfile). The pinned package was installed and its API inspected on this Mac with Python 3.9.6; Python 3.12 Docker and Windows installation have not been verified.

Quick local parser check:

```bash
python3 scripts/inspect_mailbox.py /path/to/mailbox.pst
python3 scripts/inspect_mailbox.py /path/to/takeout.mbox
```

## Outlook PST

On **Outlook for Windows**, export the mailbox to a `.pst` file. Outlook for Mac exports `.olm`, not `.pst`; a PST export requires Outlook on Windows. Do not convert an `.olm` by renaming it. Copy the PST to the case evidence store, record its source and export time, hash it, and keep the acquired copy read-only. PRAMANA reads the PST and records the source-file hash on each extracted email event.

The backend upload path uses the report-aware parser, stores message totals and sanitized per-message results, and creates a child Evidence/custody record for each successfully extracted PST attachment. PST attachment MIME type is retained from the MAPI MIME-tag property when present; if the export lacks it, PRAMANA leaves it unavailable rather than deriving it from the filename.

A PST can show what the mailbox file contains. By itself it cannot prove that a sender authored or delivered a message, that a header is truthful, or that a user read it. PST timestamps can also reflect mailbox/client processing.

Before validation:

- [ ] Export only the authorized demo mailbox and include the intended folders.
- [ ] Record the operator, Outlook version, export time/timezone, mailbox label, and folder scope.
- [ ] Preserve the original PST; hash it before transfer and verify the hash afterward.
- [ ] Use a separate working copy for parser checks. Compare message totals, failed-message indices, folder paths, and attachment hashes with Outlook.
- [ ] Record failures and missing metadata; do not edit the PST or fill in absent values to make the output match.

## Gmail Takeout MBOX

Use Google Takeout for the authorized account and select **Mail**. Save the downloaded archive unchanged; record its download time and SHA-256. Extract the `.mbox` file to a separate working location, hash that file too, and retain the original download. Gmail labels may be present in message headers and are preserved when available.

An MBOX is an exported mailbox view, not a server-side delivery receipt. It cannot prove who controlled an account, that a message reached or was read by a recipient, or that message headers and timestamps are authentic.

Before validation:

- [ ] Select Mail only in Google Takeout for the authorized demo account; retain the downloaded archive unchanged.
- [ ] Record the account label, operator, download time/timezone, and SHA-256 of the downloaded archive.
- [ ] Extract the MBOX to a separate working directory; hash the MBOX and keep both original archive and working copy.
- [ ] Run `scripts/inspect_mailbox.py` and reconcile found/parsed/failed counts, duplicate Message-IDs, and attachment names/hashes.
- [ ] Keep any separately uploaded attachment copy unchanged and compare its SHA-256 with the MBOX part.
- [ ] Record malformed entries and unavailable headers as such; do not infer missing timestamps or identities.

The parser preserves duplicate messages as separate events and records Message-ID where present. `parse_mbox_with_report` returns per-message status rows; `parse_evidence_with_report` retains them through dispatch, while the legacy list-returning APIs remain available for other callers. The backend pipeline and upload route now use the report-aware API for PST/MBOX, preserve partial failures, and return `total_messages`, `parsed_messages`, `failed_messages`, `message_results`, `message_failures`, `warnings`, `attachments_found`, `attachments_acquired`, `attachment_failures`, and `parse_status`. A message without a source timestamp required by the Event schema is counted as a failure rather than assigned an invented time.

Statuses are `SUCCESS` only when messages were found and all messages and attachments were parsed/stored; `PARTIAL` means at least one message parsed but one or more messages or attachments failed; `FAILED` means the parser failed or no message parsed; `EMPTY` means the archive parsed and contained no messages. An unreadable archive whose message count cannot be obtained returns unavailable (`null`) total/failed-message counts and a `FAILED` status, not a success-shaped response.

`extract_mbox_attachments` writes attachment bytes to a separate evidence directory. The backend verifies each stored file's size and SHA-256, records it as child Evidence, and appends a hash-chained custody entry. MIME type, exact decoded original filename, source and attachment locators, message ID, parent evidence ID/hash, and attachment index are retained in queryable/structured Evidence metadata. Duplicate filenames are distinguished by message/attachment provenance; zero-byte attachments are preserved as child Evidence with the empty-content SHA-256. A repeated upload of identical mailbox bytes to the same case/format reuses the parent/children and appends a repeat-upload custody entry. Real Takeout MBOX validation is still pending.

The backend uses the repository's additive `app.db.migrate.migrate()` schema migration to add nullable `mime_type` and `source_metadata` Evidence columns. No production database was migrated. To roll back application code, leave these nullable columns in place; do not drop columns or run destructive downgrade commands. See [ANUPRIYA_BACKEND_HANDOFF.md](./ANUPRIYA_BACKEND_HANDOFF.md) for field and rollback details.

## Network logs

On an authorized endpoint or test network, use Wireshark to capture the relevant interface and time window. Save the original `.pcap`/`.pcapng`, note the interface, capture filter, timezone and operator, then hash and preserve it. Zeek can create searchable connection and DNS logs from a copy of the capture; retain and hash those derived logs separately, and do not replace the original capture with them.

A capture contains only traffic visible at that capture point. TLS usually hides email and webmail content. Zeek logs are derived summaries, not the original packets. Neither proves which person operated an endpoint or authored an email.

## Header and IP limits

`Received` and `X-Originating-IP` values are header claims and can be forged. PRAMANA labels a selected address **probable**, never confirmed, and retains private/reserved addresses in the hop list without treating them as public sender IPs. Gmail and Outlook webmail often hide the sender's own IP. Email IPs and network records should be compared as separate evidence, not treated as proof of identity.

The normalized email event keeps UTC `timestamp`, source `evidence_id`/`sha256`/`artifact_ref`, `raw.received_hops` (header order, hop timestamps, hostnames, and IPs), `raw.header_ip_claims`, `raw.probable_sender_ip`, and an inferred/unverified `ip` only when a public header candidate exists. Zeek events keep their own source `evidence_id`/`sha256`/`artifact_ref`, UTC `timestamp`, `raw.uid`, and `ip` from the observed connection origin. A matching IP/time is a lead for correlation, not proof that the email header IP is the network endpoint or a person. The correlation engine must preserve that distinction; its logic is outside this parser scope.

On macOS or Linux, a quick SHA-256 check is:

```bash
shasum -a 256 mailbox.pst
shasum -a 256 takeout.mbox
shasum -a 256 capture.pcapng
```

For a local mailbox comparison, run `python3 scripts/inspect_mailbox.py mailbox.pst` or `python3 scripts/inspect_mailbox.py takeout.mbox`. It prints message and attachment totals plus one metadata row per parsed or failed message; it does not print message bodies.

In the Docker build, `libpff-python==20231205` is compiled from source; `backend/Dockerfile` installs `build-essential` (compiler and make) for that build.

For detailed controlled-capture steps, including Zeek logs and import commands, see [network_acquisition.md](./network_acquisition.md). For the four-account Outlook validation procedure and expected checks, see [outlook_pst_validation.md](./outlook_pst_validation.md).
