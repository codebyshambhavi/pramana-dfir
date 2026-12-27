# Team mailbox and network demo

This adds an email trail to the existing `CASE-DEMO-IST` Evidence Vault demo: the five seeded evidence files, the browser-history trace, and the later photo-location mismatch review. Use a reserved `.test` address for each role in a local/test mail system, or the team's authorized test mailbox. Do not add real addresses or personal data to this repository. Run the email actions in order during one capture window; keep source email timestamps as recorded rather than editing them to match the synthetic case timeline.

| Time | Team member | Email and evidence |
|---|---|---|
| T+00 | Mira (the account/device actor) | Send “Browser evidence for CASE-DEMO-IST” to Anika and Dev. Attach `browser_history.csv` from the existing synthetic case evidence. |
| T+01 | Anika (investigator) | Reply to Mira and Dev: “Please preserve the original and confirm the attachment hash.” Do not attach a different copy. |
| T+02 | Dev (network operator) | Forward Mira's original message and its attachment to Ravi. Keep the forward's own Message-ID and do not edit the forwarded content. |
| T+03 | Dev (network operator) | Upload the exact same `browser_history.csv` bytes to `CASE-DEMO-IST` using the command below while capturing packets. Send the team a short note with the upload time and capture filename; do not email the capture itself. |
| T+05 | Ravi (reviewer) | Email the team that the existing synthetic photo's location conflicts with the device/IP context. Ask that the raw photo and original mailbox export remain unchanged. |
| T+06 | Mira | Reply with the case reference and confirm the same `browser_history.csv` was emailed and uploaded; do not claim that a header IP proves who sent it. |

From the repository root, copy the existing synthetic file once, then attach that exact path to Mira's message and upload it unchanged:

```bash
mkdir -p /tmp/pramana-mail-demo
cp bench/scenarios/CASE-DEMO-IST/evidence/browser_history.csv \
  /tmp/pramana-mail-demo/browser_history.csv
shasum -a 256 /tmp/pramana-mail-demo/browser_history.csv
```

Start the local demo backend as described in `docs/demo-script.md`. Start capture before the email and upload actions. On macOS, with Wireshark's `dumpcap` installed, capture the Wi-Fi and loopback interfaces:

```bash
WIFI_INTERFACE='REPLACE_WITH_NAME_FROM_DUMPCAP_D'
sudo dumpcap -i "$WIFI_INTERFACE" -i lo0 -f "port 53 or tcp port 443 or tcp port 8000" \
  -w /tmp/pramana-mail-demo/demo-session.pcapng
```

Keep that running through the webmail actions and upload. In another terminal, Dev uploads the same file:

```bash
curl -F 'file=@/tmp/pramana-mail-demo/browser_history.csv' \
  http://localhost:8000/cases/CASE-DEMO-IST/evidence
```

The current backend upload route references an undefined `CASE_STATUS_CLOSED` name, so this request may fail until the backend owner fixes it. That API code is outside this parser task; run the upload command after that fix.

Stop `dumpcap` with Ctrl-C after the final email. Hash the capture and preserve it. Process that same capture with Zeek, then parse its connection log:

```bash
mkdir -p /tmp/pramana-mail-demo/zeek
cd /tmp/pramana-mail-demo/zeek
zeek -r ../demo-session.pcapng
PYTHONPATH="/path/to/pramana-dfir/evidence-engine" python3 -c \
  "from parsers import parse_evidence; print('connection events:', len(parse_evidence('conn.log', 'CASE-DEMO-IST')))"
shasum -a 256 conn.log ../demo-session.pcapng
test ! -f dns.log || shasum -a 256 dns.log
```

Replace `/path/to/pramana-dfir` with the local repository path. The endpoint and interfaces must be authorized; use only the synthetic file and a test mailbox. The packet capture may show encrypted webmail connections but not prove message contents or sender identity. Zeek connection data and the probable email-header IP are claims to compare, not confirmation that the same person used both.
