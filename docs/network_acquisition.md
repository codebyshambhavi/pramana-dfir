# Controlled Wireshark-to-Zeek acquisition

This procedure is for an authorized, isolated demo network and four demo mail accounts only. Do not capture unrelated users, networks, or production credentials. TLS captures contain metadata, not readable webmail content. Preserve the capture unchanged and treat Zeek output as derived evidence.

## 1. Install the tools

On macOS with Homebrew:

```bash
brew install --cask wireshark
brew install zeek
```

On Debian/Ubuntu:

```bash
sudo apt update
sudo apt install wireshark tshark
sudo apt install zeek
```

The Zeek package is available only on distributions/repositories that publish it; if the last command cannot locate it, use the official Zeek installation instructions for that distribution. Confirm the capture and analysis tools are available:

```bash
dumpcap -v
zeek --version
dumpcap -D
```

Linux may require Wireshark's capture-group setup or `sudo` to capture. On macOS, the Wireshark installer may ask to install its capture permissions helper. Do not weaken system permissions broadly; use the supported installer setup.

## 2. Record the collection context

Before capture, record the operator, case/demo ID, date and timezone, interface names, capture filter, Wireshark/dumpcap and Zeek versions, and the controlled test mailbox accounts. Use UTC for the comparison worksheet. Verify the interface list with `dumpcap -D`; do not assume the Wi-Fi interface name. Use `lo0` on macOS and `lo` on Linux for loopback.

## 3. Capture only the controlled session

Create a new evidence directory and choose the correct interface names from `dumpcap -D`. The filter below is limited to DNS, HTTP(S), and the local demo API; narrow it further to a controlled server address if the demo uses a remote test service.

macOS:

```bash
mkdir -p /tmp/pramana-network-demo
WIFI_INTERFACE='REPLACE_WITH_NAME_FROM_DUMPCAP_D'
sudo dumpcap -i "$WIFI_INTERFACE" -i lo0 \
  -f "port 53 or tcp port 80 or tcp port 443 or tcp port 8000" \
  -w /tmp/pramana-network-demo/demo-session.pcapng
```

Linux:

```bash
mkdir -p /tmp/pramana-network-demo
NETWORK_INTERFACE='REPLACE_WITH_NAME_FROM_DUMPCAP_D'
sudo dumpcap -i "$NETWORK_INTERFACE" -i lo \
  -f "port 53 or tcp port 80 or tcp port 443 or tcp port 8000" \
  -w /tmp/pramana-network-demo/demo-session.pcapng
```

Start before the four test accounts exchange the planned messages and before the test attachment is uploaded. Stop with Ctrl-C immediately after the final action. Replace the quoted interface placeholder with the interface name shown by `dumpcap -D`; do not paste it unchanged.

## 4. Seal the original capture

Do not edit or rewrite the original capture. Record its size, collection time, and SHA-256, then retain it read-only and process a separate copy when practical:

```bash
# macOS
shasum -a 256 /tmp/pramana-network-demo/demo-session.pcapng

# Linux
sha256sum /tmp/pramana-network-demo/demo-session.pcapng
```

Record the hash in the case notes or custody record and verify it after copying or transfer. The capture is evidence; Zeek logs are derived files and must have their own hashes and provenance.

## 5. Generate Zeek logs

Run Zeek from an empty output directory against the preserved capture:

```bash
mkdir -p /tmp/pramana-network-demo/zeek
cd /tmp/pramana-network-demo/zeek
zeek -r ../demo-session.pcapng
```

Zeek writes `conn.log` when it observes connections, `dns.log` when it observes DNS, `http.log` for visible HTTP, and `ssl.log` for TLS metadata where the relevant protocol analyzers see traffic. A log may be absent when its protocol did not occur or was not visible; do not create an empty log and call it observed evidence. Hash every log that was actually produced:

```bash
# macOS
for log in conn.log dns.log http.log ssl.log; do
  if test -f "$log"; then shasum -a 256 "$log"; fi
done

# Linux
for log in conn.log dns.log http.log ssl.log; do
  if test -f "$log"; then sha256sum "$log"; fi
done
```

## 6. Import captures and logs into PRAMANA

The evidence engine accepts `.pcap`, `.pcapng`, and Zeek `conn.log`, `dns.log`, `http.log`, and `ssl.log`. Once the backend upload blocker is fixed, upload each original or derived file as a separate evidence item so each receives its own source hash and custody entry:

```bash
curl -F 'file=@/tmp/pramana-network-demo/demo-session.pcapng' \
  http://localhost:8000/cases/CASE-DEMO-IST/evidence
curl -F 'file=@/tmp/pramana-network-demo/zeek/conn.log' \
  http://localhost:8000/cases/CASE-DEMO-IST/evidence
```

Repeat for each existing `dns.log`, `http.log`, or `ssl.log`. The UI upload control for these formats is outside this parser task. The current backend route has a pre-existing undefined `CASE_STATUS_CLOSED` reference; this upload request may fail until the backend owner fixes it. Do not bypass custody or write directly to the database.

## 7. Compare with email events carefully

Convert timestamps to UTC before comparing them. Preserve each email's `Received` chain and `X-Originating-IP` as header claims; the parser records any selected sender candidate as inferred and unverified. Network event IPs come from packet-derived/Zeek records. A matching address and nearby timestamp can support a lead, but do not by itself identify a person or prove that a mailbox header is truthful. Keep the email event and network event source references and hashes in the case notes.

## Limitations

HTTPS encrypts message bodies, credentials, and most webmail content. A capture may show DNS, connection endpoints, timing, and TLS metadata, but `ssl.log` is not decrypted email. `http.log` will generally contain only unencrypted HTTP traffic. NAT, proxies, VPNs, shared devices, capture loss, clock drift, and forged email headers can all complicate correlation. A missing Zeek log does not prove that no activity occurred.
