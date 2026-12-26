# Correlation parameters

Generated from `corr-registry-v1` by `scripts/correlation/write_docs.py`. 45 defined, 44 switched on. Weights and cut-offs are **provisional** (starting guesses, not measured).

## One slide

> We compare events on 45 defined parameters. An exact identifier gives a primary link. Everything else adds up to a secondary score, and we show exactly which parameters produced it.

| Family | Count | Parameters |
|---|---|---|
| Artifact | 10 | Verified exact SHA-256, Exact RFC 5322 Message-ID, Explicit message reference, Scoped thread/conversation ID, Shared attachment hash, Shared file hash, Shared message ancestry, Same file name, Same MIME type, Same file size |
| Network | 9 | Scoped network session ID, Shared IP address, Same endpoint pair, Same destination port, Same protocol, Same domain, DNS resolution link, Same session identifier (unscoped), Same user agent |
| Identity | 6 | Same account identifier, Same email address, Analyst-mapped alias, Same username, Sender/recipient relation, Same device identifier |
| Temporal | 5 | Time proximity, Compatible action order, Overlapping uncertainty windows, Timezone certainty, Clock uncertainty |
| Content | 5 | Subject similarity, Message body similarity, Chat text similarity, Related URL domain, Related attachment name |
| Provenance | 6 | Source type reliability, Acquisition method reliability, Parser confidence, Timestamp quality, Evidence integrity, Metadata completeness |
| Contradiction | 4 | Conflicting identities, Impossible event order, Conflicting timestamps, Inconsistent source facts |

Score = sum(weight x feature x reliability) - penalties. Review at 0.35, high confidence at 0.6.

## Full list

### Artifact

| ID | Name | Role | Weight | On | What it checks |
|---|---|---|---|---|---|
| `ANCHOR_SHA256` | Verified exact SHA-256 | anchor | - | yes | Both events carry the same well-formed 64-hex SHA-256 of the same content (file or attachment) and neither event's evidence is quarantined, removed or failing verification. A filename, IP address or timestamp can never anchor. |
| `ANCHOR_MESSAGE_ID` | Exact RFC 5322 Message-ID | anchor | - | yes | Both events carry the same well-formed Message-ID (<local@domain>): the same message observed twice (e.g. sent copy and received copy). |
| `ANCHOR_MESSAGE_REFERENCE` | Explicit message reference | anchor | - | yes | One event's In-Reply-To/References header names the other event's Message-ID: an explicit, directed reply/forward link. |
| `ANCHOR_THREAD_ID` | Scoped thread/conversation ID | anchor | - | yes | Same thread/conversation identifier, valid only inside one source and one account namespace (Gmail threadId and Outlook conversationId are not global). An identifier with no account scope is rejected, never anchored. |
| `ATTACHMENT_HASH` | Shared attachment hash | feature | 0.45 | yes | The two events' attachment SHA-256 sets intersect. Counted in the secondary score only; the validated PRIMARY anchor is separate. |
| `FILE_HASH` | Shared file hash | feature | 0.45 | yes | A file content hash on one event equals a file or attachment hash on the other (attachment-vs-attachment is ATTACHMENT_HASH, so nothing is counted twice). |
| `MESSAGE_REF_OVERLAP` | Shared message ancestry | feature | 0.12 | yes | The two messages reference at least one common Message-ID (siblings in one conversation). Direct replies are ANCHOR_MESSAGE_REFERENCE. |
| `FILENAME` | Same file name | feature | 0.08 | yes | Same normalised file name. A name is a weak, forgeable label and can never be proof; common names (image.png, report.pdf, ...) are discounted. |
| `MIME_TYPE` | Same MIME type | feature | 0.04 | yes | The two events' file/attachment MIME types intersect. Very weak on its own. |
| `FILE_SIZE` | Same file size | feature | 0.06 | yes | The two events' file/attachment byte sizes intersect. Weak on its own. |

### Network

| ID | Name | Role | Weight | On | What it checks |
|---|---|---|---|---|---|
| `ANCHOR_SESSION_ID` | Scoped network session ID | anchor | - | yes | Same network session identifier (e.g. Zeek uid) inside the same capture or, failing that, the same evidence file. Session identifiers are only unique within a capture. |
| `SHARED_IP` | Shared IP address | feature | 0.1 | yes | The events' IP address sets intersect. A shared address is weak (NAT, proxies, shared hosting) and is discounted with the T5 hub formula when many events share it. |
| `ENDPOINT_PAIR` | Same endpoint pair | feature | 0.15 | yes | The same (source, destination) address pair, in either direction; ports are compared only when both events carry them. |
| `PORT_MATCH` | Same destination port | feature | 0.04 | yes | Same destination port. Well-known ports (53, 80, 123, 443) are discounted because they say almost nothing. |
| `PROTOCOL_MATCH` | Same protocol | feature | 0.03 | yes | Same transport/application protocol (case-folded). |
| `DOMAIN_MATCH` | Same domain | feature | 0.15 | yes | The events' domains (DNS names or URL hosts) intersect. Common infrastructure domains are discounted. |
| `DNS_RESOLUTION` | DNS resolution link | feature | 0.15 | yes | One event's DNS answers contain an address the other event used. |
| `SESSION_ID` | Same session identifier (unscoped) | feature | 0.3 | yes | Equal network session identifiers whose scope could not be validated, so they are evidence rather than an anchor. Only used when ANCHOR_SESSION_ID does not apply. |
| `USER_AGENT` | Same user agent | feature | 0.06 | no | Same HTTP user-agent string. DISABLED: no current parser emits a user-agent, so enabling it would only ever report 'unavailable'. |

### Identity

| ID | Name | Role | Weight | On | What it checks |
|---|---|---|---|---|---|
| `ACCOUNT_EXACT` | Same account identifier | feature | 0.3 | yes | Both events carry the same provider account identifier (mailbox/tenant account). Missing account identifiers are unavailable, not a mismatch. |
| `EMAIL_EXACT` | Same email address | feature | 0.3 | yes | Both events' actor resolves to the same normalised email address. |
| `ALIAS_MAPPED` | Analyst-mapped alias | feature | 0.2 | yes | The two events' identities belong to one alias group declared in reference_data.alias_groups. No fuzzy merging: with no group configured the parameter is unavailable. |
| `USERNAME_MATCH` | Same username | feature | 0.12 | yes | Same non-email username/actor string after existing entity normalisation. Generic usernames (admin, root, ...) are discounted. |
| `SENDER_RECIPIENT` | Sender/recipient relation | feature | 0.15 | yes | One event's sender is a recipient of the other event. |
| `DEVICE_EXACT` | Same device identifier | feature | 0.15 | yes | Same normalised device identifier. Devices that appear in many events are discounted with the T5 hub formula. |

### Temporal

| ID | Name | Role | Weight | On | What it checks |
|---|---|---|---|---|---|
| `TIME_DELTA` | Time proximity | feature | 0.2 | yes | Linear decay of the separation between the events' effective time intervals over the configured window. Time proximity alone is never enough to relate events. |
| `EVENT_ORDER` | Compatible action order | feature | 0.1 | yes | The pair of actions appears in the registry's ordered action pairs and the time order agrees. Neutral action pairs contribute nothing (no evidence is not disproof). |
| `WINDOW_OVERLAP` | Overlapping uncertainty windows | feature | 0.06 | yes | The events' clock-uncertainty windows overlap although their point timestamps differ. Counts only the uncertainty-driven overlap, so it does not repeat TIME_DELTA. |
| `TIMEZONE_CERTAINTY` | Timezone certainty | reliability factor | - | yes | Reliability factor: how the event's timezone was determined (explicit offset / epoch versus assumed UTC). A missing basis is penalised explicitly. |
| `CLOCK_UNCERTAINTY` | Clock uncertainty | reliability factor | - | yes | Reliability factor: 1 minus the source-clock uncertainty over the scoring window (worst of the two events). No configured clock means no adjustment, recorded. |

### Content

| ID | Name | Role | Weight | On | What it checks |
|---|---|---|---|---|---|
| `SUBJECT_SIMILARITY` | Subject similarity | feature | 0.12 | yes | Token Jaccard similarity of mail subjects after stripping reply/forward prefixes. Generic subjects are discounted. |
| `BODY_SIMILARITY` | Message body similarity | feature | 0.1 | yes | Token Jaccard similarity of mail bodies. Boilerplate phrases (signatures, disclaimers) are discounted. |
| `TEXT_SIMILARITY` | Chat text similarity | feature | 0.1 | yes | Token Jaccard similarity of two chat messages' text. |
| `URL_DOMAIN_SIMILARITY` | Related URL domain | feature | 0.1 | yes | Domains differ but share the same parent domain (e.g. upload.example.test and vault.example.test). Exact matches are DOMAIN_MATCH, so nothing is counted twice. The parent domain is the last two labels (no public-suffix list is bundled). |
| `ATTACHMENT_NAME_RELATION` | Related attachment name | feature | 0.1 | yes | File names differ but share the same stem once extensions and version markers (_v2, -final, (1), copy) are removed. Exact names are FILENAME. |

### Provenance

| ID | Name | Role | Weight | On | What it checks |
|---|---|---|---|---|---|
| `SOURCE_TYPE` | Source type reliability | reliability factor | - | yes | Reliability factor by event source type. Ordinal placeholder: machine-generated captures above user-authored or application exports. PROVISIONAL. |
| `ACQUISITION_METHOD` | Acquisition method reliability | reliability factor | - | yes | Reliability factor by how the evidence was acquired. No parser emits this yet, so it is normally 'missing' and adjusts nothing (recorded). |
| `PARSER_CONFIDENCE` | Parser confidence | reliability factor | - | yes | Reliability factor: the parser's own confidence in the extracted event (0..1). Missing confidence is unavailable and excluded, not treated as low. |
| `TIMESTAMP_QUALITY` | Timestamp quality | reliability factor | - | yes | Reliability factor from the parser's timestamp-quality label. |
| `EVIDENCE_INTEGRITY` | Evidence integrity | reliability factor | - | yes | Reliability factor from the evidence file's verification state. MISMATCH, MISSING, CUSTODY_BROKEN, QUARANTINED or REMOVED evidence BLOCKS scoring with a recorded reason. No integrity information is unavailable, not assumed good. |
| `METADATA_COMPLETENESS` | Metadata completeness | reliability factor | - | yes | Reliability factor: 0.7 + 0.3 x the fraction of core fields (actor, device, IP, action, time) the event carries. Missing metadata lowers reliability; it is never silently treated as a mismatch. |

### Contradiction

| ID | Name | Role | Weight | On | What it checks |
|---|---|---|---|---|---|
| `IDENTITY_CONFLICT` | Conflicting identities | contradiction | 0.25 | yes | Both events carry an identity in the same namespace (email, account or username) and the values differ with no alias mapping. Different namespaces are not comparable and are never a conflict. |
| `IMPOSSIBLE_ORDER` | Impossible event order | contradiction | 0.3 | yes | An ordered action pair is definitely violated: even allowing for clock uncertainty, the 'later' action happened before the 'earlier' one. |
| `TIMESTAMP_CONFLICT` | Conflicting timestamps | contradiction | 0.2 | yes | The same Message-ID is stamped with times further apart than the tolerance: the same message cannot have two distant times. |
| `INCONSISTENT_SOURCE_FACTS` | Inconsistent source facts | contradiction | 0.2 | yes | A shared key (same hash, same session, same Message-ID) with differing facts (different size, endpoint or subject). Only single-valued keys and facts are compared. |
