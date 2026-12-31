# Correlation engine: status (26 Dec 2026)

## Speed (synthetic mixed email/network/log events, cloud Linux machine)

| Events | Before | After |
|---|---|---|
| 600 | 16.8 s | 2.9 s |
| 2,000 (over 7 to 30 days) | not measured | 9.6 to 10.5 s |

Output is identical before and after. Times depend on the machine and on how densely events are packed.

## Old vs new engine (synthetic benchmark, `python bench/compare_engines.py`)

| Split | Engine | Precision | Recall |
|---|---|---|---|
| dev | old | 9/17 | 9/10 |
| dev | new | 1/9 | 1/10 |
| held-out | old | 15/30 | 15/18 |
| held-out | new | 2/18 | 2/18 |

**Add the new engine beside the old one. Do not replace the old one yet.**
Lowering the review cut-off does not fix this: it buys recall with thousands of false links.

## Tuning on the synthetic benchmark

Weights and cut-off were fitted on the dev split (logistic regression, non-negative weights).
Result: dev recall 7/10, held-out recall 4/18, still far below the old engine. The fitted weights
were **not** adopted; `registry_v1.json` is unchanged.

## Hybrid (`intelligence/correlation/hybrid.py`)

Primary links from the new engine, secondary links decided by the old engine, with the parameter
breakdown attached. On the benchmark: dev 9/17 precision, 9/10 recall; held-out 15/30 and 15/18.
This equals the old engine because the benchmark has no hashes or Message-IDs for primary links.

If the app uses this, do not say secondary links come from the 45-parameter score. Say: "an exact
identifier gives a primary link, rules decide secondary links, and we show each link's parameters."

## Contradictions

The claim rules are unchanged, so the benchmark's contradiction recall is still 0 of 10.
`intelligence/correlation/leads.py` adds **unverified leads**: same archive name, different actor and
device, within 30 minutes. Over all 8 scenarios it raised 8 leads, all 8 matching the 8 planted "hard"
cases (5 of them held-out), and none of the 8 "soft" ones. It was written after seeing how those cases
are planted, so treat this as a working check, not an accuracy figure. It is not yet shown in the app.

## Integration notes

- Pass `evidence_context={evidence_id: {"status": ..., "verify_state": ...}}`, or hash and ID links are blocked.
- `sample_links.json` is real engine output on made-up events: use it to build the Correlation tab.
- A large case gives thousands of secondary links (about 2,500 for 2,000 events). The screen needs paging or filters.

## Known limits to check on the real mailbox

- A shared sender, account or domain with more than 50 events is skipped when picking pairs
  (`max_bucket_size`); only the 10-minute window still compares them. Direct identifiers (hash,
  Message-ID, thread, session) now have a limit of 500.
- `intelligence/correlation/evaluate.py` scores each pair alone, so common-value penalties do not apply.
  `scripts/correlation/label_pairs.py` scores the full run instead.

## Proposed link format (to agree with Niharika and Saiesha)

Use `sample_links.json` as it is. One object per link:

| Field | Meaning |
|---|---|
| `relationship_id`, `case_id`, `source_event_id`, `target_event_id` | identity |
| `relationship_type` | `PRIMARY` or `SECONDARY` |
| `status` | `VALIDATED_DIRECT`, `HIGH_CONFIDENCE` or `ANALYST_REVIEW` |
| `score` | 0 to 1; `null` for primary |
| `anchors`, `feature_contributions`, `counter_signals` | the parameters behind the link |
| `explanation` | one readable paragraph |

The hybrid adds `decided_by`; its rule-engine links also have `rule_reasons` and `rule_score`,
and have no `relationship_id` yet.

## Explaining it in four lines

1. We only compare events that share something or happen close together.
2. An exact identifier (same file hash, same Message-ID) makes a primary link.
3. Otherwise 45 defined parameters add evidence for or against, and each contribution is listed.
4. The weights are provisional, and accuracy on real data is still to be measured.

## Update 29 Dec 2026: real mail parser

The engine did not read several fields the new mail parser writes (`message_id`, `in_reply_to` when
`references` is empty, `body_plain`, `probable_sender_ip`), so reply links were lost. Fixed. On a
made-up 6-message MBOX all 3 reply links and 3 shared-attachment links are now primary.
A real PST or MBOX has still not been tested, and accuracy is still not measured.

For labelling, the mailbox needs at least 20 distinct messages, including unrelated ones:
6 messages give only 15 pairs.

## Update 31 Dec 2026: measured on a labelled synthetic mailbox

Anupriya's mailbox: 24 messages, 276 labelled pairs, 62 linked. Invented data, not real mail.
The mailbox and key are not in this repo. Reproduce with
`python scripts/correlation/evaluate_mailbox.py <mailbox.mbox> <answer_key_pairs.csv>`.

Two bugs found and fixed first: a reply only met its parent within 10 minutes or with a shared sender,
and header IP addresses were not read. All pairs: precision 35% to 75%, recall 11/62 to 15/62.

**Held-out half (138 pairs), cut-off 0.35 chosen on the dev half:**

| Measure | Precision | Recall |
|---|---|---|
| Direct links, new engine | 64% (7/11) | 23% (7/31) |
| Grouped (A-B and B-C counts A-C), new engine | 39% (20/51) | 65% (20/31) |
| Old engine | no links | 0% |

Weights fitted on the dev half raised recall on some splits only by losing precision, so they are unchanged.
The nine primary links are all correct.

Read these with care: the bugs were found by looking at errors over all pairs, so the held-out half is
not fully unseen; both halves share emails; one incident holds most of the linked pairs; and another
split can move direct recall between 13% and 35%.

The answer key links emails of one incident even where nothing direct connects them (same invoice
number only, or a payment note with no shared ID), which the 45 parameters cannot see.

Name-only attribution conflicts now appear in the app's findings as "Unverified lead" (confidence 0.3).
The benchmark's claim-based contradiction score is still 0 of 10.
