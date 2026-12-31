# Correlation: handover to backend (Niharika) and UI (Saiesha)

Checked on 31 Dec 2026 on the branch of PR #34, through the API: create case, upload the 24-message
synthetic MBOX, analyze. The run saved 20 links (9 primary, 11 secondary) and verified as VALID.

## Already working
- `POST /cases/{id}/analyze` runs the new engine inside the analysis run.
- `GET /runs/{run_id}` returns `relationships` with type, score, anchors, contributions and explanation.
- Evidence status reaches the engine, so primary links form.

## Niharika
- Add a route for the parameter list: return `registry_description(load_registry())`.
- `GET /cases/{case_id}/runs/{run_id}/correlations` returns the OLD engine's output. Point the UI at
  `GET /runs/{run_id}` for links, or change that route.
- `services/runs.py` treats a missing `verify_state` as `VERIFIED`. Consider `UNVERIFIED`.
- `services/runs.py` logs and returns no links if the engine raises; the user sees nothing.
- The engine only runs automatically for mail and network sources (`_should_auto_correlate_relationships`).
- Decide whether to use `hybrid.py` (old engine decides secondary links). It is not wired in.

## Saiesha
- The upload box still rejects `.pst` and `.mbox` (`ACCEPTED_EXTENSIONS` in `features/vault/model.ts`).
- Correlation tab: read `relationships` from `GET /runs/{run_id}`; sample in `sample_links.json`.
- This mailbox gives links but 0 findings and 0 claims, so the current screens look empty for it.
- Large cases give thousands of secondary links: add filters or paging.
- Parameter list and slide: `PARAMETERS.md`, `parameters_slide.pptx`.

## Numbers you may quote
Held-out half of a synthetic mailbox: direct precision 64% (7/11), recall 23% (7/31). Not tested on
real mail. Details and limits: `ENGINE_STATUS.md`.
