"""Regenerate docs/correlation/PARAMETERS.md and sample_links.json from the engine."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from intelligence.correlation import correlate_relationships, load_registry, registry_description

OUT = ROOT / "docs" / "correlation"


def parameters_markdown(registry) -> str:
    parameters = registry_description(registry)["parameters"]
    enabled = sum(p["status"] == "ENABLED" for p in parameters)
    families: dict[str, list[dict]] = {}
    for p in parameters:
        families.setdefault(p["family"], []).append(p)
    lines = [
        "# Correlation parameters",
        "",
        f"Generated from `{registry.registry_version}` by `scripts/correlation/write_docs.py`. "
        f"{len(parameters)} defined, {enabled} switched on. Weights and cut-offs are "
        f"**{registry.calibration_status.lower()}** (starting guesses, not measured).",
        "",
        "## One slide",
        "",
        "> We compare events on 45 defined parameters. An exact identifier gives a primary link. "
        "Everything else adds up to a secondary score, and we show exactly which parameters produced it.",
        "",
        "| Family | Count | Parameters |",
        "|---|---|---|",
    ]
    for family, items in families.items():
        lines.append(f"| {family.title()} | {len(items)} | {', '.join(p['display_name'] for p in items)} |")
    lines += ["", f"Score = sum(weight x feature x reliability) - penalties. Review at {registry.t_review}, "
                  f"high confidence at {registry.t_high}.", "", "## Full list"]
    for family, items in families.items():
        lines += ["", f"### {family.title()}", "", "| ID | Name | Role | Weight | On | What it checks |",
                  "|---|---|---|---|---|---|"]
        for p in items:
            weight = "-" if p["weight"] is None else p["weight"]
            text = str(p["description"]).replace("|", "/")
            lines.append(f"| `{p['parameter_id']}` | {p['display_name']} | {p['role'].replace('_', ' ').lower()} "
                         f"| {weight} | {'yes' if p['status'] == 'ENABLED' else 'no'} | {text} |")
    return "\n".join(lines) + "\n"


def sample_links(registry) -> dict:
    digest = "a" * 64

    def event(number, source, minute, **raw):
        return {"case_id": "SAMPLE", "event_id": f"sample-{number}", "evidence_id": f"EVID-{source}",
                "source": source, "timestamp": f"2027-01-05T10:{minute:02d}:00+00:00", "actor": "asha@demo.test",
                "device": "lt-07", "action": "message_sent", "artifact_ref": f"{source}#{number}", "raw": raw}

    events = [
        event(1, "outlook", 0, sender="asha@demo.test", recipients=["ravi@demo.test"], subject="Q4 payroll export",
              attachments=[{"filename": "payroll.zip", "sha256": digest}]),
        event(2, "gmail", 3, sender="asha@demo.test", recipients=["drop@demo.test"], subject="payroll export",
              attachments=[{"filename": "payroll.zip", "sha256": digest}]),
        event(3, "outlook", 5, sender="asha@demo.test", recipients=["ravi@demo.test"], subject="Q4 payroll export v2"),
    ]
    context = {e["evidence_id"]: {"status": "ACTIVE", "verify_state": "VERIFIED"} for e in events}
    return correlate_relationships(events, registry, evidence_context=context).to_dict()


def main() -> None:
    registry = load_registry()
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "PARAMETERS.md").write_text(parameters_markdown(registry), encoding="utf-8", newline="\n")
    (OUT / "sample_links.json").write_text(json.dumps(sample_links(registry), indent=2) + "\n",
                                           encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
