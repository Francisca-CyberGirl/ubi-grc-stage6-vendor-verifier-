"""
build_monitoring_plan.py

Turns derived/decision.json conditions into monitoring-plan.yaml: every condition
gets a runnable command, a cadence, a pass criterion, and the declared consequence
if the check fails at review time. No YAML library dependency assumed absent --
falls back to a minimal hand-rolled emitter if PyYAML is not installed.
"""
import json
import os
import sys

ROOT = os.path.join(os.path.dirname(__file__), "..")


def build_plan(decision: dict) -> dict:
    checks = []
    for c in decision["conditions"]:
        checks.append({
            "id": c["condition_id"],
            "cadence": "quarterly",
            "owner": c["owner"],
            "command": c["monitor_command"],
            "pass_criterion": f"No finding with code in {c['triggering_codes']} present in the latest evidence-verdicts.json / graph run.",
            "on_fail": c["consequence_if_unmet"],
            "due_date_first_review": c["due_date"],
        })
    checks.append({
        "id": "MON-REPLACEMENT-EXPORT-REHEARSAL",
        "cadence": "on every new vendor export",
        "owner": "Vendor Risk Lead",
        "command": "python3 src/cli.py all --outdir derived   # re-run full pipeline against the latest export drop-in",
        "pass_criterion": "Pipeline completes without manual edits to src/*.py; decision.json regenerates within 45 minutes.",
        "on_fail": "Escalate: pipeline is no longer generalizing to new exports and requires engineering review before further reliance.",
        "due_date_first_review": "continuous",
    })
    return {"project": "PeopleFlow vendor monitoring plan", "generated_from": "derived/decision.json", "checks": checks}


def to_yaml_minimal(obj, indent=0) -> str:
    pad = "  " * indent
    lines = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, (dict, list)):
                lines.append(f"{pad}{k}:")
                lines.append(to_yaml_minimal(v, indent + 1))
            else:
                lines.append(f"{pad}{k}: {_scalar(v)}")
    elif isinstance(obj, list):
        for item in obj:
            if isinstance(item, dict):
                lines.append(f"{pad}-")
                lines.append(to_yaml_minimal(item, indent + 1))
            else:
                lines.append(f"{pad}- {_scalar(item)}")
    return "\n".join(lines)


def _scalar(v):
    if isinstance(v, str):
        v = v.replace('"', '\\"')
        return f'"{v}"'
    return str(v)


def main(decision_path: str, out_path: str):
    with open(decision_path) as f:
        decision = json.load(f)
    plan = build_plan(decision)
    try:
        import yaml  # type: ignore
        text = yaml.safe_dump(plan, sort_keys=False, width=100)
    except ImportError:
        text = to_yaml_minimal(plan) + "\n"
    with open(out_path, "w") as f:
        f.write(text)
    return len(plan["checks"])


if __name__ == "__main__":
    dec = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "..", "derived", "decision.json")
    out = sys.argv[2] if len(sys.argv) > 2 else os.path.join(ROOT, "..", "derived", "monitoring-plan.yaml")
    n = main(dec, out)
    print(f"wrote {n} checks to {out}")
