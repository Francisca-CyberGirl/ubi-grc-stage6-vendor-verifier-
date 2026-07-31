"""
build_risk_register.py

Turns derived/decision.json into vendor-risk-register.csv: one row per condition
(open, tied to an owner/due-date/monitor/consequence) plus one row per residual
risk (accepted, remains true even after conditions close). Likelihood/impact are
analyst judgment applied consistently by a small rule (see _score) over the
condition's triggering codes -- not fixture-derived, since risk scoring is a
business judgment step downstream of the technical verdicts, not a re-test of them.
"""
import csv
import json
import os
import sys

ROOT = os.path.join(os.path.dirname(__file__), "..")

# Severity weights per code family -- used only to rank register rows, not to
# alter any pass/fail/insufficient/malformed status already fixed by validators.py.
HIGH_IMPACT_CODES = {"HASH_CHAIN_BROKEN", "DUPLICATE_EVENT_ID", "REGION_CLAIM_CONTRADICTED", "ASSURANCE_SELF_ATTESTED"}
HIGH_LIKELIHOOD_CODES = {"PRIVILEGED_MFA_MISSING", "APPROVAL_TICKET_MISSING", "ASSURANCE_MISSING"}


def _score(triggering_codes):
    impact = "high" if set(triggering_codes) & HIGH_IMPACT_CODES else "medium"
    likelihood = "high" if set(triggering_codes) & HIGH_LIKELIHOOD_CODES else "medium"
    return likelihood, impact


def main(decision_path: str, out_path: str):
    with open(decision_path) as f:
        decision = json.load(f)

    fieldnames = [
        "risk_id", "category", "description", "likelihood", "impact", "status",
        "owner", "due_date", "monitor", "consequence_if_unmet", "evidence_locators",
    ]
    rows = []
    for c in decision["conditions"]:
        likelihood, impact = _score(c["triggering_codes"])
        rows.append({
            "risk_id": c["condition_id"],
            "category": "open condition",
            "description": c["text"],
            "likelihood": likelihood,
            "impact": impact,
            "status": "open",
            "owner": c["owner"],
            "due_date": c["due_date"],
            "monitor": c["monitor_command"],
            "consequence_if_unmet": c["consequence_if_unmet"],
            "evidence_locators": " ; ".join(c["evidence_locators"]),
        })

    for i, risk_text in enumerate(decision["residual_risks"], start=1):
        rows.append({
            "risk_id": f"RESIDUAL-{i:03d}",
            "category": "residual (accepted)",
            "description": risk_text,
            "likelihood": "n/a", "impact": "medium",
            "status": "accepted -- persists even after all conditions above are closed",
            "owner": "Chief People Officer (business owner, formal risk acceptance)",
            "due_date": "n/a", "monitor": "quarterly vendor review cadence",
            "consequence_if_unmet": "n/a (accepted, not conditioned)",
            "evidence_locators": "",
        })

    with open(out_path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        for r in rows:
            w.writerow(r)
    return len(rows)


if __name__ == "__main__":
    dec = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "..", "derived", "decision.json")
    out = sys.argv[2] if len(sys.argv) > 2 else os.path.join(ROOT, "..", "derived", "vendor-risk-register.csv")
    n = main(dec, out)
    print(f"wrote {n} rows to {out}")
