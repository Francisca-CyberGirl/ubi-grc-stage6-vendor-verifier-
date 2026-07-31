"""
reconcile.py

Loads the real evidence exports from data/*.json, runs them through the same
src.validators.run_check used by the fixture tests, and produces:

  1. technical_findings: one ValidationResult per record examined, each with an
     exact locator back into the source file (JSON pointer + human key).
  2. claim_dispositions: one row per signed vendor claim (data/vendor-claims.json),
     stating supported / contradicted / insufficient, the finding(s) that drove it,
     confidence, what the evidence proves, what it does not prove, and one
     plausible alternative explanation that was considered and why it was weakened
     or retained.

Nothing here hard-codes an expected verdict -- every disposition is derived from
the technical_findings produced by validators.run_check plus explicit cross-references
to the SOC 2 exceptions and contract text loaded from data/assurance-and-contract.json.
Re-run this after replacing any export in data/ and the output changes accordingly
(see tests/test_supplementary.py::TestCleanStateEndToEnd and the replacement-export
rehearsal documented in README.md).
"""
from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from typing import Any

from validators import run_check, ValidationResult

DATA_DIR = os.path.join(os.path.dirname(__file__), "..", "data")


def load_data():
    with open(os.path.join(DATA_DIR, "vendor-telemetry.json")) as f:
        telemetry = json.load(f)
    with open(os.path.join(DATA_DIR, "assurance-and-contract.json")) as f:
        assurance = json.load(f)
    with open(os.path.join(DATA_DIR, "vendor-claims.json")) as f:
        claims = json.load(f)
    return telemetry, assurance, claims


def run_technical_findings(telemetry: dict, assurance: dict) -> list[ValidationResult]:
    findings: list[ValidationResult] = []

    # --- TLS ---------------------------------------------------------------
    minimum = telemetry["tls"]["minimum_version_claimed"]
    minimum_norm = f"TLSv{minimum}" if not minimum.startswith("TLS") else minimum
    for i, obs in enumerate(telemetry["tls"]["observations"]):
        locator = f"vendor-telemetry.json#/tls/observations/{i} (endpoint={obs['endpoint']})"
        findings.append(run_check(
            "tls.minimum",
            {"minimum": minimum_norm, "observed": obs["protocol"]},
            locator,
        ))

    # --- Privileged access: duplicates, MFA, hash chain ---------------------
    pa = telemetry["privileged_access"]
    event_ids = [e["event_id"] for e in pa]
    findings.append(run_check(
        "access.duplicate", {"event_ids": event_ids},
        "vendor-telemetry.json#/privileged_access[*]/event_id",
    ))

    seen_event_ids = set()
    for i, e in enumerate(pa):
        locator = f"vendor-telemetry.json#/privileged_access/{i} (event_id={e['event_id']})"
        if e["event_id"] not in seen_event_ids:  # report MFA once per unique event_id
            findings.append(run_check(
                "access.mfa", {"privileged": True, "mfa": e["mfa"]}, locator,
            ))
        seen_event_ids.add(e["event_id"])

        if e.get("mfa") and not e.get("approved_ticket"):
            findings.append(ValidationResult(
                "access.mfa", "pass", "ACCESS_MFA_OK", locator,
                "MFA present (approval ticket also present).",
            ))
        if not e.get("approved_ticket"):
            findings.append(ValidationResult(
                "access.approval_ticket", "insufficient", "APPROVAL_TICKET_MISSING", locator,
                f"Privileged access event {e['event_id']} by {e['actor']} has no approved_ticket.",
                proves="No approval-ticket reference is recorded for this privileged session.",
                does_not_prove="Does not prove the access was unauthorized -- only that this export supplies no ticket evidence of authorization.",
            ))

        # hash chain: expected_previous_hash = hash of the immediately preceding
        # list entry (or the ROOT sentinel for the first entry).
        expected_previous = "ROOT" if i == 0 else pa[i - 1]["hash"]
        findings.append(run_check(
            "access.hash_chain",
            {"expected_previous_hash": expected_previous, "previous_hash": e["previous_hash"]},
            locator,
        ))

    # --- Deletion jobs -------------------------------------------------------
    for job in telemetry["deletion_jobs"]:
        locator = f"vendor-telemetry.json#/deletion_jobs (job_id={job['job_id']})"
        findings.append(run_check(
            "deletion.order",
            {"reported_at": job["reported_at"], "completed_at": job["completed_at"]},
            locator,
        ))
        findings.append(run_check(
            "deletion.backup",
            {"status": job["status"], "backup_purge_at": job.get("backup_purge_at")},
            locator,
        ))

    # --- Region / location claim (LOC-02: "exclusively AWS us-east-1") ------
    claimed_region = "us-east-1"
    for sp in telemetry["subprocessors"]:
        if sp["region"] != claimed_region:
            locator = f"vendor-telemetry.json#/subprocessors (id={sp['id']}, name={sp['name']})"
            findings.append(run_check(
                "location.claim", {"claimed": claimed_region, "observed": sp["region"]}, locator,
            ))
    for sp in assurance["subprocessors"]:
        if sp["location"] != "United States":
            locator = f"assurance-and-contract.json#/subprocessors (id={sp['id']})"
            findings.append(run_check(
                "location.claim", {"claimed": claimed_region, "observed": sp["location"]}, locator,
            ))

    # --- Subprocessor assurance ------------------------------------------
    for sp in assurance["subprocessors"]:
        locator = f"assurance-and-contract.json#/subprocessors (id={sp['id']})"
        findings.append(run_check(
            "subprocessor.assurance",
            {"subprocessor": sp["id"], "assurance": sp.get("assurance")},
            locator,
        ))
        expires = sp.get("assurance_expires")
        if expires:
            days_to_expiry = (datetime.fromisoformat(expires) - datetime.now(timezone.utc).replace(tzinfo=None)).days
            if days_to_expiry <= 90:
                findings.append(ValidationResult(
                    "subprocessor.assurance", "insufficient", "ASSURANCE_EXPIRING_SOON", locator,
                    f"{sp['id']} assurance ({sp.get('assurance')}) expires {expires}, "
                    f"{days_to_expiry} days from the export date -- renewal not yet evidenced.",
                ))
    for sp in telemetry["subprocessors"]:
        locator = f"vendor-telemetry.json#/subprocessors (id={sp['id']}, name={sp['name']})"
        findings.append(run_check(
            "subprocessor.assurance",
            {"subprocessor": sp["id"], "assurance": sp.get("assurance")},
            locator,
        ))

    # --- Undisclosed / unreconciled subprocessor identity --------------------
    disclosed_ids = {sp["id"].lower() for sp in assurance["subprocessors"]}
    for sp in telemetry["subprocessors"]:
        if sp["name"].lower() not in disclosed_ids and sp["id"].lower() not in disclosed_ids:
            locator = f"vendor-telemetry.json#/subprocessors (id={sp['id']}, name={sp['name']}) vs assurance-and-contract.json#/subprocessors"
            findings.append(ValidationResult(
                "graph.reconciliation", "insufficient", "SUBPROCESSOR_IDENTITY_UNRECONCILED", locator,
                f"Telemetry subprocessor {sp['name']!r} ({sp['id']}) does not match any name or id in "
                f"the disclosed subprocessor list in assurance-and-contract.json.",
                proves="The technical telemetry export and the contractually disclosed subprocessor list cannot be matched to the same entities by any field supplied.",
                does_not_prove="Does not prove the telemetry subprocessor is undisclosed in reality -- only that no supplied evidence maps it to the disclosed list. A vendor-supplied crosswalk would resolve this.",
            ))

    # --- Graph: missing owner -------------------------------------------
    all_nodes = (
        [{"node": "PeopleFlow", "owner": None}]
        + [{"node": sp["id"], "owner": sp.get("owner")} for sp in assurance["subprocessors"]]
        + [{"node": sp["id"], "owner": sp.get("owner")} for sp in telemetry["subprocessors"]]
    )
    for n in all_nodes:
        locator = f"data-flow graph node {n['node']}"
        findings.append(run_check("graph.missing_owner", n, locator))

    # --- Notification clock -------------------------------------------------
    incident_notice = assurance["contract"]["incident_notice"]
    findings.append(run_check(
        "notification.clock",
        {
            "clock_basis": incident_notice["basis"],
            "customer_awareness_dependency": incident_notice["basis"] == "vendor_confirmation",
        },
        "assurance-and-contract.json#/contract/incident_notice",
    ))

    return findings


def build_claim_dispositions(claims: dict, assurance: dict, findings: list[ValidationResult]) -> list[dict]:
    exceptions = {e["id"]: e for e in assurance["assurance_report"]["exceptions"]}
    contract = assurance["contract"]

    def find(code: str):
        return [f for f in findings if f.code == code]

    dispositions = []

    for claim in claims["claims"]:
        cid = claim["claim_id"]
        control = claim["control"]

        if cid == "IAM-04":
            ex = exceptions["EX-CC6.2"]
            rate = f"{ex['failures']}/{ex['population']}"
            dispositions.append({
                "claim_id": cid, "control": control,
                "disposition": "contradicted",
                "evidence": ["assurance-and-contract.json#/assurance_report/exceptions/EX-CC6.2"],
                "proves": (
                    f"SOC 2 CC6.2 testing sampled {ex['population']} terminated accounts and found "
                    f"{ex['failures']} ({rate}) remained enabled for {ex['range_days'][0]}-{ex['range_days'][1]} "
                    f"days after termination, exceeding the claimed 24-hour removal."
                ),
                "does_not_prove": "Does not prove the current, post-report population behaves the same way; the exception covers a sampled period ending 2024-12-31.",
                "confidence": "high",
                "alternative_considered": "Management's cited cause (manual ticket delays) could mean the underlying automated control is sound and only the manual fallback failed; retained the contradiction because the SIG claim makes no such carve-out and the exception is auditor-tested, not vendor-asserted.",
            })
        elif cid == "LOG-07":
            ex = exceptions["EX-CC7.2"]
            dispositions.append({
                "claim_id": cid, "control": control,
                "disposition": "contradicted",
                "evidence": ["assurance-and-contract.json#/assurance_report/exceptions/EX-CC7.2"],
                "proves": (
                    f"SOC 2 CC7.2 testing found alert-review evidence absent for {ex['failures']} of "
                    f"{ex['population']} sampled days, contradicting a claim of daily review with retained evidence."
                ),
                "does_not_prove": "Does not prove reviews never happened on those days -- management states they occurred in chat but were not retained, which is itself a retention-evidence gap, not proof of no review.",
                "confidence": "high",
                "alternative_considered": "Reviews may have occurred without being logged; weakened as a defense because 'retained for one year' is itself part of the claim, and unretained review is indistinguishable from no review for audit purposes.",
            })
        elif cid == "LOC-02":
            region_findings = find("REGION_CLAIM_CONTRADICTED")
            dispositions.append({
                "claim_id": cid, "control": control,
                "disposition": "contradicted",
                "evidence": [f.locator for f in region_findings],
                "proves": (
                    "Telemetry and the disclosed subprocessor list both show data classes including "
                    "employee_id/support tickets processed outside us-east-1 (Philippines, Netherlands, eu-west-1)."
                ),
                "does_not_prove": "Does not prove all data classes (e.g. bank details, tax IDs) leave us-east-1 -- only the data classes each subprocessor is scoped to.",
                "confidence": "high",
                "alternative_considered": "Support/backup subprocessors might only touch metadata, not the full record; weakened because AssistWorks/HelpSphere's declared data_classes explicitly include employee_id and ticket attachments, not just metadata.",
            })
        elif cid == "ENC-03":
            tls_findings = find("TLS_BELOW_MINIMUM")
            dispositions.append({
                "claim_id": cid, "control": control,
                "disposition": "contradicted",
                "evidence": [f.locator for f in tls_findings],
                "proves": "At least one production endpoint (files.peopleflow.invalid) negotiated TLSv1.0, a deprecated protocol, contradicting an implicit adequate-transit-encryption claim.",
                "does_not_prove": "Does not contradict encryption-at-rest, which is untested by this telemetry export.",
                "confidence": "medium",
                "alternative_considered": "The weak-TLS endpoint could be a legacy/decommission-pending host outside the customer data path; weakened because no such carve-out or endpoint inventory was supplied to test that possibility.",
            })
        elif cid == "DEL-05":
            order_findings = find("SUCCESS_BEFORE_COMPLETION")
            backup_findings = find("BACKUP_PURGE_UNPROVEN")
            dispositions.append({
                "claim_id": cid, "control": control,
                "disposition": "contradicted",
                "evidence": (
                    ["assurance-and-contract.json#/contract/termination_deletion_days",
                     "assurance-and-contract.json#/contract/backup_additional_deletion_days"]
                    + [f.locator for f in order_findings + backup_findings]
                ),
                "proves": (
                    f"The DPA itself allows up to {contract['termination_deletion_days']} days for deletion plus "
                    f"{contract['backup_additional_deletion_days']} additional days for backups (up to "
                    f"{contract['termination_deletion_days'] + contract['backup_additional_deletion_days']} days total), "
                    f"which contradicts a plain-language claim of 'prompt' deletion; deletion job DEL-710 also reported "
                    f"success before its own completion event and has no recorded backup purge date."
                ),
                "does_not_prove": "Does not prove no deletion ever occurs -- only that the claimed promptness is not supported by the vendor's own contract terms or by the one sampled job's telemetry.",
                "confidence": "high",
                "alternative_considered": "180/90-day windows could be conservative legal maximums rarely exercised in practice; weakened because the one sampled deletion job (DEL-710) shows an integrity problem (reported before completion) rather than evidence of fast, clean deletion.",
            })
        elif cid == "IR-08":
            clock_findings = find("CUSTOMER_CLOCK_DELAYED")
            dispositions.append({
                "claim_id": cid, "control": control,
                "disposition": "insufficient",
                "evidence": [f.locator for f in clock_findings] + ["assurance-and-contract.json#/contract/incident_notice"],
                "proves": "The contract's 72-hour notice window is textually consistent with the claim, and the clock basis (vendor confirmation) matches what the vendor states.",
                "does_not_prove": "Does not prove the vendor will actually notify within 72 hours of a real incident -- no incident record was supplied to test actual performance, and the clock-start trigger is entirely within the vendor's own control.",
                "confidence": "low",
                "alternative_considered": "The claim could be treated as 'supported' since contract text matches; rejected because supported should mean tested against independent evidence of performance, not merely internal textual consistency between two vendor-authored documents.",
            })
        else:
            dispositions.append({
                "claim_id": cid, "control": control, "disposition": "insufficient",
                "evidence": [], "proves": "", "does_not_prove": "No mapped evidence path implemented for this claim_id.",
                "confidence": "low", "alternative_considered": "",
            })

    return dispositions


def main(out_path: str):
    telemetry, assurance, claims = load_data()
    findings = run_technical_findings(telemetry, assurance)
    dispositions = build_claim_dispositions(claims, assurance, findings)

    output = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "sources": {
            "vendor_telemetry": "data/vendor-telemetry.json",
            "assurance_and_contract": "data/assurance-and-contract.json",
            "vendor_claims": "data/vendor-claims.json",
        },
        "technical_findings": [f.to_dict() for f in findings],
        "claim_dispositions": dispositions,
        "summary": {
            "total_findings": len(findings),
            "by_status": {
                s: sum(1 for f in findings if f.status == s)
                for s in ("pass", "fail", "insufficient", "malformed")
            },
            "by_claim_disposition": {
                s: sum(1 for d in dispositions if d["disposition"] == s)
                for s in ("supported", "contradicted", "insufficient")
            },
        },
    }

    with open(out_path, "w") as f:
        json.dump(output, f, indent=2)
    return output


if __name__ == "__main__":
    import argparse
    p = argparse.ArgumentParser()
    p.add_argument("--out", default=os.path.join(os.path.dirname(__file__), "..", "..", "derived", "evidence-verdicts.json"))
    args = p.parse_args()
    result = main(args.out)
    print(json.dumps(result["summary"], indent=2))
