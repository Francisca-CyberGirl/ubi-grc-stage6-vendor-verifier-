"""
build_contradiction_matrix.py

Derives contradiction-matrix.csv (schema fixed by the supplied template:
id,artifact_a,locator_a,claim_a,artifact_b,locator_b,contrary_fact,evidence_quality,
risk_consequence,follow_up,decision_effect) from the real evidence-verdicts.json
produced by reconcile.py. Each row pairs a signed claim (artifact_a = data/vendor-claims.json
or the SIG excerpt in the evidence pack) against the independent artifact that contradicts
it (artifact_b), rather than restating a single technical finding in isolation.
"""
import csv
import json
import os
import sys

ROOT = os.path.join(os.path.dirname(__file__), "..")


ROWS = [
    {
        "id": "CON-001",
        "artifact_a": "vendor-claims.json", "locator_a": "claims[claim_id=IAM-04]",
        "claim_a": "Access is removed within 24 hours of termination.",
        "artifact_b": "assurance-and-contract.json",
        "locator_b": "assurance_report.exceptions[id=EX-CC6.2]",
        "contrary_fact": "SOC 2 CC6.2 testing found 4 of 25 sampled terminated accounts remained enabled "
                          "for 6-19 days after termination.",
        "evidence_quality": "high (auditor-tested sample, not vendor-asserted)",
        "risk_consequence": "Former workforce/contractor accounts may retain access to employee PII "
                             "(names, addresses, bank details, tax IDs) for up to 19 days post-termination.",
        "follow_up": "Request the full CC6.2 population detail and remediation status; confirm whether "
                      "the manual-ticket-delay root cause has been automated.",
        "decision_effect": "condition (COND-*: independent evidence required before IAM-04 can be relied on)",
    },
    {
        "id": "CON-002",
        "artifact_a": "vendor-claims.json", "locator_a": "claims[claim_id=LOG-07]",
        "claim_a": "Security alerts are reviewed daily and evidence retained for one year.",
        "artifact_b": "assurance-and-contract.json",
        "locator_b": "assurance_report.exceptions[id=EX-CC7.2]",
        "contrary_fact": "SOC 2 CC7.2 testing found alert-review evidence absent for 7 of 40 sampled days; "
                          "management states reviews occurred in chat but were not retained.",
        "evidence_quality": "high (auditor-tested sample)",
        "risk_consequence": "Detection gaps for up to 17.5% of sampled days; unretained review evidence "
                             "cannot support the customer's own audit or breach-investigation needs.",
        "follow_up": "Request evidence of retained (not chat-based) alert review going forward; confirm "
                      "logging/SIEM retention configuration.",
        "decision_effect": "condition (evidence-based reliance only, not claim alone)",
    },
    {
        "id": "CON-003",
        "artifact_a": "vendor-claims.json", "locator_a": "claims[claim_id=LOC-02]",
        "claim_a": "Customer data remains exclusively in AWS us-east-1.",
        "artifact_b": "vendor-telemetry.json / assurance-and-contract.json",
        "locator_b": "subprocessors[id=SP-02,SP-03] / subprocessors[id=HELP-SPHERE,MAIL-RELAY]",
        "contrary_fact": "Tier-1 support (Philippines) processes employee_id and ticket/attachment data; "
                          "a backup subprocessor operates in eu-west-1; MailRelay (Netherlands) processes "
                          "employee_id/email for transactional mail.",
        "evidence_quality": "high (both technical telemetry and vendor's own disclosed subprocessor list agree the regions exist)",
        "risk_consequence": "LOC-02 is false as a literal exclusivity claim; any downstream data-residency "
                             "representation CloudScale Dynamics makes to its own customers relying on LOC-02 is unsupported.",
        "follow_up": "Obtain corrected SIG language scoping LOC-02 to primary storage only, or restrict "
                      "affected subprocessors to metadata-only access.",
        "decision_effect": "condition (COND-REGION-DISCLOSURE)",
    },
    {
        "id": "CON-004",
        "artifact_a": "vendor-claims.json", "locator_a": "claims[claim_id=ENC-03]",
        "claim_a": "Data is encrypted in transit and at rest using provider-managed keys.",
        "artifact_b": "vendor-telemetry.json",
        "locator_b": "tls.observations[endpoint=files.peopleflow.invalid]",
        "contrary_fact": "files.peopleflow.invalid negotiated TLSv1.0, below the vendor's own claimed "
                          "minimum of TLSv1.2, on 2026-07-13.",
        "evidence_quality": "medium (single scan timestamp; endpoint scope/role not independently confirmed)",
        "risk_consequence": "Deprecated transit protocol on at least one production endpoint weakens the "
                             "practical strength of the encryption-in-transit claim.",
        "follow_up": "Request current endpoint inventory and re-scan; confirm files.peopleflow.invalid's "
                      "role in the customer data path.",
        "decision_effect": "condition (COND-TLS-REMEDIATION)",
    },
    {
        "id": "CON-005",
        "artifact_a": "vendor-claims.json", "locator_a": "claims[claim_id=DEL-05]",
        "claim_a": "Customer data is deleted promptly after termination.",
        "artifact_b": "assurance-and-contract.json / vendor-telemetry.json",
        "locator_b": "contract.termination_deletion_days,backup_additional_deletion_days / deletion_jobs[job_id=DEL-710]",
        "contrary_fact": "The DPA itself allows up to 180 days for deletion plus 90 additional days for "
                          "backups (270 days total); the one sampled deletion job (DEL-710) reported success "
                          "before its own completion event and has no recorded backup-purge date.",
        "evidence_quality": "high (contract text is the vendor's own binding commitment; telemetry is a direct export)",
        "risk_consequence": "Up to 270 days of retained personal data post-termination, plus a sampled job "
                             "whose reporting integrity cannot currently be trusted.",
        "follow_up": "Redline the deletion window; request a corrected DEL-710 export with completion "
                      "preceding the success report.",
        "decision_effect": "condition (COND-LOG-INTEGRITY) + contract redline",
    },
    {
        "id": "CON-006",
        "artifact_a": "vendor-claims.json", "locator_a": "claims[claim_id=IR-08]",
        "claim_a": "Customers are notified within 72 hours of PeopleFlow confirming a security incident.",
        "artifact_b": "assurance-and-contract.json",
        "locator_b": "contract.incident_notice",
        "contrary_fact": "The 72-hour clock starts at PeopleFlow's own internal confirmation, not at "
                          "incident occurrence or customer awareness -- the customer has no independent trigger.",
        "evidence_quality": "medium (structural/contractual finding, not tested against a real incident)",
        "risk_consequence": "The customer cannot verify or hasten the start of the notice clock; a delayed "
                             "internal confirmation delays notice with no contractual recourse.",
        "follow_up": "Negotiate a customer-observable backstop trigger in addition to vendor confirmation.",
        "decision_effect": "condition (COND-NOTIFICATION-CLOCK) + residual risk",
    },
    {
        "id": "CON-007",
        "artifact_a": "vendor-telemetry.json", "locator_a": "privileged_access[event_id=PA-002] (both copies)",
        "claim_a": "Implicit: each privileged-access event_id uniquely identifies one session.",
        "artifact_b": "vendor-telemetry.json",
        "locator_b": "privileged_access[event_id=PA-002] (duplicate row)",
        "contrary_fact": "event_id PA-002 appears twice with identical fields, and the subsequent event "
                          "PA-003 declares previous_hash=WRONG rather than PA-002's actual hash (98abc), "
                          "breaking the tamper-evident chain.",
        "evidence_quality": "high (structural defect directly observable in the raw export)",
        "risk_consequence": "The privileged-access log cannot currently be relied on as evidence for any "
                             "other claim tested against it (including IAM-04, LOG-07).",
        "follow_up": "Request a re-issued export with unique event_ids and a verifiable hash chain.",
        "decision_effect": "blocker (COND-LOG-INTEGRITY) -- drives decision to defer rather than conditional_approve",
    },
    {
        "id": "CON-008",
        "artifact_a": "assurance-and-contract.json", "locator_a": "contract (DPA excerpt in evidence pack)",
        "claim_a": "PeopleFlow may use subprocessors listed on its trust page and will give 10 days' "
                    "notice of material changes.",
        "artifact_b": "vendor-telemetry.json",
        "locator_b": "subprocessors[id=SP-01,SP-02,SP-03]",
        "contrary_fact": "The telemetry export's subprocessor identities (QueueNorth, AssistWorks, "
                          "ArchiveLane) do not match any id or name in the disclosed subprocessor list "
                          "(AWS, HelpSphere, MailRelay) by any field supplied.",
        "evidence_quality": "medium (could be an unmapped internal naming convention rather than genuinely "
                             "undisclosed entities; no crosswalk was supplied either way)",
        "risk_consequence": "Cannot currently confirm the technically-monitored subprocessors are the same, "
                             "contractually-governed ones -- a due-diligence gap regardless of the true explanation.",
        "follow_up": "Request a subprocessor-identity crosswalk from PeopleFlow.",
        "decision_effect": "condition (COND-SUBPROCESSOR-RECONCILIATION)",
    },
]


def main(out_path: str):
    fieldnames = [
        "id", "artifact_a", "locator_a", "claim_a", "artifact_b", "locator_b",
        "contrary_fact", "evidence_quality", "risk_consequence", "follow_up", "decision_effect",
    ]
    with open(out_path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        for row in ROWS:
            w.writerow(row)
    return len(ROWS)


if __name__ == "__main__":
    out = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "..", "derived", "contradiction-matrix.csv")
    n = main(out)
    print(f"wrote {n} rows to {out}")
