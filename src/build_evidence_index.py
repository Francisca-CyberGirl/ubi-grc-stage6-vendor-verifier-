"""
build_evidence_index.py

Populates evidence-index.csv from the supplied template schema:
claim_id,report_section,claim,artifact_path,exact_locator,collection_time_utc,sha256,
proves,does_not_prove,confidence,alternative_considered,disposition

sha256 values are read from derived/source-hashes.txt, computed BEFORE this pipeline
opened any assigned pack file (see README.md "Integrity and provenance").
"""
import csv
import os
import sys

ROOT = os.path.join(os.path.dirname(__file__), "..")

HASHES = {}


def load_hashes(path):
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            h, name = line.split(None, 1)
            HASHES[name.strip()] = h


ROWS = [
    dict(claim_id="IAM-04", report_section="Claim reconciliation",
         claim="Access is removed within 24 hours of termination.",
         artifact_path="assurance-and-contract.json", exact_locator="assurance_report.exceptions[id=EX-CC6.2]",
         collection_time_utc="2025-02-28T00:00:00Z (report issued)",
         proves="4 of 25 sampled terminated accounts remained enabled 6-19 days post-termination.",
         does_not_prove="Does not prove the current population's behavior post-2024-12-31 (sample period ended then).",
         confidence="high", alternative_considered="Manual-ticket-delay root cause could mean the automated control is sound; retained the contradiction because the SIG claim carves out no exception.",
         disposition="contradicted"),
    dict(claim_id="LOG-07", report_section="Claim reconciliation",
         claim="Security alerts are reviewed daily and evidence retained for one year.",
         artifact_path="assurance-and-contract.json", exact_locator="assurance_report.exceptions[id=EX-CC7.2]",
         collection_time_utc="2025-02-28T00:00:00Z (report issued)",
         proves="Alert-review evidence absent for 7 of 40 sampled days.",
         does_not_prove="Does not prove no review occurred, only that no retained evidence exists for those days.",
         confidence="high", alternative_considered="Reviews may have occurred informally in chat; weakened because unretained evidence is functionally equivalent to no review for audit purposes, and retention is itself part of the claim.",
         disposition="contradicted"),
    dict(claim_id="LOC-02", report_section="Claim reconciliation",
         claim="Customer data remains exclusively in AWS us-east-1.",
         artifact_path="vendor-telemetry.json", exact_locator="subprocessors[id=SP-02] region=Philippines; subprocessors[id=SP-03] region=eu-west-1",
         collection_time_utc="2026-07-13T09:00:00Z (export timestamp)",
         proves="Support and backup subprocessors operate outside us-east-1 and process employee_id/ticket/backup data classes.",
         does_not_prove="Does not prove every data class leaves us-east-1 -- only the classes each subprocessor is scoped to.",
         confidence="high", alternative_considered="These could be metadata-only touchpoints; weakened because declared data_classes explicitly include employee_id and attachments, not just metadata.",
         disposition="contradicted"),
    dict(claim_id="ENC-03", report_section="Claim reconciliation",
         claim="Data is encrypted in transit and at rest using provider-managed keys.",
         artifact_path="vendor-telemetry.json", exact_locator="tls.observations[endpoint=files.peopleflow.invalid] protocol=TLSv1.0",
         collection_time_utc="2026-07-13T08:42:00Z",
         proves="One production endpoint negotiated a protocol below the vendor's own claimed TLS minimum.",
         does_not_prove="Does not contradict encryption-at-rest, which this telemetry does not test.",
         confidence="medium", alternative_considered="Endpoint could be legacy/out-of-path for customer data; weakened because no endpoint-role inventory was supplied to confirm that.",
         disposition="contradicted"),
    dict(claim_id="DEL-05", report_section="Claim reconciliation",
         claim="Customer data is deleted promptly after termination.",
         artifact_path="assurance-and-contract.json", exact_locator="contract.termination_deletion_days=180, backup_additional_deletion_days=90",
         collection_time_utc="n/a (contract term, not time-stamped telemetry)",
         proves="The vendor's own binding contract terms allow up to 270 days total, contradicting a plain-language 'prompt' claim.",
         does_not_prove="Does not prove deletions actually take the maximum window in practice.",
         confidence="high", alternative_considered="270 days may be a rarely-used legal ceiling; weakened because the one sampled job (DEL-710) shows a reporting-integrity defect rather than evidence of fast, clean deletion.",
         disposition="contradicted"),
    dict(claim_id="IR-08", report_section="Claim reconciliation",
         claim="Customers are notified within 72 hours of PeopleFlow confirming a security incident.",
         artifact_path="assurance-and-contract.json", exact_locator="contract.incident_notice.basis=vendor_confirmation, maximum_hours=72",
         collection_time_utc="n/a (contract term)",
         proves="Contract text is consistent with the claim, and the notice clock's start trigger is the vendor's own confirmation.",
         does_not_prove="Does not prove real-world timeliness -- no incident record exists to test actual performance.",
         confidence="low", alternative_considered="Textual consistency could be read as 'supported'; rejected because supported should require independent performance evidence, not agreement between two vendor-authored documents.",
         disposition="insufficient"),
    dict(claim_id="ACCESS-LOG-INTEGRITY", report_section="Technical evidence",
         claim="(Implicit) The privileged-access log is a reliable, tamper-evident record.",
         artifact_path="vendor-telemetry.json", exact_locator="privileged_access[event_id=PA-002] (duplicate), privileged_access[event_id=PA-003].previous_hash=WRONG",
         collection_time_utc="2026-07-13T09:00:00Z",
         proves="The export contains a duplicated event_id and a hash-chain link that does not verify.",
         does_not_prove="Does not prove malicious tampering rather than an export/transcription defect.",
         confidence="high", alternative_considered="Could be a transcription error in the export tool rather than the underlying log; retained as a blocker either way because it means the log cannot currently serve as reliable evidence.",
         disposition="contradicted"),
    dict(claim_id="SUBPROCESSOR-DISCLOSURE", report_section="Data-flow graph",
         claim="(DPA) Subprocessors are limited to those listed on PeopleFlow's trust page, with 10 days' notice of changes.",
         artifact_path="vendor-telemetry.json vs assurance-and-contract.json",
         exact_locator="subprocessors[id=SP-01,SP-02,SP-03] vs subprocessors[id=AWS,HELP-SPHERE,MAIL-RELAY]",
         collection_time_utc="2026-07-13T09:00:00Z / 2026-06-30 (subprocessor list update)",
         proves="No field in either export maps the telemetry subprocessor identities to the disclosed list.",
         does_not_prove="Does not prove these are genuinely undisclosed entities -- could be an unmapped internal naming convention.",
         confidence="medium", alternative_considered="Same-entity-different-name hypothesis; weakened because no crosswalk, alias field, or shared identifier was supplied in either export to test it.",
         disposition="insufficient"),
]


def main(out_path: str, hashes_path: str):
    load_hashes(hashes_path)
    fieldnames = [
        "claim_id", "report_section", "claim", "artifact_path", "exact_locator",
        "collection_time_utc", "sha256", "proves", "does_not_prove", "confidence",
        "alternative_considered", "disposition",
    ]
    with open(out_path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        for row in ROWS:
            artifact_file = row["artifact_path"].split(" ")[0].split("/")[-1]
            row["sha256"] = HASHES.get(artifact_file, HASHES.get(artifact_file + "_", ""))
            if not row["sha256"]:
                # match against the uploaded-file naming convention used in source-hashes.txt
                for k, v in HASHES.items():
                    if artifact_file.replace(".json", "") in k:
                        row["sha256"] = v
                        break
            w.writerow(row)
    return len(ROWS)


if __name__ == "__main__":
    out = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "..", "derived", "evidence-index.csv")
    hashes = sys.argv[2] if len(sys.argv) > 2 else os.path.join(ROOT, "..", "derived", "source-hashes.txt")
    n = main(out, hashes)
    print(f"wrote {n} rows to {out}")
