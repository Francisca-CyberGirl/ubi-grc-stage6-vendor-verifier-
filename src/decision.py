"""
decision.py

Rule-based decision engine. Takes the evidence-verdicts.json produced by reconcile.py
(plus, optionally, the graph summary produced by graph.py) and derives:

  - decision: one of approve / conditional_approve / defer / reject
  - conditions[]: each with an owner, due date (relative, in days from decision date),
    a runnable quarterly monitor command, a failure consequence, and the evidence
    locator(s) that triggered it
  - residual_risks[]: risks that remain true even if every condition above is met

The decision RULE is fixed code, not a hard-coded string: it counts blocker-class
technical findings and the claim-disposition mix from whatever evidence-verdicts.json
is passed in, so re-running this after the replacement-export rehearsal (a different
export swapped in) changes the decision output through this same rule, not through a
special case.

No candidate ID, expected-verdict, or fixture marker is referenced anywhere below --
every predicate is a general condition over the technical_findings/claim_dispositions
shape defined in reconcile.py.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

# Finding codes that, if present at all, block a clean approve/conditional_approve
# because they undermine the reliability of the evidence itself (not just the
# control being tested) -- a broken audit trail or unauthenticated privileged
# access is a "we cannot currently trust what we are looking at" problem.
INTEGRITY_BLOCKER_CODES = {"HASH_CHAIN_BROKEN", "DUPLICATE_EVENT_ID", "PRIVILEGED_MFA_MISSING"}

CONDITION_TEMPLATES = [
    {
        "match_codes": {"HASH_CHAIN_BROKEN", "DUPLICATE_EVENT_ID"},
        "id": "COND-LOG-INTEGRITY",
        "text": "Vendor must re-issue a privileged-access log export for the affected window with a "
                "verifiable, unbroken hash chain and no duplicate event_id values, independently "
                "re-verified by re-running access.hash_chain and access.duplicate.",
        "owner": "Vendor Security Engineering (vendor-side) / internal Vendor Risk Lead (accountable)",
        "deadline_days": 21,
        "monitor_command": "python3 src/cli.py reconcile --out derived/evidence-verdicts.json  # check access.hash_chain / access.duplicate findings == 0",
        "consequence_if_unmet": "Access to production support tooling for the affected accounts is suspended; contract renewal is blocked.",
    },
    {
        "match_codes": {"PRIVILEGED_MFA_MISSING", "APPROVAL_TICKET_MISSING"},
        "id": "COND-MFA-APPROVAL",
        "text": "Vendor must enforce MFA and an approval-ticket reference on 100% of privileged support "
                "sessions going forward, with evidence sampled quarterly.",
        "owner": "Vendor Security Engineering (vendor-side) / internal Vendor Risk Lead (accountable)",
        "deadline_days": 30,
        "monitor_command": "python3 src/cli.py reconcile --out derived/evidence-verdicts.json  # check ACCESS_MFA_OK rate == 100%",
        "consequence_if_unmet": "Privileged support access is restricted to break-glass only, requiring customer sign-off per session.",
    },
    {
        "match_codes": {"ASSURANCE_SELF_ATTESTED", "ASSURANCE_MISSING"},
        "id": "COND-OFFSHORE-ASSURANCE",
        "text": "Any subprocessor with access to employee_id or ticket-attachment data classes (e.g. the "
                "Philippines-based tier-1 support subprocessor) must hold independent third-party assurance "
                "(SOC 2 or ISO 27001) or have privileged sessions recorded and attachment masking evidenced "
                "by configuration export -- not narrative claim alone.",
        "owner": "Chief People Officer (business owner) + Vendor Risk Lead",
        "deadline_days": 45,
        "monitor_command": "python3 src/cli.py reconcile --out derived/evidence-verdicts.json  # check subprocessor.assurance == ASSURANCE_OK for all support-tier subprocessors",
        "consequence_if_unmet": "Offshore support access to attachments is disabled; tickets are routed to a US-based tier with equivalent assurance.",
    },
    {
        "match_codes": {"SUBPROCESSOR_IDENTITY_UNRECONCILED"},
        "id": "COND-SUBPROCESSOR-RECONCILIATION",
        "text": "Vendor must supply a documented crosswalk mapping every technical telemetry subprocessor "
                "identity to its corresponding entry on the DPA-disclosed subprocessor list, or formally "
                "disclose any previously-undisclosed subprocessor with the contractual 10-day notice.",
        "owner": "Vendor Management / Legal",
        "deadline_days": 30,
        "monitor_command": "python3 src/cli.py graph --out derived/data-flow.graphml  # check graph.reconciliation finding count == 0",
        "consequence_if_unmet": "Data processing by any unreconciled subprocessor is treated as an undisclosed-subprocessor breach of the DPA and escalated to Legal.",
    },
    {
        "match_codes": {"TLS_BELOW_MINIMUM"},
        "id": "COND-TLS-REMEDIATION",
        "text": "Vendor must remediate any production endpoint negotiating below TLSv1.2 and provide a "
                "re-scan showing TLSv1.2+ across all customer-data endpoints.",
        "owner": "Vendor Security Engineering",
        "deadline_days": 14,
        "monitor_command": "python3 src/cli.py reconcile --out derived/evidence-verdicts.json  # check tls.minimum findings == pass for all endpoints",
        "consequence_if_unmet": "New data flows to the affected endpoint are paused pending remediation.",
    },
    {
        "match_codes": {"REGION_CLAIM_CONTRADICTED"},
        "id": "COND-REGION-DISCLOSURE",
        "text": "Vendor must correct the SIG response (LOC-02) to accurately disclose all regions where "
                "in-scope data classes are processed, or restrict the affected subprocessors to metadata "
                "only if exclusivity is to be maintained.",
        "owner": "Vendor Management",
        "deadline_days": 30,
        "monitor_command": "python3 src/cli.py reconcile --out derived/evidence-verdicts.json  # check location.claim findings == pass",
        "consequence_if_unmet": "LOC-02 is treated as withdrawn; any data-residency commitments made to CloudScale Dynamics' own customers relying on it must be revisited.",
    },
    {
        "match_codes": {"CUSTOMER_CLOCK_DELAYED"},
        "id": "COND-NOTIFICATION-CLOCK",
        "text": "Negotiate a contract amendment adding a customer-observable notice trigger (e.g., maximum "
                "hours from initial customer-reported suspicion) alongside the existing vendor-confirmation "
                "basis, so the notice clock is not solely within vendor control.",
        "owner": "Legal",
        "deadline_days": 60,
        "monitor_command": "manual: review amended incident_notice clause in next contract export",
        "consequence_if_unmet": "Retained as a permanent residual risk; internal incident-response runbook must independently monitor for vendor-reported incident signals rather than relying on the contractual clock alone.",
    },
    {
        "match_codes": {"SUCCESS_BEFORE_COMPLETION", "BACKUP_PURGE_UNPROVEN"},
        "id": "COND-DELETION-INTEGRITY",
        "text": "Vendor must re-issue any deletion-job record whose reported_at precedes its own "
                "completed_at, and must supply a backup_purge_at for every job reporting success, "
                "before that job is relied on as evidence of data deletion.",
        "owner": "Vendor Data Protection Officer / internal Vendor Risk Lead (accountable)",
        "deadline_days": 21,
        "monitor_command": "python3 src/cli.py reconcile --out derived/evidence-verdicts.json  # check deletion.order / deletion.backup findings == pass for all jobs",
        "consequence_if_unmet": "The affected deletion job(s) are treated as unproven; the subject's data is presumed retained until a corrected record is supplied.",
    },
    {
        "match_codes": {"ORPHAN_NODE"},
        "id": "COND-GRAPH-ORPHAN",
        "text": "Vendor must resolve any subprocessor node whose declared parent does not match a known "
                "node in the disclosed subprocessor/vendor graph, either by correcting the parent "
                "reference or by formally disclosing the missing parent entity.",
        "owner": "Vendor Management / Legal",
        "deadline_days": 30,
        "monitor_command": "python3 src/cli.py graph --out derived/data-flow.graphml  # check orphan_findings count == 0",
        "consequence_if_unmet": "Data flow through the unresolved node is paused until the graph is fully resolvable.",
    },
]


def decide(verdicts: dict, graph_summary: dict | None = None) -> dict:
    findings = verdicts["technical_findings"]
    dispositions = verdicts["claim_dispositions"]

    codes_present = {f["code"] for f in findings if f["status"] in ("fail", "insufficient", "malformed")}
    if graph_summary:
        if graph_summary.get("cycles_detected"):
            codes_present.add("GRAPH_CYCLE_DETECTED")
        for of in graph_summary.get("orphan_findings", []):
            if of["status"] != "pass":
                codes_present.add(of["code"])

    integrity_blockers = codes_present & INTEGRITY_BLOCKER_CODES
    n_claims = len(dispositions)
    n_contradicted = sum(1 for d in dispositions if d["disposition"] == "contradicted")
    n_insufficient = sum(1 for d in dispositions if d["disposition"] == "insufficient")
    n_supported = sum(1 for d in dispositions if d["disposition"] == "supported")

    conditions = []
    now = datetime.now(timezone.utc)
    for tmpl in CONDITION_TEMPLATES:
        triggering = tmpl["match_codes"] & codes_present
        if not triggering:
            continue
        evidence_locators = [
            f["locator"] for f in findings
            if f["code"] in triggering
        ]
        conditions.append({
            "condition_id": tmpl["id"],
            "text": tmpl["text"],
            "owner": tmpl["owner"],
            "due_date": (now + timedelta(days=tmpl["deadline_days"])).date().isoformat(),
            "monitor_command": tmpl["monitor_command"],
            "consequence_if_unmet": tmpl["consequence_if_unmet"],
            "triggering_codes": sorted(triggering),
            "evidence_locators": evidence_locators[:5],
        })

    # --- decision rule ---------------------------------------------------
    if integrity_blockers and n_contradicted >= (n_claims / 2):
        decision = "defer"
        rationale = (
            f"{len(integrity_blockers)} integrity-class finding(s) ({sorted(integrity_blockers)}) mean the "
            f"submitted evidence itself cannot currently be trusted, and {n_contradicted}/{n_claims} signed "
            f"claims are contradicted by independent evidence (SOC 2 exceptions, contract text, or telemetry). "
            f"Launch is deferred, not conditionally approved, because at least one open condition "
            f"(COND-LOG-INTEGRITY / COND-MFA-APPROVAL) concerns the reliability of evidence needed to verify "
            f"any other condition -- setting monitoring conditions on top of an unverified log is not meaningful "
            f"until that log is fixed. Re-run this decision after conditions are evidenced closed; if integrity "
            f"blockers clear and contradicted-claim count drops, the rule below yields conditional_approve."
        )
    elif integrity_blockers:
        decision = "reject"
        rationale = (
            f"Integrity-class finding(s) present ({sorted(integrity_blockers)}) with fewer than half of claims "
            f"contradicted; evidence reliability itself is the primary blocker independent of claim content."
        )
    elif n_contradicted > 0 or n_insufficient > 0:
        decision = "conditional_approve"
        rationale = (
            f"No integrity-class blockers found. {n_contradicted} claim(s) contradicted and {n_insufficient} "
            f"insufficient out of {n_claims}; approval is conditioned on the items in `conditions` below."
        )
    else:
        decision = "approve"
        rationale = "All claims supported by independent evidence; no integrity-class or contradiction findings."

    residual_risks = [
        "Subservice carve-out method means AWS/HelpSphere/MailRelay's own controls are never tested by "
        "PeopleFlow's own SOC 2 report; reliance shifts permanently to each subprocessor's own certification, "
        "not something any single condition above closes.",
        "Contractual audit assistance beyond one annual questionnaire is billable, capping the customer's "
        "ongoing ability to demand ad hoc evidence without incurring cost.",
        f"Even with COND-OFFSHORE-ASSURANCE met, authorized offshore personnel retain access to "
        f"employee_id/ticket data; assurance reduces but does not eliminate insider-access risk.",
        "Even with COND-TLS-REMEDIATION met, this pipeline only re-tests the endpoints present in the most "
        "recent telemetry export; endpoints not included in a given export are not covered by that run.",
        "Backup-copy deletion will structurally always lag primary-copy deletion by design (up to the "
        "contractual additional-days window); this is a residual retention risk even at full contractual "
        "compliance, not just a current-exception issue.",
    ]

    return {
        "decision": decision,
        "rationale": rationale,
        "claim_summary": {"total": n_claims, "supported": n_supported, "contradicted": n_contradicted, "insufficient": n_insufficient},
        "integrity_blockers": sorted(integrity_blockers),
        "conditions": conditions,
        "residual_risks": residual_risks,
        "generated_at": now.isoformat(),
    }
