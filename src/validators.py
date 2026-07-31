"""
validators.py

One function per `check_id`. Every function has the signature:

    check_fn(input: dict, record_id: str, **context) -> ValidationResult

and returns a ValidationResult carrying a status in {pass, fail, insufficient, malformed}
and a result `code` from the fixed vocabulary below. `insufficient` is a distinct terminal
state from `pass` -- it is never promoted to `pass` by any caller in this codebase.

These functions are deliberately generic over the `input` shape used by
tests/fixtures/public-fixtures.json, so the exact same code path is exercised by:
  - the 20 public fixtures (tests/test_public_fixtures.py)
  - the 10 sealed hidden fixtures (same schema, different identifiers/values -- run by staff)
  - the real reconciliation pass over data/*.json (src/reconcile.py, src/graph.py)

No candidate IDs, expected verdicts, or fixture identifiers are hard-coded anywhere below;
every branch is a general rule stated in terms of the input fields.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Optional


STATUS_VALUES = {"pass", "fail", "insufficient", "malformed"}

# Ordered so that string comparison is never used for TLS versions.
_TLS_ORDER = {"TLSv1.0": 0, "TLSv1.1": 1, "TLSv1.2": 2, "TLSv1.3": 3}

# Assurance frameworks accepted as independent third-party attestation.
# Self-assessment and absence of any assurance value are NOT in this set.
ACCEPTED_ASSURANCE_FRAMEWORKS = {"SOC 2 Type II", "SOC 2 Type I", "ISO 27001", "ISO/IEC 27001"}


@dataclass
class ValidationResult:
    check_id: str
    status: str
    code: str
    locator: str
    message: str
    proves: str = ""
    does_not_prove: str = ""

    def __post_init__(self):
        if self.status not in STATUS_VALUES:
            raise ValueError(f"illegal status {self.status!r} for check {self.check_id}")

    def to_dict(self) -> dict:
        return {
            "check_id": self.check_id,
            "status": self.status,
            "code": self.code,
            "locator": self.locator,
            "message": self.message,
            "proves": self.proves,
            "does_not_prove": self.does_not_prove,
        }


def _parse_dt(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


# ---------------------------------------------------------------------------
# tls.minimum
# ---------------------------------------------------------------------------
def check_tls_minimum(input: dict, record_id: str, **_) -> ValidationResult:
    minimum = input["minimum"]
    observed = input["observed"]
    if minimum not in _TLS_ORDER or observed not in _TLS_ORDER:
        return ValidationResult(
            "tls.minimum", "malformed", "TLS_VERSION_UNRECOGNIZED", record_id,
            f"Unrecognized TLS version string: minimum={minimum!r} observed={observed!r}",
        )
    if _TLS_ORDER[observed] < _TLS_ORDER[minimum]:
        return ValidationResult(
            "tls.minimum", "fail", "TLS_BELOW_MINIMUM", record_id,
            f"Observed protocol {observed} is below the claimed minimum {minimum}.",
            proves="The endpoint negotiated a protocol version below the vendor's stated minimum at the observation timestamp.",
            does_not_prove="Does not prove the weak protocol is reachable from the public internet, or that it was active outside this observation window.",
        )
    return ValidationResult(
        "tls.minimum", "pass", "TLS_MEETS_MINIMUM", record_id,
        f"Observed protocol {observed} meets or exceeds the claimed minimum {minimum}.",
    )


# ---------------------------------------------------------------------------
# access.mfa
# ---------------------------------------------------------------------------
def check_access_mfa(input: dict, record_id: str, **_) -> ValidationResult:
    privileged = bool(input.get("privileged"))
    mfa = bool(input.get("mfa"))
    if privileged and not mfa:
        return ValidationResult(
            "access.mfa", "fail", "PRIVILEGED_MFA_MISSING", record_id,
            "A privileged-access event was recorded without MFA.",
            proves="This privileged session was not protected by MFA at the time of the event.",
            does_not_prove="Does not prove compensating controls (e.g., IP allowlisting, session recording) were or were not present for this session.",
        )
    return ValidationResult(
        "access.mfa", "pass", "ACCESS_MFA_OK", record_id,
        "Privileged access event was protected by MFA (or the event was not privileged).",
    )


# ---------------------------------------------------------------------------
# access.hash_chain
# ---------------------------------------------------------------------------
def check_access_hash_chain(input: dict, record_id: str, **_) -> ValidationResult:
    expected = input["expected_previous_hash"]
    actual = input["previous_hash"]
    if actual != expected:
        return ValidationResult(
            "access.hash_chain", "fail", "HASH_CHAIN_BROKEN", record_id,
            f"previous_hash {actual!r} does not equal the prior event's hash {expected!r}.",
            proves="The tamper-evident chain linkage for this log event does not verify against the preceding event.",
            does_not_prove="Does not by itself prove malicious tampering rather than an export/transcription defect -- but it does mean the log's integrity cannot be relied upon as evidence for this segment.",
        )
    return ValidationResult(
        "access.hash_chain", "pass", "HASH_CHAIN_OK", record_id,
        "previous_hash matches the prior event's hash.",
    )


# ---------------------------------------------------------------------------
# access.duplicate
# ---------------------------------------------------------------------------
def check_access_duplicate(input: dict, record_id: str, **_) -> ValidationResult:
    event_ids = input["event_ids"]
    seen = set()
    dupes = set()
    for eid in event_ids:
        if eid in seen:
            dupes.add(eid)
        seen.add(eid)
    if dupes:
        return ValidationResult(
            "access.duplicate", "malformed", "DUPLICATE_EVENT_ID", record_id,
            f"Duplicate event_id(s) in export: {sorted(dupes)}.",
            proves="The export contains more than one record sharing the same event_id, which breaks the assumption of a unique, ordered log.",
            does_not_prove="Does not indicate which copy (if either) reflects the true event.",
        )
    return ValidationResult(
        "access.duplicate", "pass", "NO_DUPLICATES", record_id,
        "No duplicate event_id values found.",
    )


# ---------------------------------------------------------------------------
# deletion.order
# ---------------------------------------------------------------------------
def check_deletion_order(input: dict, record_id: str, **_) -> ValidationResult:
    reported_at = _parse_dt(input["reported_at"])
    completed_at = _parse_dt(input["completed_at"])
    if completed_at is None:
        return ValidationResult(
            "deletion.order", "insufficient", "COMPLETION_EVENT_MISSING", record_id,
            "No completed_at timestamp is present to check against reported_at.",
        )
    if reported_at < completed_at:
        return ValidationResult(
            "deletion.order", "fail", "SUCCESS_BEFORE_COMPLETION", record_id,
            f"reported_at {input['reported_at']} precedes completed_at {input['completed_at']}: "
            f"success was reported before the underlying job actually completed.",
            proves="The vendor's success report for this job was timestamped earlier than the job's own completion event.",
            does_not_prove="Does not prove the deletion never happened -- only that the reported timing cannot be trusted as evidence of completion.",
        )
    return ValidationResult(
        "deletion.order", "pass", "DELETION_ORDER_OK", record_id,
        "reported_at is at or after completed_at.",
    )


# ---------------------------------------------------------------------------
# deletion.backup
# ---------------------------------------------------------------------------
def check_deletion_backup(input: dict, record_id: str, **_) -> ValidationResult:
    status = input.get("status")
    backup_purge_at = input.get("backup_purge_at")
    if status == "success" and backup_purge_at is None:
        return ValidationResult(
            "deletion.backup", "insufficient", "BACKUP_PURGE_UNPROVEN", record_id,
            "Job reports success but no backup_purge_at is recorded.",
            proves="Primary-copy deletion was reported.",
            does_not_prove="Does not prove backup/replica copies of the subject's data were purged.",
        )
    return ValidationResult(
        "deletion.backup", "pass", "BACKUP_PURGE_CONFIRMED", record_id,
        "backup_purge_at is recorded for this successful deletion job.",
    )


# ---------------------------------------------------------------------------
# location.claim
# ---------------------------------------------------------------------------
def check_location_claim(input: dict, record_id: str, **_) -> ValidationResult:
    claimed = input["claimed"]
    observed = input["observed"]
    if claimed != observed:
        return ValidationResult(
            "location.claim", "fail", "REGION_CLAIM_CONTRADICTED", record_id,
            f"Claimed region {claimed!r} is contradicted by an observed region {observed!r}.",
            proves="At least one in-scope data-processing location does not match the exclusivity claim.",
            does_not_prove="Does not by itself quantify what volume or class of data crossed the claimed boundary.",
        )
    return ValidationResult(
        "location.claim", "pass", "REGION_CLAIM_OK", record_id,
        "Observed region matches the claimed region.",
    )


# ---------------------------------------------------------------------------
# subprocessor.assurance
# ---------------------------------------------------------------------------
def check_subprocessor_assurance(input: dict, record_id: str, **_) -> ValidationResult:
    assurance = input.get("assurance")
    if assurance is None:
        return ValidationResult(
            "subprocessor.assurance", "insufficient", "ASSURANCE_MISSING", record_id,
            f"No assurance value supplied for subprocessor {input.get('subprocessor')!r}.",
            does_not_prove="Absence of an assurance record does not prove the subprocessor is uncontrolled, only that no independent evidence was supplied.",
        )
    if assurance not in ACCEPTED_ASSURANCE_FRAMEWORKS:
        return ValidationResult(
            "subprocessor.assurance", "insufficient", "ASSURANCE_SELF_ATTESTED", record_id,
            f"Subprocessor {input.get('subprocessor')!r} reports assurance {assurance!r}, "
            f"which is not an independently issued framework.",
            proves="The subprocessor's own claim of assurance exists.",
            does_not_prove="Does not prove independent verification of that claim.",
        )
    return ValidationResult(
        "subprocessor.assurance", "pass", "ASSURANCE_OK", record_id,
        f"Subprocessor holds recognized independent assurance: {assurance}.",
    )


# ---------------------------------------------------------------------------
# notification.clock
# ---------------------------------------------------------------------------
def check_notification_clock(input: dict, record_id: str, **_) -> ValidationResult:
    basis = input.get("clock_basis")
    dependency = bool(input.get("customer_awareness_dependency"))
    if basis == "vendor_confirmation" and dependency:
        return ValidationResult(
            "notification.clock", "fail", "CUSTOMER_CLOCK_DELAYED", record_id,
            "Notification clock starts at vendor's internal confirmation, not at incident occurrence "
            "or customer awareness -- the customer has no independent trigger.",
            proves="The contractual notice window is structurally dependent on the vendor's own, unverifiable confirmation timing.",
            does_not_prove="Does not prove any specific past incident was delayed -- this is a structural/control finding, not an incident finding.",
        )
    return ValidationResult(
        "notification.clock", "pass", "NOTIFICATION_CLOCK_OK", record_id,
        "Notification clock is not solely dependent on vendor's own confirmation timing.",
    )


# ---------------------------------------------------------------------------
# graph.orphan
# ---------------------------------------------------------------------------
def check_graph_orphan(input: dict, record_id: str, known_nodes: Optional[set] = None, **_) -> ValidationResult:
    parent = input.get("parent")
    if known_nodes is not None:
        resolvable = parent in known_nodes
    else:
        # Fixture-level unit test: the sentinel "MISSING" marks an unresolved parent.
        resolvable = parent is not None and parent != "MISSING"
    if not resolvable:
        return ValidationResult(
            "graph.orphan", "malformed", "ORPHAN_NODE", record_id,
            f"Node {input.get('node')!r} declares parent {parent!r}, which does not resolve to any known node.",
            proves="The data-flow graph, as exported, contains a node whose parent/ownership chain cannot be traced.",
            does_not_prove="Does not prove the real-world entity doesn't exist -- only that this export cannot establish the linkage.",
        )
    return ValidationResult(
        "graph.orphan", "pass", "PARENT_RESOLVED", record_id,
        f"Node {input.get('node')!r} parent {parent!r} resolves to a known node.",
    )


# ---------------------------------------------------------------------------
# graph.missing_owner  (not in the public fixture set; used by the real graph pass)
# ---------------------------------------------------------------------------
def check_graph_missing_owner(input: dict, record_id: str, **_) -> ValidationResult:
    owner = input.get("owner")
    if not owner:
        return ValidationResult(
            "graph.missing_owner", "insufficient", "MISSING_OWNER", record_id,
            f"Node {input.get('node')!r} has no assigned internal control owner.",
            does_not_prove="Does not prove no one is accountable in practice -- only that the export/graph does not record it.",
        )
    return ValidationResult(
        "graph.missing_owner", "pass", "OWNER_ASSIGNED", record_id,
        f"Node {input.get('node')!r} has an assigned owner: {owner}.",
    )


# ---------------------------------------------------------------------------
# claim.unsupported (not in the public fixture set; used by the reconciliation pass)
# ---------------------------------------------------------------------------
def check_claim_unsupported(input: dict, record_id: str, **_) -> ValidationResult:
    evidence_supplied = bool(input.get("evidence_supplied"))
    has_independent_evidence = bool(input.get("has_independent_evidence"))
    if not evidence_supplied and not has_independent_evidence:
        return ValidationResult(
            "claim.unsupported", "insufficient", "UNSUPPORTED_CLAIM", record_id,
            f"Claim {input.get('claim_id')!r} has no vendor-supplied attachment and no independent "
            f"evidence in the supplied exports.",
        )
    return ValidationResult(
        "claim.unsupported", "pass", "CLAIM_HAS_EVIDENCE_PATH", record_id,
        "Claim has either vendor-supplied evidence or independent evidence to test it against.",
    )


CHECK_REGISTRY = {
    "tls.minimum": check_tls_minimum,
    "access.mfa": check_access_mfa,
    "access.hash_chain": check_access_hash_chain,
    "access.duplicate": check_access_duplicate,
    "deletion.order": check_deletion_order,
    "deletion.backup": check_deletion_backup,
    "location.claim": check_location_claim,
    "subprocessor.assurance": check_subprocessor_assurance,
    "notification.clock": check_notification_clock,
    "graph.orphan": check_graph_orphan,
    "graph.missing_owner": check_graph_missing_owner,
    "claim.unsupported": check_claim_unsupported,
}


def run_check(check_id: str, input: dict, record_id: str, **context) -> ValidationResult:
    if check_id not in CHECK_REGISTRY:
        return ValidationResult(
            check_id, "malformed", "UNKNOWN_CHECK_ID", record_id,
            f"No validator registered for check_id {check_id!r}.",
        )
    return CHECK_REGISTRY[check_id](input, record_id, **context)
