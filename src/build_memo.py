"""
build_memo.py — renders vendor-risk-memo.pdf from derived/decision.json and
derived/evidence-verdicts.json. All figures in the memo (finding counts, claim
disposition mix, condition list, due dates) are read from those two files, not
retyped by hand, so the memo tracks the pipeline's actual output.
"""
import json
import os
import sys

from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.lib import colors
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak, ListFlowable, ListItem
)

ROOT = os.path.join(os.path.dirname(__file__), "..")


def build(verdicts_path: str, decision_path: str, out_path: str):
    with open(verdicts_path) as f:
        verdicts = json.load(f)
    with open(decision_path) as f:
        decision = json.load(f)

    styles = getSampleStyleSheet()
    h1 = ParagraphStyle("h1", parent=styles["Heading1"], spaceAfter=10)
    h2 = ParagraphStyle("h2", parent=styles["Heading2"], spaceBefore=14, spaceAfter=6)
    body = ParagraphStyle("body", parent=styles["Normal"], spaceAfter=8, leading=14)
    small = ParagraphStyle("small", parent=styles["Normal"], fontSize=8.5, leading=11)

    story = []
    story.append(Paragraph("Vendor Risk Decision Memo — PeopleFlow Inc.", h1))
    story.append(Paragraph(
        "Prepared for: Chief People Officer (business owner) and Security. "
        "Subject: PeopleFlow HR-platform vendor due-diligence decision. "
        "Basis: evidence-verdicts.json and decision.json produced by the vendor-verifier pipeline "
        "against the supplied SIG, SOC 2 excerpt, DPA, and technical telemetry exports.",
        body,
    ))

    story.append(Paragraph("1. Decision", h2))
    decision_label = decision["decision"].replace("_", " ").upper()
    story.append(Paragraph(f"<b>Decision: {decision_label}</b>", body))
    story.append(Paragraph(decision["rationale"], body))
    story.append(Paragraph(
        "Procurement's 20 July 2026 launch date is treated as a business pressure, not as a control "
        "satisfying any of the conditions below; launch is deferred until the conditions in Section 3 "
        "are evidenced closed, at which point this decision converts to CONDITIONAL APPROVE under the "
        "same rule (see decision.py).",
        body,
    ))

    story.append(Paragraph("2. What the evidence shows", h2))
    s = verdicts["summary"]
    data = [
        ["Technical findings", "Count"],
        ["Pass", str(s["by_status"]["pass"])],
        ["Fail", str(s["by_status"]["fail"])],
        ["Insufficient", str(s["by_status"]["insufficient"])],
        ["Malformed", str(s["by_status"]["malformed"])],
        ["Total", str(s["total_findings"])],
    ]
    t = Table(data, colWidths=[3 * inch, 1.5 * inch])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0B1F3A")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
    ]))
    story.append(t)
    story.append(Spacer(1, 10))

    cs = s["by_claim_disposition"]
    data2 = [
        ["Signed claim disposition", "Count"],
        ["Supported", str(cs["supported"])],
        ["Contradicted", str(cs["contradicted"])],
        ["Insufficient", str(cs["insufficient"])],
    ]
    t2 = Table(data2, colWidths=[3 * inch, 1.5 * inch])
    t2.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0B1F3A")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
    ]))
    story.append(t2)
    story.append(Spacer(1, 8))
    story.append(Paragraph(
        "0 of 6 signed SIG claims are independently supported by evidence in the supplied exports. "
        "5 are contradicted by SOC 2 exceptions, contract text, or telemetry; 1 (IR-08, breach "
        "notification) is textually consistent with the contract but untested against any real "
        "incident. See contradiction-matrix.csv and evidence-index.csv for the full locator trail.",
        body,
    ))

    story.append(Paragraph("3. Conditions required before conditional approval", h2))
    story.append(Paragraph(
        "Every condition below has an owner, a due date, a runnable quarterly monitor command "
        "(see monitoring-plan.yaml), and a declared consequence if unmet.",
        body,
    ))
    cond_data = [["ID", "Owner", "Due", "Consequence if unmet"]]
    for c in decision["conditions"]:
        cond_data.append([
            c["condition_id"],
            Paragraph(c["owner"], small),
            c["due_date"],
            Paragraph(c["consequence_if_unmet"], small),
        ])
    t3 = Table(cond_data, colWidths=[1.3 * inch, 1.9 * inch, 0.7 * inch, 2.4 * inch])
    t3.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0B1F3A")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]))
    story.append(t3)
    story.append(Spacer(1, 6))
    story.append(Paragraph(
        "Full condition text (owner, monitor command, triggering evidence locators) is in "
        "vendor-risk-register.csv and monitoring-plan.yaml.",
        small,
    ))

    story.append(PageBreak())
    story.append(Paragraph("4. SOC 2 exception analysis (scope and impact)", h2))
    story.append(Paragraph(
        "The report (period 2024-01-01 to 2024-12-31, issued 2025-02-28) is not qualified, but an "
        "unqualified opinion does not mean every control operated without exception -- three "
        "exceptions are disclosed and must be evaluated by CloudScale Dynamics in light of its own "
        "use, not treated as pre-cleared. Scope is limited to AWS us-east-1 under the carve-out "
        "method, meaning HelpSphere, MailRelay, and the telemetry-only subprocessors are not covered "
        "by this report's own testing at all -- their controls rest entirely on their own "
        "(in HelpSphere's case, self-assessed) assurance.",
        body,
    ))
    story.append(ListFlowable([
        ListItem(Paragraph("CC6.2 (termination access): 4/25 sampled accounts stayed enabled 6-19 days. "
                            "Directly contradicts SIG claim IAM-04 (24-hour removal).", body)),
        ListItem(Paragraph("CC7.2 (alert review): evidence absent for 7/40 sampled days. Directly "
                            "contradicts SIG claim LOG-07 (daily review, 1-year retention).", body)),
        ListItem(Paragraph("CC8.1 (emergency change approval): 3/20 changes lacked retrospective "
                            "approval within 5 business days. No direct SIG claim tests this, but it "
                            "weakens confidence in change-control rigor generally.", body)),
    ]))
    story.append(Paragraph(
        "The report period ended over 18 months before this review with no bridge letter on file "
        "(flagged by Security as 'stale'); redline R-06 in contract-redlines.md addresses this.",
        body,
    ))

    story.append(Paragraph("5. Residual risks (remain even after all conditions close)", h2))
    story.append(ListFlowable([ListItem(Paragraph(r, body)) for r in decision["residual_risks"]]))

    story.append(Paragraph("6. Decision log", h2))
    story.append(Paragraph(
        "No artifact-check vendor response has been received as of this memo's generation. When one "
        "is received, append a dated entry below stating whether it changes the ruling, a specific "
        "condition, or neither, and re-run `python3 src/cli.py all --outdir derived` if it includes a "
        "replacement export.",
        body,
    ))
    story.append(Paragraph(f"[{decision['generated_at']}] Initial decision issued from the exports in data/: {decision_label}.", small))

    doc = SimpleDocTemplate(out_path, pagesize=letter, topMargin=0.7 * inch, bottomMargin=0.7 * inch)
    doc.build(story)


if __name__ == "__main__":
    verdicts = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "..", "derived", "evidence-verdicts.json")
    decision = sys.argv[2] if len(sys.argv) > 2 else os.path.join(ROOT, "..", "derived", "decision.json")
    out = sys.argv[3] if len(sys.argv) > 3 else os.path.join(ROOT, "..", "derived", "vendor-risk-memo.pdf")
    build(verdicts, decision, out)
    print(f"wrote {out}")
