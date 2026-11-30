from __future__ import annotations

import json
import os
from io import BytesIO
from typing import Any
from xml.sax.saxutils import escape

import pandas as pd
import streamlit as st
from dotenv import load_dotenv

from src.agent import InvestigationAgent
from src.cost_tracker import CostTracker
from src.email_forensics import parse_email_bytes, parse_email_text
from src.osint_tools import OSINTTools

load_dotenv()
# Load Streamlit Cloud secrets into environment variables
SECRET_KEYS = [
    "GROQ_API_KEY",
    "GROQ_MODEL",
    "IPINFO_TOKEN",
    "ABUSEIPDB_API_KEY",
    "VIRUSTOTAL_API_KEY",
    "MAX_RUN_BUDGET_USD",
    "COST_IPINFO_PER_CALL_USD",
    "COST_ABUSEIPDB_PER_CALL_USD",
    "COST_VIRUSTOTAL_PER_CALL_USD",
    "COST_RDAP_PER_CALL_USD",
    "COST_DNS_PER_LOOKUP_USD",
]

for key in SECRET_KEYS:
    try:
        value = st.secrets.get(key)
        if value:
            os.environ[key] = str(value)
    except Exception:
        pass

def build_pdf_report(evidence: dict, report: dict, costs: dict, cost_rows: list) -> bytes:
    """Build a clean, printable PDF investigation report."""
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_LEFT
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.platypus import (
        SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
        PageBreak, KeepTogether
    )

    buffer = BytesIO()
    doc = SimpleDocTemplate(
        buffer, pagesize=A4, rightMargin=17*mm, leftMargin=17*mm,
        topMargin=18*mm, bottomMargin=18*mm,
        title="MailSleuth Email Threat Investigation Report",
        author="MailSleuth"
    )
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(
        name="ReportTitle", parent=styles["Title"], fontName="Helvetica-Bold",
        fontSize=21, leading=26, textColor=colors.HexColor("#172033"),
        alignment=TA_LEFT, spaceAfter=5
    ))
    styles.add(ParagraphStyle(
        name="SubtitleCustom", parent=styles["Normal"], fontSize=9,
        textColor=colors.HexColor("#64748B"), leading=13, spaceAfter=14
    ))
    styles.add(ParagraphStyle(
        name="SectionCustom", parent=styles["Heading2"], fontSize=13,
        leading=17, textColor=colors.HexColor("#1D4ED8"),
        spaceBefore=12, spaceAfter=7
    ))
    styles.add(ParagraphStyle(
        name="BodyCustom", parent=styles["BodyText"], fontSize=9,
        leading=13, textColor=colors.HexColor("#263247"), spaceAfter=5
    ))
    styles.add(ParagraphStyle(
        name="SmallCustom", parent=styles["BodyText"], fontSize=7.5,
        leading=10, textColor=colors.HexColor("#475569")
    ))

    story = []
    def para(value, style="BodyCustom"):
        text = escape(str(value if value not in (None, "") else "Not available"))
        return Paragraph(text.replace("\n", "<br/>"), styles[style])

    def section(title):
        story.append(Paragraph(escape(title), styles["SectionCustom"]))

    def make_table(rows, widths=None):
        wrapped = []
        for row in rows:
            wrapped.append([Paragraph(escape(str(cell)), styles["SmallCustom"]) for cell in row])
        table = Table(wrapped, colWidths=widths, repeatRows=1, hAlign="LEFT")
        table.setStyle(TableStyle([
            ("BACKGROUND", (0,0), (-1,0), colors.HexColor("#EAF1FF")),
            ("TEXTCOLOR", (0,0), (-1,0), colors.HexColor("#172033")),
            ("GRID", (0,0), (-1,-1), 0.4, colors.HexColor("#DCE3ED")),
            ("VALIGN", (0,0), (-1,-1), "TOP"),
            ("LEFTPADDING", (0,0), (-1,-1), 7),
            ("RIGHTPADDING", (0,0), (-1,-1), 7),
            ("TOPPADDING", (0,0), (-1,-1), 6),
            ("BOTTOMPADDING", (0,0), (-1,-1), 6),
        ]))
        story.append(table)

    story.append(Paragraph("MAILSLEUTH", styles["ReportTitle"]))
    story.append(Paragraph("EMAIL THREAT DETECTION & FORENSIC INTELLIGENCE REPORT", styles["SubtitleCustom"]))
    story.append(para(f"Generated: {__import__('datetime').datetime.now().strftime('%d %b %Y, %I:%M %p')}"))

    section("1. Executive summary")
    summary_rows = [
        ["Metric", "Result"],
        ["Risk score", f"{report.get('risk_score', 'N/A')}/100"],
        ["Severity", report.get("severity", "Not available")],
        ["OSINT/tool calls", costs.get("total_calls", 0)],
        ["Estimated OSINT cost", f"${costs.get('total_cost_usd', 0):.6f}"],
        ["Lookup latency", f"{costs.get('total_latency_ms', 0)} ms"],
        ["AI report", "Generated" if report.get("ai_report") else "Unavailable"],
    ]
    make_table(summary_rows, [55*mm, 115*mm])
    story.append(Spacer(1, 5))
    story.append(para("The risk score is a heuristic for triage, not a probability or a final verdict. A low score does not prove that an email is safe."))

    section("2. Email evidence")
    evidence_rows = [["Field", "Observed value"]]
    fields = [
        ("Subject", "subject"), ("From", "from_address"),
        ("From domain", "from_domain"), ("Reply-To", "reply_to"),
        ("Return-Path", "return_path"), ("Message-ID", "message_id"),
        ("SPF", "spf_status"), ("DKIM", "dkim_status"), ("DMARC", "dmarc_status"),
        ("Public IP candidates", "received_ips"),
    ]
    for label, key in fields:
        val = evidence.get(key, "Not available")
        if isinstance(val, (list, dict)):
            val = json.dumps(val, ensure_ascii=False)
        evidence_rows.append([label, str(val)])
    make_table(evidence_rows, [55*mm, 115*mm])

    warnings = evidence.get("warnings", []) or []
    if warnings:
        story.append(Spacer(1, 5))
        story.append(para("Forensic cautions: " + " | ".join(map(str, warnings))))

    section("3. Risk factors")
    reasons = report.get("risk_reasons", []) or []
    if reasons:
        rows = [["Points", "Signal", "Evidence"]]
        for item in reasons:
            rows.append([item.get("points", ""), item.get("signal", ""), item.get("evidence", "")])
        make_table(rows, [20*mm, 48*mm, 102*mm])
    else:
        story.append(para("No configured high-risk signals were observed. Missing evidence is not proof of safety."))

    section("4. AI investigation report")
    if report.get("ai_report"):
        for block in str(report["ai_report"]).split("\n\n"):
            story.append(para(block.replace("\n", "\n")))
    else:
        story.append(para(escape(str(report.get("ai_report_error") or "AI report was not generated."))))

    section("5. OSINT observations")
    findings = report.get("findings", {}) or {}
    story.append(para(json.dumps(findings, indent=2, ensure_ascii=False, default=str)))

    section("6. Investigation activity")
    trace = report.get("trace", []) or []
    if trace:
        trace_rows = [["Time (UTC)", "Action", "Observation"]]
        for item in trace:
            trace_rows.append([
                item.get("time_utc", ""), item.get("action", ""), item.get("observation", "")
            ])
        make_table(trace_rows, [39*mm, 70*mm, 61*mm])
    else:
        story.append(para("No investigation trace available."))

    section("7. Cost and resource evaluation")
    cost_summary_rows = [
        ["Metric", "Value"],
        ["Budget", f"${costs.get('budget_usd', 0):.2f}"],
        ["Estimated spend", f"${costs.get('total_cost_usd', 0):.6f}"],
        ["Budget remaining", f"${costs.get('budget_remaining_usd', 0):.6f}"],
        ["Budget status", "Within budget" if costs.get("within_budget") else "Over budget"],
    ]
    make_table(cost_summary_rows, [55*mm, 115*mm])
    if cost_rows:
        story.append(Spacer(1, 6))
        story.append(para("Detailed cost events: " + json.dumps(cost_rows, ensure_ascii=False, default=str)))
    story.append(Spacer(1, 8))
    story.append(para("Limitations: IP geolocation identifies a network endpoint approximately, not a person or exact physical address. Received headers may include intermediate relays. Authentication results should be trusted only when added by a trusted receiving mail system. LLM output may contain errors and must be checked against the underlying evidence. Groq token usage is not included in the OSINT cost tracker."))

    def footer(canvas, document):
        canvas.saveState()
        canvas.setStrokeColor(colors.HexColor("#DCE3ED"))
        canvas.line(17*mm, 13*mm, A4[0]-17*mm, 13*mm)
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(colors.HexColor("#64748B"))
        canvas.drawString(17*mm, 8*mm, "MailSleuth · Confidential investigation output")
        canvas.drawRightString(A4[0]-17*mm, 8*mm, f"Page {document.page}")
        canvas.restoreState()

    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return buffer.getvalue()

# ---------------------------------------------------------------------
# Page configuration and light UI theme
# ---------------------------------------------------------------------
st.set_page_config(
    page_title="MailSleuth | Email Threat Intelligence",
    page_icon="",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown(
    """
    <style>
    :root {
        --bg: #08111f;
        --panel: #111e31;
        --panel2: #16253b;
        --line: #263a55;
        --text: #e6eef8;
        --muted: #91a4bc;
        --cyan: #38bdf8;
        --blue: #2563eb;
    }
    .stApp { background: radial-gradient(circle at 15% 0%, #132744 0, #08111f 42%); color: var(--text); }
    [data-testid="stHeader"] { background: rgba(8,17,31,.92); }
    [data-testid="stSidebar"] { background: #0c1728; border-right: 1px solid var(--line); }
    [data-testid="stSidebar"] * { color: var(--text); }
    h1,h2,h3,h4,p,label,[data-testid="stMarkdownContainer"] { color: var(--text); }
    [data-testid="stCaptionContainer"] p,.stCaption { color: var(--muted) !important; }
    [data-testid="stMetric"] { background: linear-gradient(145deg,#15263d,#101c2e); border: 1px solid var(--line); border-radius: 15px; padding: 17px 18px; box-shadow: 0 10px 28px rgba(0,0,0,.16); }
    [data-testid="stMetricLabel"] { color: #9fb2c9 !important; }
    [data-testid="stMetricValue"] { color: #f3f8ff !important; }
    .stButton > button,.stDownloadButton > button { background: linear-gradient(90deg,#2563eb,#0891b2); color:#fff !important; border:0; border-radius:10px; font-weight:700; min-height:44px; }
    .stButton > button:hover,.stDownloadButton > button:hover { background: linear-gradient(90deg,#1d4ed8,#0e7490); border:0; }
    .stButton > button p,.stDownloadButton > button p { color:#fff !important; }
    [data-testid="stFileUploader"] section { background:#101e31; border:1px dashed #3b6387; border-radius:14px; }
    [data-testid="stTextArea"] textarea,[data-testid="stTextInput"] input,[data-testid="stNumberInput"] input { background:#0d1a2b; color:var(--text); border:1px solid #30445e; border-radius:10px; }
    [data-testid="stTabs"] button { color:#9fb2c9; }
    [data-testid="stTabs"] button[aria-selected="true"] { color:var(--cyan); border-bottom-color:var(--cyan); }
    [data-testid="stDataFrame"],[data-testid="stTable"] { background:#101e31; border:1px solid var(--line); border-radius:12px; }
    [data-testid="stExpander"] { background:#101e31; border:1px solid var(--line); border-radius:12px; }
    hr { border-color:var(--line); }
    .hero { background:linear-gradient(115deg,rgba(17,36,60,.98),rgba(15,31,52,.86)); border:1px solid #294967; border-radius:20px; padding:27px 30px; margin:4px 0 25px; box-shadow:0 18px 45px rgba(0,0,0,.22); position:relative; overflow:hidden; }
    .hero:after { content:'✦'; position:absolute; right:35px; top:6px; font-size:100px; color:rgba(56,189,248,.08); }
    .hero-kicker { color:#38bdf8; font-size:.72rem; font-weight:800; letter-spacing:.16em; text-transform:uppercase; margin-bottom:10px; }
    .hero-title { color:#f1f7ff; font-size:2.35rem; font-weight:850; line-height:1.1; margin:0; letter-spacing:-.04em; }
    .hero-subtitle { color:#a8bad0; font-size:1rem; margin-top:10px; }
    .hero-meta { color:#70d5f7; font-size:.75rem; letter-spacing:.08em; margin-top:17px; }
    .section-intro { color:#9aadc4; margin-top:-8px; margin-bottom:16px; }
    .eyebrow { color:#38bdf8; font-size:.72rem; font-weight:800; letter-spacing:.13em; text-transform:uppercase; }
    .panel { background:linear-gradient(145deg,#14243a,#101c2e); border:1px solid #2a405d; border-radius:16px; padding:18px 20px; margin:8px 0 14px; }
    .panel-title { color:#eaf3ff; font-size:1.05rem; font-weight:750; margin-bottom:8px; }
    .muted { color:#9aadc4; font-size:.88rem; }
    .status-pill { display:inline-block; border-radius:999px; padding:5px 10px; font-size:.74rem; font-weight:750; background:#0d3b37; color:#6ee7b7; border:1px solid #176b5b; }
    .stAlert { border-radius:12px; }
    </style>
    """,
    unsafe_allow_html=True,
)

# ---------------------------------------------------------------------
# Header
# ---------------------------------------------------------------------
st.markdown(
    """
    <div class="hero">
        <div class="hero-kicker"> Threat intelligence / Digital forensics</div>
        <div class="hero-title">MAILSLEUTH<span style="color:#38bdf8">.</span></div>
        <div class="hero-subtitle">Email threat investigation, OSINT enrichment and AI-assisted forensic analysis.</div>
        <div class="hero-meta">SOC ANALYST CONSOLE &nbsp; • &nbsp; EVIDENCE-LED ANALYSIS &nbsp; • &nbsp; PRIVACY-AWARE</div>
    </div>
    """,
    unsafe_allow_html=True,
)

# ---------------------------------------------------------------------
# Sidebar controls
# ---------------------------------------------------------------------
with st.sidebar:
    st.markdown("## MAILSLEUTH")
    st.caption("INVESTIGATION CONTROL ROOM")
    st.markdown("---")
    st.markdown("### Analysis configuration")
    st.caption("Configure evidence enrichment and resource limits.")

    allow_external = st.checkbox(
        "Allow external OSINT lookups",
        value=False,
        help=(
            "Only extracted IP/domain indicators are sent to configured providers. "
            "The original email body and attachments are not uploaded."
        ),
    )
    enable_vt = st.checkbox(
        "Enable VirusTotal Community lookup",
        value=False,
        help="Optional lookup. Community API quotas and terms apply.",
    )

    budget = st.number_input(
        "Maximum estimated OSINT spend (USD)",
        min_value=0.0,
        max_value=100.0,
        value=float(os.getenv("MAX_RUN_BUDGET_USD", "0.05")),
        step=0.01,
        format="%.2f",
    )
    max_calls = st.slider(
        "Maximum OSINT tool calls",
        min_value=1,
        max_value=12,
        value=8,
    )

    st.divider()
    st.markdown("### Provider configuration")

    provider_status = {
        "Groq LLM": bool(os.getenv("GROQ_API_KEY")),
        "IPinfo Lite": bool(os.getenv("IPINFO_TOKEN")),
        "AbuseIPDB": bool(os.getenv("ABUSEIPDB_API_KEY")),
        "VirusTotal": bool(os.getenv("VIRUSTOTAL_API_KEY")),
    }

    for provider, ready in provider_status.items():
        if ready:
            st.markdown(f"**{provider}** · Configured")
        else:
            st.markdown(f"**{provider}** · Not configured")

    st.caption(
        "Keep all real API keys in `.env`. Never paste keys into the app, "
        "screenshots, source code or GitHub."
    )
    st.divider()
    st.caption(
        f"LLM model: `{os.getenv('GROQ_MODEL', 'openai/gpt-oss-20b')}`"
    )

# ---------------------------------------------------------------------
# Email input
# ---------------------------------------------------------------------
st.markdown('<div class="eyebrow">01 / Intake workspace</div>', unsafe_allow_html=True)
st.markdown("## Start an investigation")
st.markdown(
    '<div class="section-intro">Upload an email file or paste its raw headers and message content. '
    'Parsing is performed locally before optional indicator enrichment.</div>',
    unsafe_allow_html=True,
)

upload_tab, paste_tab = st.tabs(["Upload email", " Paste raw email"])

raw_bytes: bytes | None = None
raw_text: str | None = None

with upload_tab:
    uploaded = st.file_uploader(
        "Choose an email file",
        type=["eml", "txt"],
        help="Maximum supported file size is 5 MB.",
    )
    if uploaded is not None:
        raw_bytes = uploaded.getvalue()
        st.success(f"File ready: {uploaded.name} ({len(raw_bytes):,} bytes)")

with paste_tab:
    pasted = st.text_area(
        "Raw email content",
        height=230,
        placeholder=(
            "From: sender@example.com\n"
            "Received: from mail.example.net ([203.0.113.10])\n"
            "Authentication-Results: ...\n"
            "Subject: Please verify your account"
        ),
    )
    if pasted.strip():
        raw_text = pasted

st.caption("Your email is parsed locally. Only selected indicators are shared with OSINT providers when you explicitly enable external lookups.")
run_clicked = st.button(
    "RUN THREAT INVESTIGATION",
    type="primary",
    use_container_width=True,
)

# ---------------------------------------------------------------------
# Run investigation
# ---------------------------------------------------------------------
if run_clicked:
    try:
        if raw_bytes is not None:
            evidence_obj = parse_email_bytes(raw_bytes)
        elif raw_text:
            evidence_obj = parse_email_text(raw_text)
        else:
            st.error("Upload an .eml file or paste an email first.")
            st.stop()

        tracker = CostTracker(budget_usd=float(budget))

        tools = OSINTTools(
            tracker,
            ipinfo_token=os.getenv("IPINFO_TOKEN", ""),
            abuseipdb_key=os.getenv("ABUSEIPDB_API_KEY", ""),
            virustotal_key=os.getenv("VIRUSTOTAL_API_KEY", ""),
            allow_external=allow_external,
            enable_virustotal=enable_vt,
            provider_costs={
                "ipinfo": float(os.getenv("COST_IPINFO_PER_CALL_USD", "0")),
                "abuseipdb": float(os.getenv("COST_ABUSEIPDB_PER_CALL_USD", "0")),
                "virustotal": float(os.getenv("COST_VIRUSTOTAL_PER_CALL_USD", "0")),
                "rdap": float(os.getenv("COST_RDAP_PER_CALL_USD", "0")),
                "dns": float(os.getenv("COST_DNS_PER_LOOKUP_USD", "0")),
            },
        )

        agent = InvestigationAgent(
            tools,
            tracker,
            max_tool_calls=max_calls,
        )

        with st.spinner("Parsing email evidence and running OSINT checks..."):
            report = agent.investigate(evidence_obj)

        evidence_dict = evidence_obj.to_dict()

        # Optional Groq LLM report. Deterministic forensics/risk scoring
        # remains available even when Groq is not configured or unavailable.
        ai_report: str | None = None
        ai_report_error: str | None = None

        if os.getenv("GROQ_API_KEY", "").strip():
            # Import errors and API/runtime errors are handled separately so the
            # dashboard displays the real cause instead of a misleading message.
            try:
                from src.llm_agent import LLMAgent
            except Exception as exc:
                ai_report_error = (
                    f"LLM module import failed: {type(exc).__name__}: {exc}"
                )
            else:
                try:
                    with st.spinner("Groq AI is analyzing the verified email evidence..."):
                        llm = LLMAgent()
                        ai_report = llm.generate_report(
                            evidence=evidence_dict,
                            findings=report.get("findings", {}),
                            risk_score=report.get("risk_score", 0),
                            severity=report.get("severity", "Unknown"),
                        )

                    if not isinstance(ai_report, str) or not ai_report.strip():
                        ai_report = None
                        ai_report_error = (
                            "Groq returned an empty report. Check the selected model "
                            "and try again."
                        )
                except Exception as exc:
                    ai_report_error = (
                        f"Groq API/report error: {type(exc).__name__}: {exc}"
                    )
        else:
            ai_report_error = (
                "GROQ_API_KEY is missing. Confirm that .env is in the project root "
                "(the same folder as app.py), then restart Streamlit."
            )

        report["ai_report"] = ai_report
        report["ai_report_error"] = ai_report_error

        st.session_state["last_report"] = report
        st.session_state["last_evidence"] = evidence_dict
        st.session_state["last_cost_rows"] = tracker.as_rows()
        st.session_state["last_cost_summary"] = {
            "total_cost_usd": tracker.total_cost_usd,
            "budget_usd": tracker.budget_usd,
            "budget_remaining_usd": tracker.budget_remaining_usd,
            "total_calls": tracker.total_calls,
            "total_latency_ms": tracker.total_latency_ms,
            "within_budget": tracker.within_budget,
        }

    except Exception as exc:
        st.error(
            f"The investigation could not be completed: "
            f"{type(exc).__name__}: {exc}"
        )

# ---------------------------------------------------------------------
# Results
# ---------------------------------------------------------------------
if "last_report" in st.session_state:
    report: dict[str, Any] = st.session_state["last_report"]
    evidence: dict[str, Any] = st.session_state["last_evidence"]
    costs: dict[str, Any] = st.session_state["last_cost_summary"]
    cost_rows = st.session_state.get("last_cost_rows", [])

    st.divider()
    st.markdown('<div class="eyebrow">02 / Live analysis</div>', unsafe_allow_html=True)
    st.markdown("## Investigation command centre")

    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Risk index", f"{report['risk_score']}/100", report["severity"])
    m2.metric("OSINT operations", costs["total_calls"])
    m3.metric("Enrichment cost", f"${costs['total_cost_usd']:.6f}")
    m4.metric("Lookup time", f"{costs['total_latency_ms']:,} ms")

    risk_value = max(0, min(100, int(report.get("risk_score", 0) or 0)))
    severity_text = str(report.get("severity", "Unknown"))
    risk_color = "#ef4444" if risk_value >= 60 else ("#f59e0b" if risk_value >= 30 else "#38bdf8")
    risk_html = (
        f'<div class="panel"><div class="eyebrow">Deterministic risk assessment</div>'
        f'<div style="display:flex;align-items:baseline;gap:12px;margin:7px 0 10px">'
        f'<span style="font-size:2rem;font-weight:850;color:#f1f7ff">{risk_value}'
        f'<span style="font-size:1rem;color:#91a4bc"> / 100</span></span>'
        f'<span style="color:{risk_color};font-weight:800">{escape(severity_text.upper())}</span></div>'
        f'<div style="height:9px;background:#263a55;border-radius:99px;overflow:hidden">'
        f'<div style="height:9px;width:{risk_value}%;background:{risk_color};border-radius:99px"></div></div>'
        f'<div class="muted" style="margin-top:10px">This is a rule-based triage score, not a probability. '
        f'A low score does not establish that an email is safe.</div></div>'
    )
    st.markdown(risk_html, unsafe_allow_html=True)

    # AI report
    st.markdown('<div class="eyebrow">03 / AI analyst briefing</div>', unsafe_allow_html=True)
    st.markdown("## Investigation findings")
    if report.get("ai_report"):
        with st.container(border=True):
            st.markdown(report["ai_report"])
        st.caption(
            f"Generated using Groq model: "
            f"{os.getenv('GROQ_MODEL', 'openai/gpt-oss-20b')}"
        )
    else:
        st.info(
            report.get("ai_report_error")
            or "AI report is unavailable. The forensic and OSINT results below are still available."
        )

    # Email evidence
    with st.expander(" Email evidence & header analysis", expanded=True):
        left, right = st.columns(2)

        with left:
            st.markdown("**Message details**")
            st.write(f"**Subject:** {evidence.get('subject') or 'Not present'}")
            st.write(f"**From:** {evidence.get('from_address') or 'Not present'}")
            st.write(f"**From domain:** {evidence.get('from_domain') or 'Not found'}")
            st.write(f"**Reply-To:** {evidence.get('reply_to') or 'Not present'}")
            st.write(f"**Return-Path:** {evidence.get('return_path') or 'Not present'}")
            st.write(f"**Message-ID:** {evidence.get('message_id') or 'Not present'}")

        with right:
            st.markdown("**Authentication and routing**")
            st.write(f"**SPF:** {evidence.get('spf_status', 'Not reported')}")
            st.write(
                f"**DKIM:** {evidence.get('dkim_status', 'Not reported')} "
                f"(signature header: "
                f"{'present' if evidence.get('dkim_signature_present') else 'not found'})"
            )
            st.write(f"**DMARC:** {evidence.get('dmarc_status', 'Not reported')}")
            st.write(
                f"**Public IP candidates:** "
                f"{', '.join(evidence.get('received_ips', [])) or 'None found'}"
            )

        warnings = evidence.get("warnings", [])
        if warnings:
            st.markdown("**Forensic cautions**")
            for warning in warnings:
                st.write(f"- {warning}")

    # Risk factors
    st.markdown("## Evidence contributing to risk")
    if report.get("risk_reasons"):
        risk_df = pd.DataFrame(report["risk_reasons"])
        st.dataframe(
            risk_df,
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.info(
            "No configured high-risk signals were observed. "
            "Missing evidence is not proof of safety."
        )

    # OSINT
    with st.expander(" OSINT intelligence observations", expanded=False):
        findings_view = report.get("findings", {}) or {}
        st.json(findings_view, expanded=False)
        st.caption("Raw provider responses are retained here for technical review. A human-readable summary is shown in the AI analyst briefing when supported by returned evidence.")

    # Agent trace
    st.markdown("## Investigation timeline")
    st.caption(
        "This audit trace shows concise decision rationale, action and observed result. "
        "It does not expose hidden model reasoning."
    )
    trace_rows = report.get("trace", [])
    if trace_rows:
        st.dataframe(
            pd.DataFrame(trace_rows),
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.info("No investigation trace is available.")

    # Costs
    with st.expander("▤  Cost & resource evaluation", expanded=False):
        c1, c2, c3, c4 = st.columns(4)
        c1.metric("OSINT budget", f"${costs['budget_usd']:.2f}")
        c2.metric("Estimated OSINT spend", f"${costs['total_cost_usd']:.6f}")
        c3.metric("Budget remaining", f"${costs['budget_remaining_usd']:.6f}")
        c4.metric(
            "Budget status",
            "Within budget" if costs["within_budget"] else "Over budget",
        )

        if cost_rows:
            st.dataframe(
                pd.DataFrame(cost_rows),
                use_container_width=True,
                hide_index=True,
            )
        else:
            st.caption(
                "No external tool call was recorded. External lookups may be disabled "
                "or provider API keys may be missing."
            )

        st.caption(
            "The displayed OSINT cost tracker does not calculate Groq token charges. "
            "Free-tier usage still has quotas, rate limits and operational constraints."
        )

    # Export a formatted, printable PDF report
    try:
        pdf_bytes = build_pdf_report(evidence, report, costs, cost_rows)
        st.download_button(
            "↓  EXPORT PROFESSIONAL INVESTIGATION REPORT (PDF)",
            data=pdf_bytes,
            file_name="MailSleuth_Investigation_Report.pdf",
            mime="application/pdf",
            use_container_width=True,
        )
    except ImportError:
        st.error("PDF export requires ReportLab. Install it with: pip install reportlab")

st.divider()
st.caption(
    "Privacy: email parsing is local. When external enrichment is enabled, only selected IP/domain "
    "indicators are sent to configured providers. The evidence summary is sent to Groq for LLM "
    "report generation when GROQ_API_KEY is configured. Do not analyze confidential email "
    "without authorization."
)
