from pathlib import Path
import json
from datetime import datetime, timezone
import re
import subprocess
import sys
import time

import pandas as pd
import streamlit as st

ROOT = Path(__file__).resolve().parent.parent
RULE_DIR = ROOT / "detection-rules"
SCRIPT_DIR = ROOT / "scripts"
MATRIX = ROOT / "attack-coverage" / "mitre-attack-coverage-matrix.md"

st.set_page_config(
    page_title="Cyberion ThreatShield | SOC Dashboard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# -------------------- DESIGN SYSTEM --------------------

st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap');

html, body, [class*="css"] {
    font-family: 'Inter', sans-serif;
}

.stApp {
    background:
        radial-gradient(ellipse at 10% 0%, #142b50 0%, transparent 38%),
        radial-gradient(ellipse at 95% 15%, #102b3c 0%, transparent 30%),
        #080f1c;
    color: #e8eef8;
}

[data-testid="stSidebar"] {
    background: linear-gradient(180deg, #101d31, #0a1423);
    border-right: 1px solid #20334d;
}

[data-testid="stSidebar"] * {
    color: #dbeafe;
}

.block-container {
    padding-top: 2rem;
    padding-bottom: 3rem;
    max-width: 1500px;
}

.hero {
    background: linear-gradient(120deg, #132b4c, #123b55 55%, #10233e);
    border: 1px solid #285477;
    border-radius: 22px;
    padding: 30px 34px;
    margin-bottom: 25px;
    box-shadow: 0 15px 45px rgba(0,0,0,.25);
}

.hero-kicker {
    color: #55d6ff;
    font-size: 12px;
    font-weight: 800;
    letter-spacing: 3px;
    text-transform: uppercase;
}

.hero h1 {
    color: #ffffff;
    font-size: 34px;
    font-weight: 800;
    margin: 10px 0 8px 0;
}

.hero p {
    color: #b9cce2;
    font-size: 14px;
    margin: 0;
}

.hero-status {
    display: inline-block;
    background: rgba(35, 210, 160, .12);
    color: #5df0bd;
    border: 1px solid rgba(93,240,189,.35);
    padding: 7px 13px;
    border-radius: 30px;
    font-size: 11px;
    font-weight: 700;
    margin-top: 20px;
}

.section-heading {
    color: #f0f6ff;
    font-size: 19px;
    font-weight: 750;
    margin: 24px 0 14px 0;
}

.section-subtitle {
    color: #849ab5;
    font-size: 12px;
    margin-top: -8px;
    margin-bottom: 17px;
}

.metric-card {
    background: linear-gradient(145deg, #15263c, #101d30);
    border: 1px solid #263e5a;
    border-radius: 16px;
    padding: 19px 20px;
    min-height: 125px;
    box-shadow: 0 8px 24px rgba(0,0,0,.15);
}

.metric-label {
    color: #91a7c2;
    font-size: 11px;
    font-weight: 700;
    letter-spacing: 1px;
    text-transform: uppercase;
}

.metric-value {
    color: #ffffff;
    font-size: 31px;
    font-weight: 800;
    margin-top: 12px;
    line-height: 1.1;
}

.metric-note {
    color: #6f91b5;
    font-size: 11px;
    margin-top: 9px;
}

.panel {
    background: linear-gradient(145deg, #14243a, #101c2d);
    border: 1px solid #263c56;
    border-radius: 17px;
    padding: 20px;
    margin-bottom: 15px;
}

.panel-title {
    color: #eaf3ff;
    font-size: 15px;
    font-weight: 700;
    margin-bottom: 5px;
}

.panel-caption {
    color: #8299b5;
    font-size: 11px;
}

.tag {
    display: inline-block;
    padding: 5px 10px;
    border-radius: 20px;
    font-size: 10px;
    font-weight: 800;
    letter-spacing: .4px;
}

.tag-green {
    background: #123b35;
    color: #6aebc0;
    border: 1px solid #236454;
}

.tag-blue {
    background: #173653;
    color: #7acbff;
    border: 1px solid #285778;
}

.tag-orange {
    background: #49321b;
    color: #ffc27a;
    border: 1px solid #77502a;
}

.tag-red {
    background: #48232d;
    color: #ff8b9b;
    border: 1px solid #713442;
}

div[data-testid="stDataFrame"] {
    border: 1px solid #263e5a;
    border-radius: 12px;
    overflow: hidden;
}

.stButton > button {
    background: linear-gradient(100deg, #087fca, #1262b2);
    color: white;
    border: 1px solid #3299df;
    border-radius: 10px;
    min-height: 44px;
    font-weight: 700;
    transition: all .2s ease;
}

.stButton > button:hover {
    background: linear-gradient(100deg, #139be9, #1875cc);
    border-color: #65c8ff;
    color: white;
    transform: translateY(-1px);
}

.stTabs [data-baseweb="tab-list"] {
    gap: 8px;
    background: #101d30;
    border: 1px solid #263c56;
    padding: 7px;
    border-radius: 12px;
}

.stTabs [data-baseweb="tab"] {
    color: #9bb1cc;
    border-radius: 8px;
}

.stTabs [aria-selected="true"] {
    background: #17436a;
    color: #ffffff;
}

/* Consistent dark styling for all Streamlit alerts */
div[data-testid="stAlert"],
div[data-testid="stAlert"] > div {
    background-color: #142b43 !important;
    border: 1px solid #34709a !important;
    border-radius: 12px !important;
    color: #e4edf8 !important;
}

div[data-testid="stAlert"] *,
div[data-testid="stAlert"] p,
div[data-testid="stAlert"] span,
div[data-testid="stAlert"] [data-testid^="stMarkdown"] {
    color: #e4edf8 !important;
    -webkit-text-fill-color: #e4edf8 !important;
    opacity: 1 !important;
}

hr {
    border-color: #223750;
}

footer {
    visibility: hidden;
}

#MainMenu {
    visibility: hidden;
}

/* Fix text visibility in analyst input fields */
.stTextArea textarea,
.stTextInput input {
    color: #f8fafc !important;
    -webkit-text-fill-color: #f8fafc !important;
    background-color: #101d31 !important;
    caret-color: #55d6ff !important;
    opacity: 1 !important;
}

.stTextArea textarea::placeholder {
    color: #91a7c2 !important;
    -webkit-text-fill-color: #91a7c2 !important;
    opacity: 1 !important;
}


[data-testid="stDownloadButton"] button {
    background: linear-gradient(100deg, #087fca, #1262b2) !important;
    color: #ffffff !important;
    border: 1px solid #3299df !important;
    border-radius: 10px !important;
    min-height: 46px !important;
    font-weight: 700 !important;
}
[data-testid="stDownloadButton"] button p {
    color: #ffffff !important;
}
[data-testid="stDownloadButton"] button:hover {
    background: linear-gradient(100deg, #139be9, #1875cc) !important;
    border-color: #65c8ff !important;
}
div[data-testid="stExpander"] {
    background: #101d30 !important;
    border: 1px solid #285477 !important;
    border-radius: 12px !important;
}
div[data-testid="stExpander"] summary,
div[data-testid="stExpander"] summary p {
    color: #e8eef8 !important;
    font-weight: 600 !important;
}


/* GLOBAL DARK THEME TEXT VISIBILITY FIX */
.stApp,
[data-testid="stAppViewContainer"] {
    color: #e8eef8 !important;
}

.stApp h1, .stApp h2, .stApp h3,
.stApp h4, .stApp h5, .stApp h6,
.stApp p, .stApp li, .stApp label,
.stApp span, .stApp div {
    text-shadow: none;
}

.hero h1, .hero h2 {
    color: #ffffff !important;
    -webkit-text-fill-color: #ffffff !important;
}

.section-heading {
    color: #f0f6ff !important;
    -webkit-text-fill-color: #f0f6ff !important;
}

.section-subtitle {
    color: #a9bdd5 !important;
    -webkit-text-fill-color: #a9bdd5 !important;
}

/* Streamlit Markdown headings and text */
[data-testid="stMarkdownContainer"] h1,
[data-testid="stMarkdownContainer"] h2,
[data-testid="stMarkdownContainer"] h3,
[data-testid="stMarkdownContainer"] h4,
[data-testid="stMarkdownContainer"] p,
[data-testid="stMarkdownContainer"] li {
    color: #e8eef8 !important;
    -webkit-text-fill-color: #e8eef8 !important;
}

/* Report preview */
div[data-testid="stExpander"] {
    background: #101d30 !important;
    border: 1px solid #285477 !important;
    border-radius: 12px !important;
}

div[data-testid="stExpander"] summary {
    background: #14243a !important;
    color: #ffffff !important;
}

div[data-testid="stExpander"] summary p,
div[data-testid="stExpander"] summary span {
    color: #ffffff !important;
    -webkit-text-fill-color: #ffffff !important;
}

div[data-testid="stExpander"] [data-testid="stMarkdownContainer"] * {
    color: #e8eef8 !important;
    -webkit-text-fill-color: #e8eef8 !important;
}

/* Download buttons */
[data-testid="stDownloadButton"] button,
[data-testid="stDownloadButton"] button * {
    background-color: #1262b2 !important;
    color: #ffffff !important;
    -webkit-text-fill-color: #ffffff !important;
}

/* Form labels and other controls */
[data-testid="stWidgetLabel"] *,
[data-testid="stCaptionContainer"] * {
    color: #c6d6e9 !important;
    -webkit-text-fill-color: #c6d6e9 !important;
}

/* Table headings */
[data-testid="stDataFrame"] {
    color: #e8eef8 !important;
}

/* Metric cards */
.metric-label, .metric-value, .metric-note,
.panel-title, .panel-caption {
    -webkit-text-fill-color: currentColor !important;
}
\n
/* Evidence and measurement information panels */
.integrity-panel {
    background: linear-gradient(145deg, #142b43, #102033) !important;
    border: 1px solid #34709a !important;
    border-left: 4px solid #55c7f2 !important;
    border-radius: 12px !important;
    padding: 17px 20px !important;
    margin: 12px 0 20px 0 !important;
}
.integrity-panel .integrity-title {
    color: #72d5ff !important;
    font-size: 12px !important;
    font-weight: 800 !important;
    letter-spacing: 1px !important;
    margin-bottom: 9px !important;
}
.integrity-panel p {
    color: #e4edf8 !important;
    -webkit-text-fill-color: #e4edf8 !important;
    font-size: 14px !important;
    line-height: 1.7 !important;
    margin: 5px 0 !important;
}


/* Documented conclusion visibility */
.conclusion-panel {
    background: #142b43 !important;
    border: 1px solid #34709a !important;
    border-left: 4px solid #55c7f2 !important;
    border-radius: 12px !important;
    padding: 17px 20px !important;
    margin: 12px 0 20px 0 !important;
}
.conclusion-title {
    color: #72d5ff !important;
    -webkit-text-fill-color: #72d5ff !important;
    font-size: 12px !important;
    font-weight: 800 !important;
    letter-spacing: 1px !important;
    margin-bottom: 9px !important;
}
.conclusion-panel p {
    color: #e4edf8 !important;
    -webkit-text-fill-color: #e4edf8 !important;
    font-size: 14px !important;
    line-height: 1.7 !important;
    margin: 5px 0 !important;
}

</style>
""", unsafe_allow_html=True)


# -------------------- DATA COLLECTION --------------------

def read_rule(path):
    content = path.read_text(encoding="utf-8", errors="replace")

    def field(name, default="Not specified"):
        match = re.search(
            rf"^{name}:\s*(.*)$",
            content,
            re.MULTILINE
        )
        return match.group(1).strip().strip('"\'') if match else default

    return {
        "Rule": path.name,
        "Title": field("title"),
        "Severity": field("level", "Not specified").lower(),
        "Status": field("status"),
        "Description": field("description")
    }


rule_files = sorted(RULE_DIR.glob("*.yml"))
rules = [read_rule(path) for path in rule_files]
rules_df = pd.DataFrame(rules)

test_files = sorted(SCRIPT_DIR.glob("test_*.py"))

coverage_rows = []
if MATRIX.exists():
    matrix_text = MATRIX.read_text(encoding="utf-8")

    for line in matrix_text.splitlines():
        if not line.startswith("|"):
            continue

        columns = [x.strip() for x in line.strip("|").split("|")]

        if len(columns) < 4:
            continue

        if re.fullmatch(r"T\d{4}(?:\.\d{3})?", columns[0]):
            coverage_rows.append({
                "Technique ID": columns[0],
                "Technique": columns[1],
                "Evidence": columns[2],
                "Coverage Status": columns[3]
            })

coverage_df = pd.DataFrame(coverage_rows)

detected_count = (
    int((coverage_df["Coverage Status"] == "Detected").sum())
    if not coverage_df.empty else 0
)

summary_match = (
    re.search(
        r"Directly detected by existing Sigma rules\s*\|\s*(\d+)",
        matrix_text
    )
    if MATRIX.exists() else None
)

documented_count = int(summary_match.group(1)) if summary_match else None


# -------------------- SIDEBAR --------------------

with st.sidebar:
    st.markdown("## 🛡️ CYBERION")
    st.caption("THREATSHIELD PLATFORM")
    st.markdown("---")

    page = st.radio(
        "NAVIGATION",
        [
            "Overview",
            "Detection Rules",
            "MITRE ATT&CK",
            "SOC Investigation",
            "Validation Center"
        ],
        label_visibility="visible"
    )

    st.markdown("---")
    st.markdown("### SYSTEM INFORMATION")
    st.markdown(
        f'<span class="tag tag-green">LOCAL PROJECT</span>',
        unsafe_allow_html=True
    )
    st.caption(f"Detection rules: {len(rules_df)}")
    st.caption(f"Test scripts: {len(test_files)}")
    st.caption("Engine: Sigma CLI")
    st.caption("Interface: Streamlit")

    st.markdown("---")
    st.caption("Cyberion ThreatShield")
    st.caption("Detection Engineering & Threat Hunting")


# -------------------- HERO --------------------

st.markdown("""
<div class="hero">
    <div class="hero-kicker">◈ SECURITY OPERATIONS CENTER</div>
    <h1>Cyberion ThreatShield</h1>
    <p>Detection Engineering · Threat Hunting · Security Analytics</p>
    <div class="hero-status">● LOCAL PROJECT DASHBOARD</div>
</div>
""", unsafe_allow_html=True)


# -------------------- REUSABLE COMPONENTS --------------------

def metric_card(label, value, note):
    st.markdown(
        f"""
        <div class="metric-card">
            <div class="metric-label">{label}</div>
            <div class="metric-value">{value}</div>
            <div class="metric-note">{note}</div>
        </div>
        """,
        unsafe_allow_html=True
    )


def section(title, subtitle=None):
    st.markdown(
        f'<div class="section-heading">{title}</div>',
        unsafe_allow_html=True
    )
    if subtitle:
        st.markdown(
            f'<div class="section-subtitle">{subtitle}</div>',
            unsafe_allow_html=True
        )


# -------------------- OVERVIEW --------------------

if page == "Overview":

    section("Security Operations Overview",
            "Live inventory and documented project coverage")

    cols = st.columns(4)
    values = [
        ("TOTAL SIGMA RULES", len(rules_df), "Detection rule files"),
        ("TEST SCRIPTS", len(test_files), "Automated Python tests"),
        ("ATT&CK TECHNIQUES", len(coverage_df), "Documented technique entries"),
        ("DIRECT DETECTIONS", detected_count, "Entries marked Detected")
    ]

    for col, (label, value, note) in zip(cols, values):
        with col:
            metric_card(label, value, note)

    # ---------------- PROJECT HEALTH & DELIVERABLE INVENTORY ----------------

    section(
        "Project Health & Deliverables",
        "Live inventory of supporting security research and investigation artifacts"
    )

    def count_project_files(relative_path):
        folder = ROOT / relative_path
        if not folder.exists():
            return 0
        return sum(
            1 for item in folder.rglob("*")
            if item.is_file()
            and item.name != ".gitkeep"
            and "__pycache__" not in item.parts
        )

    health_items = [
        ("INCIDENT CASES", count_project_files("incident-cases"),
         "Documented investigation cases"),
        ("RESPONSE PLAYBOOKS", count_project_files("response-playbooks"),
         "Incident response guides"),
        ("THREAT HUNTS", count_project_files("threat-hunts"),
         "Threat-hunting reports"),
        ("METHODOLOGY DOCS", count_project_files("methodology"),
         "Research and methodology files"),
        ("IOC RESEARCH", count_project_files("ioc-research"),
         "IOC research documents"),
        ("EXECUTIVE REPORTS", count_project_files("reports"),
         "Project reporting documents"),
        ("PRESENTATIONS", count_project_files("presentation"),
         "Presentation deliverables"),
        ("DATASET FILES", count_project_files("datasets"),
         "Stored dataset and supporting files")
    ]

    for start in range(0, len(health_items), 4):
        health_cols = st.columns(4)
        for col, (label, value, note) in zip(
            health_cols, health_items[start:start + 4]
        ):
            with col:
                metric_card(label, value, note)

    st.markdown("""
    <div class="integrity-panel">
        <div class="integrity-title">PROJECT HEALTH NOTE</div>
        <p>These indicators represent files currently present in the
        project repository. File presence does not independently establish
        technical correctness, detection effectiveness, or production readiness.</p>
    </div>
    """, unsafe_allow_html=True)


    # ---------------- PROJECT READINESS & QUALITY SUMMARY ----------------

    section(
        "Project Readiness & Quality Summary",
        "Evidence-based deliverable inventory and validation status"
    )

    readiness_items = [
        ("Sigma detection rules", len(rules_df), 15),
        ("Python test scripts", len(test_files), 15),
        ("ATT&CK technique entries", len(coverage_df), 24),
        ("Incident investigation cases", count_project_files("incident-cases"), 2),
        ("Response playbooks", count_project_files("response-playbooks"), 3),
        ("Threat-hunt reports", count_project_files("threat-hunts"), 2),
        ("Methodology documents", count_project_files("methodology"), 3),
        ("IOC research reports", count_project_files("ioc-research"), 1),
        ("Executive reports", count_project_files("reports"), 1),
        ("Presentations", count_project_files("presentation"), 1),
    ]

    readiness_rows = [
        {
            "Deliverable": name,
            "Observed": observed,
            "Expected": expected,
            "Inventory Check": "MATCH" if observed == expected else "REVIEW"
        }
        for name, observed, expected in readiness_items
    ]

    matched_count = sum(
        row["Inventory Check"] == "MATCH" for row in readiness_rows
    )

    sigma_result = st.session_state.get("sigma_validation_result")
    python_result = st.session_state.get("python_test_result")

    def validation_status(result):
        if result is None:
            return "NOT RUN"
        return "PASS" if result.get("returncode") == 0 else "FAIL"

    readiness_cols = st.columns(3)

    with readiness_cols[0]:
        metric_card(
            "INVENTORY CHECKS",
            f"{matched_count}/{len(readiness_rows)}",
            "Deliverable counts matching project targets"
        )

    with readiness_cols[1]:
        metric_card(
            "SIGMA VALIDATION",
            validation_status(sigma_result),
            "Latest run in this dashboard session"
        )

    with readiness_cols[2]:
        metric_card(
            "PYTHON TEST SUITE",
            validation_status(python_result),
            "Latest run in this dashboard session"
        )

    st.dataframe(
        pd.DataFrame(readiness_rows),
        use_container_width=True,
        hide_index=True
    )

    validation_rows = []
    for label, result in [
        ("Sigma rule validation", sigma_result),
        ("Python automated tests", python_result)
    ]:
        validation_rows.append({
            "Validation": label,
            "Status": validation_status(result),
            "Timestamp (UTC)": (
                result.get("timestamp", "Unavailable")
                if result else "—"
            )
        })

    st.markdown("#### Latest Validation Status")
    st.dataframe(
        pd.DataFrame(validation_rows),
        use_container_width=True,
        hide_index=True
    )

    st.markdown("""
    <div class="integrity-panel">
        <div class="integrity-title">QUALITY AND EVIDENCE LIMITATIONS</div>
        <p>Inventory checks confirm artifact counts, not technical correctness
        or detection effectiveness.</p>
        <p>Detection results are based on available lab and supplied event
        datasets. Production-wide performance has not been established.</p>
        <p>False-positive tuning is documented, but measured production
        false-positive reduction has not been established because sufficient
        benign telemetry is unavailable.</p>
        <p>Optional external EVTX sample validation is not included because
        the external sample dataset is not stored in this repository.</p>
        <p>Validation statuses reflect the latest runs in the current
        dashboard session and may reset in a new session.</p>
    </div>
    """, unsafe_allow_html=True)


    # ================================================================
    # SIX ADVANCED SOC ANALYTICS MODULES
    # ================================================================

    def project_documents(folder):
        directory = ROOT / folder
        if not directory.exists():
            return []
        return sorted(
            item for item in directory.rglob("*")
            if item.is_file()
            and item.name != ".gitkeep"
            and "__pycache__" not in item.parts
        )

    def document_inventory(folder, title, description):
        files = project_documents(folder)
        st.markdown(f"#### {title}")
        st.caption(description)

        if files:
            inventory = pd.DataFrame([
                {
                    "Artifact": item.name,
                    "Format": item.suffix.lower() or "File",
                    "Location": str(item.relative_to(ROOT))
                }
                for item in files
            ])
            st.dataframe(
                inventory,
                use_container_width=True,
                hide_index=True
            )
        else:
            st.info("No project artifacts found in this directory.")

        return files

    # 1. SOC ANALYST INVESTIGATION METRICS
    section(
        "SOC Analyst Investigation Metrics",
        "Inventory of documented incident investigations"
    )

    case_files = document_inventory(
        "incident-cases",
        "Incident Case Register",
        "Documented investigation case files"
    )

    soc_cols = st.columns(3)
    with soc_cols[0]:
        metric_card("DOCUMENTED CASES", len(case_files),
                    "Investigation case files")
    with soc_cols[1]:
        metric_card("HIGH-PRIORITY CASES", 1 if case_files else 0,
                    "CASE-001 is documented as high priority")
    with soc_cols[2]:
        metric_card("CASE REPORTS", len(case_files),
                    "Available case documents")

    # 2. DETECTION RULE PERFORMANCE
    section(
        "Detection Rule Performance",
        "Rule inventory and available automated test evidence"
    )

    rule_perf_cols = st.columns(3)
    with rule_perf_cols[0]:
        metric_card("RULE FILES", len(rules_df),
                    "Available Sigma detection rules")
    with rule_perf_cols[1]:
        metric_card("TEST FILES", len(test_files),
                    "Available Python test scripts")
    with rule_perf_cols[2]:
        metric_card("DIRECT ATT&CK DETECTIONS", detected_count,
                    "Documented detected technique entries")

    st.markdown("""
    <div class="integrity-panel">
        <div class="integrity-title">PERFORMANCE INTERPRETATION</div>
        <p>Rule and test-file counts describe project inventory.
        They do not establish per-rule precision, recall, F1 score,
        or production detection effectiveness.</p>
    </div>
    """, unsafe_allow_html=True)

    # 3. THREAT HUNTING ANALYTICS
    section(
        "Threat Hunting Analytics",
        "Documented threat-hunting research and investigation outputs"
    )

    hunt_files = document_inventory(
        "threat-hunts",
        "Threat Hunt Register",
        "Available threat-hunting reports"
    )

    hunt_col1, hunt_col2 = st.columns(2)
    with hunt_col1:
        metric_card("HUNT REPORTS", len(hunt_files),
                    "Stored threat-hunting reports")
    with hunt_col2:
        metric_card("HUNT EVIDENCE FILES", len(hunt_files),
                    "Report artifacts available for review")

    # 4. IOC INTELLIGENCE DASHBOARD
    section(
        "IOC Intelligence Dashboard",
        "Inventory of documented indicator research"
    )

    ioc_files = document_inventory(
        "ioc-research",
        "IOC Research Register",
        "Available indicator-of-compromise research documents"
    )

    ioc_col1, ioc_col2 = st.columns(2)
    with ioc_col1:
        metric_card("IOC RESEARCH DOCUMENTS", len(ioc_files),
                    "Available research files")
    with ioc_col2:
        metric_card("RESEARCH DIRECTORY", "AVAILABLE" if ioc_files else "EMPTY",
                    "Local project artifact status")

    # 5. INCIDENT RESPONSE TRACKING
    section(
        "Incident Response Tracking",
        "Inventory of documented response procedures"
    )

    playbook_files = document_inventory(
        "response-playbooks",
        "Incident Response Playbook Register",
        "Available incident response guides"
    )

    response_cols = st.columns(3)
    with response_cols[0]:
        metric_card("RESPONSE PLAYBOOKS", len(playbook_files),
                    "Documented response procedures")
    with response_cols[1]:
        metric_card("INVESTIGATION CASES", len(case_files),
                    "Related incident case documents")
    with response_cols[2]:
        metric_card("RESPONSE DOCUMENTS",
                    len(playbook_files) + len(case_files),
                    "Cases and playbooks combined")

    # 6. FINAL EXECUTIVE DASHBOARD
    section(
        "Executive Project Dashboard",
        "Consolidated project deliverables and documented technical scope"
    )

    executive_items = [
        ("Sigma detection rules", len(rules_df)),
        ("Python test scripts", len(test_files)),
        ("ATT&CK technique entries", len(coverage_df)),
        ("Directly detected techniques", detected_count),
        ("Incident investigation cases", len(case_files)),
        ("Threat-hunt reports", len(hunt_files)),
        ("Response playbooks", len(playbook_files)),
        ("IOC research documents", len(ioc_files)),
        ("Methodology documents", count_project_files("methodology")),
        ("Executive reports", count_project_files("reports")),
        ("Presentations", count_project_files("presentation"))
    ]

    executive_df = pd.DataFrame(
        executive_items,
        columns=["Project Deliverable", "Documented Count"]
    )

    st.dataframe(
        executive_df,
        use_container_width=True,
        hide_index=True
    )

    total_artifacts = sum(value for _, value in executive_items)

    executive_cols = st.columns(3)
    with executive_cols[0]:
        metric_card("DELIVERABLE CATEGORIES", len(executive_items),
                    "Tracked project indicators")
    with executive_cols[1]:
        metric_card("DOCUMENTED COUNTS", total_artifacts,
                    "Combined inventory count; not unique file count")
    with executive_cols[2]:
        metric_card("PROJECT PRESENTATION",
                    "AVAILABLE" if count_project_files("presentation") else "MISSING",
                    "Final presentation artifact")

    st.markdown("""
    <div class="integrity-panel">
        <div class="integrity-title">EXECUTIVE SCOPE AND LIMITATIONS</div>
        <p>Cyberion ThreatShield is a local detection engineering,
        threat hunting, and SOC investigation project.</p>
        <p>Displayed counts represent documented project artifacts and
        technique mappings. They are not production SOC performance metrics.</p>
        <p>Validation, detection effectiveness, and false-positive reduction
        must be assessed using their respective test results and evidence.
        Production-wide effectiveness has not been established.</p>
    </div>
    """, unsafe_allow_html=True)


    # ================================================================
    # SECURITY OPERATIONS COMMAND CENTER
    # ================================================================


    # ================================================================
    # THREAT INTELLIGENCE AND IOC EXPLORER
    # ================================================================

    section(
        "Threat Intelligence & IOC Explorer",
        "Search documented threat indicators and inspect their evidence sources"
    )

    import ipaddress

    @st.cache_data(show_spinner=False)
    def load_ioc_evidence():
        evidence = []
        excluded = {".git", ".venv", "__pycache__", "node_modules"}

        for file_path in ROOT.rglob("*"):
            if not file_path.is_file():
                continue
            if any(part in excluded for part in file_path.parts):
                continue
            if file_path.suffix.lower() not in {
                ".md", ".txt", ".csv", ".json", ".yml", ".yaml"
            }:
                continue

            try:
                content = file_path.read_text(
                    encoding="utf-8", errors="ignore"
                )
            except OSError:
                continue

            if not content.strip():
                continue

            for line_number, line in enumerate(content.splitlines(), 1):
                if re.search(
                    r"\b(IOC|indicator|hash|SHA256|MD5|IP address|"
                    r"domain|malicious|suspicious|payload|"
                    r"command.?line|file path)\b",
                    line,
                    re.IGNORECASE
                ):
                    evidence.append({
                        "Source": str(file_path.relative_to(ROOT)),
                        "Line": line_number,
                        "Evidence": line.strip()[:500]
                    })

        return evidence

    ioc_evidence = load_ioc_evidence()
    ioc_df = pd.DataFrame(ioc_evidence)

    search_col, category_col = st.columns([2, 1])

    with search_col:
        ioc_query = st.text_input(
            "Search threat intelligence evidence",
            placeholder="Search an IOC, hash, IP, domain, tool or keyword..."
        )

    with category_col:
        ioc_category = st.selectbox(
            "Evidence category",
            [
                "All evidence",
                "IP addresses",
                "Domains",
                "File hashes",
                "URLs",
                "Other evidence"
            ]
        )

    def classify_ioc(text_value):
        value = str(text_value).strip()

        if re.search(r"""(?i)https?://[^\s\[\]<>"']+""", value):
            return "URLs"

        hash_pattern = r"(?i)(?<![a-f0-9])(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})(?![a-f0-9])"
        if re.search(hash_pattern, value):
            return "File hashes"

        for candidate in re.findall(
            r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])",
            value
        ):
            try:
                ipaddress.ip_address(candidate)
                return "IP addresses"
            except ValueError:
                continue

        domain_pattern = (
            r"(?i)(?<![@\w-])"
            r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
            r"[a-z]{2,63}(?![\w-])"
        )
        if re.search(domain_pattern, value):
            return "Domains"

        return "Other evidence"

    if not ioc_df.empty:
        ioc_df["Category"] = ioc_df["Evidence"].apply(classify_ioc)

        filtered_ioc = ioc_df.copy()

        if ioc_query.strip():
            mask = (
                filtered_ioc["Evidence"].str.contains(
                    ioc_query.strip(), case=False, regex=False, na=False
                )
                | filtered_ioc["Source"].str.contains(
                    ioc_query.strip(), case=False, regex=False, na=False
                )
            )
            filtered_ioc = filtered_ioc[mask]

        if ioc_category != "All evidence":
            filtered_ioc = filtered_ioc[
                filtered_ioc["Category"] == ioc_category
            ]

        metric_cols = st.columns(3)

        with metric_cols[0]:
            metric_card("EVIDENCE ENTRIES", len(ioc_df),
                        "Keyword-matched source lines")

        with metric_cols[1]:
            metric_card("SOURCE FILES", ioc_df["Source"].nunique(),
                        "Files containing evidence")

        with metric_cols[2]:
            metric_card("SEARCH RESULTS", len(filtered_ioc),
                        "Current filter matches")

        st.markdown("#### Evidence Category Distribution")

        category_counts = (
            ioc_df["Category"]
            .value_counts()
            .rename_axis("Category")
            .reset_index(name="Evidence Entries")
        )

        st.bar_chart(
            category_counts.set_index("Category"),
            y="Evidence Entries"
        )

        st.markdown("#### Search Results")

        if filtered_ioc.empty:
            st.info("No evidence matches the current search and category.")
        else:
            st.dataframe(
                filtered_ioc[
                    ["Category", "Source", "Line", "Evidence"]
                ],
                use_container_width=True,
                hide_index=True
            )

        st.caption(
            "Evidence entries are source lines containing threat-related "
            "keywords. They are not automatically verified malicious IOCs."
        )
    else:
        st.info(
            "No keyword-matched threat intelligence evidence was found "
            "in the available project text files."
        )

    st.markdown("""
    <div class="integrity-panel">
        <div class="integrity-title">THREAT INTELLIGENCE DATA INTEGRITY</div>
        <p>This explorer indexes evidence already documented in project files.
        It does not query external threat feeds, perform reputation checks,
        or establish that an indicator is malicious.</p>
    </div>
    """, unsafe_allow_html=True)


    # ================================================================
    # ADVANCED DETECTION ENGINEERING WORKBENCH
    # ================================================================

    section(
        "Advanced Detection Engineering Workbench",
        "Explore, filter and review the project's Sigma detection inventory"
    )

    workbench_df = rules_df.copy() if isinstance(rules_df, pd.DataFrame) else pd.DataFrame()

    if not workbench_df.empty:
        def find_workbench_column(candidates):
            for candidate in candidates:
                for existing in workbench_df.columns:
                    if str(existing).strip().lower() == candidate.lower():
                        return existing
            return None

        rule_name_col = find_workbench_column(
            ["Rule", "Rule Name", "Title", "Name", "Filename", "File"]
        )
        severity_col = find_workbench_column(
            ["Severity", "Level", "Rule Severity"]
        )
        technique_col = find_workbench_column(
            ["ATT&CK", "ATT&CK Technique", "Technique", "Technique ID",
             "MITRE Technique", "Tags"]
        )
        status_col = find_workbench_column(
            ["Status", "Rule Status", "Lifecycle", "Validation Status"]
        )

        if rule_name_col is None:
            workbench_df["Rule Reference"] = [
                f"Detection Rule {i + 1}" for i in range(len(workbench_df))
            ]
            rule_name_col = "Rule Reference"

        workbench_search_col, workbench_severity_col = st.columns([2, 1])

        with workbench_search_col:
            workbench_query = st.text_input(
                "Search detection rules",
                placeholder="Search rule name, technique or keyword..."
            )

        with workbench_severity_col:
            if severity_col is not None:
                severity_options = ["All severities"] + sorted(
                    workbench_df[severity_col]
                    .fillna("Not specified").astype(str).unique().tolist()
                )
            else:
                severity_options = ["All severities", "Not specified"]

            selected_severity = st.selectbox(
                "Filter by severity",
                severity_options,
                key="workbench_severity_filter"
            )

        filtered_rules = workbench_df.copy()

        if workbench_query.strip():
            searchable_columns = [
                col for col in [
                    rule_name_col, severity_col, technique_col, status_col
                ] if col is not None
            ]
            search_mask = False
            for col in searchable_columns:
                search_mask = search_mask | filtered_rules[col].astype(
                    str
                ).str.contains(
                    workbench_query.strip(),
                    case=False,
                    regex=False,
                    na=False
                )
            filtered_rules = filtered_rules[search_mask]

        if selected_severity != "All severities" and severity_col is not None:
            filtered_rules = filtered_rules[
                filtered_rules[severity_col].fillna(
                    "Not specified"
                ).astype(str) == selected_severity
            ]

        wb_cols = st.columns(4)

        with wb_cols[0]:
            metric_card("TOTAL RULES", len(workbench_df),
                        "Detection inventory")

        with wb_cols[1]:
            metric_card("FILTERED RULES", len(filtered_rules),
                        "Current search results")

        with wb_cols[2]:
            metric_card(
                "SEVERITY LEVELS",
                workbench_df[severity_col].nunique()
                if severity_col is not None else 0,
                "Distinct recorded values"
            )

        with wb_cols[3]:
            metric_card(
                "ATT&CK TECHNIQUES",
                len(coverage_df),
                f"{detected_count} directly detected; separate coverage register"
            )

        st.markdown("#### Detection Rule Inventory")

        display_columns = [
            col for col in [
                rule_name_col, severity_col, technique_col, status_col
            ] if col is not None
        ]

        for col in workbench_df.columns:
            if col not in display_columns and len(display_columns) < 8:
                display_columns.append(col)

        st.dataframe(
            filtered_rules[display_columns],
            use_container_width=True,
            hide_index=True
        )

        st.markdown("#### Individual Rule Details")

        if not filtered_rules.empty:
            selected_rule = st.selectbox(
                "Select a detection rule",
                filtered_rules[rule_name_col].astype(str).tolist(),
                key="workbench_selected_rule"
            )

            selected_row = filtered_rules[
                filtered_rules[rule_name_col].astype(str) == selected_rule
            ].iloc[0]

            detail_cols = st.columns(2)

            with detail_cols[0]:
                st.markdown("**Rule metadata**")
                for col in display_columns:
                    st.write(f"**{col}:** {selected_row[col]}")

            with detail_cols[1]:
                st.markdown("**Validation information**")
                sigma_result = st.session_state.get(
                    "sigma_validation_result"
                )
                if sigma_result is None:
                    st.info(
                        "Sigma validation has not been run in this session."
                    )
                elif sigma_result.get("returncode") == 0:
                    st.success(
                        "Latest project-wide Sigma validation passed."
                    )
                else:
                    st.warning(
                        "Latest project-wide Sigma validation did not pass."
                    )

                st.caption(
                    "Project-wide validation does not independently prove "
                    "that this individual rule detects every relevant event."
                )
        else:
            st.info("No rules match the selected filters.")

        st.markdown("#### Detection Test Script Inventory")

        workbench_test_files = sorted(
            p for p in SCRIPT_DIR.rglob("test_*.py")
            if p.is_file()
        ) if SCRIPT_DIR.exists() else []

        if workbench_test_files:
            test_inventory = pd.DataFrame([
                {
                    "Test Script": p.name,
                    "Location": str(p.relative_to(ROOT))
                }
                for p in workbench_test_files
            ])
            st.metric(
                "Discovered Python Test Scripts",
                len(workbench_test_files)
            )
            st.dataframe(
                test_inventory,
                use_container_width=True,
                hide_index=True
            )
        else:
            st.info("No Python test scripts were found under the configured scripts directory.")

        st.download_button(
            "Download filtered detection inventory (CSV)",
            data=filtered_rules.to_csv(index=False).encode("utf-8"),
            file_name="Cyberion_ThreatShield_Detection_Inventory.csv",
            mime="text/csv",
            use_container_width=True
        )

        st.caption(
            "Test scripts are listed as project artifacts. Their presence "
            "does not establish individual rule coverage or detection accuracy."
        )

    else:
        st.warning(
            "The detection-rule inventory is empty or unavailable. "
            "Check the rule-loading section before using this workbench."
        )


    # ================================================================
    # INCIDENT RESPONSE AND CASE MANAGEMENT CENTER
    # ================================================================

    section(
        "Incident Response & Case Management Center",
        "Track documented investigations, priorities, ownership and response history"
    )

    case_directory = ROOT / "incident-cases"
    case_state_file = ROOT / "dashboard" / ".local" / "response_center.json"
    case_state_file.parent.mkdir(parents=True, exist_ok=True)

    try:
        case_state = json.loads(case_state_file.read_text(encoding="utf-8"))
        if not isinstance(case_state, dict):
            case_state = {}
    except (OSError, ValueError):
        case_state = {}

    case_documents = sorted(
        p for p in case_directory.rglob("*")
        if p.is_file() and p.suffix.lower() in {".md", ".txt"}
    ) if case_directory.exists() else []

    case_records = []

    for case_file in case_documents:
        relative_path = str(case_file.relative_to(ROOT))
        try:
            case_text = case_file.read_text(
                encoding="utf-8", errors="ignore"
            )
        except OSError:
            case_text = ""

        headings = re.findall(
            r"(?m)^#{1,3}\s+(.+)$", case_text
        )
        case_title = headings[0].strip() if headings else case_file.stem

        saved = case_state.get(relative_path, {})
        if not isinstance(saved, dict):
            saved = {}

        case_records.append({
            "id": relative_path,
            "title": case_title,
            "source": relative_path,
            "priority": saved.get(
                "priority",
                (
                    match.group(1)
                    if (match := re.search(
                        r"(?im)^\s*(?:[-*]\s*)?(?:\*\*)?(?:Severity|Priority)(?:\*\*)?\s*:\s*(Critical|High|Medium|Low)\b",
                        case_text
                    ))
                    else "Medium"
                )
            ),
            "status": saved.get("status", "Open"),
            "analyst": saved.get("analyst", "Unassigned"),
            "history": saved.get("history", [])
        })

    response_metrics = st.columns(4)

    with response_metrics[0]:
        metric_card("DOCUMENTED CASES", len(case_records),
                    "Available case documents")

    with response_metrics[1]:
        metric_card("OPEN CASES",
                    sum(c["status"] == "Open" for c in case_records),
                    "Current tracked status")

    with response_metrics[2]:
        metric_card("HIGH PRIORITY",
                    sum(c["priority"] == "High" for c in case_records),
                    "Assigned case priority")

    with response_metrics[3]:
        metric_card("CLOSED CASES",
                    sum(c["status"] == "Closed" for c in case_records),
                    "Current tracked status")

    if case_records:
        case_labels = {
            f'{c["title"]} ({Path(c["source"]).name})': c
            for c in case_records
        }

        selected_case_label = st.selectbox(
            "Select an incident case",
            list(case_labels.keys()),
            key="response_center_selected_case"
        )
        selected_case = case_labels[selected_case_label]

        st.markdown("#### Case Management")

        edit_cols = st.columns(3)

        with edit_cols[0]:
            new_priority = st.selectbox(
                "Case priority",
                ["Critical", "High", "Medium", "Low"],
                index=["Critical", "High", "Medium", "Low"].index(
                    selected_case["priority"]
                ) if selected_case["priority"] in
                ["Critical", "High", "Medium", "Low"] else 2,
                key="response_case_priority"
            )

        with edit_cols[1]:
            new_status = st.selectbox(
                "Investigation status",
                ["Open", "In Progress", "Under Review", "Closed"],
                index=["Open", "In Progress", "Under Review", "Closed"].index(
                    selected_case["status"]
                ) if selected_case["status"] in
                ["Open", "In Progress", "Under Review", "Closed"] else 0,
                key="response_case_status"
            )

        with edit_cols[2]:
            new_analyst = st.text_input(
                "Assigned analyst",
                value=selected_case["analyst"],
                key="response_case_analyst"
            )

        response_note = st.text_area(
            "Response activity / investigation note",
            placeholder="Record an investigation update, review decision or response action...",
            key="response_case_note"
        )

        if st.button(
            "Save Case Update",
            type="primary",
            key="save_response_case"
        ):
            previous = case_state.get(selected_case["id"], {})
            if not isinstance(previous, dict):
                previous = {}

            history = previous.get("history", [])
            if not isinstance(history, list):
                history = []

            history.append({
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "priority": new_priority,
                "status": new_status,
                "analyst": new_analyst.strip() or "Unassigned",
                "note": response_note.strip() or "Case metadata updated."
            })

            case_state[selected_case["id"]] = {
                "priority": new_priority,
                "status": new_status,
                "analyst": new_analyst.strip() or "Unassigned",
                "history": history
            }

            case_state_file.write_text(
                json.dumps(case_state, indent=2),
                encoding="utf-8"
            )
            st.success("Case update saved locally.")
            st.rerun()

        st.markdown("#### Investigation Source")

        source_file = ROOT / selected_case["source"]
        try:
            source_preview = source_file.read_text(
                encoding="utf-8", errors="ignore"
            )
            st.caption(f"Source: {selected_case['source']}")
            with st.expander("View documented case summary", expanded=True):
                st.markdown(source_preview[:12000])
        except OSError:
            st.warning("The selected case document could not be read.")

        st.markdown("#### Response Timeline")

        selected_history = selected_case["history"]
        if selected_history:
            timeline_rows = [
                {
                    "Timestamp (UTC)": item.get("timestamp", ""),
                    "Priority": item.get("priority", ""),
                    "Status": item.get("status", ""),
                    "Analyst": item.get("analyst", ""),
                    "Activity": item.get("note", "")
                }
                for item in selected_history
                if isinstance(item, dict)
            ]
            st.dataframe(
                pd.DataFrame(timeline_rows).iloc[::-1],
                use_container_width=True,
                hide_index=True
            )
        else:
            st.info("No response updates have been recorded for this case.")

        st.markdown("#### Case Register")

        register_df = pd.DataFrame([
            {
                "Case": c["title"],
                "Priority": c["priority"],
                "Status": c["status"],
                "Analyst": c["analyst"],
                "Source": c["source"]
            }
            for c in case_records
        ])

        st.dataframe(
            register_df,
            use_container_width=True,
            hide_index=True
        )

        st.download_button(
            "Export Case Register (CSV)",
            data=register_df.to_csv(index=False).encode("utf-8"),
            file_name="Cyberion_Incident_Case_Register.csv",
            mime="text/csv"
        )

    else:
        st.info(
            "No Markdown or text incident case documents were found "
            "under the incident-cases directory."
        )

    st.markdown("""
    <div class="integrity-panel">
        <div class="integrity-title">CASE MANAGEMENT SCOPE</div>
        <p>Case updates are stored locally in the dashboard directory.
        They are separate from the original investigation documents.</p>
        <p>This is a local project workbench, not a live ticketing,
        incident orchestration or enterprise case-management service.</p>
    </div>
    """, unsafe_allow_html=True)

    section(
        "Security Operations Command Center",
        "Unified security monitoring, investigation and response overview"
    )

    command_center_cases = count_project_files("incident-cases")
    command_center_hunts = count_project_files("threat-hunts")
    command_center_playbooks = count_project_files("response-playbooks")
    command_center_rules = len(rules_df)

    command_cols = st.columns(4)

    with command_cols[0]:
        metric_card("DETECTION RULES", command_center_rules,
                    "Available Sigma rules")

    with command_cols[1]:
        metric_card("INCIDENT CASES", command_center_cases,
                    "Documented investigations")

    with command_cols[2]:
        metric_card("THREAT HUNTS", command_center_hunts,
                    "Documented hunt reports")

    with command_cols[3]:
        metric_card("RESPONSE PLAYBOOKS", command_center_playbooks,
                    "Documented response guides")

    command_left, command_right = st.columns(2)

    with command_left:
        st.markdown("#### Alert Severity Overview")

        if not rules_df.empty and "Severity" in rules_df.columns:
            severity_summary = (
                rules_df["Severity"]
                .fillna("Not specified")
                .value_counts()
                .rename_axis("Severity")
                .reset_index(name="Rule Count")
            )

            st.bar_chart(
                severity_summary.set_index("Severity"),
                y="Rule Count"
            )
        else:
            st.info("No detection-rule severity data is available.")

    with command_right:
        st.markdown("#### Security Operations Workload")

        workload_df = pd.DataFrame([
            {"Workload": "Detection rules", "Artifacts": command_center_rules},
            {"Workload": "Incident cases", "Artifacts": command_center_cases},
            {"Workload": "Threat hunts", "Artifacts": command_center_hunts},
            {"Workload": "Response playbooks", "Artifacts": command_center_playbooks}
        ])

        st.bar_chart(
            workload_df.set_index("Workload"),
            y="Artifacts"
        )

    st.markdown("#### Operations Navigation")

    navigation_cols = st.columns(5)

    navigation_items = [
        ("Detection Rules", "Review Sigma rules"),
        ("MITRE ATT&CK", "Review technique mappings"),
        ("SOC Investigation", "Review incident cases"),
        ("Validation Center", "Run project validation"),
        ("Overview", "Return to command center")
    ]

    for col, (destination, description) in zip(
        navigation_cols, navigation_items
    ):
        with col:
            st.markdown(f"**{destination}**")
            st.caption(description)

    st.markdown("""
    <div class="integrity-panel">
        <div class="integrity-title">COMMAND CENTER SCOPE</div>
        <p>This is a local project-level SOC overview using documented
        detection rules and investigation artifacts.</p>
        <p>It does not represent a live SIEM, real-time alert feed,
        active endpoint monitoring service, or automated incident response system.</p>
    </div>
    """, unsafe_allow_html=True)

    section("Detection Landscape",
            "Severity distribution and rule status")

    left, right = st.columns([1, 1])

    with left:
        st.markdown('<div class="panel">', unsafe_allow_html=True)
        st.markdown('<div class="panel-title">Rule Severity</div>',
                    unsafe_allow_html=True)

        if not rules_df.empty:
            severity = (
                rules_df["Severity"]
                .value_counts()
                .rename_axis("Severity")
                .reset_index(name="Rules")
            )
            st.bar_chart(
                severity.set_index("Severity"),
                y="Rules"
            )
        st.markdown('</div>', unsafe_allow_html=True)

    with right:
        st.markdown('<div class="panel">', unsafe_allow_html=True)
        st.markdown('<div class="panel-title">Rule Lifecycle Status</div>',
                    unsafe_allow_html=True)

        if not rules_df.empty:
            statuses = (
                rules_df["Status"]
                .value_counts()
                .rename_axis("Status")
                .reset_index(name="Rules")
            )
            st.bar_chart(
                statuses.set_index("Status"),
                y="Rules"
            )
        st.markdown('</div>', unsafe_allow_html=True)

    section("ATT&CK Coverage Snapshot",
            "Coverage categories extracted from the project matrix")

    if not coverage_df.empty:
        counts = (
            coverage_df["Coverage Status"]
            .value_counts()
            .rename_axis("Category")
            .reset_index(name="Entries")
        )
        st.bar_chart(counts.set_index("Category"), y="Entries")

    if documented_count is not None and documented_count != detected_count:
        st.warning(
            f"Documentation review required: summary reports "
            f"{documented_count} directly detected entries, while the "
            f"table contains {detected_count}."
        )


    # ---------------- DETECTION COVERAGE & MITRE ANALYTICS ----------------

    section(
        "Detection Coverage & MITRE Analytics",
        "Quantified technique coverage and documented detection evidence"
    )

    total_techniques = len(coverage_df)
    direct_detection_rate = (
        detected_count / total_techniques * 100
        if total_techniques else 0
    )

    analytics_cols = st.columns(4)

    with analytics_cols[0]:
        metric_card("SIGMA RULES", len(rules_df),
                    "Available detection rule files")

    with analytics_cols[1]:
        metric_card("TEST SCRIPTS", len(test_files),
                    "Available automated test scripts")

    with analytics_cols[2]:
        metric_card("ATT&CK TECHNIQUES", total_techniques,
                    "Documented technique entries")

    with analytics_cols[3]:
        metric_card("DIRECT DETECTIONS", detected_count,
                    "Entries marked Detected")

    st.markdown("#### ATT&CK Coverage Distribution")

    if not coverage_df.empty:
        coverage_summary = (
            coverage_df["Coverage Status"]
            .fillna("Unspecified")
            .value_counts()
            .rename_axis("Coverage Status")
            .reset_index(name="Technique Entries")
        )

        chart_col, detail_col = st.columns([1, 1])

        with chart_col:
            st.bar_chart(
                coverage_summary.set_index("Coverage Status"),
                y="Technique Entries"
            )

        with detail_col:
            st.dataframe(
                coverage_summary,
                use_container_width=True,
                hide_index=True
            )

        st.markdown("#### Documented Technique Register")
        st.dataframe(
            coverage_df[
                ["Technique ID", "Technique", "Coverage Status", "Evidence"]
            ],
            use_container_width=True,
            hide_index=True
        )
    else:
        st.info("No ATT&CK technique entries found in the coverage matrix.")


    # ---------------- RULE TEST EXECUTION ANALYTICS ----------------

    section(
        "Rule Test Execution Analytics",
        "Individual automated test-script outcomes from the latest validation run"
    )

    test_result = st.session_state.get("python_test_result")
    test_rows = []

    if test_result:
        raw_rows = test_result.get("rows", [])

        for item in raw_rows:
            if isinstance(item, dict):
                status = str(item.get("Status", item.get("status", "UNKNOWN"))).upper()
                duration = item.get("Duration", item.get("duration", 0))
                name = item.get("Test", item.get("name", item.get("test", "Unknown")))
            elif isinstance(item, (tuple, list)) and len(item) >= 3:
                status, duration, name = item[0], item[1], item[2]
                status = str(status).upper()
            else:
                continue

            try:
                duration = float(str(duration).replace("s", "").strip())
            except (TypeError, ValueError):
                duration = 0.0

            test_rows.append({
                "Test Script": str(name),
                "Status": status,
                "Duration (seconds)": round(duration, 3)
            })

        if not test_rows:
            raw_output = test_result.get("output", "")
            matches = re.findall(
                r"^(PASS|FAIL|TIMEOUT|ERROR)\s+\|\s+([\d.]+)s\s+\|\s+(.+)$",
                raw_output,
                re.MULTILINE
            )

            for status, duration, name in matches:
                test_rows.append({
                    "Test Script": name.strip(),
                    "Status": status,
                    "Duration (seconds)": float(duration)
                })

    if test_rows:
        test_df = pd.DataFrame(test_rows)

        passed_tests = int((test_df["Status"] == "PASS").sum())
        failed_tests = int((test_df["Status"] != "PASS").sum())
        total_tests = len(test_df)

        test_cols = st.columns(4)

        with test_cols[0]:
            metric_card("EXECUTED TESTS", total_tests,
                        "Tests in the latest recorded run")

        with test_cols[1]:
            metric_card("PASSED TESTS", passed_tests,
                        "Successful test-script executions")

        with test_cols[2]:
            metric_card("NON-PASS TESTS", failed_tests,
                        "Failed, timed out, or errored")

        with test_cols[3]:
            metric_card(
                "EXECUTION SUCCESS",
                f"{passed_tests / total_tests * 100:.1f}%" if total_tests else "0%",
                "Successful executions, not detection accuracy"
            )

        st.markdown("#### Individual Test Results")

        st.dataframe(
            test_df.sort_values(
                ["Status", "Test Script"],
                ascending=[True, True]
            ),
            use_container_width=True,
            hide_index=True
        )

        st.markdown("#### Test Execution Duration")

        duration_df = test_df[
            ["Test Script", "Duration (seconds)"]
        ].set_index("Test Script")

        st.bar_chart(duration_df, y="Duration (seconds)")

    else:
        st.info(
            "Individual test results are not available in this dashboard "
            "session. Run the Python Test Suite in Validation Center "
            "to populate this section."
        )

    st.markdown("""
    <div class="integrity-panel">
        <div class="integrity-title">TESTING INTERPRETATION</div>
        <p>These results describe automated test-script execution.
        A passing test does not independently establish detection precision,
        recall, or real-world threat detection effectiveness.</p>
        <p>Individual test scripts are displayed by their actual filenames.
        They are not presented as independently verified rule-level
        detection accuracy measurements.</p>
    </div>
    """, unsafe_allow_html=True)

    st.markdown("""
    <div class="integrity-panel">
        <div class="integrity-title">DETECTION MEASUREMENT NOTE</div>
        <p>Direct detection entries are counted from the documented ATT&CK
        matrix. This count is not measured precision, recall, F1 score,
        or production detection effectiveness.</p>
        <p>Test-script inventory is separate from successful test execution.
        Refer to Validation Center for the latest execution results.</p>
        <p>Technique mappings reflect documented project evidence and do not
        establish complete MITRE ATT&CK coverage.</p>
    </div>
    """, unsafe_allow_html=True)

    st.markdown("""
    <div class="integrity-panel">
        <div class="integrity-title">EVIDENCE NOTE</div>
        <p>Rule matches and test execution do not independently prove
        malicious activity or detection accuracy.</p>
    </div>
    """, unsafe_allow_html=True)


# -------------------- DETECTION RULES --------------------

elif page == "Detection Rules":

    section("Detection Rule Repository",
            "Explore the Sigma rules included in this project")

    if not rules_df.empty:
        selected_severity = st.multiselect(
            "Filter by severity",
            sorted(rules_df["Severity"].unique()),
            default=sorted(rules_df["Severity"].unique())
        )

        filtered = rules_df[
            rules_df["Severity"].isin(selected_severity)
        ]

        st.markdown(
            f'<span class="tag tag-blue">{len(filtered)} RULES DISPLAYED</span>',
            unsafe_allow_html=True
        )

        st.dataframe(
            filtered[["Rule", "Title", "Severity", "Status", "Description"]],
            use_container_width=True,
            hide_index=True,
            height=520
        )

        st.download_button(
            "⬇ Export Rule Inventory CSV",
            filtered.to_csv(index=False).encode("utf-8"),
            file_name="cyberion_detection_rules.csv",
            mime="text/csv"
        )


# -------------------- MITRE ATT&CK --------------------

elif page == "MITRE ATT&CK":

    section("MITRE ATT&CK Coverage",
            "Technique-level mapping from the documented coverage matrix")

    if not coverage_df.empty:
        cols = st.columns(5)

        category_values = [
            ("DETECTED", int((coverage_df["Coverage Status"] == "Detected").sum())),
            ("PARENT MAPPINGS", int((coverage_df["Coverage Status"] == "Parent mapping").sum())),
            ("INVESTIGATED", int((coverage_df["Coverage Status"] == "Investigated without independent attack confirmation").sum())),
            ("MAPPING REVIEW", int((coverage_df["Coverage Status"] == "Observed - mapping review").sum())),
            ("COVERAGE GAPS", int((coverage_df["Coverage Status"] == "Coverage gap").sum()))
        ]

        for col, (label, value) in zip(cols, category_values):
            with col:
                metric_card(label, value, "Technique entries")

        st.markdown("---")
        st.markdown("### Technique Coverage Table")

        chosen = st.multiselect(
            "Filter coverage status",
            sorted(coverage_df["Coverage Status"].unique()),
            default=sorted(coverage_df["Coverage Status"].unique())
        )

        visible = coverage_df[
            coverage_df["Coverage Status"].isin(chosen)
        ]

        st.dataframe(
            visible,
            use_container_width=True,
            hide_index=True,
            height=480
        )

        if documented_count is not None and documented_count != detected_count:
            st.warning(
                f"Matrix discrepancy: summary = {documented_count}; "
                f"table = {detected_count}. Update the source matrix "
                "after reviewing its technique entries."
            )



# -------------------- SOC INVESTIGATION WORKBENCH --------------------

elif page == "SOC Investigation":

    section(
        "SOC Investigation Workbench",
        "Evidence-led case tracking and analyst documentation"
    )

    CASE_DIR = ROOT / "dashboard" / ".local"
    CASE_FILE = CASE_DIR / "investigations.json"
    CASE_DIR.mkdir(parents=True, exist_ok=True)

    documented_cases = {
        "CASE-001": {
            "title": "LSASS Credential-Access Investigation",
            "priority": "High",
            "source": "Controlled Atomic Red Team laboratory activity",
            "summary": (
                "Investigated LSASS process access, remote-thread creation, "
                "temporary executable activity and dump-file creation."
            ),
            "evidence": [
                "80 correlated laboratory events documented",
                "2 process creation events",
                "37 remote-thread creation events",
                "38 LSASS process-access events",
                "1 file creation event",
                "2 process termination events"
            ],
            "conclusion": (
                "Evidence was consistent with controlled credential-access "
                "simulation. Successful credential extraction was not established."
            ),
            "techniques": "T1003.001 · T1055"
        },
        "CASE-002": {
            "title": "PowerShell Execution Investigation",
            "priority": "Medium",
            "source": "Sysmon and PowerShell laboratory event analysis",
            "summary": (
                "Investigated encoded PowerShell commands, decoded payloads, "
                "parent processes, automation and download-related indicators."
            ),
            "evidence": [
                "37 encoded-command events identified",
                "12 unique decoded payloads examined",
                "Parent processes included PowerShell and cmd.exe",
                "Observed activity included administration, automation and lab setup"
            ],
            "conclusion": (
                "The observed activity did not establish a confirmed compromise."
            ),
            "techniques": "T1059.001"
        }
    }

    if CASE_FILE.exists():
        try:
            saved_cases = json.loads(CASE_FILE.read_text(encoding="utf-8"))
            if not isinstance(saved_cases, dict):
                saved_cases = {}
        except (OSError, json.JSONDecodeError):
            saved_cases = {}
            st.warning("Saved investigation notes could not be read. A fresh local case record will be created.")
    else:
        saved_cases = {}

    for case_id in documented_cases:
        saved_cases.setdefault(case_id, {
            "status": "Open",
            "analyst": "",
            "notes": ""
        })

    case_ids = list(documented_cases)
    selected_id = st.selectbox(
        "SELECT INVESTIGATION CASE",
        case_ids,
        format_func=lambda x: f"{x}  |  {documented_cases[x]['title']}"
    )

    case = documented_cases[selected_id]
    saved = saved_cases[selected_id]

    st.markdown("---")

    c1, c2, c3 = st.columns(3)
    with c1:
        metric_card("CASE ID", selected_id, "Documented investigation")
    with c2:
        metric_card("PRIORITY", case["priority"], "Based on investigation context")
    with c3:
        metric_card("STATUS", saved.get("status", "Open"), "Locally saved workflow state")

    section("Investigation Summary", case["source"])
    st.markdown(
        f"""
        <div class="panel">
            <div class="panel-title">{case['title']}</div>
            <div class="panel-caption">{case['summary']}</div>
        </div>
        """,
        unsafe_allow_html=True
    )

    left, right = st.columns([1.15, 0.85])

    with left:
        section("Documented Evidence")
        for item in case["evidence"]:
            st.markdown(f"- {item}")

        st.markdown("**MITRE ATT&CK context**")
        st.code(case["techniques"])

        st.markdown("""
        <div class="conclusion-panel">
            <div class="conclusion-title">DOCUMENTED CONCLUSION</div>
            <p>{}</p>
        </div>
        """.format(case["conclusion"]), unsafe_allow_html=True)

    with right:
        section("Analyst Case Management")

        status_options = ["Open", "In Progress", "Under Review", "Closed"]
        current_status = saved.get("status", "Open")
        if current_status not in status_options:
            current_status = "Open"

        new_status = st.selectbox(
            "Investigation status",
            status_options,
            index=status_options.index(current_status),
            key=f"case_status_{selected_id}"
        )

        analyst = st.text_input(
            "Analyst name / identifier",
            value=saved.get("analyst", ""),
            key=f"case_analyst_{selected_id}"
        )

        notes = st.text_area(
            "Investigation notes",
            value=saved.get("notes", ""),
            height=210,
            placeholder="Record observations, follow-up actions, evidence references and investigation decisions...",
            key=f"case_notes_{selected_id}"
        )

        if st.button(
            "SAVE INVESTIGATION",
            key=f"save_case_{selected_id}",
            use_container_width=True
        ):
            saved_cases[selected_id] = {
                "status": new_status,
                "analyst": analyst,
                "notes": notes,
                "last_updated_utc": datetime.now(timezone.utc).isoformat()
            }
            try:
                CASE_FILE.write_text(
                    json.dumps(saved_cases, indent=2),
                    encoding="utf-8"
                )
                st.success("Investigation saved locally.")
            except OSError as exc:
                st.error(f"Could not save investigation: {exc}")

    st.markdown("---")
    section("Investigation Report Generator",
            "Generate a downloadable report for the selected investigation")

    report_record = saved_cases.get(selected_id, {})
    report_notes = report_record.get("notes", "").strip() or "No analyst notes recorded."
    report_analyst = report_record.get("analyst", "").strip() or "Not assigned"
    report_status = report_record.get("status", "Open")
    report_updated = report_record.get("last_updated_utc", "Not recorded")

    report_lines = [
        "# Cyberion ThreatShield",
        "## SOC Investigation Report",
        "",
        f"**Case ID:** {selected_id}",
        f"**Investigation:** {case['title']}",
        f"**Priority:** {case['priority']}",
        f"**Status:** {report_status}",
        f"**Analyst:** {report_analyst}",
        f"**Last Updated (UTC):** {report_updated}",
        "",
        "## Investigation Source",
        case["source"],
        "",
        "## Investigation Summary",
        case["summary"],
        "",
        "## Documented Evidence",
    ]

    report_lines.extend(f"- {item}" for item in case["evidence"])
    report_lines.extend([
        "",
        "## MITRE ATT&CK Context",
        case["techniques"],
        "",
        "## Analyst Notes",
        report_notes,
        "",
        "## Documented Conclusion",
        case["conclusion"],
        "",
        "---",
        "Generated by Cyberion ThreatShield SOC Dashboard.",
        "This report describes documented laboratory investigation evidence,",
        "not a live SIEM alert or confirmation of a security compromise."
    ])

    report_content = "\n".join(report_lines)

    st.download_button(
        label="DOWNLOAD INVESTIGATION REPORT",
        data=report_content,
        file_name=f"{selected_id}_investigation_report.md",
        mime="text/markdown",
        use_container_width=True
    )

    with st.expander("PREVIEW INVESTIGATION REPORT", expanded=True):
        st.markdown(report_content)

    st.markdown("---")
    section("Investigation Register", "Status of documented cases")

    register = []
    for cid, details in documented_cases.items():
        record = saved_cases.get(cid, {})
        register.append({
            "Case ID": cid,
            "Investigation": details["title"],
            "Priority": details["priority"],
            "Status": record.get("status", "Open"),
            "Analyst": record.get("analyst", "Unassigned") or "Unassigned",
            "Notes recorded": "Yes" if record.get("notes", "").strip() else "No"
        })

    st.dataframe(
        pd.DataFrame(register),
        use_container_width=True,
        hide_index=True
    )

    st.caption(
        "Evidence summaries are drawn from documented laboratory investigations. "
        "These are not live SIEM alerts. Analyst notes and workflow statuses are "
        "stored locally in dashboard/.local/ and are not committed to GitHub."
    )


# -------------------- VALIDATION CENTER --------------------

elif page == "Validation Center":

    section("Validation Center",
            "Execute project checks and inspect their output")

    st.session_state.setdefault("sigma_validation_result", None)
    st.session_state.setdefault("python_test_result", None)
    st.session_state.setdefault("validation_history", [])

    st.markdown("""
    <div class="panel">
        <div class="panel-title">Sigma Rule Validation</div>
        <div class="panel-caption">
            Checks parsing, conditions and validation issues across rule files.
        </div>
    </div>
    """, unsafe_allow_html=True)

    if st.button("⚡ VALIDATE ALL SIGMA RULES", use_container_width=True):
        with st.spinner("Running Sigma validation..."):
            try:
                start_time = time.perf_counter()
                result = subprocess.run(
                    ["sigma", "check", "detection-rules/"],
                    cwd=ROOT,
                    capture_output=True,
                    text=True,
                    errors="replace",
                    timeout=180
                )
                duration = time.perf_counter() - start_time
                output = result.stdout + "\n" + result.stderr

                st.session_state["sigma_validation_result"] = {
                    "returncode": result.returncode,
                    "duration": duration,
                    "output": output,
                    "timestamp": datetime.now(timezone.utc).isoformat()
                }

                st.session_state["validation_history"].append({
                    "Type": "Sigma Validation",
                    "Status": "PASS" if result.returncode == 0 else "FAIL",
                    "Duration": f"{duration:.2f}s",
                    "Timestamp": datetime.now(timezone.utc).isoformat()
                })

                if result.returncode == 0:
                    st.success("Sigma validation completed successfully.")
                else:
                    st.error("Sigma validation failed.")

                st.metric("Sigma exit code", result.returncode)
                st.metric("Execution time", f"{duration:.2f}s")

                with st.expander("View complete Sigma validation output", expanded=True):
                    st.code(output[-15000:] or "No output returned.")

            except Exception as exc:
                st.error(f"Could not execute Sigma validation: {exc}")

    st.markdown("---")

    st.markdown("""
    <div class="panel">
        <div class="panel-title">Automated Python Test Suite</div>
        <div class="panel-caption">
            Runs the unified test runner against all discovered detection tests.
        </div>
    </div>
    """, unsafe_allow_html=True)

    if st.button("▶ RUN ALL DETECTION TESTS", use_container_width=True):
        with st.spinner("Executing Python test suite..."):
            try:
                start_time = time.perf_counter()
                result = subprocess.run(
                    [sys.executable, str(SCRIPT_DIR / "run_all_tests.py")],
                    cwd=ROOT,
                    capture_output=True,
                    text=True,
                    errors="replace",
                    timeout=600
                )

                duration = time.perf_counter() - start_time
                output = result.stdout + "\n" + result.stderr

                rows = re.findall(
                    r"^(PASS|FAIL|TIMEOUT|ERROR)\s+\|\s+([\d.]+)s\s+\|\s+(.+)$",
                    output,
                    re.MULTILINE
                )

                test_results = pd.DataFrame(
                    rows,
                    columns=["Result", "Duration (seconds)", "Test script"]
                )

                if not test_results.empty:
                    test_results["Duration (seconds)"] = pd.to_numeric(
                        test_results["Duration (seconds)"]
                    )

                st.session_state["python_test_result"] = {
                    "returncode": result.returncode,
                    "output": output,
                    "rows": rows,
                    "timestamp": datetime.now(timezone.utc).isoformat()
                }

                st.session_state["validation_history"].append({
                    "Type": "Python Test Suite",
                    "Status": "PASS" if result.returncode == 0 else "FAIL",
                    "Duration": f"{duration:.2f}s",
                    "Timestamp": datetime.now(timezone.utc).isoformat()
                })

                if result.returncode == 0:
                    st.success("All detection test scripts executed successfully.")
                else:
                    st.error("One or more detection tests failed.")

                if rows:
                    passed = sum(row[0] == "PASS" for row in rows)
                    failed = len(rows) - passed

                    col1, col2, col3 = st.columns(3)
                    col1.metric("Total tests", len(rows))
                    col2.metric("Passed", passed)
                    col3.metric("Failed", failed)

                    st.progress(passed / len(rows))

                    st.markdown("### Individual Test Results")
                    st.dataframe(
                        test_results,
                        use_container_width=True,
                        hide_index=True
                    )
                else:
                    st.warning("Individual test results could not be parsed.")

                with st.expander("View complete test runner output"):
                    st.code(output[-18000:] or "No output returned.")

            except Exception as exc:
                st.error(f"Could not execute tests: {exc}")

    # Display validation history for the current dashboard session.
    history = st.session_state.get("validation_history", [])

    st.markdown("---")
    st.markdown("### Validation History")

    if history:
        history_df = pd.DataFrame(history)
        st.dataframe(
            history_df.iloc[::-1],
            use_container_width=True,
            hide_index=True
        )
        st.caption(
            f"{len(history)} validation run(s) recorded in this session. "
            "History is cleared when the dashboard session is reset."
        )
    else:
        st.info("No validation runs recorded in this session yet.")

    # Build a downloadable report from results stored in this session.
    sigma_data = st.session_state.get("sigma_validation_result")
    test_data = st.session_state.get("python_test_result")

    if sigma_data or test_data:
        report_lines = [
            "# Cyberion ThreatShield - Validation Report",
            "",
            f"Generated: {datetime.now(timezone.utc).isoformat()}",
            "",
            "## Sigma Rule Validation"
        ]

        if sigma_data:
            report_lines.extend([
                f"- Status: {'PASS' if sigma_data['returncode'] == 0 else 'FAIL'}",
                f"- Exit code: {sigma_data['returncode']}",
                f"- Duration: {sigma_data['duration']:.2f} seconds",
                f"- Executed: {sigma_data['timestamp']}",
                "",
                "### Sigma Output",
                "```text",
                sigma_data["output"][-15000:],
                "```"
            ])
        else:
            report_lines.append("Not executed in this dashboard session.")

        report_lines.extend(["", "## Python Detection Test Suite"])

        if test_data:
            rows = test_data["rows"]
            passed = sum(row[0] == "PASS" for row in rows)
            failed = len(rows) - passed

            report_lines.extend([
                f"- Runner exit code: {test_data['returncode']}",
                f"- Tests reported: {len(rows)}",
                f"- Passed: {passed}",
                f"- Failed or other statuses: {failed}",
                f"- Executed: {test_data['timestamp']}",
                "",
                "| Result | Duration (seconds) | Test script |",
                "|---|---:|---|"
            ])

            for status, duration, name in rows:
                report_lines.append(
                    f"| {status} | {duration} | {name} |"
                )

            report_lines.extend([
                "",
                "### Complete Test Runner Output",
                "```text",
                test_data["output"][-18000:],
                "```"
            ])
        else:
            report_lines.append("Not executed in this dashboard session.")

        report_lines.extend([
            "",
            "## Measurement Integrity",
            "Test execution success does not establish detection accuracy. "
            "Precision, recall, F1-score and false-positive rate require "
            "a complete labelled evaluation dataset."
        ])

        st.markdown("---")
        st.markdown("### Download Validation Report")

        st.download_button(
            "DOWNLOAD VALIDATION REPORT",
            data="\n".join(report_lines),
            file_name="Cyberion_ThreatShield_Validation_Report.md",
            mime="text/markdown",
            use_container_width=True
        )

    st.markdown("---")
    st.markdown("### Measurement Integrity")

    st.markdown("""
    <div class="integrity-panel">
        <div class="integrity-title">EVALUATION LIMITATION</div>
        <p>Precision, recall, F1-score and false-positive rate are not
        calculated because a complete labelled evaluation dataset is
        not currently available.</p>
        <p>Test execution success is not a substitute for these metrics.</p>
    </div>
    """, unsafe_allow_html=True)


st.markdown("---")
st.markdown(
    """
    <div style="text-align:center; padding:18px; color:#7188a5;">
        <div style="font-size:13px; font-weight:700; color:#a9c5e5;">
            🛡️ CYBERION THREATSHIELD
        </div>
        <div style="font-size:10px; margin-top:6px;">
            DETECTION ENGINEERING · THREAT HUNTING · SECURITY ANALYTICS
        </div>
        <div style="font-size:10px; margin-top:5px;">
            Local project dashboard · Evidence-driven reporting
        </div>
    </div>
    """,
    unsafe_allow_html=True
)

# Ensure Streamlit success messages remain readable in the dark SOC theme.
