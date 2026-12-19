from pathlib import Path
import json
from datetime import datetime, timezone
import re
import subprocess
import sys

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

div[data-testid="stAlert"] {
    border-radius: 12px;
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

    st.info(
        "Evidence note: rule matches and test execution do not independently "
        "prove malicious activity or detection accuracy."
    )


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
        cols = st.columns(4)

        category_values = [
            ("DETECTED", int((coverage_df["Coverage Status"] == "Detected").sum())),
            ("PARENT MAPPINGS", int((coverage_df["Coverage Status"] == "Parent mapping").sum())),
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

        st.markdown("**Documented conclusion**")
        st.info(case["conclusion"])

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
                result = subprocess.run(
                    ["sigma", "check", "detection-rules/"],
                    cwd=ROOT,
                    capture_output=True,
                    text=True,
                    errors="replace",
                    timeout=180
                )

                output = result.stdout + "\n" + result.stderr

                if result.returncode == 0:
                    st.success("Sigma validation completed successfully.")
                else:
                    st.error("Sigma validation failed.")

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
                result = subprocess.run(
                    [sys.executable, str(SCRIPT_DIR / "run_all_tests.py")],
                    cwd=ROOT,
                    capture_output=True,
                    text=True,
                    errors="replace",
                    timeout=600
                )

                output = result.stdout + "\n" + result.stderr

                if result.returncode == 0:
                    st.success("All test scripts executed successfully.")
                else:
                    st.error("One or more test scripts failed.")

                st.code(output[-18000:] or "No output returned.")

            except Exception as exc:
                st.error(f"Could not execute tests: {exc}")

    st.markdown("---")
    st.markdown("### Measurement Integrity")

    st.info(
        "Precision, recall, F1-score and false-positive rate are not "
        "calculated because a complete labelled evaluation dataset is "
        "not currently available. Test execution success is not a "
        "substitute for these metrics."
    )


# -------------------- FOOTER --------------------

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
