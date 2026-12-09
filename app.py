
import json
from pathlib import Path

import pandas as pd
import streamlit as st

from utils.hashing import calculate_sha256
from modules.process_analysis import (
    analyze_processes,
    compare_process_lists
)
from modules.network_analysis import analyze_network_connections
from modules.threat_scoring import calculate_threat_score
from modules.report_generator import generate_report


# --------------------------------------------------
# PAGE CONFIGURATION
# --------------------------------------------------

st.set_page_config(
    page_title="MemScope",
    page_icon="🔍",
    layout="wide"
)


# --------------------------------------------------
# CUSTOM DESIGN
# --------------------------------------------------

st.markdown("""
<style>
    .main {
        background-color: #0e1117;
    }

    .block-container {
        padding-top: 2rem;
    }

    h1 {
        color: #38bdf8;
    }

    h2, h3 {
        color: #e2e8f0;
    }

    div[data-testid="stMetric"] {
        background-color: #1e293b;
        padding: 18px;
        border-radius: 12px;
        border: 1px solid #334155;
    }

    div.stButton > button {
        background-color: #0284c7;
        color: white;
        border-radius: 8px;
        border: none;
        padding: 10px 20px;
    }
</style>
""", unsafe_allow_html=True)


# --------------------------------------------------
# PROJECT PATHS
# --------------------------------------------------

PROJECT_DIR = Path(__file__).resolve().parent
EVIDENCE_FILE = PROJECT_DIR / "evidence" / "memory.raw"
RESULTS_DIR = PROJECT_DIR / "results"

PSLIST_FILE = RESULTS_DIR / "pslist.json"
PSSCAN_FILE = RESULTS_DIR / "psscan.json"
NETSCAN_FILE = RESULTS_DIR / "netscan.json"


# --------------------------------------------------
# JSON LOADER
# --------------------------------------------------

def load_json_file(file_path):
    """
    Load saved Volatility JSON output.
    PowerShell redirection saved these files as UTF-16.
    """

    if not file_path.is_file():
        raise FileNotFoundError(
            f"Required result file not found: {file_path.name}"
        )

    with open(file_path, "r", encoding="utf-16") as file:
        return json.load(file)


# --------------------------------------------------
# SESSION STATE
# --------------------------------------------------

if "analysis_complete" not in st.session_state:
    st.session_state.analysis_complete = False

if "analysis_results" not in st.session_state:
    st.session_state.analysis_results = None

if "evidence_hash" not in st.session_state:
    st.session_state.evidence_hash = None


# --------------------------------------------------
# SIDEBAR
# --------------------------------------------------

st.sidebar.title("🛡️ MemScope")
st.sidebar.write("Memory Forensics Platform")
st.sidebar.divider()

st.sidebar.subheader("Evidence Information")

if EVIDENCE_FILE.is_file():
    st.sidebar.success("Memory image found")
    st.sidebar.write(f"File: {EVIDENCE_FILE.name}")
    st.sidebar.write(
        f"Size: {EVIDENCE_FILE.stat().st_size / (1024**3):.2f} GB"
    )
else:
    st.sidebar.error("Memory image not found")

st.sidebar.divider()

st.sidebar.subheader("Saved Analysis Files")

for result_file in [
    PSLIST_FILE,
    PSSCAN_FILE,
    NETSCAN_FILE
]:
    if result_file.is_file():
        st.sidebar.success(f"{result_file.name} available")
    else:
        st.sidebar.error(f"{result_file.name} missing")

st.sidebar.caption(
    "This dashboard uses saved forensic results. "
    "It does not run new Volatility scans."
)


# --------------------------------------------------
# DASHBOARD HEADER
# --------------------------------------------------

st.title("🔍 MemScope")

st.subheader(
    "Memory Forensics & Incident Response Platform"
)

st.write(
    "A Python-based digital forensics platform for "
    "Windows memory analysis, process investigation, "
    "network analysis, and threat assessment."
)

st.divider()


# --------------------------------------------------
# ANALYSIS START
# --------------------------------------------------

st.header("📊 Forensic Analysis")

st.info(
    "MemScope will load your previously saved JSON results. "
    "No new memory scans will be performed."
)

if st.button(
    "🚀 Load Saved Forensic Results",
    use_container_width=True
):

    try:
        with st.spinner("Loading saved forensic results..."):

            # Verify required files
            required_files = [
                EVIDENCE_FILE,
                PSLIST_FILE,
                PSSCAN_FILE,
                NETSCAN_FILE
            ]

            missing_files = [
                file.name for file in required_files
                if not file.is_file()
            ]

            if missing_files:
                raise FileNotFoundError(
                    "Missing files: " + ", ".join(missing_files)
                )

            # Calculate evidence hash only once per session
            if st.session_state.evidence_hash is None:
                st.session_state.evidence_hash = (
                    calculate_sha256(EVIDENCE_FILE)
                )

            evidence_hash = st.session_state.evidence_hash

            # Load saved JSON data
            pslist_data = load_json_file(PSLIST_FILE)
            psscan_data = load_json_file(PSSCAN_FILE)
            netscan_data = load_json_file(NETSCAN_FILE)

            # Process analysis
            process_result = analyze_processes(pslist_data)

            comparison = compare_process_lists(
                pslist_data,
                psscan_data
            )

            # Network analysis
            network_result = analyze_network_connections(
                netscan_data
            )

            # An empty network scan is not itself a threat indicator
            scoring_network_result = {
                **network_result,
                "observations": (
                    network_result["observations"]
                    if network_result["total_connections"] > 0
                    else []
                )
            }

            # Threat assessment
            threat_result = calculate_threat_score(
                comparison,
                scoring_network_result
            )

            # Store results
            st.session_state.analysis_results = {
                "process": process_result,
                "comparison": comparison,
                "network": network_result,
                "threat": threat_result,
                "evidence_hash": evidence_hash
            }

            st.session_state.analysis_complete = True

        st.success("Saved forensic results loaded successfully!")

    except Exception as error:
        st.session_state.analysis_complete = False
        st.error(f"Analysis failed: {error}")


# --------------------------------------------------
# DISPLAY RESULTS
# --------------------------------------------------

if st.session_state.analysis_complete:

    results = st.session_state.analysis_results

    process_result = results["process"]
    comparison = results["comparison"]
    network_result = results["network"]
    threat_result = results["threat"]

    st.divider()

    # --------------------------------------------------
    # EVIDENCE INFORMATION
    # --------------------------------------------------

    st.header("🔐 Evidence Information")

    col1, col2 = st.columns(2)

    with col1:
        st.metric("Evidence File", EVIDENCE_FILE.name)

    with col2:
        st.metric(
            "File Size",
            f"{EVIDENCE_FILE.stat().st_size / (1024**2):.2f} MB"
        )

    st.write("**SHA-256 Evidence Hash**")
    st.code(results["evidence_hash"])

    st.success("Evidence hash calculated successfully.")

    # --------------------------------------------------
    # ANALYSIS OVERVIEW
    # --------------------------------------------------

    st.divider()
    st.header("📊 Analysis Overview")

    col1, col2, col3 = st.columns(3)

    col1.metric(
        "Total Processes",
        process_result["total_processes"]
    )

    col2.metric(
        "Additional PIDs in PSSCAN",
        len(comparison["only_in_psscan"])
    )

    col3.metric(
        "Network Records",
        network_result["total_connections"]
    )

    # --------------------------------------------------
    # THREAT ASSESSMENT
    # --------------------------------------------------

    st.divider()
    st.header("🚨 Threat Assessment")

    col1, col2 = st.columns(2)

    with col1:
        st.metric(
            "Risk Score",
            f'{threat_result["risk_score"]}/100'
        )

    with col2:
        st.metric(
            "Risk Level",
            threat_result["risk_level"]
        )

    st.progress(
        threat_result["risk_score"] / 100
    )

    st.caption(
        "This is an illustrative rule-based score, "
        "not a probability of infection."
    )

    for finding in threat_result["findings"]:
        st.warning(finding)

    # --------------------------------------------------
    # PROCESS ANALYSIS
    # --------------------------------------------------

    st.divider()
    st.header("🖥️ Process Analysis")

    st.write(
        "Processes extracted using Volatility pslist."
    )

    process_df = pd.DataFrame(
        process_result["processes"]
    )

    st.dataframe(
        process_df,
        use_container_width=True,
        hide_index=True
    )

    st.subheader("Process Comparison")

    st.write(
        f'Processes found by pslist: {comparison["pslist_count"]}'
    )

    st.write(
        f'Processes found by psscan: {comparison["psscan_count"]}'
    )

    st.info(comparison["message"])

    st.write("**PIDs found only by psscan:**")

    st.write(comparison["only_in_psscan"])

    # --------------------------------------------------
    # NETWORK ANALYSIS
    # --------------------------------------------------

    st.divider()
    st.header("🌐 Network Analysis")

    if network_result["total_connections"] > 0:

        network_df = pd.DataFrame(
            network_result["connections"]
        )

        st.dataframe(
            network_df,
            use_container_width=True,
            hide_index=True
        )

    else:
        st.info(
            "No network connection records were detected "
            "in the saved memory analysis."
        )

    # --------------------------------------------------
    # PDF REPORT
    # --------------------------------------------------

    st.divider()
    st.header("📄 Forensic Report")

    if st.button("Generate PDF Report"):

        try:
            report_path = generate_report(threat_result)

            with open(report_path, "rb") as file:

                st.download_button(
                    label="⬇️ Download MemScope PDF Report",
                    data=file.read(),
                    file_name="MemScope_Forensic_Report.pdf",
                    mime="application/pdf",
                    use_container_width=True
                )

        except Exception as error:
            st.error(f"Report generation failed: {error}")


# --------------------------------------------------
# FOOTER
# --------------------------------------------------

st.divider()

st.caption(
    "MemScope | Memory Forensics & Incident Response Platform"
)

st.caption(
    "For educational and authorized digital forensic investigations."
)
