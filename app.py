import streamlit as st
import streamlit.components.v1 as components
import json
from pathlib import Path
from datetime import datetime
from analyzer import analyze_url

# ---------- CONFIGURATION ----------
st.set_page_config(
    page_title="PhishGuard | Security Scanner",
    page_icon="🛡️",
    layout="wide"
)

HISTORY_FILE = Path(__file__).parent / "history.json"
MAX_HISTORY = 10


# ---------- HISTORY FUNCTIONS ----------
def load_history():
    try:
        if HISTORY_FILE.exists():
            with open(HISTORY_FILE, "r", encoding="utf-8") as file:
                data = json.load(file)
                if isinstance(data, list):
                    return data[-MAX_HISTORY:]
    except (json.JSONDecodeError, OSError):
        pass

    return []


def save_history(history):
    history = history[-MAX_HISTORY:]

    with open(HISTORY_FILE, "w", encoding="utf-8") as file:
        json.dump(history, file, indent=4)


# ---------- SESSION STATE ----------
if "history" not in st.session_state:
    st.session_state.history = load_history()


# ---------- CUSTOM CSS ----------
st.markdown("""
<style>
.stApp {
    background: linear-gradient(135deg, #070d18, #0b1424);
    color: #e6f1ff;
}

.block-container {
    padding-top: 2rem;
    max-width: 1200px;
}

h1, h2, h3 {
    color: #eaf6ff !important;
}

p, label {
    color: #a9bdd3 !important;
}

div[data-testid="stMetric"] {
    background: #111f33;
    border: 1px solid #193c59;
    padding: 20px;
    border-radius: 14px;
}

div[data-testid="stMetricValue"] {
    color: #35d9ff;
}

.stButton > button {
    background: linear-gradient(90deg, #087fba, #00c6d7);
    color: white;
    border: none;
    border-radius: 9px;
    font-weight: bold;
}

input {
    background-color: #111f33 !important;
    color: white !important;
}

hr {
    border-color: #193c59;
}
</style>
""", unsafe_allow_html=True)


# ---------- SIDEBAR ----------
with st.sidebar:
    st.markdown("# 🛡️ PhishGuard")
    st.caption("CYBER SECURITY PLATFORM")
    st.divider()

    st.markdown("### Navigation")
    st.markdown("🔍 URL Scanner")
    st.markdown("📊 Security Analysis")
    st.markdown("🕘 Scan History")

    st.divider()
    st.caption("Version 2.1")
    st.caption("Python Based Security Tool")


# ---------- HEADER ----------
st.markdown("## 🛡️ PHISHGUARD")
st.caption("ADVANCED URL SECURITY ANALYSIS PLATFORM")

st.write(
    "Analyze website URLs and identify "
    "potentially suspicious characteristics."
)

st.divider()


# ---------- URL SCANNER ----------
st.markdown("### 🔍 URL Scanner")

url = st.text_input(
    "Enter website URL",
    placeholder="https://example.com"
)

if st.button("⚡ ANALYZE URL"):

    if not url.strip():
        st.warning("Please enter a URL.")

    else:
        result = analyze_url(url)

        if not result["valid"]:
            st.error("Invalid URL. Please check your input.")

        else:
            scan_time = datetime.now().strftime(
                "%d-%m-%Y %I:%M:%S %p"
            )

            new_scan = {
                "url": result["url"],
                "domain": result["domain"],
                "score": result["score"],
                "risk": result["risk"],
                "time": scan_time
            }

            st.session_state.history.append(new_scan)

            # Keep only latest 10 scans
            st.session_state.history = (
                st.session_state.history[-MAX_HISTORY:]
            )

            save_history(st.session_state.history)

            st.divider()
            st.markdown("### 📊 Security Analysis")

            col1, col2, col3 = st.columns(3)

            col1.metric(
                "RISK SCORE",
                f'{result["score"]}/100'
            )

            col2.metric(
                "RISK LEVEL",
                result["risk"]
            )

            col3.metric(
                "DOMAIN",
                result["domain"]
            )

            # Risk Gauge
            score = max(0, min(100, result["score"]))

            if result["risk"] == "HIGH":
                gauge_color = "#ff4b4b"
            elif result["risk"] == "MEDIUM":
                gauge_color = "#ffb020"
            else:
                gauge_color = "#00d6a3"

            components.html(f"""
            <div style="
                background:#111f33;
                border:1px solid #193c59;
                border-radius:15px;
                padding:22px;
                text-align:center;
                font-family:Arial;
            ">
                <div style="
                    width:150px;
                    height:150px;
                    border-radius:50%;
                    margin:auto;
                    display:flex;
                    align-items:center;
                    justify-content:center;
                    background:conic-gradient(
                        {gauge_color} {score * 3.6}deg,
                        #26364a 0deg
                    );
                ">
                    <div style="
                        width:120px;
                        height:120px;
                        border-radius:50%;
                        background:#111f33;
                        display:flex;
                        align-items:center;
                        justify-content:center;
                        color:white;
                        font-size:28px;
                        font-weight:bold;
                    ">
                        {score}
                    </div>
                </div>
                <p style="color:#a9bdd3;margin-top:15px;">
                    RISK SCORE / 100
                </p>
            </div>
            """, height=225)

            # Security Findings
            st.markdown("### 🔎 Security Findings")

            if result["reasons"]:
                for reason in result["reasons"]:
                    st.warning(f"⚠️ {reason}")
            else:
                st.success("No suspicious indicators detected.")

            st.info(
                "This score is based on URL heuristics. "
                "It is not proof that a website is safe or malicious."
            )
            # Detailed Scan Report
            st.markdown("### 📄 Detailed Scan Report")

            with st.container(border=True):
                st.write("**Scan Information**")
                st.write(f"Original URL: {result['url']}")
                st.write(f"Domain: {result['domain']}")
                st.write(f"Scan Time: {scan_time}")

                st.divider()

                st.write("**Risk Assessment**")
                st.write(f"Risk Score: {result['score']}/100")
                st.write(f"Risk Level: {result['risk']}")

                st.divider()

                st.write("**Detected Indicators**")

                if result["reasons"]:
                    for reason in result["reasons"]:
                        st.write(f"- {reason}")
                else:
                    st.write("No suspicious indicators detected.")

                st.caption(
                    "This report is based on heuristic URL analysis "
                    "and does not guarantee website safety."
                )
                report_data = {
                "Project": "PhishGuard",
                "URL": result["url"],
                "Domain": result["domain"],
                "Risk Score": result["score"],
                "Risk Level": result["risk"],
                "Scan Time": scan_time,
                "Findings": result["reasons"]
            }

            st.download_button(
                label="📥 Download Scan Report",
                data=json.dumps(report_data, indent=4),
                file_name="phishguard_report.json",
                mime="application/json"
            )


# ---------- SCAN HISTORY ----------
st.divider()
st.markdown("### 🕘 Scan History")

st.caption(
    f"Showing latest {len(st.session_state.history)} of 10 saved scans."
)

if st.session_state.history:

    if st.button("🗑️ Clear History"):
        st.session_state.history = []
        save_history([])
        st.rerun()

    for index, item in enumerate(
        reversed(st.session_state.history), start=1
    ):
        with st.container(border=True):
            st.write(f"**Scan #{index} — {item['domain']}**")
            st.write(f"URL: {item['url']}")
            st.write(f"Risk: {item['risk']}")
            st.write(f"Score: {item['score']}/100")
            st.caption(f"Scanned: {item['time']}")

else:
    st.info("No scan history available yet.")


# ---------- FOOTER ----------
st.divider()

st.caption(
    "PhishGuard v2.1 | Educational Cybersecurity Project"
)

st.caption(
    "Heuristic analysis only. Always verify website authenticity independently."
)