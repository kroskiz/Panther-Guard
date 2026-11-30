import streamlit as st
from pathlib import Path

import pandas as pd
import json

from datetime import datetime



st.set_page_config(page_title="Panther Guard Dashboard", layout="wide")
FIU_BLUE = "#001538"
FIU_GOLD = "#C5960C"

LOG_FILE =Path(__file__).parent / "data" / "security_logs.json"

THREAT_LABELS = {"low": "Safe", "medium": "Warning", "high": "Critical"}

SAMPLE_LOGS = [
    {"status": "running", "process_name": "chrome.exe", "threat_level": "low", "timestamp": "2026-11-01T10:15:00"},
    {"status": "running", "process_name": "explorer.exe", "threat_level": "low", "timestamp": "2026-11-01T10:15:05"},
    {"status": "running", "process_name": "updater.exe", "threat_level": "medium", "timestamp": "2026-11-01T10:16:10"},
    {"status": "running", "process_name": "unknown_tool.exe", "threat_level": "high", "timestamp": "2026-11-01T10:16:30"},
    {"status": "stopped", "process_name": "setup_helper.exe", "threat_level": "medium", "timestamp": "2026-11-01T10:17:45"},
]

def load_logs():
    """Read the log file. If it's missing or unusable, return sample data."""
    try:
        with open(LOG_FILE, "r") as f:
            data = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return SAMPLE_LOGS

    if isinstance(data, dict):
        data = [data]
    if isinstance(data, list) and len(data) > 0:
        return data
    return SAMPLE_LOGS

def color_threat(value):
  if value == "Critical":
    return "background-color: #B3261E; color: white; font-weight: bold"
  if value == "Warning":
        return "background-color: #C5960C; color: #001538; font-weight: bold"
  return ""

@st.dialog("⚠️ Active Threat Detected")
def threat_popup(threats, key):
    st.markdown(f"**{len(threats)} critical process(es) need your attention:**")
    for _, row in threats.iterrows():
        st.error(f"**{row['Process']}** · {row['Status']} · {row['Time']}")

    c1, c2 = st.columns(2)
    if c1.button("Quarantine", use_container_width=True):
        st.toast("Quarantine: coming soon")  # Member 5 can wire the real action here
        st.session_state.dismissed_threats = key
        st.rerun()
    if c2.button("Dismiss", use_container_width=True):
        st.session_state.dismissed_threats = key
        st.rerun()




st.markdown("""
<style>


[data-testid="stSidebar"] {
    background-color: #001538;
   
}

[data-testid="stSidebar"] h1,
[data-testid="stSidebar"] h2,
[data-testid="stSidebar"] h3,
[data-testid="stSidebar"] p,
[data-testid="stSidebar"] label {
    color: white;
}

div.stButton > button  {
    background-color: #C5960C ;
    border: none;
    
}

div.stButton > button p {
    color: #001538 !important;
    font-weight: 600;
    
}

div.stButton > button: hover{
background-color: #001538;
border: 1px solid #C5960c;
}

div.stButton > button: hover p{
color: #C5960C !important;}

[data-testid="stMetric"] {
    background-color: #0A2250;
    border-left: 5px solid #C5960C;
    border-radius: 8px;
    padding: 12px 16px;
}
[data-testid="stMetricLabel"],
[data-testid="stMetricLabel"] p {
    color: #C5960C;
    font-weight: 600;
}
[data-testid="stMetricValue"] {
    color: #FFFFFF;
}

.block-container {
    padding-top: 2rem;
    padding-left: 2rem;
    padding-right: 2rem;
    max-width: 1400px;
}

@media (max-width: 640px) {
    .block-container {
        padding-left: 1rem;
        padding-right: 1rem;
    }
    h1 { font-size: 1.6rem !important; }
    [data-testid="stMetricValue"] { font-size: 1.5rem; }
}

div[role="dialog"] {
    background-color: #001538;
    border: 2px solid #C5960C;
}
div[role="dialog"] h2,
div[role="dialog"] p {
    color: white;
}

</style>
""", unsafe_allow_html=True)

with st.sidebar:
    st.header("Menu")
    choice = st.radio("Go to", ["Dashboard","Reports", "Roary AI", "Settings"])

    st.divider()

    if st.button("Run Scan", use_container_width=True):
        st.toast("Run Scan: coming soon")
    if st.button("Refresh Logs", use_container_width=True):
        st.toast("Logs refreshed")

hour = datetime.now().hour
if hour < 12:
    greeting = "Good Morning"
elif hour < 18:
    greeting = "Good Afternoon"
else:
    greeting = "Good Evening"

st.title(f"{greeting}, Panther!")
st.subheader(choice)

df = pd.DataFrame(load_logs())
df["Threat"] = df["threat_level"].map(THREAT_LABELS).fillna("Unknown")
df = df.rename(columns={"timestamp": "Time", "process_name": "Process", "status": "Status"})
use_container_width=True

m1, m2, m3 = st.columns(3)
m1.metric("Total Processes", len(df))
m2.metric("Warnings", int((df["Threat"] == "Warning").sum()))
m3.metric("Critical", int((df["Threat"] == "Critical").sum()))

critical = df[df["Threat"] == "Critical"]
critical_key = tuple(sorted(critical["Process"]))

if not critical.empty and st.session_state.get("dismissed_threats") != critical_key:
    threat_popup(critical, critical_key)


with st.container(border=True, height=520):
    st.subheader("Security Logs")

    f1, f2 = st.columns([1, 2], gap="medium")
    search = f1.text_input("Search processes", placeholder="e.g. chrome")
    levels = f2.multiselect(
        "Threat level",
        ["Safe", "Warning", "Critical"],
        default=["Safe", "Warning", "Critical"],
    )

    filtered = df[df["Threat"].isin(levels)]
    if search:
        filtered = filtered[
            filtered["Process"].str.contains(search, case=False, regex=False, na=False)
        ]

    if filtered.empty:
        st.info("No entries match your search and filters.")
    else:
        table = filtered[["Time", "Process", "Threat", "Status"]]
        st.dataframe(
            table.style.map(color_threat, subset=["Threat"]),
            hide_index=True,
            use_container_width=True,
        )





