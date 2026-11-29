from datetime import datetime
import json
from pathlib import Path
import random

import pandas as pd
import streamlit as st

st.set_page_config(page_title="Panther Guard Dashboard", layout="wide")
FIU_BLUE = "#001538"
FIU_GOLD = "#C5960C"

LOG_FILE = Path(__file__).parent / "data" / "security_logs.json"

THREAT_LABELS = {"low": "Safe", "medium": "Warning", "high": "Critical"}

SAMPLE_LOGS = [
    {"status": "running", "process_name": "chrome.exe", "threat_level": "low", "timestamp": "2026-11-01T10:15:00"},
    {"status": "running", "process_name": "explorer.exe", "threat_level": "low", "timestamp": "2026-11-01T10:15:05"},
    {"status": "running", "process_name": "updater.exe", "threat_level": "medium", "timestamp": "2026-11-01T10:16:10"},
    {"status": "running", "process_name": "unknown_tool.exe", "threat_level": "high", "timestamp": "2026-11-01T10:16:30"},
    {"status": "stopped", "process_name": "setup_helper.exe", "threat_level": "medium", "timestamp": "2026-11-01T10:17:45"},
]

SCAN_CANDIDATES = [
    {"status": "running", "process_name": "svchost.exe", "threat_level": "low"},
    {"status": "running", "process_name": "Code.exe", "threat_level": "low"},
    {"status": "running", "process_name": "powershell_helper.exe", "threat_level": "medium"},
    {"status": "running", "process_name": "suspicious_hook.dll", "threat_level": "high"},
]


def load_logs_from_disk():
    """Read the log file. If it's missing or unusable, return sample data."""
    try:
        with open(LOG_FILE, "r") as f:
            data = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return [dict(row) for row in SAMPLE_LOGS]

    if isinstance(data, dict):
        data = [data]
    if isinstance(data, list) and len(data) > 0:
        return data
    return [dict(row) for row in SAMPLE_LOGS]


def save_logs_to_disk(logs):
    """Persist current logs to data/security_logs.json if possible."""
    try:
        LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
        with open(LOG_FILE, "w") as f:
            json.dump(logs, f, indent=2)
    except OSError:
        pass


def get_logs_df():
    if "security_logs" not in st.session_state:
        st.session_state.security_logs = load_logs_from_disk()

    df = pd.DataFrame(st.session_state.security_logs)
    if df.empty:
        return pd.DataFrame(columns=["Time", "Process", "Threat", "Status"])

    df["Threat"] = df["threat_level"].map(THREAT_LABELS).fillna("Unknown")
    df = df.rename(
        columns={"timestamp": "Time", "process_name": "Process", "status": "Status"}
    )
    return df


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
        st.toast("Quarantine: coming soon")
        st.session_state.dismissed_threats = key
        st.rerun()
    if c2.button("Dismiss", use_container_width=True):
        st.session_state.dismissed_threats = key
        st.rerun()


def render_logs_section(df, key_prefix="dash"):
    m1, m2, m3 = st.columns(3)
    m1.metric("Total Processes", len(df))
    m2.metric("Warnings", int((df["Threat"] == "Warning").sum()))
    m3.metric("Critical", int((df["Threat"] == "Critical").sum()))

    with st.container(border=True, height=520):
        st.subheader("Security Logs")

        f1, f2 = st.columns([1, 2], gap="medium")
        search = f1.text_input(
            "Search processes",
            placeholder="e.g. chrome",
            key=f"{key_prefix}_search",
        )
        levels = f2.multiselect(
            "Threat level",
            ["Safe", "Warning", "Critical"],
            default=["Safe", "Warning", "Critical"],
            key=f"{key_prefix}_levels",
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


st.markdown(
    """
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

div.stButton > button {
    background-color: #C5960C;
    border: none;
}

div.stButton > button p {
    color: #001538 !important;
    font-weight: 600;
}

div.stButton > button:hover {
    background-color: #001538;
    border: 1px solid #C5960C;
}

div.stButton > button:hover p {
    color: #C5960C !important;
}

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
""",
    unsafe_allow_html=True,
)

if "security_logs" not in st.session_state:
    st.session_state.security_logs = load_logs_from_disk()

with st.sidebar:
    st.header("Menu")
    choice = st.radio("Go to", ["Dashboard", "Search", "Reports", "Roary AI", "Settings"])

    st.divider()

    if st.button("Run Scan", use_container_width=True):
        pick = random.choice(SCAN_CANDIDATES)
        new_entry = {
            "status": pick["status"],
            "process_name": pick["process_name"],
            "threat_level": pick["threat_level"],
            "timestamp": datetime.now().strftime("%Y-%m-%dT%H:%M:%S"),
        }
        st.session_state.security_logs.insert(0, new_entry)
        save_logs_to_disk(st.session_state.security_logs)
        st.toast(f"Scan added: {new_entry['process_name']}")
        st.rerun()

    if st.button("Refresh Logs", use_container_width=True):
        st.session_state.security_logs = load_logs_from_disk()
        st.toast("Logs refreshed")
        st.rerun()

st.title("Good Morning, Panther!")
st.subheader(choice)

df = get_logs_df()

critical = df[df["Threat"] == "Critical"]
critical_key = tuple(sorted(critical["Process"]))

if not critical.empty and st.session_state.get("dismissed_threats") != critical_key:
    threat_popup(critical, critical_key)

if choice == "Dashboard":
    render_logs_section(df, key_prefix="dash")

elif choice == "Search":
    render_logs_section(df, key_prefix="search")

elif choice == "Reports":
    st.write("Threat breakdown across current security logs:")
    st.dataframe(
        df.groupby(["Threat", "Status"]).size().reset_index(name="Count"),
        hide_index=True,
        use_container_width=True,
    )

elif choice == "Roary AI":
    if "roary_messages" not in st.session_state:
        st.session_state.roary_messages = [
            {
                "role": "assistant",
                "content": "Hey Panther! Ask me about any process or threat in your Security Logs.",
            }
        ]

    for msg in st.session_state.roary_messages:
        with st.chat_message(msg["role"]):
            st.markdown(msg["content"])

    if prompt := st.chat_input("Ask Roary AI about a process or threat..."):
        st.session_state.roary_messages.append({"role": "user", "content": prompt})
        with st.chat_message("user"):
            st.markdown(prompt)

        critical_list = ", ".join(critical["Process"].tolist()) if not critical.empty else "none"
        reply = (
            f"Right now I see **{len(df)}** total processes, **{int((df['Threat'] == 'Critical').sum())}** "
            f"critical ({critical_list}), and **{int((df['Threat'] == 'Warning').sum())}** warnings. "
            f"Regarding *\"{prompt}\"*: check the process path and digital signature before terminating or quarantining."
        )
        st.session_state.roary_messages.append({"role": "assistant", "content": reply})
        with st.chat_message("assistant"):
            st.markdown(reply)

elif choice == "Settings":
    st.toggle("Real-time scan alerts", value=True)
    st.slider("Auto-refresh interval (seconds)", min_value=5, max_value=60, value=15)