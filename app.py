# 



import streamlit as st
import pandas as pd
import joblib
import threading
import time
import os
import sys
from dotenv import load_dotenv
from langchain_groq import ChatGroq

# ==============================
# IMPORT REAL-TIME DETECTOR
# ==============================
sys.path.append(os.path.abspath(os.path.dirname(__file__)))
from realtime.detector import start_detection, packet_queue

# ==============================
# LOAD ENV
# ==============================
load_dotenv()

# ==============================
# PAGE CONFIG
# ==============================
st.set_page_config(
    page_title="Cyber Attack Detection System",
    page_icon="🛡️",
    layout="wide"
)

# ==============================
# CUSTOM UI (BACKGROUND + STYLE)
# ==============================
def set_bg():
    st.markdown(
        """
        <style>
        .stApp {
            background-image: url("https://images.unsplash.com/photo-1550751827-4bd374c3f58b");
            background-size: cover;
            background-attachment: fixed;
        }

        .block-container {
            background: rgba(0, 0, 0, 0.75);
            padding: 2rem;
            border-radius: 15px;
        }

        section[data-testid="stSidebar"] {
            background: rgba(20, 20, 20, 0.95);
        }

        div.stButton > button {
            border-radius: 10px;
            background-color: #00c3ff;
            color: white;
            font-weight: bold;
        }

        h1, h2, h3 {
            color: #00e6e6;
        }
        </style>
        """,
        unsafe_allow_html=True
    )

set_bg()

# ==============================
# LOAD MODELS
# ==============================
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

model = joblib.load(os.path.join(BASE_DIR, "models", "gb_model.pkl"))
scaler = joblib.load(os.path.join(BASE_DIR, "models", "scaler.pkl"))
encoders = joblib.load(os.path.join(BASE_DIR, "models", "encoders.pkl"))
label_encoder = joblib.load(os.path.join(BASE_DIR, "models", "label_encoder.pkl"))

# ==============================
# AI CHATBOT
# ==============================
llm = ChatGroq(
    model="llama-3.3-70b-versatile",
    temperature=0.0,
)

st.sidebar.title("🤖 AI Cyber Assistant")

if "chat_history" not in st.session_state:
    st.session_state.chat_history = []

prompt = st.sidebar.chat_input("Ask about cyber attacks...")

if prompt:
    st.session_state.chat_history.append({"role": "user", "content": prompt})

    response = llm.invoke(
        input=[
            {"role": "system", "content": "You are a cybersecurity expert."},
            *st.session_state.chat_history
        ]
    )

    st.session_state.chat_history.append(
        {"role": "assistant", "content": response.content}
    )

for msg in st.session_state.chat_history:
    with st.sidebar.chat_message(msg["role"]):
        st.markdown(msg["content"])

# ==============================
# HEADER
# ==============================
st.markdown("""
<h1 style='text-align: center;'>🛡️ AI Cyber Threat Detection System</h1>
<p style='text-align: center; color: gray;'>Real-Time Intrusion Detection • AI Powered • Secure Monitoring</p>
""", unsafe_allow_html=True)

# ==============================
# SESSION STATE INIT
# ==============================
if "running" not in st.session_state:
    st.session_state.running = False

if "logs" not in st.session_state:
    st.session_state.logs = []

# ==============================
# METRICS
# ==============================
st.subheader("📊 System Metrics")

col1, col2, col3 = st.columns(3)

col1.metric("Total Alerts", len(st.session_state.logs))
col2.metric("System Status", "🟢 Active" if st.session_state.running else "🔴 Stopped")
col3.metric("Unique Attacks", len(set(st.session_state.logs)))

# ==============================
# REAL-TIME MONITORING
# ==============================
st.divider()
st.header("📡 Real-Time Attack Monitoring")

def run_detection():
    start_detection()

col1, col2 = st.columns(2)

with col1:
    if st.button("▶️ Start Monitoring"):
        if not st.session_state.running:
            st.session_state.running = True
            threading.Thread(target=run_detection, daemon=True).start()
            st.success("Monitoring Started")

with col2:
    if st.button("⏹ Stop Monitoring"):
        st.session_state.running = False
        st.warning("Monitoring Stopped")

# STATUS
if st.session_state.running:
    st.success("🟢 Monitoring Live...")
else:
    st.error("🔴 Monitoring Stopped")

# LOG DISPLAY
st.subheader("🚨 Live Attack Logs")

if st.session_state.running:
    while not packet_queue.empty():
        st.session_state.logs.append(packet_queue.get())
        st.session_state.logs = st.session_state.logs[-10:]

for log in reversed(st.session_state.logs):
    st.markdown(
        f"""
        <div style="
            background: rgba(255,0,0,0.15);
            padding: 10px;
            margin-bottom: 10px;
            border-left: 5px solid red;
            border-radius: 8px;
        ">
        ⚠️ {log}
        </div>
        """,
        unsafe_allow_html=True
    )

if st.session_state.running:
    time.sleep(1)
    st.rerun()

# ==============================
# ATTACK DISTRIBUTION
# ==============================
if st.session_state.logs:
    st.subheader("📊 Attack Distribution")
    df_logs = pd.DataFrame(st.session_state.logs, columns=["Attack"])
    st.bar_chart(df_logs["Attack"].value_counts())

# ==============================
# MANUAL DETECTION
# ==============================
st.divider()
st.header("🔍 Manual Attack Detection")

col1, col2, col3 = st.columns(3)

with col1:
    duration = st.number_input("Duration", 0, 100000, 10)
    protocol_type = st.selectbox("Protocol", ["tcp", "udp", "icmp"])
    service = st.selectbox("Service", ["http", "ftp", "smtp", "domain_u"])
    flag = st.selectbox("Flag", ["SF", "S0", "REJ"])
    src_bytes = st.number_input("Source Bytes", 0, 100000, 200)

with col2:
    dst_bytes = st.number_input("Destination Bytes", 0, 100000, 300)
    count = st.number_input("Count", 0, 100, 5)
    srv_count = st.number_input("Srv Count", 0, 100, 5)
    serror_rate = st.slider("Serror Rate", 0.0, 1.0, 0.0)

with col3:
    same_srv_rate = st.slider("Same Service Rate", 0.0, 1.0, 1.0)
    diff_srv_rate = st.slider("Different Service Rate", 0.0, 1.0, 0.0)
    logged_in = st.selectbox("Logged In", [0, 1])
    num_failed_logins = st.number_input("Failed Logins", 0, 10, 0)

input_data = {
    "duration": duration,
    "protocol_type": protocol_type,
    "service": service,
    "flag": flag,
    "src_bytes": src_bytes,
    "dst_bytes": dst_bytes,
    "count": count,
    "srv_count": srv_count,
    "serror_rate": serror_rate,
    "same_srv_rate": same_srv_rate,
    "diff_srv_rate": diff_srv_rate,
    "logged_in": logged_in,
    "num_failed_logins": num_failed_logins
}

# ==============================
# PREDICTION
# ==============================
if st.button("🚀 Predict Attack"):
    df = pd.DataFrame([input_data])

    for col in ["protocol_type", "service", "flag"]:
        try:
            df[col] = encoders[col].transform(df[col])
        except:
            df[col] = 0

    for col in scaler.feature_names_in_:
        if col not in df.columns:
            df[col] = 0

    df = df[scaler.feature_names_in_]

    X = scaler.transform(df)

    pred = model.predict(X)
    probs = model.predict_proba(X)

    result = label_encoder.inverse_transform(pred)[0]

    st.subheader("📊 Prediction Result")

    st.markdown(f"""
    <div style="
        background: rgba(0,0,0,0.6);
        padding: 20px;
        border-radius: 12px;
    ">
    <h3 style="color:#00e6e6;">{result}</h3>
    </div>
    """, unsafe_allow_html=True)

    prob_df = pd.DataFrame(probs, columns=label_encoder.classes_)
    st.bar_chart(prob_df.T)

# ==============================
# CSV BULK DETECTION
# ==============================
st.divider()
st.header("📂 Bulk Detection")

file = st.file_uploader("Upload CSV", type=["csv"])

if file:
    df = pd.read_csv(file)

    for col in ["protocol_type", "service", "flag"]:
        if col in df.columns:
            try:
                df[col] = encoders[col].transform(df[col])
            except:
                df[col] = 0

    for col in scaler.feature_names_in_:
        if col not in df.columns:
            df[col] = 0

    df = df[scaler.feature_names_in_]

    X = scaler.transform(df)
    preds = model.predict(X)

    df["Prediction"] = label_encoder.inverse_transform(preds)

    st.write(df.head())
    st.bar_chart(df["Prediction"].value_counts())

    st.download_button(
        "Download Results",
        df.to_csv(index=False),
        file_name="predictions.csv"
    )