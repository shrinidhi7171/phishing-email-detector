import streamlit as st
import joblib
import re
import sqlite3
import base64
import requests
import pandas as pd
from datetime import datetime
from email import policy
from email.parser import BytesParser

# --- Page Setup ---
st.set_page_config(page_title="Phishing Email Detector", page_icon="🛡️", layout="wide")

# --- Load Saved ML Model & Vectorizer ---
@st.cache_resource
def load_artifacts():
    model = joblib.load("phishing_model.pkl")
    vectorizer = joblib.load("tfidf_vectorizer.pkl")
    return model, vectorizer

model, vectorizer = load_artifacts()

# --- Local SQLite Database for Scan History ---
def init_db():
    conn = sqlite3.connect("scan_history.db")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            source TEXT,
            label TEXT,
            risk_score REAL,
            url_count INTEGER,
            indicators TEXT
        )
    """)
    conn.commit()
    conn.close()

def save_scan(source, label, risk_score, url_count, indicators):
    conn = sqlite3.connect("scan_history.db")
    conn.execute(
        "INSERT INTO scans (timestamp, source, label, risk_score, url_count, indicators) VALUES (?, ?, ?, ?, ?, ?)",
        (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), source, label, round(risk_score, 1), url_count, "; ".join(indicators))
    )
    conn.commit()
    conn.close()

init_db()

# --- Helper Functions (Static & Safe) ---
def defang_url(url):
    return url.replace("http://", "hxxp://").replace("https://", "hxxps://").replace(".", "[.]")

def extract_urls(text):
    return list(set(re.findall(r"https?://[^\s<>\"']+", text)))

def analyze_indicators(text, urls, headers=None):
    warnings = []
    urgent_words = ["urgent", "verify", "suspended", "immediately", "password", "account", "click here", "login", "bank", "confirm"]
    found_words = [w for w in urgent_words if w in text.lower()]
    if found_words:
        warnings.append(f"Urgent/phishing keywords found: {', '.join(found_words[:5])}")

    if any(re.search(r"https?://\d+\.\d+\.\d+\.\d+", u) for u in urls):
        warnings.append("URL uses a raw IP address instead of a domain name")

    if len(urls) >= 3:
        warnings.append(f"High number of links detected ({len(urls)} URLs)")

    if headers:
        from_hdr = headers.get("From", "")
        reply_to = headers.get("Reply-To", "")
        if reply_to and reply_to != from_hdr:
            warnings.append("Sender mismatch: 'From' and 'Reply-To' headers differ")

    if not warnings:
        warnings.append("No major static rule-based red flags detected")
    return warnings

def check_virustotal(url, api_key):
    try:
        url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        resp = requests.get(
            f"https://www.virustotal.com/api/v3/urls/{url_id}",
            headers={"x-apikey": api_key},
            timeout=10
        )
        if resp.status_code == 200:
            stats = resp.json()["data"]["attributes"]["last_analysis_stats"]
            return {"malicious": stats.get("malicious", 0), "suspicious": stats.get("suspicious", 0), "harmless": stats.get("harmless", 0)}
        elif resp.status_code == 404:
            return {"info": "URL not previously scanned in VirusTotal"}
        else:
            return {"error": f"API returned status {resp.status_code}"}
    except Exception as e:
        return {"error": str(e)}

# --- UI Layout ---
st.title("🛡️ Phishing Email Detection System")
st.caption("Static ML analysis (Logistic Regression + TF-IDF) with explainable indicators and optional VirusTotal URL reputation lookup.")

tab_scan, tab_history = st.tabs(["🔍 Analyze Email", "📜 Scan History"])

with tab_scan:
    input_mode = st.radio("Choose input method:", ["Paste Email Text", "Upload .eml File"], horizontal=True)
    email_text = ""
    email_headers = {}
    source_name = "Pasted Text"

    if input_mode == "Paste Email Text":
        email_text = st.text_area("Paste email subject & body here:", height=180, placeholder="e.g. URGENT: Your account has been suspended...")
    else:
        uploaded = st.file_uploader("Upload an .eml file (max 2 MB)", type=["eml"])
        if uploaded is not None:
            if uploaded.size > 2 * 1024 * 1024:
                st.error("File exceeds 2 MB limit.")
            else:
                msg = BytesParser(policy=policy.default).parsebytes(uploaded.read())
                email_headers = {"From": msg.get("From", ""), "Reply-To": msg.get("Reply-To", ""), "Subject": msg.get("Subject", "")}
                body = msg.get_body(preferencelist=("plain", "html"))
                email_text = f"{email_headers['Subject']}\n\n{body.get_content() if body else ''}"
                source_name = uploaded.name
                st.info(f"Loaded **{source_name}** — Subject: *{email_headers['Subject']}*")

    # Optional VirusTotal toggle (OFF by default for safety compliance)
    enable_vt = st.checkbox("Optional: Check extracted URLs on VirusTotal (sends URL hash to API)")

    if st.button("Analyze Email", type="primary"):
        if not email_text.strip():
            st.warning("Please enter or upload an email first.")
        else:
            vec = vectorizer.transform([email_text])
            risk_score = model.predict_proba(vec)[0][1] * 100
            label = "PHISHING" if risk_score >= 50 else "SAFE"
            urls = extract_urls(email_text)
            indicators = analyze_indicators(email_text, urls, email_headers)

            # Save to SQLite history
            save_scan(source_name, label, risk_score, len(urls), indicators)

            # Display results
            col1, col2 = st.columns(2)
            with col1:
                if label == "PHISHING":
                    st.error(f"### Verdict: 🚨 {label}")
                else:
                    st.success(f"### Verdict: ✅ {label}")
            with col2:
                st.metric("Phishing Risk Score", f"{risk_score:.1f} / 100")

            st.progress(int(min(max(risk_score, 0), 100)))

            st.subheader("Explainable Indicators")
            for item in indicators:
                st.write(f"- {item}")

            if urls:
                st.subheader(f"Extracted URLs ({len(urls)}) — Defanged for Safety")
                for u in urls:
                    st.code(defang_url(u), language="text")
                    if enable_vt:
                        vt_key = st.secrets.get("VIRUSTOTAL_API_KEY", "")
                        if not vt_key:
                            st.warning("VirusTotal API key not configured in Streamlit Secrets.")
                        else:
                            res = check_virustotal(u, vt_key)
                            if "malicious" in res:
                                st.write(f"  ↳ VirusTotal: **{res['malicious']} malicious**, {res['suspicious']} suspicious, {res['harmless']} harmless")
                            else:
                                st.write(f"  ↳ VirusTotal: {res.get('info') or res.get('error')}")

with tab_history:
    conn = sqlite3.connect("scan_history.db")
    df_hist = pd.read_sql_query("SELECT timestamp, source, label, risk_score, url_count, indicators FROM scans ORDER BY id DESC", conn)
    conn.close()

    if df_hist.empty:
        st.info("No scans yet. Analyze an email in the first tab to build history.")
    else:
        st.dataframe(df_hist, use_container_width=True)
        csv_data = df_hist.to_csv(index=False).encode("utf-8")
        st.download_button("Export History as CSV", data=csv_data, file_name="phishing_scan_report.csv", mime="text/csv")
