import streamlit as st
import joblib
import re
import html
import sqlite3
import base64
import difflib
import requests
import pandas as pd
from datetime import datetime
from urllib.parse import urlparse
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr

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

# --- Security & Detection Helpers (100% Static & Safe) ---
URGENT_WORDS = [
    "urgent", "verify", "suspended", "immediately", "password",
    "account", "click here", "login", "bank", "confirm",
    "unauthorized", "expire", "limited time", "action required", "update your"
]

CAUTION_OPPORTUNITY_WORDS = [
    "internship", "hiring", "stipend", "ppo", "job offer", "recruiter",
    "early access", "contest", "referring friends", "registration fee",
    "training program", "certificate", "application status"
]

POPULAR_BRANDS = [
    "paypal", "google", "microsoft", "apple", "amazon",
    "netflix", "facebook", "instagram", "linkedin", "chase",
    "bankofamerica", "hdfc", "icici", "sbi", "dropbox"
]

def strip_html(raw_text):
    text = re.sub(r"(?is)<(script|style).*?>.*?</\1>", " ", raw_text)
    text = re.sub(r"(?s)<[^>]+>", " ", text)
    text = html.unescape(text)
    return re.sub(r"\s+", " ", text).strip()

def defang_url(url):
    return url.replace("http://", "hxxp://").replace("https://", "hxxps://").replace(".", "[.]")

def extract_urls(text):
    return list(set(re.findall(r"https?://[^\s<>\"']+", text)))

def get_root_domain(header_val):
    _, addr = parseaddr(header_val or "")
    if "@" not in addr:
        return ""
    domain = addr.split("@")[-1].lower().strip()
    parts = domain.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else domain

def check_email_auth(auth_header):
    hdr = (auth_header or "").lower()
    return {
        "spf": "spf=pass" in hdr,
        "dkim": "dkim=pass" in hdr,
        "dmarc": "dmarc=pass" in hdr,
    }

def normalize_homoglyphs(domain):
    replacements = {"0": "o", "1": "l", "3": "e", "5": "s", "rn": "m", "vv": "w"}
    norm = domain.lower()
    for k, v in replacements.items():
        norm = norm.replace(k, v)
    return norm

def check_lookalike_domains(urls):
    alerts = []
    for u in urls:
        parsed = urlparse(u)
        host = (parsed.hostname or "").lower()
        if not host:
            continue

        if "xn--" in host or any(ord(c) > 127 for c in host):
            alerts.append(f"Homoglyph/IDN spoofing suspected in domain: {defang_url(host)}")
            continue

        norm_host = normalize_homoglyphs(host)
        parts = [p for p in re.split(r"[.-]", norm_host) if p and p not in ("www", "com", "org", "net", "in", "co")]
        for brand in POPULAR_BRANDS:
            if host == f"{brand}.com" or host.endswith(f".{brand}.com"):
                continue
            for part in parts:
                similarity = difflib.SequenceMatcher(None, part, brand).ratio()
                if (brand in part and host != f"{brand}.com") or (0.78 <= similarity < 1.0):
                    alerts.append(f"Possible lookalike domain mimicking '{brand}': {defang_url(host)}")
                    break
    return list(set(alerts))

def analyze_indicators(clean_text, urls, headers=None):
    warnings = []
    lower_text = clean_text.lower()

    found_words = [w for w in URGENT_WORDS if w in lower_text]
    if found_words:
        warnings.append(f"Urgent/action keywords found: {', '.join(found_words[:6])}")

    found_caution = [w for w in CAUTION_OPPORTUNITY_WORDS if w in lower_text]
    if found_caution:
        warnings.append(f"Job/internship or promotional terms detected: {', '.join(found_caution[:5])}")

    has_ip_url = any(re.search(r"https?://\d+\.\d+\.\d+\.\d+", u) for u in urls)
    if has_ip_url:
        warnings.append("URL uses a raw IP address instead of a domain name")

    if len(urls) >= 3:
        warnings.append(f"Multiple links detected ({len(urls)} URLs — common in both marketing & phishing)")

    lookalike_alerts = check_lookalike_domains(urls)
    warnings.extend(lookalike_alerts)

    if headers:
        from_root = get_root_domain(headers.get("From", ""))
        reply_root = get_root_domain(headers.get("Reply-To", ""))
        if reply_root and from_root and reply_root != from_root:
            warnings.append(f"Sender domain mismatch: 'From' ({from_root}) differs from 'Reply-To' ({reply_root})")

    if not warnings:
        warnings.append("No major static rule-based red flags detected")

    severe_flags = has_ip_url or bool(lookalike_alerts)
    return warnings, found_words, found_caution, severe_flags

def highlight_email_text(text, flagged_words):
    safe_text = html.escape(text)
    for word in sorted(flagged_words, key=len, reverse=True):
        pattern = re.compile(re.escape(html.escape(word)), re.IGNORECASE)
        safe_text = pattern.sub(
            lambda m: f"<mark style='background-color:#ff4b4b; color:white; padding:1px 5px; border-radius:4px; font-weight:600;'>{m.group(0)}</mark>",
            safe_text
        )
    return safe_text.replace("\n", "<br>")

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
st.caption("Static ML analysis (Logistic Regression + TF-IDF) with SPF/DKIM/DMARC verification, lookalike domain detection, and optional VirusTotal lookup.")

tab_scan, tab_history = st.tabs(["🔍 Analyze Email", "📜 Scan History"])

with tab_scan:
    input_mode = st.radio("Choose input method:", ["Paste Email Text", "Upload .eml File"], horizontal=True)
    raw_email_text = ""
    clean_email_text = ""
    email_headers = {}
    auth_status = None
    source_name = "Pasted Text"

    if input_mode == "Paste Email Text":
        raw_email_text = st.text_area(
            "Paste email subject & body here:",
            height=180,
            placeholder="e.g. URGENT: Your PayPal account has been suspended! Verify immediately at http://paypa1-secure-login.xyz"
        )
        clean_email_text = strip_html(raw_email_text)
    else:
        uploaded = st.file_uploader("Upload an .eml file (max 2 MB)", type=["eml"])
        if uploaded is not None:
            if uploaded.size > 2 * 1024 * 1024:
                st.error("File exceeds 2 MB limit.")
            else:
                msg = BytesParser(policy=policy.default).parsebytes(uploaded.read())
                email_headers = {
                    "From": msg.get("From", ""),
                    "Reply-To": msg.get("Reply-To", ""),
                    "Subject": msg.get("Subject", ""),
                    "Auth": msg.get("Authentication-Results", "") or msg.get("ARC-Authentication-Results", "")
                }
                auth_status = check_email_auth(email_headers["Auth"])
                body = msg.get_body(preferencelist=("plain", "html"))
                raw_body = body.get_content() if body else ""
                raw_email_text = f"{email_headers['Subject']}\n\n{raw_body}"
                clean_email_text = f"{email_headers['Subject']}\n\n{strip_html(raw_body)}"
                source_name = uploaded.name
                st.info(f"Loaded **{source_name}** — Subject: *{email_headers['Subject']}*")

    enable_vt = st.checkbox("Optional: Check extracted URLs on VirusTotal (sends URL hash to API)")

    if st.button("Analyze Email", type="primary"):
        if not clean_email_text.strip():
            st.warning("Please enter or upload an email first.")
        else:
            # 1. Predict on CLEAN plain text (no raw HTML noise)
            vec = vectorizer.transform([clean_email_text])
            raw_ml_score = float(model.predict_proba(vec)[0][1] * 100)

            urls = extract_urls(raw_email_text)
            indicators, flagged_words, caution_words, severe_flags = analyze_indicators(clean_email_text, urls, email_headers)

            # 2. Adjust score if sender passed SPF + DKIM + DMARC with no severe URL spoofing
            verified_sender = bool(auth_status and auth_status["spf"] and auth_status["dkim"] and auth_status["dmarc"])
            risk_score = raw_ml_score
            if verified_sender and not severe_flags:
                risk_score = max(0.0, raw_ml_score - 35.0)
                indicators.insert(0, "✅ Verified sender: Passed SPF, DKIM, and DMARC authentication")

            # 3. Determine 3-tier verdict
            if risk_score >= 60 or severe_flags:
                label = "PHISHING"
                tier, bar_color = "HIGH RISK", "#ff4b4b"
            elif risk_score >= 35 or caution_words:
                label = "PROCEED WITH CAUTION"
                tier, bar_color = "NOT PHISHING — CAUTION", "#ffa421"
            else:
                label = "SAFE"
                tier, bar_color = "LOW RISK", "#21c354"

            save_scan(source_name, label, risk_score, len(urls), indicators)

            # Display verdict & score
            col1, col2 = st.columns(2)
            with col1:
                if label == "PHISHING":
                    st.error(f"### Verdict: 🚨 {label} ({tier})")
                elif label == "PROCEED WITH CAUTION":
                    st.warning(f"### Verdict: ⚠️ {label}")
                else:
                    st.success(f"### Verdict: ✅ {label} ({tier})")
            with col2:
                st.metric("Phishing Risk Score", f"{risk_score:.1f} / 100")

            # Color-coded risk bar
            st.markdown(
                f"""
                <div style="background-color:#262730; border-radius:8px; height:16px; width:100%; margin-bottom:16px;">
                    <div style="background-color:{bar_color}; width:{min(max(risk_score, 2), 100):.1f}%; height:16px; border-radius:8px;"></div>
                </div>
                """,
                unsafe_allow_html=True
            )

            # Helpful advisory for job/internship/promotional emails
            if label == "PROCEED WITH CAUTION" and caution_words:
                st.info(
                    "**Advisory:** This email does **not** appear to be a phishing attack"
                    + (" (the sender passed SPF/DKIM/DMARC verification)." if verified_sender else ".")
                    + " However, **proceed with caution**: promotional job, internship, or contest emails can sometimes lead to paid courses, referral upsells, or unverified third-party listings. **Never pay money or registration fees to apply for an internship.**"
                )

            st.subheader("Explainable Indicators")
            for item in indicators:
                st.write(f"- {item}")

            if flagged_words:
                st.subheader("Highlighted Keywords (Cleaned Text)")
                highlighted_html = highlight_email_text(clean_email_text[:1500], flagged_words)
                st.markdown(
                    f"<div style='background-color:#1e1e26; padding:14px; border-radius:8px; border:1px solid #333; line-height:1.6;'>{highlighted_html}</div>",
                    unsafe_allow_html=True
                )

            if urls:
                st.subheader(f"Extracted URLs ({len(urls)}) — Defanged for Safety")
                for u in urls[:10]:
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
                if len(urls) > 10:
                    st.caption(f"Showing first 10 of {len(urls)} URLs.")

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
