# 🛡️ Phishing Email Detection System

An AI-powered, safe static email scanner built with **Python**, **scikit-learn**, and **Streamlit**. It analyzes email text and `.eml` headers to generate a phishing risk score, explain suspicious indicators, store scan history, and optionally check extracted URLs via **VirusTotal**.

🔗 **Live Website:** [Open Phishing Detector](https://phishing-email-detector-olcufzpcfqbba9khbgv2pp.streamlit.app/)

## Features
- **ML Classification:** Logistic Regression + TF-IDF trained on 82,078 deduplicated phishing and legitimate emails.
- **Explainable Warnings:** Flags urgent/phishing keywords, raw IP URLs, multiple links, and `From` / `Reply-To` header mismatches.
- **Safe by Default:** Never clicks links or executes attachments. Extracted URLs are automatically defanged (`hxxp://`, `[.]`).
- **Optional VirusTotal Check:** Opt-in checkbox (off by default) to check URL reputation via VirusTotal API v3.
- **History & Export:** Saves scan logs in SQLite and exports reports as CSV.

## Model Performance (20% Held-Out Test Set — 16,416 Emails)
- **Accuracy:** 98%
- **Precision / Recall / F1-Score:** 0.98 / 0.98 / 0.98
- **Confusion Matrix:** `[[7647, 200], [139, 8430]]`
