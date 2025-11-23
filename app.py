import streamlit as st
import imaplib
import email
from email.header import decode_header
import re
from datetime import datetime
import pandas as pd
import plotly.graph_objects as go
import uuid
from urllib.parse import urlparse
import os

# ---------------- Helpers & Config -----------------
st.set_page_config(page_title="Phishing Detector Dashboard - Team Horizon", layout="wide")

def get_secret(name, default=""):
    """
    Robust secret getter: prefer Streamlit secrets, then environment variables, then default.
    """
    try:
        # st.secrets acts like a dict in Streamlit cloud / secrets file
        if hasattr(st, "secrets") and isinstance(st.secrets, dict) and name in st.secrets:
            return st.secrets[name]
    except Exception:
        pass
    # fallback to environment variables (try lowercase and uppercase)
    return os.environ.get(name, os.environ.get(name.upper(), default))

# ---------------- Enhanced Phishing Detection -----------------
def enhanced_check_phishing_text(text):
    text_lower = (text or "").lower().strip()
    reasons = []
    score = 0

    if not text_lower:
        return 0, []

    # Keywords
    phishing_keywords = [
        "login","verify","account","update","secure","password","click",
        "bank","urgent","winner","free","gift","confirm","paypal","amazon","alert"
    ]
    found = [kw for kw in phishing_keywords if kw in text_lower]
    if found:
        reasons.append(f"Phishing keywords detected: {', '.join(found)}")
        score += len(found)

    # HTTP check
    if text_lower.startswith("http://"):
        reasons.append("Uses HTTP (not HTTPS)")
        score += 1

    # Suspicious file extensions
    risky_exts = [".exe", ".bat", ".scr", ".js", ".vbs", ".zip", ".docm", ".xlsm"]
    if any(text_lower.endswith(ext) for ext in risky_exts):
        reasons.append("Suspicious file type")
        score += 3

    # IP address URLs
    if re.match(r"http://\d{1,3}(\.\d{1,3}){3}", text_lower):
        reasons.append("URL uses IP address instead of domain")
        score += 3

    # Domain-based heuristics
    try:
        # Ensure urlparse has a scheme to parse hostname reliably
        candidate = text_lower if text_lower.startswith(("http://","https://","www.")) else ("http://" + text_lower)
        parsed = urlparse(candidate)
        hostname = (parsed.hostname or "").lower()
        if hostname:
            # Multiple subdomains
            if hostname.count('.') >= 3:
                reasons.append("Multiple subdomains detected")
                score += 1
            # Shortened URLs
            if re.search(r"(bit\.ly|tinyurl\.com|goo\.gl|t\.co|ow\.ly|is\.gd|buff\.ly|rb\.gy)", hostname):
                reasons.append("URL shortening service used")
                score += 2
            # Numeric/typo-like domains
            if re.search(r"\d", hostname):
                reasons.append("Numeric/typo-like domain detected")
                score += 1
            # Suspicious tokens or many hyphens
            if hostname.count('-') >= 3 or any(tok in hostname for tok in ["secure", "login", "account", "verify", "update"]):
                reasons.append("Suspicious domain pattern detected")
                score += 1
    except Exception:
        pass

    # Cap score to 10
    score = min(score, 10)
    return score, reasons

def label_from_score(score):
    return "Safe" if score < 3 else "Suspicious" if score < 6 else "Dangerous"

def display_speedometer(score, label, unique_key=None):
    fig = go.Figure(go.Indicator(
        mode="gauge+number",
        value=score,
        title={'text': f"{label}"},
        gauge={
            'axis': {'range': [0, 10]},
            'bar': {'color': "blue"},
            'steps': [
                {'range': [0,3], 'color': "green"},
                {'range': [3,6], 'color': "yellow"},
                {'range': [6,10], 'color': "red"}
            ],
        }
    ))
    if unique_key is None:
        unique_key = str(uuid.uuid4())
    st.plotly_chart(fig, use_container_width=True, key=unique_key)

# ---------------- URL/File Scanner -----------------
def url_file_tab_ui():
    st.subheader("🌐 URL & File Scanner (Enhanced & Efficient)")
    url_input = st.text_input("Enter a URL to scan")
    uploaded_file = st.file_uploader("Upload a file (one URL/text line per row)", type=["txt"])

    results_list = []

    if st.button("Scan URL/File"):
        container = st.container()

        # ---- URL scan ----
        if url_input:
            score, reasons = enhanced_check_phishing_text(url_input)
            label = label_from_score(score)
            results_list.append({"Text": url_input, "Score": score, "Label": label, "Reasons": "; ".join(reasons)})

        # ---- File scan ----
        if uploaded_file:
            try:
                content = uploaded_file.read()
                # try utf-8 then latin-1 fallback
                try:
                    lines = content.decode("utf-8", errors="ignore").splitlines()
                except:
                    lines = content.decode("latin-1", errors="ignore").splitlines()
            except Exception:
                lines = []
            for line in lines:
                line = (line or "").strip()
                if not line:
                    continue
                score, reasons = enhanced_check_phishing_text(line)
                label = label_from_score(score)
                results_list.append({"Text": line, "Score": score, "Label": label, "Reasons": "; ".join(reasons)})

        # ---- Display Summary & Details ----
        if results_list:
            df = pd.DataFrame(results_list)
            st.markdown("### Scan Results Summary")
            summary = df['Label'].value_counts().reindex(['Safe','Suspicious','Dangerous'], fill_value=0)
            st.write(summary.to_frame("Count"))

            st.markdown("### Scan Results Table")
            st.dataframe(df)

            st.markdown("---")
            st.markdown("### Speedometer & Details for each item")
            for idx, row in df.iterrows():
                with container:
                    st.write(f"**Item {idx+1}:** {row['Text']}")
                    st.write("**Reasons:**")
                    if row['Reasons']:
                        for r in row['Reasons'].split("; "):
                            st.write("- " + r)
                    else:
                        st.write("- None detected")
                    display_speedometer(row["Score"], row["Label"], unique_key=f"url_file_{idx}_{uuid.uuid4()}")
                    st.markdown("---")
        else:
            st.info("No URL or file content supplied to scan.")

# ---------------- Email Scanner -----------------
def check_email(email_from, email_subject, email_body, attachments=None):
    reasons = []
    score = 0
    label = "Safe"
    attachments = attachments or []

    # Sender format
    if not re.match(r".+@[\w\-]+\.\w+", (email_from or "")):
        reasons.append("Suspicious sender format")
        score += 2

    # Subject keywords
    phishing_words = ["verify","account","password","urgent","immediate","winner","click","login","update","secure"]
    if any(word in (email_subject or "").lower() for word in phishing_words):
        reasons.append("Subject contains phishing keywords")
        score += 3

    # URLs in body
    urls = re.findall(r'https?://[^\s<>"]+|www\.[^\s<>"]+', (email_body or ""))
    for url in urls:
        s, r = enhanced_check_phishing_text(url)
        if s > 0:
            reasons.append(f"Suspicious URL: {url}")
            score += s

    # Attachments
    risky_exts = [".exe", ".scr", ".bat", ".js", ".vbs", ".docm", ".xlsm", ".zip"]
    for f in attachments:
        if any(f.lower().endswith(ext) for ext in risky_exts):
            reasons.append(f"Suspicious attachment: {f}")
            score += 3

    if score >= 5:
        label = "Phishing"
    elif score > 0:
        label = "Suspicious"
    return {"Score": min(score, 10), "Label": label, "Reasons": reasons, "URLs": urls, "Attachments": attachments}

# Decoding helpers
def _decode_mime_words(s):
    if not s:
        return ""
    try:
        decoded_fragments = decode_header(s)
        parts = []
        for frag, enc in decoded_fragments:
            if isinstance(frag, bytes):
                try:
                    parts.append(frag.decode(enc or "utf-8", errors="ignore"))
                except Exception:
                    parts.append(frag.decode("latin-1", errors="ignore"))
            else:
                parts.append(frag)
        return " ".join(parts)
    except Exception:
        return s

def _get_text_from_msg(msg, max_chars=5000):
    body = ""
    try:
        if msg.is_multipart():
            for part in msg.walk():
                ctype = part.get_content_type()
                disp = str(part.get("Content-Disposition"))
                if ctype == "text/plain" and "attachment" not in disp:
                    try:
                        body_part = part.get_payload(decode=True)
                        if body_part:
                            body += body_part.decode(part.get_content_charset() or "utf-8", errors="ignore")
                    except Exception:
                        pass
                elif ctype == "text/html" and not body:
                    try:
                        html = part.get_payload(decode=True).decode(part.get_content_charset() or "utf-8", errors="ignore")
                        body += re.sub('<[^<]+?>','',html)
                    except Exception:
                        pass
        else:
            try:
                body = msg.get_payload(decode=True).decode(msg.get_content_charset() or "utf-8", errors="ignore")
            except Exception:
                body = ""
    except Exception:
        body = ""
    return body[:max_chars]

def _get_attachments_list(msg):
    files = []
    try:
        for part in msg.walk():
            if part.get_content_maintype() == "multipart":
                continue
            filename = part.get_filename()
            if filename:
                files.append(_decode_mime_words(filename))
    except Exception:
        pass
    return files

def fetch_emails_and_scan(imap_host, email_user, email_pass, fetch_count=5, unread_only=True, mark_seen=False):
    results = []
    try:
        mail = imaplib.IMAP4_SSL(imap_host, timeout=10)
        mail.login(email_user, email_pass)
        mail.select("inbox")
    except Exception as e:
        return {"error": f"Failed to connect/login: {e}"}
    search_crit = '(UNSEEN)' if unread_only else 'ALL'
    try:
        status, data = mail.search(None, search_crit)
        if status != "OK":
            return {"error": "No messages found."}
        all_ids = data[0].split()
        if not all_ids:
            return {"error": "No matching emails found."}
        ids_to_fetch = all_ids[-fetch_count:]
    except Exception as e:
        return {"error": f"IMAP search failed: {e}"}

    for idx, mid in enumerate(ids_to_fetch):
        try:
            status, msg_data = mail.fetch(mid, "(RFC822)")
            if status != "OK":
                continue
            raw_email = msg_data[0][1]
            msg = email.message_from_bytes(raw_email)
            from_decoded = _decode_mime_words(msg.get("From", ""))
            subject_decoded = _decode_mime_words(msg.get("Subject", ""))
            date_raw = msg.get("Date", "")
            body = _get_text_from_msg(msg)
            attachments = _get_attachments_list(msg)
            email_scan = check_email(from_decoded, subject_decoded, body, attachments)
            results.append({
                "time": date_raw or datetime.now().isoformat(),
                "from": from_decoded,
                "subject": subject_decoded,
                "body_preview": (body[:300] + "...") if len(body) > 300 else body,
                "score": email_scan["Score"],
                "label": email_scan["Label"],
                "reasons": " ; ".join(email_scan["Reasons"]),
                "URLs": ", ".join(email_scan["URLs"]) if email_scan["URLs"] else "",
                "attachments": ", ".join(email_scan["Attachments"]) if email_scan["Attachments"] else "",
                "idx": idx
            })
            if mark_seen:
                try:
                    mail.store(mid, '+FLAGS', '\\Seen')
                except Exception:
                    pass
        except Exception:
            pass
    try:
        mail.logout()
    except Exception:
        pass
    return {"results": results}

def email_tab_ui():
    st.subheader("📧 Phishing Email Scanner")
    st.info("Enable IMAP and use Gmail App Password for Gmail accounts.")
    col1, col2 = st.columns([2, 3])
    with col1:
        imap_host = st.text_input("IMAP Host", value=get_secret("imap_host", "imap.gmail.com"))
        email_user = st.text_input("Email address", value=get_secret("email_user", ""))
        email_pass = st.text_input("App password (or use Streamlit secrets)", type="password", value=get_secret("email_pass", ""))
        fetch_count = st.number_input("Number of emails", 1, 50, 5)
        unread_only = st.checkbox("Fetch only unread", True)
        mark_seen = st.checkbox("Mark as read after scan", False)
    with col2:
        st.markdown("**Gmail App Password Instructions:** 1. Enable 2FA  2. Go to App Passwords → select 'Mail'  3. Use it here")
        st.markdown("**Security tip:** Prefer using Streamlit secrets or environment variables instead of typing password in UI.")
    if st.button("Connect & Scan Emails"):
        if not (imap_host and email_user and email_pass):
            st.error("Enter all credentials!")
        else:
            with st.spinner("Fetching emails..."):
                out = fetch_emails_and_scan(imap_host, email_user, email_pass, fetch_count, unread_only, mark_seen)
            if "error" in out:
                st.error(out["error"])
            else:
                rows = out["results"]
                if not rows:
                    st.info("No emails found.")
                else:
                    st.success(f"Scanned {len(rows)} emails")
                    df = pd.DataFrame(rows)
                    # Summary
                    st.markdown("### Email Scan Summary")
                    summary = df['label'].value_counts().reindex(['Safe','Suspicious','Phishing'], fill_value=0)
                    st.write(summary.to_frame("Count"))

                    st.markdown("### Email Scan Results Table")
                    st.dataframe(df[["from", "subject", "score", "label", "reasons", "URLs", "attachments"]])

                    st.markdown("---")
                    st.markdown("### Speedometer & Details for each email")
                    for r in rows:
                        with st.container():
                            st.write(f"**From:** {r['from']}")
                            st.write(f"**Subject:** {r['subject']}")
                            st.write(f"**Time:** {r['time']}")
                            st.write(f"**Label:** {r['label']}  |  Score: {r['score']}")
                            st.write("**Reasons:**")
                            if r['reasons']:
                                for reason in r['reasons'].split(" ; "):
                                    st.write("- " + reason)
                            else:
                                st.write("- None detected")
                            display_speedometer(r["score"], r["label"], unique_key=f"email_{r['idx']}_{uuid.uuid4()}")
                            st.markdown("---")

# ---------------- Main App -----------------
def main():
    st.title("🔒 Phishing Detector Dashboard - Team Horizon")
    tabs = st.tabs(["Home", "URL/File Scanner", "Email Scanner"])
    with tabs[0]:
        st.header("Welcome!")
        st.write("Detect phishing emails, URLs, and suspicious files.")
        st.markdown("""
        **Quick start**
        1. Go to *URL/File Scanner* to check links or upload a .txt with one URL per line.
        2. Go to *Email Scanner* to scan recent emails via IMAP (Gmail App Password suggested).
        """)
    with tabs[1]:
        url_file_tab_ui()
    with tabs[2]:
        email_tab_ui()

if __name__ == "__main__":
    main()
