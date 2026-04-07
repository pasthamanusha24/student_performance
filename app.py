"""
URL Safety Checker — Streamlit App
====================================
Run with:  streamlit run url_safety_checker_streamlit.py

Install:   pip install streamlit requests pandas
"""

import re
import time
import urllib.parse
import requests
import pandas as pd
import streamlit as st

# ─────────────────────────────────────────────
# Optional API Keys (paste yours here or enter in sidebar)
# ─────────────────────────────────────────────
DEFAULT_GSB_KEY = ""       # Google Safe Browsing
DEFAULT_VT_KEY  = ""       # VirusTotal

# ─────────────────────────────────────────────
# Built-in URL Dataset
# ─────────────────────────────────────────────
BUILT_IN_URLS = [
    {"label": "Google (Safe)",              "url": "https://www.google.com"},
    {"label": "GitHub (Safe)",              "url": "https://github.com"},
    {"label": "Wikipedia (Safe)",           "url": "https://www.wikipedia.org"},
    {"label": "OpenAI (Safe)",              "url": "https://www.openai.com"},
    {"label": "Anthropic (Safe)",           "url": "https://www.anthropic.com"},
    {"label": "Stack Overflow (Safe)",      "url": "https://stackoverflow.com"},
    {"label": "HTTP only site (Warning)",   "url": "http://neverssl.com"},
    {"label": "Bit.ly shortener (Warning)", "url": "https://bit.ly/3example"},
    {"label": "IP address URL (Suspicious)","url": "http://192.168.1.1/login"},
    {"label": "Phishing keywords (Suspicious)", "url": "http://paypal-secure-login.verify-account.tk/confirm"},
    {"label": "Too many subdomains (Suspicious)", "url": "http://login.account.secure.bank.update.com/verify"},
    {"label": "Google Malware Test (Unsafe)","url": "http://malware.testing.google.test/testing/malware/"},
    {"label": "Fake Amazon phish (Unsafe)", "url": "http://amazon-account-suspend.ml/signin/verify?user=you@email.com"},
    {"label": "Hidden redirect trick (Unsafe)", "url": "http://legit.com@malicious-site.xyz/steal-credentials"},
]

# ─────────────────────────────────────────────
# Heuristic checks
# ─────────────────────────────────────────────
SUSPICIOUS_KEYWORDS = [
    "login","signin","verify","secure","account","update",
    "bank","paypal","amazon","ebay","appleid","microsoft",
    "support","password","confirm","billing","suspend"
]
SUSPICIOUS_TLDS = [".tk",".ml",".ga",".cf",".gq",".xyz",".top",
                   ".club",".work",".site",".online",".tech",".info",".biz"]
KNOWN_MALICIOUS  = ["malware.testing.google.test","testsafebrowsing.appspot.com","eicar.org"]
SHORTENERS       = ["bit.ly","tinyurl.com","t.co","goo.gl","ow.ly","rb.gy","cutt.ly"]


def heuristic_check(url: str) -> dict:
    flags, score = [], 0
    parsed = urllib.parse.urlparse(url)
    domain = parsed.netloc.lower()
    path   = parsed.path.lower()
    full   = url.lower()

    if parsed.scheme == "http":
        flags.append("Uses HTTP (not HTTPS)"); score += 20
    if re.compile(r"^(\d{1,3}\.){3}\d{1,3}(:\d+)?$").match(domain):
        flags.append("Raw IP address used"); score += 30
    for tld in SUSPICIOUS_TLDS:
        if domain.endswith(tld):
            flags.append(f"Suspicious TLD: {tld}"); score += 25; break
    found_kw = [kw for kw in SUSPICIOUS_KEYWORDS if kw in full]
    if found_kw:
        flags.append(f"Suspicious keywords: {', '.join(found_kw)}"); score += len(found_kw) * 10
    if domain.count(".") > 3:
        flags.append(f"Excessive subdomains ({domain.count('.')} dots)"); score += 20
    if len(url) > 200:
        flags.append(f"Very long URL ({len(url)} chars)"); score += 15
    if any(s in domain for s in SHORTENERS):
        flags.append("URL shortener — destination hidden"); score += 20
    if any(m in domain for m in KNOWN_MALICIOUS):
        flags.append("Matches known malicious domain"); score += 100
    if "@" in url:
        flags.append("Contains '@' — classic phishing trick"); score += 40
    if "//" in path:
        flags.append("Double slashes in path — obfuscation"); score += 15

    return {"flags": flags, "score": min(score, 100)}


def check_gsb(url: str, api_key: str) -> dict:
    if not api_key:
        return {"status": "skipped"}
    endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={api_key}"
    payload = {
        "client": {"clientId": "url-checker","clientVersion": "1.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE","SOCIAL_ENGINEERING","UNWANTED_SOFTWARE"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}]
        }
    }
    try:
        r = requests.post(endpoint, json=payload, timeout=8)
        r.raise_for_status()
        data = r.json()
        if data.get("matches"):
            return {"status": "unsafe", "threats": [m.get("threatType") for m in data["matches"]]}
        return {"status": "safe"}
    except Exception as e:
        return {"status": "error", "reason": str(e)}


def check_vt(url: str, api_key: str) -> dict:
    if not api_key:
        return {"status": "skipped"}
    headers = {"x-apikey": api_key}
    try:
        r = requests.post("https://www.virustotal.com/api/v3/urls",
                          headers=headers, data={"url": url}, timeout=10)
        r.raise_for_status()
        scan_id = r.json()["data"]["id"]
        time.sleep(3)
        res = requests.get(f"https://www.virustotal.com/api/v3/analyses/{scan_id}",
                           headers=headers, timeout=10)
        res.raise_for_status()
        stats = res.json()["data"]["attributes"]["stats"]
        mal = stats.get("malicious", 0)
        sus = stats.get("suspicious", 0)
        if mal > 0:   return {"status": "unsafe",      "malicious": mal, "suspicious": sus}
        if sus > 0:   return {"status": "suspicious",  "malicious": mal, "suspicious": sus}
        return {"status": "safe", "malicious": 0, "suspicious": 0}
    except Exception as e:
        return {"status": "error", "reason": str(e)}


def verdict(heuristic, gsb, vt) -> tuple[str, str]:
    """Returns (label, color)"""
    score = heuristic["score"]
    if gsb.get("status") == "unsafe" or vt.get("status") == "unsafe":
        return "🚨 UNSAFE", "red"
    if score >= 60:
        return "🚨 UNSAFE", "red"
    if score >= 30 or vt.get("status") == "suspicious":
        return "⚠️ SUSPICIOUS", "orange"
    if score > 0 or heuristic["flags"]:
        return "⚠️ CAUTION", "orange"
    return "✅ SAFE", "green"


# ─────────────────────────────────────────────
# Streamlit UI
# ─────────────────────────────────────────────

st.set_page_config(
    page_title="URL Safety Checker",
    page_icon="🔐",
    layout="wide"
)

# Custom CSS
st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Space+Mono:wght@400;700&family=DM+Sans:wght@300;400;600&display=swap');

html, body, [class*="css"] {
    font-family: 'DM Sans', sans-serif;
}
h1, h2, h3 { font-family: 'Space Mono', monospace; }

.verdict-safe       { color: #22c55e; font-size: 1.4rem; font-weight: 700; }
.verdict-suspicious { color: #f97316; font-size: 1.4rem; font-weight: 700; }
.verdict-unsafe     { color: #ef4444; font-size: 1.4rem; font-weight: 700; }

.flag-item {
    background: #1e1e2e;
    border-left: 3px solid #f97316;
    padding: 6px 12px;
    margin: 4px 0;
    border-radius: 4px;
    font-size: 0.85rem;
    color: #fde68a;
}
.score-bar-bg {
    background: #2d2d3a;
    border-radius: 8px;
    height: 12px;
    width: 100%;
}
</style>
""", unsafe_allow_html=True)

# Header
st.markdown("# 🔐 URL Safety Checker")
st.markdown("Detect malicious, phishing, and suspicious URLs using heuristics + optional threat APIs.")
st.divider()

# Sidebar — API Keys
with st.sidebar:
    st.header("⚙️ API Keys (Optional)")
    st.caption("Free keys boost detection accuracy.")
    gsb_key = st.text_input("Google Safe Browsing Key", value=DEFAULT_GSB_KEY, type="password",
                             help="Get free key: developers.google.com/safe-browsing")
    vt_key  = st.text_input("VirusTotal API Key", value=DEFAULT_VT_KEY, type="password",
                             help="Get free key: virustotal.com/gui/join-us")
    st.divider()
    st.markdown("**Heuristic checks run always** — no key needed.")
    st.markdown("APIs provide deeper threat intelligence.")

# ── Tabs ──
tab1, tab2, tab3 = st.tabs(["📋 Dataset URLs", "🔗 Check Single URL", "📁 Upload CSV"])

# ──────────────────────────────
# TAB 1 — Dataset URLs
# ──────────────────────────────
with tab1:
    st.subheader("Built-in URL Dataset")
    st.caption("A curated mix of safe, suspicious, and malicious URLs for testing.")

    df_display = pd.DataFrame(BUILT_IN_URLS)
    st.dataframe(df_display, use_container_width=True, hide_index=True)

    col1, col2 = st.columns([1, 3])
    with col1:
        if st.button("🚀 Scan All URLs", type="primary", use_container_width=True):
            st.session_state["scan_dataset"] = True

    if st.session_state.get("scan_dataset"):
        st.divider()
        st.subheader("📊 Scan Results")

        results_data = []
        progress = st.progress(0, text="Scanning URLs...")

        for i, entry in enumerate(BUILT_IN_URLS):
            url   = entry["url"]
            label = entry["label"]
            h     = heuristic_check(url)
            gsb   = check_gsb(url, gsb_key)
            vt    = check_vt(url, vt_key)
            v_label, v_color = verdict(h, gsb, vt)

            results_data.append({
                "Label":        label,
                "URL":          url,
                "Verdict":      v_label,
                "Heuristic Score": h["score"],
                "Flags":        "; ".join(h["flags"]) if h["flags"] else "None",
                "Google SB":    gsb.get("status", "—"),
                "VirusTotal":   vt.get("status", "—"),
            })
            progress.progress((i + 1) / len(BUILT_IN_URLS),
                               text=f"Scanning {i+1}/{len(BUILT_IN_URLS)}: {url[:50]}...")

        progress.empty()
        df_results = pd.DataFrame(results_data)

        # Summary metrics
        total   = len(df_results)
        safe    = len(df_results[df_results["Verdict"].str.contains("SAFE")])
        unsafe  = len(df_results[df_results["Verdict"].str.contains("UNSAFE")])
        caution = total - safe - unsafe

        m1, m2, m3, m4 = st.columns(4)
        m1.metric("Total URLs",  total)
        m2.metric("✅ Safe",      safe,    delta=None)
        m3.metric("⚠️ Caution",   caution, delta=None)
        m4.metric("🚨 Unsafe",    unsafe,  delta=None)

        st.divider()

        # Expandable per-URL results
        for _, row in df_results.iterrows():
            color_class = ("verdict-safe" if "SAFE" in row["Verdict"]
                           else "verdict-unsafe" if "UNSAFE" in row["Verdict"]
                           else "verdict-suspicious")
            with st.expander(f"{row['Verdict']}  —  {row['Label']}  |  `{row['URL'][:60]}`"):
                c1, c2 = st.columns([1, 2])
                with c1:
                    st.markdown(f"<div class='{color_class}'>{row['Verdict']}</div>", unsafe_allow_html=True)
                    st.markdown(f"**Heuristic Score:** {row['Heuristic Score']} / 100")
                    st.markdown(f"**Google Safe Browsing:** `{row['Google SB']}`")
                    st.markdown(f"**VirusTotal:** `{row['VirusTotal']}`")
                with c2:
                    if row["Flags"] != "None":
                        st.markdown("**Flags detected:**")
                        for flag in row["Flags"].split("; "):
                            st.markdown(f"<div class='flag-item'>⚠ {flag}</div>",
                                        unsafe_allow_html=True)
                    else:
                        st.success("No suspicious patterns found.")

        st.divider()
        # Full table download
        csv = df_results.to_csv(index=False).encode("utf-8")
        st.download_button("⬇️ Download Results CSV", csv,
                           file_name="url_safety_results.csv", mime="text/csv")

# ──────────────────────────────
# TAB 2 — Single URL
# ──────────────────────────────
with tab2:
    st.subheader("Check a Single URL")
    url_input = st.text_input("Enter a URL to check", placeholder="https://example.com")

    if st.button("🔍 Check URL", type="primary") and url_input:
        url = url_input.strip()
        if not url.startswith(("http://", "https://")):
            url = "https://" + url

        with st.spinner("Checking URL..."):
            h   = heuristic_check(url)
            gsb = check_gsb(url, gsb_key)
            vt  = check_vt(url, vt_key)
            v_label, v_color = verdict(h, gsb, vt)

        color_class = ("verdict-safe" if "SAFE" in v_label
                       else "verdict-unsafe" if "UNSAFE" in v_label
                       else "verdict-suspicious")

        st.markdown(f"<div class='{color_class}'>{v_label}</div>", unsafe_allow_html=True)
        st.caption(f"URL: `{url}`")
        st.divider()

        c1, c2, c3 = st.columns(3)
        c1.metric("Heuristic Score", f"{h['score']} / 100")
        c2.metric("Google Safe Browsing", gsb.get("status", "skipped").upper())
        c3.metric("VirusTotal",           vt.get("status",  "skipped").upper())

        if h["flags"]:
            st.markdown("#### ⚠️ Flags")
            for flag in h["flags"]:
                st.markdown(f"<div class='flag-item'>⚠ {flag}</div>", unsafe_allow_html=True)
        else:
            st.success("No suspicious patterns detected by heuristics.")

        if gsb.get("threats"):
            st.error(f"Google Safe Browsing threats: {', '.join(gsb['threats'])}")
        if vt.get("malicious"):
            st.error(f"VirusTotal: {vt['malicious']} engine(s) flagged as malicious.")

# ──────────────────────────────
# TAB 3 — Upload CSV
# ──────────────────────────────
with tab3:
    st.subheader("Upload Your Own URL List")
    st.caption("Upload a CSV file with a column named `url`. Optionally include a `label` column.")

    uploaded = st.file_uploader("Choose a CSV file", type=["csv"])

    if uploaded:
        df_up = pd.read_csv(uploaded)
        if "url" not in df_up.columns:
            st.error("CSV must have a column named `url`.")
        else:
            st.dataframe(df_up.head(10), use_container_width=True)
            st.info(f"Found **{len(df_up)}** URLs.")

            if st.button("🚀 Scan Uploaded URLs", type="primary"):
                results_data = []
                progress = st.progress(0, text="Scanning...")

                for i, row in df_up.iterrows():
                    url   = str(row["url"]).strip()
                    label = str(row.get("label", url[:40]))
                    if not url.startswith(("http://", "https://")):
                        url = "https://" + url

                    h   = heuristic_check(url)
                    gsb = check_gsb(url, gsb_key)
                    vt  = check_vt(url, vt_key)
                    v_label, _ = verdict(h, gsb, vt)

                    results_data.append({
                        "Label":           label,
                        "URL":             url,
                        "Verdict":         v_label,
                        "Heuristic Score": h["score"],
                        "Flags":           "; ".join(h["flags"]) if h["flags"] else "None",
                        "Google SB":       gsb.get("status", "—"),
                        "VirusTotal":      vt.get("status", "—"),
                    })
                    progress.progress((i + 1) / len(df_up),
                                      text=f"Scanning {i+1}/{len(df_up)}...")

                progress.empty()
                df_res = pd.DataFrame(results_data)
                st.dataframe(df_res, use_container_width=True)

                csv = df_res.to_csv(index=False).encode("utf-8")
                st.download_button("⬇️ Download Results CSV", csv,
                                   file_name="uploaded_url_results.csv", mime="text/csv")