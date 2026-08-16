"""Streamlit UI:  streamlit run app.py"""

from __future__ import annotations

from pathlib import Path

import streamlit as st

from src.config import MIN_CONFIDENCE, SAMPLE_DIR, SEVERITIES
from src.review import review_source, summarise
from src.rules import RULES

st.set_page_config(page_title="Code Reviewer", page_icon="R", layout="wide")

SEV_STYLE = {
    "critical": ("#a11d1d", "#fbeaea"),
    "high":     ("#b45309", "#fdf3e2"),
    "medium":   ("#8a6100", "#fdf8e3"),
    "low":      ("#334155", "#eef2f7"),
}
VERDICT_STYLE = {
    "blocked":  ("#a11d1d", "#fbeaea", "BLOCKED - has critical or high findings"),
    "advisory": ("#8a6100", "#fdf3dd", "ADVISORY - worth fixing, not blocking"),
    "clean":    ("#0f7b3f", "#e7f6ed", "CLEAN - nothing found"),
    "error":    ("#a11d1d", "#fbeaea", "SYNTAX ERROR - could not parse"),
}

DEFAULT_CODE = '''import requests


def fetch_user(cursor, user_id, cache={}):
    cursor.execute("SELECT * FROM users WHERE id = " + str(user_id))
    row = cursor.fetchone()
    if row == None:
        return None
    try:
        requests.post("https://audit.internal/log", json={"id": user_id})
    except:
        pass
    cache[user_id] = row
    return row
'''

st.title("Code Reviewer")
st.caption(
    "AST-based review that reports a severity, a confidence and a suggested fix for "
    "every finding - and stays quiet on code that only looks suspicious."
)

with st.sidebar:
    st.header("Settings")
    min_conf = st.slider("Minimum confidence", 0.0, 1.0, MIN_CONFIDENCE, 0.05,
                         help="Findings below this are suppressed. Higher = quieter and more precise.")
    sev_filter = st.selectbox("Show severity", ["all"] + SEVERITIES)

    samples = sorted(p.name for p in SAMPLE_DIR.glob("*.py")) if SAMPLE_DIR.exists() else []
    picked = st.selectbox("Load a sample", ["(none)"] + samples) if samples else "(none)"
    if not samples:
        st.warning("No samples found.\n\nRun: `python data/make_samples.py`")

    st.divider()
    st.caption(f"{len(RULES)} rules active")
    with st.expander("Rule list"):
        for name, desc in sorted(RULES.items()):
            st.markdown(f"**{name}** — {desc}")

if "code" not in st.session_state:
    st.session_state.code = DEFAULT_CODE

if picked and picked != "(none)":
    loaded = (SAMPLE_DIR / picked).read_text(encoding="utf-8")
    if st.session_state.get("_last_pick") != picked:
        st.session_state.code = loaded
        st.session_state._last_pick = picked

code = st.text_area("Python source", key="code", height=340)

review = review_source(code, "editor.py", min_confidence=min_conf)

findings = review.findings
if sev_filter != "all":
    findings = [f for f in findings if f.severity == sev_filter]

fg, bg, label = VERDICT_STYLE[review.verdict]
st.markdown(
    f"<div style='background:{bg};color:{fg};padding:12px 16px;border-radius:8px;"
    f"font-weight:600;border:1px solid {fg}33'>{label}"
    f"<span style='float:right;font-weight:400'>{len(review.findings)} finding(s)"
    f"{f' · {review.suppressed} suppressed' if review.suppressed else ''}</span></div>",
    unsafe_allow_html=True,
)
st.write("")

if review.syntax_error:
    st.error(f"Could not parse the file: {review.syntax_error}")
elif not findings:
    st.success("No findings at this confidence level.")
else:
    for f in findings:
        sfg, sbg = SEV_STYLE[f.severity]
        st.markdown(
            f"<div style='border-left:4px solid {sfg};background:{sbg};padding:10px 14px;"
            f"border-radius:6px;margin-bottom:10px'>"
            f"<b style='color:{sfg}'>{f.severity.upper()}</b> &nbsp; "
            f"<code>{f.rule}</code> &nbsp; line {f.line} &nbsp; "
            f"<span style='opacity:.7'>confidence {f.confidence:.2f}</span><br>"
            f"<div style='margin-top:6px'>{f.message}</div>"
            f"{f'<div style=\"margin-top:6px\"><code>{f.snippet}</code></div>' if f.snippet else ''}"
            f"{f'<div style=\"margin-top:6px;color:{sfg}\"><b>Fix:</b> {f.suggestion}</div>' if f.suggestion else ''}"
            f"</div>",
            unsafe_allow_html=True,
        )

with st.expander("Summary JSON"):
    st.json(summarise([review]))

st.divider()
st.caption(
    "Precision matters more than recall here. A reviewer that fires on correct code "
    "gets switched off, and then it catches nothing at all - so every rule is written "
    "to stay quiet when the pattern is ambiguous."
)
