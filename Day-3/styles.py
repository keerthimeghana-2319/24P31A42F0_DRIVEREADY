"""
Day-3 Module 1: Cybersecurity Dark Theme Styling & Severity Helpers
Provides a dark navy SOC aesthetic and reusable severity badge utilities.
"""

from __future__ import annotations

import streamlit as st

SEVERITY_COLORS = {
    "CRITICAL": "#ef4444",
    "HIGH": "#f97316",
    "MEDIUM": "#eab308",
    "LOW": "#22c55e",
}

DARK_CYBER_CSS = """
<style>
/* Dark navy SOC background */
.stApp {
    background-color: #0b132b;
    color: #e2e8f0;
}

section[data-testid="stSidebar"] {
    background-color: #111c3a;
    border-right: 1px solid #1e293b;
}

h1, h2, h3, h4 {
    color: #f8fafc !important;
    letter-spacing: 0.2px;
}

div[data-testid="stMetric"] {
    background-color: #162347;
    border: 1px solid #263868;
    border-radius: 10px;
    padding: 12px 14px;
}

div[data-testid="stMetricLabel"] p {
    color: #94a3b8 !important;
    font-size: 0.85rem;
}

div[data-testid="stMetricValue"] {
    color: #38bdf8 !important;
}

.soc-banner {
    background: linear-gradient(90deg, #132247 0%, #1b3164 100%);
    border: 1px solid #2f4b8c;
    border-left: 5px solid #38bdf8;
    border-radius: 10px;
    padding: 16px 20px;
    margin-bottom: 16px;
}

.sev-badge {
    display: inline-block;
    padding: 2px 10px;
    border-radius: 999px;
    font-weight: 700;
    font-size: 0.78rem;
    color: #0b132b;
}
</style>
"""


def apply_cyber_theme() -> None:
    """Inject dark navy cybersecurity CSS into the Streamlit page."""
    st.markdown(DARK_CYBER_CSS, unsafe_allow_html=True)


def severity_badge_html(severity: str) -> str:
    """Return an HTML pill badge for LOW, MEDIUM, HIGH, or CRITICAL."""
    sev = severity.upper()
    bg = SEVERITY_COLORS.get(sev, "#94a3b8")
    return f'<span class="sev-badge" style="background-color:{bg};">{sev}</span>'
