"""
Day-3 Entry Point: Streamlit SOC Application
Run from project root with:
    streamlit run Day-3/app.py
"""

from __future__ import annotations

import sys
from pathlib import Path

import streamlit as st

DAY3_DIR = Path(__file__).resolve().parent
if str(DAY3_DIR) not in sys.path:
    sys.path.insert(0, str(DAY3_DIR))

st.set_page_config(
    page_title="AI SECURITY LOG ANALYZER AGENT",
    page_icon="🛡️",
    layout="wide",
)

from dashboard import render_dashboard  # noqa: E402


def main() -> None:
    render_dashboard()


if __name__ == "__main__":
    main()
