"""Shared CYBER IMPACT branding, visual components and layout helpers."""
from html import escape
from pathlib import Path

import streamlit as st

from config import APP_NAME, APP_SUBTITLE, BRAND_ICON_PATH, BRAND_FAVICON_PATH, CSS_PATH


def _brand_artwork() -> Path | None:
    """Use the official full logo when supplied, otherwise the shipped CI brand mark."""
    for candidate in (Path(BRAND_ICON_PATH), Path(BRAND_FAVICON_PATH)):
        if candidate.is_file():
            return candidate
    return None


def brand_lockup(size: str = "regular", compact: bool = False) -> None:
    """Render one shared CYBER IMPACT shield at reference-matched display sizes."""
    artwork = _brand_artwork()

    if size == "header":
        logo_col, copy_col = st.columns([0.16, 0.84], gap="small", vertical_alignment="center")
        with logo_col:
            if artwork:
                st.image(str(artwork), width=92)
        with copy_col:
            st.markdown(
                "<div class='product-brand-lockup'>"
                "<div class='product-brand-heading'>SOC Alert Triage &amp; Financial Impact</div>"
                "<div class='product-brand-tagline'>Translating SOC noise into financial risk.</div>"
                "<div class='product-brand-description'>A role-restricted SOC workflow for alert investigation, incident correlation, NIST SP 800-30 risk assessment and company-based cyber-loss estimation.</div>"
                "</div>",
                unsafe_allow_html=True,
            )
        return

    if size == "large":
        # The login mark is deliberately smaller and sits above the CYBER IMPACT wordmark.
        logo_col, _ = st.columns([0.26, 0.74], gap="small")
        with logo_col:
            if artwork:
                st.image(str(artwork), width=68)
            st.markdown(
                "<div class='auth-brand-lockup'>"
                "<div class='auth-brand-name'>CYBER IMPACT</div>"
                f"<div class='auth-brand-sub'>{escape(APP_SUBTITLE)}</div>"
                "</div>",
                unsafe_allow_html=True,
            )
        return

    # The sidebar logo is larger than the old compact mark and mirrors the reference layout.
    icon_width = 80 if compact else 64
    left, right = st.columns([0.37, 0.63], vertical_alignment="center", gap="small")
    with left:
        if artwork:
            st.image(str(artwork), width=icon_width)
    with right:
        st.markdown(
            "<div class='brand-lockup-text'>"
            "<div class='brand-name'>SOC ALERT TRIAGE</div>"
            "<div class='brand-subtitle'>FINANCIAL IMPACT</div>"
            "</div>",
            unsafe_allow_html=True,
        )


def apply_theme(theme: str = "dark") -> None:
    """Apply the application's permanent charcoal and metallic-gold theme."""
    try:
        css = Path(CSS_PATH).read_text(encoding="utf-8")
        st.markdown(f"<style>{css}</style>", unsafe_allow_html=True)
    except OSError:
        pass


def page_header(title: str, subtitle: str = "") -> None:
    brand_lockup(size="header")
    st.markdown(
        "<div class='page-heading'><div class='page-title'>" + escape(title) + "</div></div>",
        unsafe_allow_html=True,
    )


def metric_card(label: str, value: int | str, helper: str = "", accent: str = "gold", icon: str = "◉") -> None:
    safe_accent = accent if accent in {"gold", "pink", "lime", "purple", "blue", "orange"} else "gold"
    st.markdown(
        f"<div class='metric-card accent-{safe_accent}'><div class='metric-top'><span>{escape(str(label))}</span><span class='metric-icon'>{escape(str(icon))}</span></div>"
        f"<div class='metric-value'>{escape(str(value))}</div><div class='metric-glow'></div></div>",
        unsafe_allow_html=True,
    )


def section_heading(title: str, hint: str | None = None) -> None:
    st.markdown(f"<div class='section-heading'><strong>{escape(title)}</strong></div>", unsafe_allow_html=True)
