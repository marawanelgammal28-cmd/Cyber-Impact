from __future__ import annotations

# Ensure imports resolve from this application folder first. Streamlit Cloud can
# place the repository root ahead of a nested app folder on sys.path; because
# this project uses the generic package name "modules", that can otherwise
# load an older sibling package from the repository root.
import importlib
import sys
from pathlib import Path

APP_DIR = Path(__file__).resolve().parent
APP_DIR_STR = str(APP_DIR)
if APP_DIR_STR in sys.path:
    sys.path.remove(APP_DIR_STR)
sys.path.insert(0, APP_DIR_STR)

# If Streamlit or another project folder has already loaded a different
# top-level "modules" package, evict that package so this app's own modules/
# directory is used consistently for every page import.
_existing_modules = sys.modules.get("modules")
if _existing_modules is not None:
    _existing_file = getattr(_existing_modules, "__file__", None)
    _expected_init = (APP_DIR / "modules" / "__init__.py").resolve()
    _loaded_from_this_app = False
    if _existing_file:
        try:
            _loaded_from_this_app = Path(_existing_file).resolve() == _expected_init
        except OSError:
            _loaded_from_this_app = False
    else:
        _existing_paths = [Path(item).resolve() for item in getattr(_existing_modules, "__path__", [])]
        _loaded_from_this_app = (APP_DIR / "modules").resolve() in _existing_paths
    if not _loaded_from_this_app:
        for _module_name in tuple(sys.modules):
            if _module_name == "modules" or _module_name.startswith("modules."):
                del sys.modules[_module_name]

import streamlit as st

from config import APP_NAME, APP_SUBTITLE, BRAND_ICON_PATH, BRAND_FAVICON_PATH
from modules.database import init_db, process_pending_alerts
from modules.tenancy import init_tenant_schema
from modules.automated_assessment import process_automated_assessments
from modules.auth_ui import render_auth_gate, logout
from modules.ui import apply_theme, brand_lockup
from modules.tenancy import list_companies

st.set_page_config(page_title=f"{APP_NAME} | {APP_SUBTITLE}", page_icon=str(BRAND_FAVICON_PATH) if BRAND_FAVICON_PATH.is_file() else "◆", layout="wide", initial_sidebar_state="expanded")
init_db()
init_tenant_schema()

if not render_auth_gate():
    st.stop()

user = st.session_state["authenticated_user"]
role = user.get("role")
is_analyst = role == "SOC Analyst"

# Pending playbooks and case reassessments can touch records across organizations.
# Never execute this maintenance work on the public login page or for an org user.
# Run once per authenticated SOC browser session rather than on every widget rerun.
if is_analyst and not st.session_state.get("_soc_maintenance_completed", False):
    process_pending_alerts()
    process_automated_assessments()
    st.session_state["_soc_maintenance_completed"] = True

ANALYST_ROUTES = {
    "Dashboard": "Dashboard",
    "Alert Management": "Alert Management",
    "Alert Investigation": "Alert Investigation",
    "Incident Management": "Cases",
    "Financial Impact": "Financial Impact",
    "Incident Reports": "Reports",
    "Threat & Incident Analytics": "Threat Analytics",
    "Settings": "Settings",
}
ORGANIZATION_ROUTES = {
    "Organization Dashboard": "Org Dashboard",
    "Organization Datasets": "Org Datasets",
    "Finalized Cases": "Org Finalized Cases",
    "Financial Impact": "Org Financial Impact",
}
PAGE_ROUTES = ANALYST_ROUTES if is_analyst else ORGANIZATION_ROUTES


def _set_page(page_name: str) -> None:
    st.session_state["active_page"] = page_name


def _nav_button(label: str, page_name: str, active_page: str, icon: str = "") -> None:
    active = active_page == page_name
    prefix = "▌" if active else (icon or "·")
    st.button(
        f"{prefix}   {label}",
        key=f"sidebar_nav_{page_name.lower().replace(' ', '_')}",
        type="primary" if active else "secondary",
        use_container_width=True,
        on_click=_set_page,
        args=(page_name,),
    )


if "active_page" not in st.session_state or st.session_state["active_page"] not in PAGE_ROUTES:
    st.session_state["active_page"] = "Dashboard" if is_analyst else "Organization Dashboard"

with st.sidebar:
    brand_lockup(compact=True)
    st.markdown("<div class='sidebar-brand-rule'></div>", unsafe_allow_html=True)
    st.caption(f"Signed in as **{user.get('username')}**")
    st.caption("SOC Analyst" if is_analyst else "Organization User")
    if is_analyst:
        companies = list_companies(viewer_user_id=user.get("user_id"))
        if not companies.empty:
            company_ids = companies["company_id"].astype(str).tolist()
            company_names = {str(row.company_id): str(row.company_name) for row in companies.itertuples()}
            stored_target = st.session_state.get("sidebar_target_company", "")
            if stored_target not in company_ids:
                stored_target = ""
                st.session_state["sidebar_target_company"] = ""
            selected_target = st.selectbox(
                "Target organization (required before ingestion)",
                [""] + company_ids,
                index=( [""] + company_ids).index(stored_target),
                format_func=lambda value: "Select target organization" if not value else company_names.get(value, value),
                key="sidebar_target_company",
            )
            if selected_target:
                st.session_state["active_company_id"] = selected_target
            else:
                st.session_state.pop("active_company_id", None)
        else:
            st.session_state.pop("active_company_id", None)
            st.warning("No organization exists yet. Create one in Settings before ingesting telemetry.")
    st.markdown("<div class='sidebar-brand-rule'></div>", unsafe_allow_html=True)

    active_page = st.session_state["active_page"]
    if is_analyst:
        _nav_button("Dashboard", "Dashboard", active_page, "▦")
        _nav_button("Alert Management", "Alert Management", active_page, "♧")
        _nav_button("Alert Investigation", "Alert Investigation", active_page, "⌕")
        _nav_button("Incident Management", "Incident Management", active_page, "▤")
        _nav_button("Financial Impact", "Financial Impact", active_page, "▧")
        _nav_button("Incident Reports", "Incident Reports", active_page, "▤")
        _nav_button("Threat & Incident Analytics", "Threat & Incident Analytics", active_page, "▥")
        _nav_button("Settings", "Settings", active_page, "⚙")
    else:
        _nav_button("Dashboard", "Organization Dashboard", active_page, "▦")
        _nav_button("My Datasets", "Organization Datasets", active_page, "▤")
        _nav_button("Finalized Cases", "Finalized Cases", active_page, "▣")
        _nav_button("Financial Impact", "Financial Impact", active_page, "▧")
    st.markdown("<div class='sidebar-brand-rule'></div>", unsafe_allow_html=True)
    if st.button("Sign out", use_container_width=True, key="sign_out_button"):
        logout()

apply_theme("dark")
route = PAGE_ROUTES.get(st.session_state["active_page"])

if is_analyst and not st.session_state.get("active_company_id") and route != "Settings":
    st.warning("Select a target organization in the sidebar before viewing SOC operational data or ingesting telemetry. This prevents records from different organizations being mixed.")
    st.stop()

if is_analyst:
    if route == "Dashboard":
        from modules.dashboard import render_dashboard
        render_dashboard()
    elif route in {"Alert Management", "Alert Investigation"}:
        from modules.alert_triage import render_alert_management, render_alert_investigation
        if route == "Alert Management":
            render_alert_management()
        else:
            render_alert_investigation()
    elif route == "Threat Analytics":
        from modules.threat_analytics import render_threat_analytics
        render_threat_analytics()
    elif route == "Cases":
        from modules.case_management import render_case_management
        render_case_management("Incident Management")
    elif route == "Financial Impact":
        from modules.financial_impact import render_financial_impact
        render_financial_impact()
    elif route == "Reports":
        from modules.reports import render_reports
        render_reports()
    elif route == "Settings":
        from modules.settings import render_settings
        render_settings()
else:
    from modules.organization_portal import (
        render_organization_dashboard, render_organization_datasets,
        render_finalized_cases, render_organization_financial_impact,
    )
    if route == "Org Dashboard":
        render_organization_dashboard()
    elif route == "Org Datasets":
        render_organization_datasets()
    elif route == "Org Finalized Cases":
        render_finalized_cases()
    elif route == "Org Financial Impact":
        render_organization_financial_impact()

st.markdown(
    "<div class='reference-app-footer'>CYBER IMPACT · SOC TRIAGE &amp; FINANCIAL INCIDENT CASE MANAGER</div>",
    unsafe_allow_html=True,
)
