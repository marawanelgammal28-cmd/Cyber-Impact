"""CYBER IMPACT authentication experience with existing role enforcement."""
from __future__ import annotations

import hmac
import streamlit as st

from modules.ui import brand_lockup, apply_theme
from modules.tenancy import (
    authenticate,
    bootstrap_key_details,
    create_user,
    get_active_user,
    get_login_attempt_status,
    register_company_user,
)

ORG_ROLE = "Organization (Company User)"
SOC_ROLE = "SOC Analyst"
ROLE_OPTIONS = [SOC_ROLE, ORG_ROLE]


def _activate_user(user: dict) -> None:
    st.session_state["authenticated_user"] = user
    st.session_state["active_page"] = "Dashboard" if user["role"] == SOC_ROLE else "Organization Dashboard"
    st.session_state.pop("active_company_id", None)
    st.rerun()


def _toggle_password_visibility() -> None:
    st.session_state["unified_show_password"] = not st.session_state.get("unified_show_password", False)


def _render_sign_in(role: str) -> None:
    username = st.text_input("Username", key="unified_login_username", placeholder="")
    login_status = get_login_attempt_status(username)
    locked = bool(login_status.get("locked"))
    if locked:
        remaining = int(login_status.get("remaining_seconds") or 0)
        minutes, seconds = divmod(remaining, 60)
        st.error(
            "Account temporarily locked due to repeated unsuccessful login attempts. "
            f"Please try again in {minutes}m {seconds:02d}s."
        )
    password_col, reveal_col = st.columns([0.9, 0.1], gap="small", vertical_alignment="bottom")
    with password_col:
        password = st.text_input(
            "Password",
            type="default" if st.session_state.get("unified_show_password", False) else "password",
            key="unified_login_password",
            placeholder="",
            disabled=locked,
        )
    with reveal_col:
        st.button(
            "◉" if st.session_state.get("unified_show_password", False) else "◎",
            key="unified_toggle_password",
            help="Show or hide password",
            on_click=_toggle_password_visibility,
            use_container_width=True,
            disabled=locked,
        )
    submitted = st.button("Sign In", type="primary", use_container_width=True, key="unified_sign_in_button", disabled=locked)
    if submitted:
        user = authenticate(username, password, expected_role=role)
        if not user:
            current_status = get_login_attempt_status(username)
            if current_status.get("locked"):
                remaining = int(current_status.get("remaining_seconds") or 0)
                minutes, seconds = divmod(remaining, 60)
                st.error(
                    "Account temporarily locked due to repeated unsuccessful login attempts. "
                    f"Please try again in {minutes}m {seconds:02d}s."
                )
            else:
                st.error("Incorrect username or password. Please check your credentials and try again.")
                st.warning("Warning: Repeated unsuccessful login attempts will temporarily lock sign-in for security reasons.")
        else:
            _activate_user(user)


def _render_organization_signup() -> None:
    with st.form("unified_organization_signup_form"):
        company_name = st.text_input("Organization name", key="unified_org_name")
        col_a, col_b = st.columns(2)
        with col_a:
            industry = st.text_input("Industry sector", key="unified_org_industry")
            currency = st.selectbox("Company currency", ["USD", "EGP", "EUR", "GBP"], key="unified_org_currency")
        with col_b:
            jurisdiction = st.text_input("Jurisdiction", key="unified_org_jurisdiction")
            role = st.selectbox("User role", [ORG_ROLE], key="unified_org_role")
        username = st.text_input("Username", key="unified_org_username")
        password = st.text_input("Password (12+ characters)", type="password", key="unified_org_password")
        confirm = st.text_input("Password confirmation", type="password", key="unified_org_confirm")
        submitted = st.form_submit_button("Create Organization Account", type="primary", use_container_width=True)
    if submitted:
        try:
            if role != ORG_ROLE:
                raise ValueError("Select the Organization role to create a company account.")
            user = register_company_user(company_name, username, password, confirm, industry, jurisdiction, currency)
            st.success("Organization account created. Your organization now has its own isolated workspace.")
            _activate_user(user)
        except ValueError as exc:
            st.error(str(exc))
        except Exception as exc:
            st.error(f"Organization registration failed: {exc}")


def _render_soc_signup() -> None:
    key, key_source, diagnostic = bootstrap_key_details()
    if not key:
        st.warning("A private bootstrap key is required before creating a SOC Analyst account.")
        st.error(f"Configuration check: {diagnostic}")
        st.markdown("For Streamlit Community Cloud, add this exact top-level entry under **Manage app → Settings → Secrets**:")
        st.code('soc_bootstrap_key = "YOUR_PRIVATE_RANDOM_KEY"', language="toml")
        st.caption("Keep the key at the TOML root level, save the Secrets editor, and reboot this app. The key value is never displayed by the application.")
        with st.expander("Other supported setup options"):
            st.code('SOC_BOOTSTRAP_KEY = "YOUR_PRIVATE_RANDOM_KEY"', language="toml")
            st.caption("The uppercase spelling is accepted as a top-level Streamlit Secret.")
            st.code('$env:SOC_BOOTSTRAP_KEY = "YOUR_PRIVATE_RANDOM_KEY"\nstreamlit run app.py', language="powershell")
            st.caption("Local Windows PowerShell option. Do not put the real key in GitHub or the project ZIP.")
            st.code('python -c "import secrets; print(secrets.token_urlsafe(32))"', language="powershell")
        return

    st.success(f"Private bootstrap key detected from {key_source}. The key value is hidden.")
    with st.form("unified_soc_signup_form"):
        entered_key = st.text_input("Private bootstrap key", type="password", key="unified_soc_bootstrap_key")
        username = st.text_input("Analyst username", key="unified_soc_username")
        role = st.selectbox("User role", [SOC_ROLE], key="unified_soc_role")
        password = st.text_input("Password (12+ characters)", type="password", key="unified_soc_password")
        confirm = st.text_input("Password confirmation", type="password", key="unified_soc_confirm")
        submitted = st.form_submit_button("Create SOC Analyst Account", type="primary", use_container_width=True)
    if submitted:
        if not hmac.compare_digest(entered_key or "", key):
            st.error("The private bootstrap key is incorrect.")
        elif password != confirm:
            st.error("The passwords do not match.")
        elif role != SOC_ROLE:
            st.error("Only the SOC Analyst role can be created through this bootstrap process.")
        else:
            try:
                create_user(username, password, role)
                st.success("SOC Analyst account created. Switch to Sign In to access the SOC workspace.")
            except ValueError as exc:
                st.error(str(exc))
            except Exception as exc:
                st.error(f"SOC Analyst registration failed: {exc}")


AUTH_PAGE_CSS = r"""
:root { color-scheme: dark; }
html, body, [data-testid="stAppViewContainer"] {
  background:#0B0D12 !important; color:#F5F5F2 !important;
  font-family:Inter, "Segoe UI", Arial, sans-serif;
}
[data-testid="stMain"] {
  background:
    radial-gradient(ellipse at 88% 92%, rgba(178,139,57,.10), transparent 31%),
    radial-gradient(ellipse at 13% 18%, rgba(38,47,62,.13), transparent 32%),
    linear-gradient(125deg,#0D1017 0%,#0A0D13 58%,#10100D 100%) !important;
}
[data-testid="stHeader"], [data-testid="stToolbar"], [data-testid="stSidebar"] { visibility:hidden; height:0; display:none; }
.block-container { max-width:1240px !important; padding:2.6rem clamp(1rem,3vw,2.4rem) 1.7rem !important; }
[data-testid="stMainBlockContainer"] { max-width:1240px !important; }
.auth-brand-lockup { text-align:center; display:flex; flex-direction:column; align-items:center; gap:.12rem; margin:-.05rem 0 2.8rem; width:112px; max-width:112px; }
.auth-brand-name { color:#F5F2E9; font-family:Georgia,"Times New Roman",serif; font-size:.83rem; font-weight:800; letter-spacing:.045em; line-height:1.15; white-space:nowrap; }
.auth-brand-sub { color:#C8B987; font-size:.25rem; font-weight:750; letter-spacing:.085em; line-height:1.45; text-transform:uppercase; white-space:nowrap; }
[data-testid="stImage"] img { display:block; margin-left:auto; margin-right:auto; object-fit:contain; }
.auth-hero-title { color:#F7F6F2; font-family:Georgia,"Times New Roman",serif; font-size:clamp(2.45rem,4vw,3.35rem); line-height:1.08; letter-spacing:-.04em; font-weight:700; max-width:600px; margin:.05rem 0 1.25rem; }
.auth-hero-copy { color:#A5AAB4; font-size:.86rem; line-height:1.82; max-width:520px; margin:0 0 1.55rem; }
.auth-feature-list { display:grid; gap:.88rem; margin:1.75rem 0 2.35rem; max-width:520px; }
.auth-feature { display:flex; align-items:center; gap:.82rem; color:#E4E5E1; font-size:.82rem; }
.auth-feature-mark { width:27px; height:27px; display:grid; place-items:center; flex:0 0 27px; border:1px solid rgba(212,175,90,.42); border-radius:8px; color:#E0C47F; background:rgba(212,175,90,.07); font-size:.86rem; }
.auth-hero-foot { border-top:1px solid rgba(212,175,90,.2); padding-top:.95rem; color:#87847A; font-size:.59rem; letter-spacing:.105em; text-transform:uppercase; max-width:530px; }
.auth-card-title { color:#F5F5F2; font-size:1.42rem; line-height:1.2; font-weight:780; letter-spacing:-.035em; margin:.05rem 0 .42rem; }
.auth-card-subtitle { color:#A5AAB4; font-size:.72rem; line-height:1.58; margin:0 0 1.35rem; }
.auth-section-label { color:#BEBBAF; font-size:.58rem; font-weight:800; letter-spacing:.16em; text-transform:uppercase; margin:.55rem 0 .52rem; }
.auth-security-note { color:#858A94; text-align:center; font-size:.61rem; line-height:1.6; margin:1.05rem .1rem .05rem; }
.auth-card-footline { height:1px; background:rgba(212,175,90,.16); margin:1rem 0; }
[data-testid="stVerticalBlockBorderWrapper"] {
  background:linear-gradient(145deg,rgba(13,20,29,.97),rgba(19,21,25,.98)) !important;
  border:1px solid rgba(212,175,90,.24) !important; border-radius:13px !important;
  padding:1.25rem 1.2rem .95rem !important;
  box-shadow:0 24px 70px rgba(0,0,0,.42),inset 0 1px 0 rgba(255,255,255,.025) !important;
}
[data-testid="stTextInput"] label, [data-testid="stSelectbox"] label, [data-testid="stCheckbox"] label { color:#D6D7D2 !important; font-size:.72rem !important; font-weight:620 !important; }
[data-testid="stTextInput"] input, [data-testid="stNumberInput"] input, [data-testid="stTextArea"] textarea {
  min-height:2.55rem !important; background:#10141B !important; color:#F5F5F2 !important;
  border:1px solid #343A40 !important; border-radius:8px !important;
}
[data-testid="stTextInput"] input:focus, [data-testid="stNumberInput"] input:focus, [data-testid="stTextArea"] textarea:focus {
  border-color:#D4AF5A !important; box-shadow:0 0 0 1px rgba(212,175,90,.2),0 0 0 4px rgba(212,175,90,.06) !important;
}
[data-testid="stTextInput"] input::placeholder { color:#777C85 !important; }
[data-testid="stRadio"] div[role="radiogroup"] { gap:.38rem !important; flex-wrap:wrap !important; }
[data-testid="stRadio"] div[role="radiogroup"] label {
  background:#151A22 !important; border:1px solid #343A40 !important; border-radius:8px !important;
  padding:.38rem .62rem !important; color:#B6B8BC !important; min-height:2rem !important; transition:all .16s ease;
}
[data-testid="stRadio"] div[role="radiogroup"] label:has(input:checked) {
  background:rgba(212,175,90,.12) !important; border-color:#B99545 !important; color:#F0DFAE !important;
  box-shadow:inset 0 0 0 1px rgba(212,175,90,.07);
}
[data-testid="stRadio"] div[role="radiogroup"] label p { color:inherit !important; font-size:.69rem !important; font-weight:680 !important; }
[data-testid="stRadio"] div[role="radiogroup"] label > div:first-child { display:none !important; }
[data-testid="stForm"] { background:transparent !important; border:0 !important; padding:.25rem 0 0 !important; box-shadow:none !important; }
[data-testid="stFormSubmitButton"] button, [data-testid="stButton"] button[kind="primary"] {
  min-height:2.55rem; border-radius:8px !important; border:1px solid #D4AF5A !important;
  color:#17140D !important; background:linear-gradient(100deg,#E4C64F,#C69D43) !important;
  font-weight:820 !important; box-shadow:0 8px 24px rgba(212,175,90,.13) !important;
}
[data-testid="stFormSubmitButton"] button:hover, [data-testid="stButton"] button[kind="primary"]:hover { filter:brightness(1.07); border-color:#F0DFAE !important; transform:translateY(-1px); }
[data-testid="stButton"] button:not([kind="primary"]) { min-height:2.55rem; background:#151A22 !important; border:1px solid #343A40 !important; color:#E8E4D8 !important; }
[data-testid="stButton"] button:not([kind="primary"]):hover { border-color:#B99545 !important; }
[data-testid="stVerticalBlock"]:has(> [data-testid="stButton"] button#unified_toggle_password) { align-self:end; }
[data-testid="stAlert"] { border-radius:9px !important; }
[data-testid="stExpander"] { background:#11151C !important; border:1px solid #34302A !important; border-radius:9px !important; }
[data-testid="stCaptionContainer"] { color:#898D95 !important; }
@media (max-width:980px) {
  .block-container { padding:1.8rem 1.15rem 1.5rem !important; }
  .auth-brand-lockup { margin-bottom:1.6rem; }
  .auth-hero-title { font-size:clamp(2.15rem,5.5vw,3rem); }
}
@media (max-width:760px) {
  .block-container { padding:1rem .8rem 1.1rem !important; }
  .auth-brand-lockup { margin-bottom:1rem; }
  .auth-hero-title { font-size:2.25rem; }
  .auth-hero-copy { font-size:.82rem; line-height:1.65; margin-bottom:.6rem; }
  .auth-feature-list { gap:.65rem; margin:.95rem 0 1.2rem; }
  .auth-hero-foot { font-size:.52rem; margin-bottom:1.1rem; }
  [data-testid="stVerticalBlockBorderWrapper"] { padding:1rem .9rem .8rem !important; }
}
"""


def render_auth_gate() -> bool:
    """Return True only for a valid active user; otherwise render the branded entry screen."""
    session_user = st.session_state.get("authenticated_user")
    if session_user and session_user.get("user_id"):
        active = get_active_user(session_user["user_id"])
        if active:
            if active.get("role") != session_user.get("role") or active.get("company_id") != session_user.get("company_id"):
                st.session_state.pop("authenticated_user", None)
            else:
                st.session_state["authenticated_user"] = active
                return True
        else:
            st.session_state.pop("authenticated_user", None)

    apply_theme("dark")
    st.markdown(f"<style>{AUTH_PAGE_CSS}</style>", unsafe_allow_html=True)
    left, right = st.columns([1.16, .84], gap="large", vertical_alignment="center")

    with left:
        brand_lockup(size="large")
        st.markdown(
            "<div class='auth-hero-title'>Clarity in every alert.<br>Confidence in every response.</div>"
            "<div class='auth-hero-copy'>A focused workspace for security teams to investigate alerts, connect incidents, and understand the financial impact of cyber risk.</div>"
            "<div class='auth-feature-list'>"
            "<div class='auth-feature'><span class='auth-feature-mark'>✓</span><span>Investigate and prioritize security alerts</span></div>"
            "<div class='auth-feature'><span class='auth-feature-mark'>↗</span><span>Correlate related activity into incident cases</span></div>"
            "<div class='auth-feature'><span class='auth-feature-mark'>◉</span><span>Assess operational and financial exposure</span></div>"
            "</div>"
            "<div class='auth-hero-foot'>ROLE-BASED ACCESS &nbsp; • &nbsp; ISOLATED WORKSPACES &nbsp; • &nbsp; SECURE OPERATIONS</div>",
            unsafe_allow_html=True,
        )

    with right:
        with st.container(border=True):
            st.markdown(
                "<div class='auth-card-title'>Welcome back</div>"
                "<div class='auth-card-subtitle'>Sign in or create an account to continue to your workspace.</div>",
                unsafe_allow_html=True,
            )
            st.markdown("<div class='auth-section-label'>Workspace</div>", unsafe_allow_html=True)
            role = st.radio(
                "Account role", ROLE_OPTIONS, horizontal=True, key="unified_auth_role",
                format_func=lambda value: "Organization" if value == ORG_ROLE else value,
                label_visibility="collapsed",
            )
            st.markdown("<div class='auth-card-footline'></div><div class='auth-section-label'>Access</div>", unsafe_allow_html=True)
            mode = st.radio(
                "Access mode", ["Sign In", "Create Account"], horizontal=True,
                key="unified_auth_mode", label_visibility="collapsed",
            )

            if mode == "Sign In":
                _render_sign_in(role)
            elif role == ORG_ROLE:
                _render_organization_signup()
            else:
                _render_soc_signup()
            st.markdown(
                "<div class='auth-card-footline'></div>"
                "<div class='auth-security-note'>Protected access for authorized users only.<br>Keep your account credentials private.</div>",
                unsafe_allow_html=True,
            )
    return False


def logout() -> None:
    user = st.session_state.get("authenticated_user") or {}
    for key in (
        "authenticated_user", "active_page", "investigating_alert_id", "active_case_id",
        "active_company_id", "org_selected_case_id",
    ):
        st.session_state.pop(key, None)
    st.success(f"Signed out {user.get('username', '')}.")
    st.rerun()
