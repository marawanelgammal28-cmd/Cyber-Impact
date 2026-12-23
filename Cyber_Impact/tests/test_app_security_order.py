"""Static regression checks for startup/authentication execution order."""
from pathlib import Path


def test_global_maintenance_calls_are_after_authentication_gate():
    app_path = Path(__file__).resolve().parents[1] / "app.py"
    source = app_path.read_text(encoding="utf-8")
    gate = source.index("if not render_auth_gate():")
    pending_call = source.index("\n    process_pending_alerts()")
    assessment_call = source.index("\n    process_automated_assessments()")
    soc_role_check = source.index('if is_analyst and not st.session_state.get("_soc_maintenance_completed", False):')

    assert gate < soc_role_check < pending_call < assessment_call
    assert 'st.session_state["_soc_maintenance_completed"] = True' in source
