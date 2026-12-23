# CYBER IMPACT QA Test Starter Kit

These tests are designed to be copied into the application directory (the folder containing `app.py`). They use a temporary SQLite database for authorization checks and do not alter the deployed app's data.

## Install

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m pip install -r requirements-test.txt
python -m playwright install chromium
```

## Run unit and SQLite boundary tests

```powershell
pytest -q -m "not e2e"
```

The tenant-boundary regression verifies that the same upstream/source alert ID can be imported independently by two organizations. The application stores a tenant-scoped internal alert key and preserves the upstream value in `source_alert_id`. A login lockout regression verifies the configured failed-attempt threshold and reset after lockout expiry. A static regression test checks that cross-tenant maintenance runs only after the authenticated SOC gate.

## Run browser smoke tests

Start Streamlit in one terminal:

```powershell
$env:SOC_BOOTSTRAP_KEY = "your-private-local-bootstrap-key"
streamlit run app.py
```

Create a local SOC account, then run in a second terminal:

```powershell
$env:BASE_URL = "http://127.0.0.1:8501"
$env:QA_SOC_USERNAME = "your-local-soc-username"
$env:QA_SOC_PASSWORD = "your-local-soc-password"
pytest -q -m e2e
```

Do not commit test credentials or `SOC_BOOTSTRAP_KEY`. Use a disposable local DB or staging environment, not production data.

## Alert register date and time filters

The Unified Alert Register defaults to **All dates**, so historical imports are not hidden by a one-day filter. The Detected time filter (UTC) also supports:

- **Date & time range:** choose independent start/end dates and times, with selectable dates from 1 January 2000 through the current UTC date/time.
- **Month:** choose a year and month; future months in the current year are not offered.
- **Year:** choose any year from 2000 through the current year.

All custom filters compare full UTC timestamps. Alerts with invalid timestamps are omitted only when a date/time filter is active; they remain visible under All dates.

