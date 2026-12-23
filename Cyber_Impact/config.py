from pathlib import Path

APP_NAME = "CYBER IMPACT"
APP_SUBTITLE = "SOC TRIAGE & FINANCIAL INCIDENT CASE MANAGER"
APP_DESCRIPTION = (
    "An enterprise security operations workspace for alert investigation, incident correlation, "
    "NIST SP 800-30 risk assessment and automated company financial impact analysis."
)
BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
ASSETS_DIR = BASE_DIR / "assets"
DB_PATH = DATA_DIR / "soc_triage.db"
CSS_PATH = ASSETS_DIR / "style.css"
# Centralized brand artwork used by the app, sidebars and generated reports.
BRAND_ICON_PATH = ASSETS_DIR / "cyber_impact_logo.png"
BRAND_FAVICON_PATH = ASSETS_DIR / "cyber_impact_favicon.png"

SEVERITIES = ["Critical", "High", "Medium", "Low", "Normal"]
CLASSIFICATIONS = ["True Positive", "False Positive", "Needs Review"]
ALERT_STATUSES = ["New", "Investigating", "Escalated", "Resolved", "Closed"]
CASE_STATUSES = ["Open", "In Progress", "On Hold", "Closed"]
CASE_PRIORITIES = ["Critical", "High", "Medium", "Low"]
DEFAULT_COST_PER_RECORD = 150.0
DEFAULT_SETTINGS = {
    "cost_per_record": str(DEFAULT_COST_PER_RECORD),
    "default_case_owner": "SOC Analyst",
    "organization_name": "University SOC Lab",
    "currency": "USD",
}

for directory in (DATA_DIR, ASSETS_DIR):
    directory.mkdir(parents=True, exist_ok=True)
