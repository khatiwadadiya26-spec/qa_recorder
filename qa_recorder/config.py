# All the knobs live here. Change thresholds / hosts / module names in this
# file only, don't go hunting through the other modules for magic numbers.
import re
from pathlib import Path

# ---- target + safety -------------------------------------------------
# placeholder on purpose, pass your real staging host with --url / --allow-host
DEFAULT_URL = "https://your-staging-host.example.com"
ALLOWED_HOSTS = {"your-staging-host.example.com"}
SAFE_HOST_WORDS = ("stage", "staging", "dev", "test", "local", "127.0.0.1", "localhost")

# ---- output -------------------------------------------------------
OUTPUT_ROOT = Path.home() / "Desktop" / "QA_Reports"
CHUNK_MAX_CHARS = 6000

# ---- timing -------------------------------------------------------
AUTOSAVE_SECONDS = 20
HEARTBEAT_SECONDS = 30
MARKER_WINDOW_SECONDS = 15  # how close a value change has to be to a marker to count as "explained"

# ---- thresholds for flagging api calls -----------------------------
SLOW_WARN_MS = 1000
SLOW_BAD_MS = 3000
HUGE_RESPONSE_BYTES = 1_000_000

PRIVACY_MODE_DEFAULT = True
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
PHONE_RE = re.compile(r"(?<!\d)(\+?\d[\d \-]{7,14}\d)(?!\d)")

# page url -> module id in the test workbook. edit freely for your own app
MODULE_MAP = {
    "appointment": "MOD-APT", "calendar": "MOD-CAL", "dashboard": "MOD-DASH",
    "inbox": "MOD-COMM", "waiting": "MOD-OPS", "session": "MOD-OPS",
    "live-studio": "MOD-OPS", "studio-drawer": "MOD-OPS", "inventory": "MOD-OPS",
    "billing": "MOD-BILL", "invoice": "MOD-BILL", "payment": "MOD-MGMT",
    "attendance": "MOD-MGMT", "catalog": "MOD-MGMT", "benefit": "MOD-MGMT",
    "payroll": "MOD-MGMT", "salary": "MOD-MGMT", "deduction": "MOD-MGMT",
    "allowance": "MOD-MGMT", "holiday": "MOD-MGMT", "campaign": "MOD-CAMP",
    "automation": "MOD-CAMP", "academic": "MOD-ACAD", "lead": "MOD-ACAD",
    "course": "MOD-ACAD", "batch": "MOD-ACAD", "mentor": "MOD-ACAD",
    "student": "MOD-ACAD", "certification": "MOD-ACAD", "analytic": "MOD-ANLY",
    "branch": "MOD-ORG", "org": "MOD-ORG", "login": "MOD-AUTH", "auth": "MOD-AUTH",
}

# matches things like branch_id, organizationId, tenant, salon_id ...
# not perfect, but good enough to catch most multi-tenant naming conventions
BRANCH_KEY_RE = re.compile(
    r"(?i)(branch|organi[sz]ation|\borg\b|tenant|salon|studio_id|academy|company)[-_ ]?(id|code|slug)?"
)
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
NUM_RE = re.compile(r"^\d+$")

# known secret/key shapes - add more here if your stack uses something else
SECRET_PATTERNS = {
    "aws_access_key": re.compile(r"AKIA[0-9A-Z]{16}"),
    "google_api_key": re.compile(r"AIza[0-9A-Za-z_\-]{35}"),
    "stripe_live_key": re.compile(r"sk_live_[0-9a-zA-Z]{20,}"),
    "stripe_test_key": re.compile(r"sk_test_[0-9a-zA-Z]{20,}"),
    "slack_token": re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,}"),
    "github_token": re.compile(r"gh[pousr]_[A-Za-z0-9]{30,}"),
    "twilio_sid": re.compile(r"AC[0-9a-fA-F]{32}"),
    "meta_fb_token": re.compile(r"EAA[0-9A-Za-z]{20,}"),
    "jwt": re.compile(r"eyJ[A-Za-z0-9_\-]+\.eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+"),
    "private_key_block": re.compile(r"-----BEGIN (RSA |EC |OPENSSH |)PRIVATE KEY-----"),
    "bearer_string": re.compile(r"Bearer\s+[A-Za-z0-9\-_\.]{10,}"),
}
SECRET_FIELD_NAME_RE = re.compile(
    r"(?i)\b(api[_-]?key|secret|password|passwd|access[_-]?key|client[_-]?secret|private[_-]?key)\b"
)

# snippets that show up in stack traces / debug pages - add your framework's if missing
STACKTRACE_PATTERNS = [
    re.compile(r"Traceback \(most recent"), re.compile(r"django\.db\.utils"),
    re.compile(r"psycopg2\."), re.compile(r"/home/\w+/"), re.compile(r"/var/www"),
    re.compile(r"Exception in thread"), re.compile(r"NullPointerException"),
    re.compile(r" line \d+, in "), re.compile(r"DEBUG\s*=\s*True"),
]

DOM_SEVERITY = {
    "broken_image": ("S3", "High"), "missing_alt": ("S4", "High"),
    "no_accessible_name": ("S3", "High"), "field_no_label": ("S3", "High"),
    "duplicate_id": ("S3", "Medium"), "suspicious_text": ("S2", "High"),
    "horizontal_overflow": ("S3", "Medium"), "beyond_viewport": ("S3", "Medium"),
    "spinner_visible": ("S2", "Medium"),
}
DOM_WHY = {
    "broken_image": "A broken image usually means a wrong URL or a missing file; users see a blank box.",
    "missing_alt": "Screen readers can't describe the image to blind/low-vision users.",
    "no_accessible_name": "Keyboard/screen-reader users can't tell what the button does.",
    "field_no_label": "Users (and screen readers) may not know what to type in this field.",
    "duplicate_id": "Duplicate ids can make clicks/scripts target the wrong element.",
    "suspicious_text": "Raw placeholder text usually means the app expected data that never arrived.",
    "horizontal_overflow": "Page content is wider than the screen; something doesn't fit.",
    "beyond_viewport": "Some elements are rendered off-screen; layout is likely broken.",
    "spinner_visible": "A spinner still showing after 10s usually means a call never finished.",
}
