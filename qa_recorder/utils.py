# grab-bag of small helpers, nothing in here touches Playwright directly
import base64
import json
import re
import urllib.parse
from datetime import datetime

from . import config


def redact(text):
    """mask emails + phone-looking strings. call this before anything hits disk."""
    if text is None:
        return text
    t = str(text)
    t = config.EMAIL_RE.sub(lambda m: m.group(0)[:2] + "***@***", t)
    t = config.PHONE_RE.sub("***-PHONE***", t)
    return t


def fingerprint(value):
    # never store the real value - first 2 + last 2 chars is enough to recognise it later
    v = str(value)
    if len(v) <= 6:
        return "***"
    return f"{v[:2]}...{v[-2:]} (len={len(v)})"


def timestamp_with_seconds():
    return datetime.now().strftime("%Y-%m-%d_%H-%M-%S")


def iso(ts):
    try:
        return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return str(ts)


def slugify(text):
    s = re.sub(r"[^a-zA-Z0-9]+", "_", text.lower()).strip("_")
    return s[:40] or "chunk"


def path_template(url):
    # /branches/mclaren/123 -> /branches/{id}/{id}, best effort only
    try:
        parsed = urllib.parse.urlparse(url)
    except Exception:
        return url
    out = []
    for seg in parsed.path.split("/"):
        if config.NUM_RE.match(seg) or config.UUID_RE.match(seg) or (
            len(seg) >= 24 and re.match(r"^[A-Za-z0-9_\-]+$", seg)
        ):
            out.append("{id}")
        else:
            out.append(seg)
    return "/".join(out) or "/"


def guess_module(url):
    low = (url or "").lower()
    for word, mod in config.MODULE_MAP.items():
        if word in low:
            return mod
    return "MOD-UNK"


def jwt_claim_names(token):
    # decode the payload, return claim NAMES only, never the values
    try:
        parts = token.split(".")
        if len(parts) < 2:
            return []
        payload = parts[1]
        padded = payload + "=" * (-len(payload) % 4)
        decoded = base64.urlsafe_b64decode(padded)
        data = json.loads(decoded)
        return list(data.keys()) if isinstance(data, dict) else []
    except Exception:
        return []


def shape_of(value, depth=0, max_depth=4):
    # describes field names + types, never the actual values
    if depth > max_depth:
        return "..."
    if isinstance(value, dict):
        return {k: shape_of(v, depth + 1, max_depth) for k, v in list(value.items())[:60]}
    if isinstance(value, list):
        if not value:
            return []
        return [shape_of(value[0], depth + 1, max_depth), f"...count={len(value)}"]
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, int):
        return "int"
    if isinstance(value, float):
        return "float"
    if value is None:
        return "null"
    return "string"


def safe_get_post_data(request):
    try:
        return request.post_data
    except Exception:
        return None


def body_shape_from_post_data(post_data):
    if not post_data:
        return None
    try:
        return shape_of(json.loads(post_data))
    except Exception:
        pass
    try:
        pairs = urllib.parse.parse_qsl(post_data)
        if pairs:
            return {k: "string" for k, _ in pairs}
    except Exception:
        pass
    return "non-json/non-form body (shape unknown)"


def find_stacktrace(text):
    if not text:
        return None
    for pattern in config.STACKTRACE_PATTERNS:
        m = pattern.search(text)
        if m:
            start = max(0, m.start() - 20)
            return redact(text[start:start + 150])
    return None


def is_host_allowed(url, allowed_hosts):
    """refuses anything not explicitly allowed, and anything not 'safe-looking'
    even if it is allowed - this is the one thing that must never be loose."""
    host = (urllib.parse.urlparse(url).hostname or "").lower()
    if not host:
        return False, "could not parse a hostname from the URL"
    if host not in {h.lower() for h in allowed_hosts}:
        return False, (
            f"host '{host}' is not in the allowlist {sorted(allowed_hosts)}. "
            f"add it with --allow-host if you're sure - production hosts are still refused."
        )
    if not any(w in host for w in config.SAFE_HOST_WORDS):
        return False, (
            f"host '{host}' doesn't look like a safe/non-production host "
            f"(expected one of {config.SAFE_HOST_WORDS} in the name). refusing to run."
        )
    return True, "ok"
