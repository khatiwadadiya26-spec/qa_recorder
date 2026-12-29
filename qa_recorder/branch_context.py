# this answers the main question of the whole project: how does the app tell
# the backend which branch/org you're looking at? watches headers, query,
# path, body, cookie names, jwt claims, and response fields for anything
# branch-shaped, and flags it if the value changes with no marker nearby.
import json
import re
import time
import urllib.parse

from . import config
from .utils import redact, jwt_claim_names, fingerprint, iso


class BranchContextTracker:
    def __init__(self, findings_log, marker_window_seconds=15):
        self.findings = findings_log
        self.marker_window_seconds = marker_window_seconds
        self.sightings = []
        self.branch_values = {}   # key -> history of values seen over time
        self.markers = []         # "I switched branch to X" notes from the tester

    def add_marker(self, note, url, ts=None):
        ts = ts or time.time()
        self.markers.append({"ts": ts, "url": url, "note": redact(note)[:200]})
        print(f"[MARKER] {redact(note)[:200]}")

    def note_sighting(self, key, value, location, rank, page_url, ts=None):
        self._note(key, value, location, rank, ts or time.time(), page_url)

    def record_request(self, request):
        ts = time.time()
        url = request.url
        try:
            parsed = urllib.parse.urlparse(url)
        except Exception:
            return

        query = dict(urllib.parse.parse_qsl(parsed.query))
        for key, value in query.items():
            if config.BRANCH_KEY_RE.search(key):
                self._note(key, value, "query", 3, ts, url)

        headers = request.headers or {}
        for key, value in headers.items():
            if config.BRANCH_KEY_RE.search(key):
                self._note(key, value, "header", 4, ts, url)

        auth = headers.get("authorization") or headers.get("Authorization")
        if auth and auth.lower().startswith("bearer "):
            for claim in jwt_claim_names(auth.split(" ", 1)[1]):
                if config.BRANCH_KEY_RE.search(claim):
                    self._note(claim, "(claim present)", "jwt_claim", 4, ts, url)

        segments = [s for s in parsed.path.split("/") if s]
        for i, seg in enumerate(segments):
            if not config.BRANCH_KEY_RE.search(seg):
                continue
            nxt = segments[i + 1] if i + 1 < len(segments) else None
            if nxt and re.match(r"^[0-9a-fA-F-]{1,40}$", nxt):
                self._note(seg, nxt, "url_path_param", 4, ts, url)
            else:
                self._note(seg, None, "url_path_word", 1, ts, url)  # just the word, no id - low confidence

        post_data = None
        try:
            post_data = request.post_data
        except Exception:
            pass
        if post_data:
            try:
                body = json.loads(post_data)
                if isinstance(body, dict):
                    for key, value in body.items():
                        if config.BRANCH_KEY_RE.search(str(key)) and not isinstance(value, (dict, list)):
                            self._note(key, value, "body_field", 3, ts, url)
            except Exception:
                pass

    def record_response(self, url, json_body, ts):
        def walk(obj):
            if isinstance(obj, dict):
                for key, value in obj.items():
                    if config.BRANCH_KEY_RE.search(str(key)) and not isinstance(value, (dict, list)):
                        self._note(key, value, "response_field", 3, ts, url)
                    walk(value)
            elif isinstance(obj, list):
                for item in obj[:10]:
                    walk(item)
        try:
            walk(json_body)
        except Exception:
            pass

    def _note(self, key, value, location, rank, ts, page_url):
        value_display = redact(str(value))[:80] if value is not None else None
        self.sightings.append({
            "key": key, "value": value_display, "location": location,
            "rank": rank, "ts": ts, "page": page_url,
        })
        if value is None:
            return

        history = self.branch_values.setdefault(key, [])
        changed = bool(history) and history[-1]["value"] != str(value)
        history.append({"value": str(value), "ts": ts, "location": location})

        if not changed:
            return

        near_marker = any(abs(ts - m["ts"]) <= self.marker_window_seconds for m in self.markers)
        if near_marker:
            return  # expected - you told us you switched branches around now

        self.findings.add(
            "Data", "S2", "Medium",
            f"Field '{key}' (seen in {location}) changed value without a nearby context marker",
            "If this is the active branch/org id and it changes on its own, two tabs/users "
            "could end up seeing mixed data. Needs a human to confirm against what was on screen.",
            f"key={key} new_value_fingerprint={fingerprint(value)} at {iso(ts)}",
            "If you switched branch around this time, press Ctrl+Shift+M just before next time.",
            page_url=page_url,
        )
