# the conductor - owns one of each specialist and wires them into playwright's
# events. every handler goes through self.safe() so one bad handler never
# kills the recording session.
import re
import threading
import time
from pathlib import Path

from . import config
from .branch_context import BranchContextTracker
from .findings import FindingsLog
from .network_capture import ClickTracker, NetworkRecorder
from .overlay_js import TRACKER_JS_TEMPLATE
from .reports import ReportWriter
from .secrets_scanner import SecretScanner
from .ui_checks import UIChecker
from .utils import redact, iso, guess_module


class Recorder:
    def __init__(self, run_dir, run_id, privacy_mode, target_url, allowed_hosts,
                 no_screenshots=False, blur_screenshots=False):
        self.run_dir = Path(run_dir)
        self.run_id = run_id
        self.privacy_mode = privacy_mode
        self.target_url = target_url
        self.allowed_hosts = allowed_hosts
        self.no_screenshots = no_screenshots
        self.blur_screenshots = blur_screenshots

        self.evidence_dir = self.run_dir / "evidence"
        self.chunk_dir = self.run_dir / "paste_chunks"

        self.findings = FindingsLog()
        self.secrets = SecretScanner()
        self.clicks = ClickTracker()
        self.branch = BranchContextTracker(self.findings, marker_window_seconds=config.MARKER_WINDOW_SECONDS)
        self.network = NetworkRecorder(
            self.findings, self.branch, self.secrets, self.handle_secret_hits, self.allowed_hosts, self.clicks
        )
        self.ui = UIChecker(self.findings, self.evidence_dir, no_screenshots, blur_screenshots)

        self.secret_findings = []
        self.notes = []
        self.bug_drafts = []
        self.nav_events = []
        self.active_probe_results = []

        self.handler_errors = 0
        self._pages_attached = set()
        self._last_url_by_page = {}
        self._cookie_flags_flagged = set()
        self._lock = threading.Lock()

        self.start_ts = time.time()
        self._last_autosave = time.time()
        self._last_heartbeat = time.time()

    def setup_dirs(self):
        self.run_dir.mkdir(parents=True, exist_ok=True)
        self.evidence_dir.mkdir(parents=True, exist_ok=True)
        self.chunk_dir.mkdir(parents=True, exist_ok=True)

    def safe(self, fn):
        # wraps any event handler so a crash in it doesn't take down the whole run
        def wrapper(*args, **kwargs):
            try:
                fn(*args, **kwargs)
            except Exception as e:
                self.handler_errors += 1
                if self.handler_errors <= 30:
                    print(f"[warn] handler error in {getattr(fn, '__name__', '?')}: {e}")
        return wrapper

    def attach_context(self, context):
        context.expose_binding("qa_click", self.safe(lambda source, payload: self.clicks.add_click(payload)))
        context.expose_binding("qa_report_bug", self.safe(lambda source, payload: self.on_report_bug(source, payload)))
        context.expose_binding(
            "qa_context_marker",
            self.safe(lambda source, payload: self.branch.add_marker(
                payload.get("note", ""), payload.get("url", ""), payload.get("t", time.time() * 1000) / 1000.0
            )),
        )
        context.expose_binding("qa_note", self.safe(lambda source, payload: self.on_note(payload)))
        context.expose_binding("qa_run_ui_checks", self.safe(lambda source, payload: self.on_run_ui_checks(source)))

        tracker_js = TRACKER_JS_TEMPLATE.replace("__PRIVACY__", "true" if self.privacy_mode else "false")
        context.add_init_script(tracker_js)

        context.on("page", self.safe(self.on_new_page))
        context.on("request", self.safe(self.network.on_request))
        context.on("response", self.safe(self.network.on_response))
        context.on("close", self.safe(lambda: print("[info] browser context closed")))

    def on_new_page(self, page):
        if id(page) in self._pages_attached:
            return
        self._pages_attached.add(id(page))
        page.on("console", self.safe(lambda msg: self.ui.on_console(page, msg, self.secrets, self.handle_secret_hits)))
        page.on("pageerror", self.safe(lambda err: self.ui.on_pageerror(page, err)))
        page.on("requestfailed", self.safe(lambda req: self.network.on_request_failed(page, req)))
        page.on("websocket", self.safe(lambda ws: self.network.on_websocket(page, ws)))
        page.on("framenavigated", self.safe(lambda frame: self.on_framenavigated(page, frame)))

    def on_report_bug(self, source, payload):
        page = source.page
        ts = time.time()
        idx = len(self.bug_drafts) + 1
        shot_path = None
        if not self.no_screenshots:
            shot_path = self.evidence_dir / f"bug_{idx}_{int(ts)}.png"
            self.ui.take_screenshot(page, shot_path)
        bug = {
            "idx": idx,
            "title": redact(str(payload.get("title", "")))[:120] or "(no title)",
            "notes": redact(str(payload.get("notes", "")))[:500],
            "url": payload.get("url", ""),
            "module": guess_module(payload.get("url", "")),
            "evidence": str(shot_path) if shot_path else "",
            "last_calls": [f"{c['method']} {c['url_template']} -> {c['status']}" for c in self.network.calls[-10:]],
            "recent_console": self.ui.console_log[-10:],
            "found_on": iso(ts),
        }
        self.bug_drafts.append(bug)
        print(f"[BUG DRAFT] {bug['title']}")

    def on_note(self, payload):
        ts = payload.get("t", time.time() * 1000) / 1000.0
        self.notes.append({
            "ts": ts, "url": payload.get("url", ""),
            "doing": redact(str(payload.get("doing", "")))[:300],
            "expect": redact(str(payload.get("expect", "")))[:300],
        })
        print("[NOTE] saved")

    def on_run_ui_checks(self, source):
        page = source.page
        self.ui.run_dom_checks(page, reason="manual")
        self.ui.responsive_pass(page)

    def on_framenavigated(self, page, frame):
        try:
            if frame != page.main_frame:
                return
        except Exception:
            pass
        self.nav_events.append({"url": frame.url, "page": str(id(page)), "ts": time.time()})

    def handle_secret_hits(self, found, page_url, first_party):
        # one place decides severity so findings stay consistent
        if not found:
            return
        for hit in found:
            hit["severity"] = "S1"
            hit["confidence"] = "High" if not first_party else "Medium"
            self.secret_findings.append(hit)
            self.findings.add(
                "Security", hit["severity"], hit["confidence"],
                f"possible secret ({hit['type']}) found in {hit['location']}",
                "Secrets exposed to the browser can be copied and misused by anyone with devtools access.",
                f"type={hit['type']} length={hit['length']} fingerprint={hit['fingerprint']}",
                "Confirm manually in DevTools. If real, tell your supervisor immediately and don't share it further.",
                page_url=page_url,
            )

    def check_cookies(self, context):
        try:
            cookies = context.cookies()
        except Exception:
            return
        for cookie in cookies:
            name = cookie.get("name", "")
            if config.BRANCH_KEY_RE.search(name):
                self.branch.note_sighting(name, "(cookie present, name only)", "cookie_name", 4, self.target_url)
            secure, httponly = cookie.get("secure"), cookie.get("httpOnly")
            if re.search(r"(?i)(session|auth|token|sid)", name) and (not secure or not httponly):
                key = f"cookieflag:{name}"
                if key not in self._cookie_flags_flagged:
                    self._cookie_flags_flagged.add(key)
                    self.findings.add(
                        "Security", "S2", "High",
                        f"Cookie '{name}' missing Secure/HttpOnly (secure={secure}, httpOnly={httponly})",
                        "Cookies without these flags are easier to steal via sniffing or script injection.",
                        f"cookie name={name}", "Confirm with backend team.", page_url=self.target_url,
                    )

    def tick(self, context):
        self.maybe_autosave()
        self.maybe_heartbeat()
        try:
            for page in context.pages:
                last_url = self._last_url_by_page.get(id(page))
                if last_url != page.url:
                    self._last_url_by_page[id(page)] = page.url
                    try:
                        page.wait_for_timeout(500)
                        self.ui.run_dom_checks(page, reason="auto-navigation")
                    except Exception:
                        self.handler_errors += 1
            self.check_cookies(context)
        except Exception:
            self.handler_errors += 1

    def maybe_autosave(self):
        if time.time() - self._last_autosave >= config.AUTOSAVE_SECONDS:
            self._last_autosave = time.time()
            self.finalize(quiet=True)

    def maybe_heartbeat(self):
        if time.time() - self._last_heartbeat >= config.HEARTBEAT_SECONDS:
            self._last_heartbeat = time.time()
            elapsed = int(time.time() - self.start_ts)
            print(
                f"[heartbeat] {elapsed}s | clicks={len(self.clicks.clicks)} calls={len(self.network.calls)} "
                f"findings={len(self.findings.items)} secrets={len(self.secret_findings)} errors={self.handler_errors}"
            )

    def finalize(self, quiet=False):
        with self._lock:
            ReportWriter(self).write_all()
        if not quiet:
            print(f"\nSaved everything to: {self.run_dir}")
