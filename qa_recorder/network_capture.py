# the big one: records every request/response, links calls back to clicks
# (best guess, not certainty), and runs the api issue checks.
import json
import time
import urllib.parse

from . import config
from .utils import (
    path_template, body_shape_from_post_data, shape_of, find_stacktrace, safe_get_post_data, redact, guess_module,
)


class ClickTracker:
    """records clicks, and makes a best-effort guess which click caused a given call"""

    def __init__(self):
        self.clicks = []

    def add_click(self, payload):
        click_id = len(self.clicks) + 1
        label = redact(str(payload.get("label", "")))[:60]
        record = {
            "id": click_id,
            "ts": payload.get("t", time.time() * 1000) / 1000.0,
            "url": payload.get("url", ""),
            "label": label,
        }
        self.clicks.append(record)
        return record

    def match_click(self, call_start_ts):
        # this is a timing guess, nothing more - confidence drops as the gap grows
        for click in reversed(self.clicks):
            delta = call_start_ts - click["ts"]
            if delta < -0.5:
                continue
            if delta > 5.0:
                return None
            confidence = "High" if delta <= 1.0 else "Medium" if delta <= 3.0 else "Low"
            return {"click_id": click["id"], "label": click["label"], "confidence": confidence,
                    "delta_ms": int(delta * 1000)}
        return None


class NetworkRecorder:
    def __init__(self, findings_log, branch_tracker, secret_scanner, handle_secret_fn, allowed_hosts, click_tracker):
        self.findings = findings_log
        self.branch = branch_tracker
        self.secrets = secret_scanner
        self.handle_secret_fn = handle_secret_fn
        self.allowed_hosts = allowed_hosts
        self.clicks = click_tracker

        self.calls = []
        self.ws_log = []
        self._pending = {}
        self._dup_sig = {}
        self._dup_flagged = set()

    def on_request(self, request):
        try:
            page_url = request.frame.page.url if request.frame else ""
        except Exception:
            page_url = ""

        start = time.time()
        self._pending[id(request)] = {
            "start": start, "method": request.method, "url": request.url, "page_url": page_url,
            "resource_type": request.resource_type, "click": self.clicks.match_click(start),
            "req_headers": dict(request.headers or {}), "post_data": safe_get_post_data(request),
        }

        self.branch.record_request(request)
        self._scan_request_for_secrets(request, page_url)

    def _scan_request_for_secrets(self, request, page_url):
        try:
            host = urllib.parse.urlparse(request.url).hostname
        except Exception:
            host = None
        first_party = host in self.allowed_hosts

        found = self.secrets.scan_text(request.url, f"url:{path_template(request.url)}")
        for key, value in (request.headers or {}).items():
            low = key.lower()
            if low in ("authorization", "cookie"):
                continue  # using your own auth token normally is expected, not a leak
            found.extend(self.secrets.scan_text(str(value), f"request_header:{key}"))

        post_data = safe_get_post_data(request)
        if post_data:
            found.extend(self.secrets.scan_text(post_data, "request_body"))
            try:
                found.extend(self.secrets.scan_json_fields(json.loads(post_data), "request_body"))
            except Exception:
                pass

        if found:
            self.handle_secret_fn(found, page_url, first_party)

    def on_response(self, response):
        request = response.request
        pending = self._pending.pop(id(request), None)
        if pending is None:
            # we probably missed the request event for this one, patch together what we can
            pending = {
                "start": time.time(), "method": request.method, "url": request.url, "page_url": "",
                "resource_type": request.resource_type, "click": None,
                "req_headers": dict(request.headers or {}), "post_data": safe_get_post_data(request),
            }

        duration_ms = int((time.time() - pending["start"]) * 1000)
        status = response.status
        try:
            resp_headers = dict(response.headers or {})
        except Exception:
            resp_headers = {}
        text, parsed_json, size = self._safe_read_body(response)

        resp_error_like, resp_error_sample = False, ""
        if isinstance(parsed_json, dict):
            if parsed_json.get("error") not in (None, False, ""):
                resp_error_like = True
                resp_error_sample = redact(str(parsed_json.get("error")))[:150]
            if parsed_json.get("success") is False:
                resp_error_like = True
                resp_error_sample = resp_error_sample or "success: false"

        call = {
            "method": pending["method"], "url": pending["url"], "url_template": path_template(pending["url"]),
            "status": status, "duration_ms": duration_ms, "page_url": pending["page_url"],
            "resource_type": pending["resource_type"], "click": pending.get("click"),
            "req_headers": {k: ("[redacted]" if k.lower() in ("authorization", "cookie") else v)
                            for k, v in (pending.get("req_headers") or {}).items()},
            "resp_headers": resp_headers,
            "req_body_shape": body_shape_from_post_data(pending.get("post_data")),
            "resp_body_shape": shape_of(parsed_json) if parsed_json is not None else None,
            "resp_size": size, "resp_error_like": resp_error_like, "resp_error_sample": resp_error_sample,
            "ts": time.time(), "module": guess_module(pending["url"]),
        }
        self.calls.append(call)

        if parsed_json is not None:
            self.branch.record_response(pending["url"], parsed_json, call["ts"])

        host = urllib.parse.urlparse(pending["url"]).hostname
        found = []
        if text:
            found.extend(self.secrets.scan_text(text[:50000], f"response_body:{call['url_template']}"))
        if parsed_json is not None:
            found.extend(self.secrets.scan_json_fields(parsed_json, f"response_body:{call['url_template']}"))
        if found:
            self.handle_secret_fn(found, pending["page_url"], host in self.allowed_hosts)

        self.detect_api_issues(call, text)

    def _safe_read_body(self, response):
        try:
            content_type = (response.headers or {}).get("content-type", "")
        except Exception:
            content_type = ""
        if not any(t in content_type for t in ("json", "text", "javascript", "html", "xml")):
            return None, None, None
        try:
            body = response.body()
        except Exception:
            return None, None, None
        size = len(body) if body else 0
        if size > 3_000_000:
            return None, None, size  # don't bother reading huge blobs into memory
        try:
            text = body.decode("utf-8", errors="replace")
        except Exception:
            return None, None, size
        parsed_json = None
        if "json" in content_type:
            try:
                parsed_json = json.loads(text)
            except Exception:
                pass
        return text[:200000], parsed_json, size

    def on_request_failed(self, page, request):
        try:
            failure = request.failure
        except Exception:
            failure = "unknown"
        self.findings.add(
            "API", "S2", "Medium",
            f"Request failed (network/blocked): {request.method} {path_template(request.url)}",
            "A failed network request usually means a broken call (CORS, offline, blocked, or server down).",
            f"failure={failure}", "Check DevTools Network tab for the red entry.", page_url=page.url,
        )

    def on_websocket(self, page, ws):
        try:
            url = ws.url
        except Exception:
            url = "unknown"
        self.ws_log.append({"url": url, "page": page.url, "ts": time.time(), "note": "websocket opened (metadata only)"})
        try:
            ws.on("framesent", lambda payload: self._ws_frame(page, url, "sent", payload))
            ws.on("framereceived", lambda payload: self._ws_frame(page, url, "received", payload))
        except Exception:
            pass

    def _ws_frame(self, page, url, direction, payload):
        text = payload if isinstance(payload, str) else str(payload)
        text = redact(text)[:150]
        self.ws_log.append({"url": url, "page": page.url, "ts": time.time(), "direction": direction, "sample": text})
        found = self.secrets.scan_text(text, f"websocket:{url}")
        if found:
            self.handle_secret_fn(found, page.url, True)

    def detect_api_issues(self, call, body_text):
        page_url, tmpl, status = call["page_url"], call["url_template"], call["status"]

        if status is not None and status >= 400:
            severity = "S1" if status >= 500 else "S2"
            self.findings.add(
                "API", severity, "High", f"{call['method']} {tmpl} returned {status}",
                "A failed API call usually means a broken feature or a bug in how the app calls it.",
                f"status={status} url={call['url']} duration={call['duration_ms']}ms",
                "Reproduce the click manually and check what the UI showed.", page_url=page_url,
            )

        if call["duration_ms"] >= config.SLOW_BAD_MS:
            self.findings.add(
                "Performance", "S3", "High", f"{call['method']} {tmpl} took {call['duration_ms']}ms",
                "Slow calls hurt user experience and may indicate a backend problem.",
                f"duration={call['duration_ms']}ms", "Repeat the action; if consistently slow, flag to backend.",
                page_url=page_url,
            )
        elif call["duration_ms"] >= config.SLOW_WARN_MS:
            self.findings.add(
                "Performance", "S4", "Medium", f"{call['method']} {tmpl} took {call['duration_ms']}ms",
                "Borderline slow; worth watching.", f"duration={call['duration_ms']}ms",
                "Not urgent; keep an eye on it.", page_url=page_url,
            )

        if call["resp_size"] and call["resp_size"] > config.HUGE_RESPONSE_BYTES:
            self.findings.add(
                "Performance", "S3", "High", f"Response for {tmpl} is {call['resp_size']//1024}KB",
                "Large responses slow the page and waste bandwidth.", f"size={call['resp_size']} bytes",
                "Check if pagination/field filtering is missing.", page_url=page_url,
            )

        if call["resp_error_like"]:
            self.findings.add(
                "API", "S2", "High", f"{call['method']} {tmpl} returned HTTP 200 but body looks like an error",
                "A '200 OK' that is actually an error can trick the UI into showing success when it failed.",
                call["resp_error_sample"], "Check what the UI displayed to the user at this moment.",
                page_url=page_url,
            )

        if body_text:
            trace = find_stacktrace(body_text)
            if trace:
                self.findings.add(
                    "Security", "S1", "High", f"Response for {tmpl} contains a stack trace / internal detail",
                    "Leaking internal paths, SQL errors or framework details helps an attacker understand the backend.",
                    trace, "Confirm this manually, then flag to the backend/security owner.", page_url=page_url,
                )

        # same call fired 3+ times in 10s - probably a polling loop, could be a bug
        sig = (call["method"], tmpl, json.dumps(call.get("req_body_shape"), sort_keys=True, default=str))
        now = call["ts"]
        hits = self._dup_sig.setdefault(sig, [])
        hits.append(now)
        hits[:] = [t for t in hits if now - t <= 10]
        if len(hits) >= 3 and sig not in self._dup_flagged:
            self._dup_flagged.add(sig)
            self.findings.add(
                "API", "S3", "Medium", f"{call['method']} {tmpl} fired {len(hits)}+ times within 10s",
                "Repeated identical calls may mean a polling loop or a bug causing duplicate requests.",
                f"count={len(hits)} in 10s window", "Check if this is expected polling or a bug.",
                page_url=page_url,
            )

        self.check_security_headers(call, page_url)

    def check_security_headers(self, call, page_url):
        resp_headers = {k.lower(): v for k, v in (call.get("resp_headers") or {}).items()}
        tmpl = call["url_template"]
        host = urllib.parse.urlparse(call["url"]).hostname
        if host not in self.allowed_hosts:
            return  # only makes sense to judge headers on our own app

        if call["resource_type"] == "document":
            missing = [h for h in (
                "strict-transport-security", "x-content-type-options",
                "content-security-policy", "x-frame-options",
            ) if h not in resp_headers]
            if missing:
                self.findings.add(
                    "Security", "S3", "High", f"Page response missing security header(s): {', '.join(missing)}",
                    "These headers reduce risk of clickjacking, MIME-sniffing and some injection attacks.",
                    f"missing={missing} on {tmpl}", "Share with backend/security owner for review.", page_url=page_url,
                )

        for header in ("server", "x-powered-by"):
            if header in resp_headers:
                self.findings.add(
                    "Security", "S4", "High", f"Header '{header}' reveals: {resp_headers[header]}",
                    "Revealing server/framework versions can help an attacker pick known exploits.",
                    f"{header}={resp_headers[header]}", "Low priority; mention to backend team.", page_url=page_url,
                )

        if resp_headers.get("access-control-allow-origin") == "*" and \
                str(resp_headers.get("access-control-allow-credentials", "")).lower() == "true":
            self.findings.add(
                "Security", "S1", "High", "CORS allows '*' together with credentials=true",
                "This combination can let other websites read authenticated responses from this API.",
                f"ACAO=* ACAC=true on {tmpl}", "Confirm manually, then flag to backend/security owner.", page_url=page_url,
            )

        cache = resp_headers.get("cache-control", "")
        sensitive = any(w in call["url"].lower() for w in ("billing", "payment", "invoice", "appointment", "student", "payroll"))
        if sensitive and "no-store" not in cache:
            self.findings.add(
                "Security", "S3", "Medium", f"Sensitive-looking endpoint {tmpl} has cache-control='{cache or '(none)'}'",
                "Sensitive data cached by the browser/proxy can leak to the next user of a shared machine.",
                f"cache-control={cache}", "Confirm with backend if no-store is expected here.", page_url=page_url,
            )

        if call["url"].startswith("http://"):
            self.findings.add(
                "Security", "S2", "High", f"Plain HTTP request to {tmpl}",
                "Unencrypted traffic can be read or modified in transit.", f"url={call['url']}",
                "Confirm this wasn't an accidental non-https call.", page_url=page_url,
            )

        for param_name in ("token", "api_key", "access_token", "password", "secret"):
            if f"{param_name}=" in call["url"].lower():
                self.findings.add(
                    "Security", "S1", "High", f"Possible secret in URL/query string of {tmpl}",
                    "URLs get logged by browsers, proxies and servers; secrets in URLs leak easily.",
                    f"query contains '{param_name}='", "Confirm manually, then flag to backend team.", page_url=page_url,
                )
