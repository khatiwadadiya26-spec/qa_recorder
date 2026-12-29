# tiny local site with on-purpose bugs, so you can prove the detectors work
# without touching any real app. no internet needed.
import json
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SELFTEST_HTML = """<!doctype html><html><head><title>QA Selftest Fixture</title></head>
<body>
<h1>QA Selftest Fixture</h1>
<img src="/missing.png" alt="">
<div id="placeholder">undefined</div>
<button id="btn-data">Load Data</button>
<button id="btn-error500">Trigger 500</button>
<button id="btn-leak">Trigger Leak</button>
<button id="btn-slow">Trigger Slow</button>
<button id="btn-error200">Trigger 200-error</button>
<button></button>
<div class="spinner" role="status">Loading...</div>
<p>Showing 2 of 3 items</p>
<script>
function hook(id, url){ document.getElementById(id).addEventListener('click', function(){ fetch(url).catch(function(){}); }); }
hook('btn-data','/api/data'); hook('btn-error500','/api/error500'); hook('btn-leak','/api/leak');
hook('btn-slow','/api/slow'); hook('btn-error200','/api/error200');
console.error('selftest deliberate console error');
</script>
</body></html>"""


class SelfTestHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass  # keep the terminal readable

    def _send(self, code, body, content_type="application/json"):
        data = body if isinstance(body, bytes) else body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urllib.parse.urlparse(self.path).path
        if path == "/":
            self._send(200, SELFTEST_HTML, "text/html")
        elif path == "/missing.png":
            self._send(404, "not found", "text/plain")
        elif path == "/api/data":
            # count says 3, only 2 come back - on purpose, for the pagination check
            self._send(200, json.dumps({"count": 3, "results": [{"id": 1}, {"id": 2}]}))
        elif path == "/api/error500":
            self._send(500, "Traceback (most recent call last):\n  File \"views.py\", line 42\n"
                             "django.db.utils.OperationalError: fake db error for selftest", "text/plain")
        elif path == "/api/leak":
            self._send(200, json.dumps({"status": "ok", "debug": {"api_key": "sk_test_FAKE1234567890123456789012"}}))
        elif path == "/api/slow":
            time.sleep(2.0)
            self._send(200, json.dumps({"ok": True}))
        elif path == "/api/error200":
            self._send(200, json.dumps({"success": False, "error": "fake failure for selftest"}))
        else:
            self._send(404, "not found", "text/plain")


def start_selftest_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), SelfTestHandler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return port


def run_selftest_drive(page, recorder):
    print("Running selftest: clicking each fixture button...")
    for selector in ["#btn-data", "#btn-error500", "#btn-leak", "#btn-slow", "#btn-error200"]:
        try:
            page.click(selector)
        except Exception as e:
            print(f"[selftest] could not click {selector}: {e}")
        page.wait_for_timeout(600)
    page.wait_for_timeout(2500)
    recorder.ui.run_dom_checks(page, reason="selftest")


def print_selftest_summary(recorder):
    checks = {
        "500 status detected": any("500" in f.get("what", "") for f in recorder.findings.items),
        "leaked key detected": len(recorder.secret_findings) > 0,
        "slow call detected": any(f.get("category") == "Performance" for f in recorder.findings.items),
        "broken image detected": any(i.get("type") == "broken_image" for i in recorder.ui.dom_issues),
        "suspicious text (undefined) detected": any(i.get("type") == "suspicious_text" for i in recorder.ui.dom_issues),
        "200-with-error-body detected": any("looks like an error" in f.get("what", "") for f in recorder.findings.items),
    }
    print("\n=== SELFTEST RESULTS ===")
    for name, ok in checks.items():
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}")
    print(f"Findings total: {len(recorder.findings.items)}, Secret findings: {len(recorder.secret_findings)}, "
          f"DOM issues: {len(recorder.ui.dom_issues)}")
    print(f"Report written to: {recorder.run_dir}")
