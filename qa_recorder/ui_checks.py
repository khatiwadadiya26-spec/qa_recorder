# console/js errors + the dom health check + screenshots + the 3-width
# responsive pass. anything about "what does the page look like right now".
import time

from . import config
from .overlay_js import DOM_CHECK_JS
from .utils import redact


class UIChecker:
    def __init__(self, findings_log, evidence_dir, no_screenshots=False, blur_screenshots=False):
        self.findings = findings_log
        self.evidence_dir = evidence_dir
        self.no_screenshots = no_screenshots
        self.blur_screenshots = blur_screenshots
        self.console_log = []
        self.dom_issues = []

    def take_screenshot(self, page, path, blur=None):
        blur = self.blur_screenshots if blur is None else blur
        style_handle = None
        try:
            page.evaluate("(h) => { if (window.__qa_hide_overlay__) window.__qa_hide_overlay__(h); }", True)
            if blur:
                try:
                    style_handle = page.add_style_tag(
                        content="body *:not(script):not(style){filter: blur(6px) !important;}"
                    )
                except Exception:
                    pass
            page.screenshot(path=str(path), timeout=5000)
        except Exception as e:
            print(f"[warn] screenshot failed: {e}")
        finally:
            try:
                if style_handle is not None:
                    style_handle.evaluate("el => el.remove()")
            except Exception:
                pass
            try:
                page.evaluate("(h) => { if (window.__qa_hide_overlay__) window.__qa_hide_overlay__(h); }", False)
            except Exception:
                pass

    def run_dom_checks(self, page, reason="auto"):
        try:
            result = page.evaluate(DOM_CHECK_JS)
        except Exception as e:
            print(f"[warn] DOM check failed: {e}")
            return

        page_url = page.url
        for issue in result.get("issues", []):
            evidence_path = None
            if not self.no_screenshots:
                shot_path = self.evidence_dir / f"ui_{len(self.dom_issues)+1}_{issue['type']}.png"
                self.take_screenshot(page, shot_path)
                evidence_path = str(shot_path)

            self.dom_issues.append({
                "type": issue["type"], "detail": redact(issue["detail"]), "meta": issue.get("meta"),
                "page": page_url, "ts": time.time(), "evidence": evidence_path, "reason": reason,
            })

            severity, confidence = config.DOM_SEVERITY.get(issue["type"], ("S3", "Medium"))
            self.findings.add(
                "UI", severity, confidence, f"{issue['type']}: {issue['detail']}",
                config.DOM_WHY.get(issue["type"], "Visible UI problem."),
                f"page={page_url} reason={reason}",
                "Open the page and check visually; see screenshot.", page_url=page_url,
            )

        showing = result.get("showing")
        if showing:
            self.findings.add(
                "Data", "S4", "Low",
                f"Page text shows 'Showing {showing['shown']} of {showing['total']}'",
                "Cross-check this against the API's count field and the actual rows for the same list.",
                f"text on {page_url}", "Count rows yourself and compare to the API response.", page_url=page_url,
            )

        perf = result.get("perf", {}) or {}
        if perf.get("loadTimeMs") and perf["loadTimeMs"] > 3000:
            self.findings.add(
                "Performance", "S3", "High", f"Page load took {perf['loadTimeMs']}ms",
                "Slow page load hurts usability.", f"loadTimeMs={perf['loadTimeMs']}",
                "Repeat and confirm it's consistent.", page_url=page_url,
            )
        if perf.get("cls") and perf["cls"] > 0.25:
            self.findings.add(
                "Performance", "S4", "Medium", f"Layout shift score {perf['cls']:.2f}",
                "High layout shift means content jumps around while loading.",
                f"cls={perf['cls']:.2f}", "Watch the page load and see what jumps.", page_url=page_url,
            )

    def responsive_pass(self, page):
        try:
            original = page.viewport_size
        except Exception:
            original = None
        for width, height in ((375, 812), (768, 1024), (1440, 900)):
            try:
                page.set_viewport_size({"width": width, "height": height})
                page.wait_for_timeout(300)
                self.run_dom_checks(page, reason=f"responsive-{width}")
            except Exception:
                pass
        if original:
            try:
                page.set_viewport_size(original)
            except Exception:
                pass

    def on_console(self, page, msg, secret_scanner, handle_secret_fn):
        text = redact(msg.text)[:300]
        self.console_log.append({"type": msg.type, "text": text, "url": page.url, "ts": time.time()})

        found = secret_scanner.scan_text(msg.text, f"console:{page.url}")
        if found:
            handle_secret_fn(found, page.url, True)

        if msg.type == "error":
            self.findings.add(
                "UI", "S3", "Medium", f"Console error: {text}",
                "Console errors often mean a script failed, which can break parts of the page silently.",
                f"console.error on {page.url}", "Open DevTools console and reproduce.", page_url=page.url,
            )

    def on_pageerror(self, page, err):
        text = redact(str(err))[:300]
        self.findings.add(
            "UI", "S2", "High", f"Uncaught JS exception: {text}",
            "An uncaught exception can freeze part of the page or stop a button from working.",
            f"pageerror on {page.url}", "Reproduce the same click and watch DevTools console.", page_url=page.url,
        )
