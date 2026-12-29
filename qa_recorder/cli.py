# command-line flags + the main loop. only file that talks to playwright's
# sync api directly.
import argparse
import sys

from playwright.sync_api import sync_playwright

from . import config
from .active_mode import run_active_probes
from .recorder import Recorder
from .selftest import start_selftest_server, run_selftest_drive, print_selftest_summary
from .utils import is_host_allowed, timestamp_with_seconds


def parse_args():
    parser = argparse.ArgumentParser(description="Browser QA Recorder - passive Playwright recorder for manual QA")
    parser.add_argument("--url", default=config.DEFAULT_URL)
    parser.add_argument("--allow-host", action="append", default=[])
    parser.add_argument("--headless", action="store_true")
    parser.add_argument("--no-privacy", action="store_true")
    parser.add_argument("--no-screenshots", action="store_true")
    parser.add_argument("--blur-screenshots", action="store_true")
    parser.add_argument("--selftest", action="store_true")
    parser.add_argument("--active", action="store_true")
    parser.add_argument("--probe-branch-header", default=None)
    parser.add_argument("--probe-branch-value", default=None)
    return parser.parse_args()


def main():
    args = parse_args()
    allowed_hosts = set(config.ALLOWED_HOSTS) | set(args.allow_host or [])
    target_url = args.url

    if args.selftest:
        port = start_selftest_server()
        target_url = f"http://127.0.0.1:{port}/"
        allowed_hosts.update({"127.0.0.1", "localhost"})

    ok, reason = is_host_allowed(target_url, allowed_hosts)
    if not ok:
        print(f"REFUSING TO RUN: {reason}")
        sys.exit(1)

    run_id = timestamp_with_seconds()
    run_dir = config.OUTPUT_ROOT / run_id
    recorder = Recorder(
        run_dir, run_id, privacy_mode=not args.no_privacy, target_url=target_url,
        allowed_hosts=allowed_hosts, no_screenshots=args.no_screenshots, blur_screenshots=args.blur_screenshots,
    )
    recorder.setup_dirs()
    recorder.finalize(quiet=True)  # write something to disk immediately, before anything can crash

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=args.headless)
        context = browser.new_context()
        recorder.attach_context(context)
        page = context.new_page()
        recorder.on_new_page(page)

        try:
            page.goto(target_url, wait_until="domcontentloaded", timeout=30000)
        except Exception as e:
            print(f"[warn] initial navigation issue: {e}")

        if args.selftest:
            run_selftest_drive(page, recorder)
            recorder.finalize()
            print_selftest_summary(recorder)
            try:
                context.close()
                browser.close()
            except Exception:
                pass
            return

        print(f"Recording... reports will appear in: {run_dir}")
        print("Hotkeys in the browser: Ctrl+Shift+B bug | Ctrl+Shift+M marker | Ctrl+Shift+N note | Ctrl+Shift+S UI check")
        print("Close the browser window or press Ctrl+C here to stop and save.\n")

        try:
            while browser.is_connected():
                pages = context.pages
                if not pages:
                    break
                try:
                    pages[0].wait_for_timeout(1000)
                except Exception:
                    break
                recorder.tick(context)
        except KeyboardInterrupt:
            print("\nCtrl+C received, saving...")
        finally:
            if args.active:
                print(
                    "\nACTIVE MODE requires written permission before probing data you don't own, "
                    "and should only use two test branches you own."
                )
                typed = input('Type EXACTLY "I HAVE PERMISSION" to run active probes, or press Enter to skip: ')
                if typed.strip() == "I HAVE PERMISSION":
                    try:
                        run_active_probes(context, recorder, allowed_hosts, args.probe_branch_header, args.probe_branch_value)
                    except Exception as e:
                        print(f"[warn] active mode failed: {e}")
                else:
                    print("Active mode skipped.")
            recorder.finalize()
            try:
                context.close()
            except Exception:
                pass
            try:
                browser.close()
            except Exception:
                pass

    print(f"\nDone. Everything saved to: {run_dir}")
    print("Next: open paste_chunks/00_INDEX.md and send chunk 01 first.")
