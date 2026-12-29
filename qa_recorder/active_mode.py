# optional, off by default. replays GET requests we already saw with no
# token / a garbage token / a different branch id, to see if the server
# actually refuses them. never sends anything that writes data.
import time
import urllib.parse

from .reports import ReportWriter
from .utils import path_template


def run_active_probes(context, recorder, allowed_hosts, branch_header=None, branch_value=None,
                       max_calls=8, rate_limit_s=2.0):
    print("\n=== ACTIVE MODE: safe GET-only probing ===")

    candidates, seen_paths = [], set()
    for endpoint in ReportWriter(recorder).build_endpoints():
        if endpoint["method"] != "GET":
            continue
        host = urllib.parse.urlparse(endpoint["example_url"]).hostname
        if host not in allowed_hosts or endpoint["path"] in seen_paths:
            continue
        seen_paths.add(endpoint["path"])
        candidates.append(endpoint["example_url"])
        if len(candidates) >= max_calls:
            break

    if not candidates:
        print("No observed GET endpoints yet. Click around first, then retry --active.")
        return

    print(f"Probing {len(candidates)} endpoint(s) with up to 3 safe GET variants each.")
    results = []
    for url in candidates:
        variants = [("no_token", {}), ("garbage_token", {"Authorization": "Bearer garbage.invalid.token"})]
        if branch_header and branch_value:
            variants.append(("diff_branch", {branch_header: branch_value}))

        for name, headers in variants:
            try:
                response = context.request.get(url, headers=headers, timeout=8000, fail_on_status_code=False)
                try:
                    body_empty = len(response.body()) == 0
                except Exception:
                    body_empty = None
                results.append({"url": url, "variant": name, "status": response.status, "body_empty": body_empty})
                print(f"  [{name}] {response.status} {'(empty body)' if body_empty else '(has body)'}  {path_template(url)}")
            except Exception as e:
                results.append({"url": url, "variant": name, "status": "ERR", "error": str(e)})
                print(f"  [{name}] ERROR {e}")
            time.sleep(rate_limit_s)

    recorder.active_probe_results = results
    print("=== ACTIVE MODE done ===\n")
