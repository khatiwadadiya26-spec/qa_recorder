# turns everything the recorder collected into actual files: report.md,
# data.json, the 3 csvs, and the paste-ready chunks. doesn't detect
# anything itself, just writes down what's already there.
import csv
import json
import time
import urllib.parse

from . import config
from .utils import iso, path_template, redact, slugify


class ReportWriter:
    def __init__(self, recorder):
        self.r = recorder

    def write_all(self):
        self._write_raw_backup()  # this one should basically never fail
        steps = [
            (self._write_data_json, "data.json"),
            (self._write_report_md, "report.md"),
            (self._write_endpoints_csv, "endpoints.csv"),
            (self._write_bugs_csv, "bugs_draft.csv"),
            (self._write_issues_csv, "issues_draft.csv"),
            (self._write_chunks, "paste_chunks"),
        ]
        for fn, label in steps:
            try:
                fn()
            except Exception as e:
                print(f"[warn] writing {label} failed: {e}")

    def build_endpoints(self):
        r = self.r
        grouped = {}
        for call in r.network.calls:
            key = (call["method"], call["url_template"])
            entry = grouped.setdefault(key, {
                "module": call["module"], "triggered_by": set(), "auth": set(), "branch_how": set(),
                "query_params": set(), "req_fields": set(), "resp_fields": set(), "statuses": set(),
                "durations": [], "example_url": call["url"],
            })
            entry["triggered_by"].add(call["click"]["label"] if call.get("click") else "(no click within 5s / background)")
            auth_header = (call.get("req_headers") or {}).get("authorization") or (call.get("req_headers") or {}).get("Authorization")
            if auth_header:
                entry["auth"].add("Bearer token (header present)")
            try:
                query = urllib.parse.urlparse(call["url"]).query
                for key_name, _ in urllib.parse.parse_qsl(query):
                    entry["query_params"].add(key_name)
            except Exception:
                pass
            if isinstance(call.get("req_body_shape"), dict):
                entry["req_fields"].update(call["req_body_shape"].keys())
            if isinstance(call.get("resp_body_shape"), dict):
                entry["resp_fields"].update(call["resp_body_shape"].keys())
            entry["statuses"].add(str(call["status"]))
            entry["durations"].append(call["duration_ms"])

        # loosely attach branch sightings seen on the same page template
        for sighting in r.branch.sightings:
            try:
                sighting_tmpl = path_template(sighting["page"])
            except Exception:
                continue
            for (method, tmpl), entry in grouped.items():
                if tmpl == sighting_tmpl:
                    entry["branch_how"].add(f"{sighting['location']}:{sighting['key']}")

        endpoints = []
        for i, ((method, tmpl), entry) in enumerate(sorted(grouped.items(), key=lambda x: x[0][1]), start=1):
            avg_ms = int(sum(entry["durations"]) / len(entry["durations"])) if entry["durations"] else 0
            endpoints.append({
                "id": f"EP-{i:03d}", "method": method, "path": tmpl, "module": entry["module"],
                "triggered_by": "; ".join(sorted(entry["triggered_by"]))[:200],
                "auth": "; ".join(sorted(entry["auth"])) or "Unknown (no Authorization header seen)",
                "branch_how": "; ".join(sorted(entry["branch_how"])) or "none observed",
                "query_params": ", ".join(sorted(entry["query_params"])),
                "req_fields": ", ".join(sorted(entry["req_fields"])),
                "resp_fields": ", ".join(sorted(entry["resp_fields"])),
                "statuses": ", ".join(sorted(entry["statuses"])),
                "avg_ms": avg_ms, "example_url": entry["example_url"],
            })
        return endpoints

    def _write_raw_backup(self):
        r = self.r
        try:
            data = {
                "run_id": r.run_id, "clicks": r.clicks.clicks, "calls_count": len(r.network.calls),
                "findings_count": len(r.findings.items), "markers": r.branch.markers,
            }
            (r.run_dir / "raw_backup.json").write_text(json.dumps(data, default=str, indent=2), encoding="utf-8")
        except Exception as e:
            print(f"[warn] even raw_backup.json failed: {e}")

    def _write_data_json(self):
        r = self.r
        data = {
            "run_id": r.run_id, "target_url": r.target_url, "privacy_mode": r.privacy_mode,
            "duration_seconds": int(time.time() - r.start_ts), "handler_errors": r.handler_errors,
            "clicks": r.clicks.clicks, "calls": r.network.calls, "findings": r.findings.items,
            "secret_findings": r.secret_findings, "context_sightings": r.branch.sightings,
            "branch_values": r.branch.branch_values, "markers": r.branch.markers, "notes": r.notes,
            "console_log": r.ui.console_log, "dom_issues": r.ui.dom_issues, "bug_drafts": r.bug_drafts,
            "nav_events": r.nav_events, "ws_log": r.network.ws_log, "active_probe_results": r.active_probe_results,
        }
        (r.run_dir / "data.json").write_text(json.dumps(data, default=str, indent=2), encoding="utf-8")

    def _write_report_md(self):
        r = self.r
        lines = [
            f"# Browser QA Recorder report - {r.run_id}", "",
            "> **Check before sharing.** Staging data may contain real-looking customer info. "
            "Findings below are candidates for a human to confirm, not confirmed bugs.", "",
            "## At a glance",
            f"- Target: {r.target_url}",
            f"- Duration: {int(time.time() - r.start_ts)}s",
            f"- Clicks recorded: {len(r.clicks.clicks)}",
            f"- Network calls recorded: {len(r.network.calls)}",
            f"- Findings: {len(r.findings.items)} (secrets: {len(r.secret_findings)})",
            f"- Handler errors (recording kept going anyway): {r.handler_errors}", "",
            "## Branch/org context table (where branch-like info travels)",
            "| Key | Location | Rank(confidence) | Example value (masked) | Page |",
            "|---|---|---|---|---|",
        ]
        for s in sorted(r.branch.sightings, key=lambda x: -x["rank"])[:200]:
            lines.append(f"| {s['key']} | {s['location']} | {s['rank']} | {s['value']} | {s['page']} |")

        lines += ["", "## Context markers (branch switches you logged)"]
        for m in r.branch.markers:
            lines.append(f"- {iso(m['ts'])}: {m['note']} (on {m['url']})")

        lines += ["", "## The map (page -> click -> calls)"]
        for click in r.clicks.clicks[-100:]:
            related = [c for c in r.network.calls if c.get("click") and c["click"]["click_id"] == click["id"]]
            lines.append(f"- Click #{click['id']} `{click['label']}` on {click['url']}")
            for call in related[:10]:
                lines.append(
                    f"    - {call['method']} {call['url_template']} -> {call['status']} "
                    f"({call['duration_ms']}ms, conf={call['click']['confidence']})"
                )

        lines += ["", "## Endpoints",
                   "| EP | Method | Path | Module | Statuses | Avg ms | Branch sent how |",
                   "|---|---|---|---|---|---|---|"]
        for e in self.build_endpoints():
            lines.append(f"| {e['id']} | {e['method']} | {e['path']} | {e['module']} | {e['statuses']} | {e['avg_ms']} | {e['branch_how']} |")

        lines += ["", "## Findings (most severe first)",
                   "| ID | Category | Severity | Confidence | What | Evidence |",
                   "|---|---|---|---|---|---|"]
        for f in r.findings.by_severity():
            lines.append(f"| {f['id']} | {f['category']} | {f['severity']} | {f['confidence']} | {f['what']} | {f['evidence']} |")

        lines += ["", "## Failed calls"]
        for call in r.network.calls:
            if call["status"] and call["status"] >= 400:
                lines.append(f"- {call['method']} {call['url_template']} -> {call['status']} on {call['page_url']}")

        lines += ["", "## Timeline"]
        events = []
        for c in r.clicks.clicks:
            events.append((c["ts"], f"CLICK {c['label']} on {c['url']}"))
        for m in r.branch.markers:
            events.append((m["ts"], f"MARKER {m['note']}"))
        for n in r.notes:
            events.append((n["ts"], f"NOTE doing='{n['doing']}' expect='{n['expect']}'"))
        for n in r.nav_events:
            events.append((n["ts"], f"NAV {n['url']}"))
        for ts, text in sorted(events):
            lines.append(f"- {iso(ts)}: {text}")

        (r.run_dir / "report.md").write_text("\n".join(lines), encoding="utf-8")

    def _write_endpoints_csv(self):
        r = self.r
        with open(r.run_dir / "endpoints.csv", "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow([
                "EP ID", "Method", "Path ({id} templated)", "Module", "Triggered by", "Auth needed",
                "Branch/org sent how", "Query params", "Request body fields", "Response fields",
                "Status codes seen", "Avg response (ms)", "Source",
            ])
            for e in self.build_endpoints():
                writer.writerow([
                    e["id"], e["method"], e["path"], e["module"], e["triggered_by"], e["auth"],
                    e["branch_how"], e["query_params"], e["req_fields"], e["resp_fields"],
                    e["statuses"], e["avg_ms"], "QA Recorder (observed)",
                ])

    def _write_bugs_csv(self):
        r = self.r
        severity_to_priority = {"S1": "P0", "S2": "P1", "S3": "P2", "S4": "P3"}
        with open(r.run_dir / "bugs_draft.csv", "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow([
                "Bug ID", "Title", "Module", "Severity", "Priority (suggested)", "Status", "Build/env",
                "Steps to reproduce", "Expected", "Actual", "Evidence", "Related TC/API/ISO", "Found on",
                "Found by", "Reported to", "Retest result", "Notes",
            ])
            n = 0
            for f in r.findings.by_severity():
                if f["confidence"] != "High":
                    continue
                n += 1
                writer.writerow([
                    f"BUG-{n:03d}", f["what"][:120], f["module"], f["severity"],
                    severity_to_priority.get(f["severity"], "P2"), "New", f"staging / {r.run_id}",
                    f"See evidence; page={f['page']}", "No error / clean, expected behaviour (refine manually)",
                    f["what"], f["evidence"], "", iso(f["ts"]), "QA Recorder (candidate, needs human confirm)",
                    "", "", f"confidence={f['confidence']}; candidate, not confirmed",
                ])
            for b in r.bug_drafts:
                n += 1
                writer.writerow([
                    f"BUG-{n:03d}", b["title"], b["module"], "S2", "P1", "New", f"staging / {r.run_id}",
                    "See evidence screenshot and last 10 network calls in data.json", "", b["notes"],
                    b["evidence"], "", b["found_on"], "manual (Report-bug button)", "", "", "",
                ])

    def _write_issues_csv(self):
        r = self.r
        with open(r.run_dir / "issues_draft.csv", "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow([
                "Issue ID", "Type", "Module", "Description", "Why it matters", "Raised on", "Raised to",
                "Status", "Resolution", "Linked bug",
            ])
            n = 0
            for f in r.findings.by_severity():
                if f["confidence"] == "High":
                    continue
                n += 1
                writer.writerow([f"ISS-{n:03d}", f["category"], f["module"], f["what"], f["why"], iso(f["ts"]), "", "Open", "", ""])

    def _write_chunks(self):
        r = self.r
        sections = []

        at_glance = [
            f"Run: {r.run_id}", f"Target: {r.target_url}", f"Duration: {int(time.time() - r.start_ts)}s",
            f"Pages visited: {len(set(c['page_url'] for c in r.network.calls if c['page_url']))}",
            f"Clicks: {len(r.clicks.clicks)}", f"Network calls: {len(r.network.calls)}",
            f"Findings: {len(r.findings.items)} "
            f"(S1={sum(1 for f in r.findings.items if f['severity']=='S1')}, "
            f"S2={sum(1 for f in r.findings.items if f['severity']=='S2')}, "
            f"S3={sum(1 for f in r.findings.items if f['severity']=='S3')}, "
            f"S4={sum(1 for f in r.findings.items if f['severity']=='S4')})",
            f"Secret findings: {len(r.secret_findings)}", f"DOM/UI issues: {len(r.ui.dom_issues)}",
            f"Handler errors (recording continued anyway): {r.handler_errors}",
        ]
        sections.append(("At a glance + run info", "MOD-UNK", "n/a", at_glance))

        ctx_lines = ["Branch/org context sightings (key | location | rank | masked value | page):"]
        for s in sorted(r.branch.sightings, key=lambda x: -x["rank"])[:150]:
            ctx_lines.append(f"- {s['key']} | {s['location']} | rank={s['rank']} | {s['value']} | {s['page']}")
        ctx_lines.append("")
        ctx_lines.append("Context markers (branch switches you logged):")
        for m in r.branch.markers:
            ctx_lines.append(f"- {iso(m['ts'])}: {m['note']}")
        sections.append(("Branch/org context table + markers", "MOD-ORG", "n/a", ctx_lines))

        map_lines = []
        for click in r.clicks.clicks[-150:]:
            related = [c for c in r.network.calls if c.get("click") and c["click"]["click_id"] == click["id"]]
            map_lines.append(f"Click #{click['id']} `{click['label']}` on {click['url']}")
            for call in related[:8]:
                map_lines.append(f"    -> {call['method']} {call['url_template']} = {call['status']} "
                                  f"({call['duration_ms']}ms, conf={call['click']['confidence']})")
        sections.append(("The map: page -> click -> API calls", "MOD-UNK", "n/a", map_lines or ["(no clicks recorded yet)"]))

        by_module = {}
        for e in self.build_endpoints():
            by_module.setdefault(e["module"], []).append(e)
        for module, endpoints in by_module.items():
            lines = []
            for e in endpoints:
                lines.append(
                    f"{e['id']} | {e['method']} {e['path']} | statuses={e['statuses']} | avg={e['avg_ms']}ms | "
                    f"branch_how={e['branch_how']} | auth={e['auth']} | triggered_by={e['triggered_by']}"
                )
            sections.append((f"Endpoints for module {module}", module, "n/a", lines))

        finding_lines = []
        for f in r.findings.by_severity():
            finding_lines.append(f"{f['id']} | {f['category']} | {f['severity']} | conf={f['confidence']} | page={f['page']}")
            finding_lines.append(f"  WHAT: {f['what']}")
            finding_lines.append(f"  WHY: {f['why']}")
            finding_lines.append(f"  EVIDENCE: {f['evidence']}")
            finding_lines.append(f"  NEXT STEP: {f['next_step']}")
        sections.append(("Findings, most severe first", "MOD-UNK", "n/a", finding_lines or ["(no findings yet)"]))

        ui_lines = [f"{i['type']} | {i['detail']} | page={i['page']} | evidence={i['evidence']}" for i in r.ui.dom_issues]
        sections.append(("UI issues (console, DOM checks)", "MOD-UNK", "n/a", ui_lines or ["(no UI issues yet)"]))

        secret_lines = [f"{s['type']} | {s['location']} | length={s['length']} | fingerprint={s['fingerprint']}" for s in r.secret_findings]
        sections.append(("Secret-exposure findings (types/places only, no values)", "MOD-UNK", "n/a", secret_lines or ["(no secret-like findings)"]))

        timeline_lines = []
        events = []
        for c in r.clicks.clicks:
            events.append((c["ts"], f"CLICK {c['label']} on {c['url']}"))
        for m in r.branch.markers:
            events.append((m["ts"], f"MARKER {m['note']}"))
        for n in r.notes:
            events.append((n["ts"], f"NOTE doing='{n['doing']}' expect='{n['expect']}'"))
        for ts, text in sorted(events):
            timeline_lines.append(f"{iso(ts)}: {text}")
        sections.append(("Timeline of notes and context markers", "MOD-UNK", "n/a", timeline_lines or ["(no notes/markers yet)"]))

        self._write_chunk_files(self._pack_chunks(sections))

    def _pack_chunks(self, sections):
        chunks = []
        budget = config.CHUNK_MAX_CHARS - 250
        for description, module_guess, page_range, lines in sections:
            buffer, length = [], 0
            for line in lines:
                if length + len(line) + 1 > budget and buffer:
                    chunks.append((description, module_guess, page_range, "\n".join(buffer)))
                    buffer, length = [], 0
                buffer.append(line)
                length += len(line) + 1
            chunks.append((description, module_guess, page_range, "\n".join(buffer) if buffer else "(nothing to show)"))
        return chunks

    def _write_chunk_files(self, chunks):
        r = self.r
        total = len(chunks)
        index_lines = [
            f"# Paste chunks for run {r.run_id}", "",
            "Send these to the assistant **in this order**, one per message, using the paste envelope.", "",
        ]
        for i, (description, module_guess, page_range, body) in enumerate(chunks, start=1):
            filename = f"{i:02d}_{slugify(description)}.txt"
            header = f"RUN {r.run_id} | CHUNK {i}/{total} | CONTENT: {description} | MODULE guess: {module_guess} | PAGE range: {page_range}\n\n"
            content = redact(header + body)
            if len(content) > config.CHUNK_MAX_CHARS:
                content = content[:config.CHUNK_MAX_CHARS - 60] + "\n...(truncated - ask for a split if you need the rest)..."
            (r.chunk_dir / filename).write_text(content, encoding="utf-8")
            index_lines.append(f"{i:02d}. `{filename}` - {description} (module guess: {module_guess})")
        (r.chunk_dir / "00_INDEX.md").write_text("\n".join(index_lines), encoding="utf-8")
