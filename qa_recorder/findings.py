# plain list of "candidate problems" the recorder spotted. everything else
# calls .add() when it notices something - this file just stores + prints.
import time

from .utils import redact, guess_module


class FindingsLog:
    def __init__(self):
        self.items = []
        self._seq = 0

    def add(self, category, severity, confidence, what, why, evidence, next_step, page_url=""):
        self._seq += 1
        finding = {
            "id": f"F-{self._seq:03d}",
            "category": category,
            "severity": severity,
            "confidence": confidence,
            "page": page_url,
            "endpoint": "",
            "what": redact(what),
            "why": redact(why),
            "evidence": redact(evidence),
            "next_step": next_step,
            "module": guess_module(page_url),
            "ts": time.time(),
        }
        self.items.append(finding)
        print(f"[FINDING {severity} {category}] {finding['what']}")
        return finding

    def by_severity(self):
        order = {"S1": 0, "S2": 1, "S3": 2, "S4": 3}
        return sorted(self.items, key=lambda f: order.get(f["severity"], 9))
