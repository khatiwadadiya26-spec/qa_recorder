# looks for stuff that smells like a leaked key/token/password.
# never returns the actual value - type + location + length + fingerprint only.
from . import config
from .utils import fingerprint


class SecretScanner:
    def scan_text(self, text, location):
        """check a plain string - a url, a header value, raw response text"""
        if not text:
            return []
        found = []
        for name, pattern in config.SECRET_PATTERNS.items():
            for match in pattern.finditer(text):
                value = match.group(0)
                found.append({
                    "type": name,
                    "location": location,
                    "length": len(value),
                    "fingerprint": fingerprint(value),
                })
        return found

    def scan_json_fields(self, obj, location, path=""):
        """check field NAMES in a json blob, e.g. a key literally called 'api_key'"""
        found = []
        if isinstance(obj, dict):
            for key, value in obj.items():
                field_path = f"{path}.{key}" if path else str(key)
                if (config.SECRET_FIELD_NAME_RE.search(str(key))
                        and isinstance(value, (str, int, float)) and value not in (None, "")):
                    found.append({
                        "type": f"field:{key}",
                        "location": f"{location}:{field_path}",
                        "length": len(str(value)),
                        "fingerprint": fingerprint(value),
                    })
                found.extend(self.scan_json_fields(value, location, field_path))
        elif isinstance(obj, list):
            for i, item in enumerate(obj[:20]):
                found.extend(self.scan_json_fields(item, location, f"{path}[{i}]"))
        return found
