# RFC 9116 security.txt checker.
# a missing security.txt on a big org usually just means they never heard of it,
# but when it EXISTS it tells you where (and how) reporting is allowed. read it first.
from ..http import get
import re
from datetime import datetime

KNOWN_FIELDS = ["contact", "expires", "encryption", "preferred-languages",
                "policy", "csaf", "hiring", "acknowledgments"]

DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$")


def parse(text):
    fields = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if ":" not in line:
            continue
        key, _, val = line.partition(":")
        key = key.strip().lower()
        val = val.strip()
        if key in KNOWN_FIELDS:
            fields.setdefault(key, []).append(val)
    return fields


def check_expiry(fields):
    exp = fields.get("expires", [None])[0]
    if not exp:
        return "missing expires field"
    if not DATE_RE.match(exp):
        return "expires is not a valid RFC 9116 timestamp"
    try:
        dt = datetime.strptime(exp[:19], "%Y-%m-%dT%H:%M:%S")
        if dt < datetime.utcnow():
            return f"expired on {exp}"
    except ValueError:
        return "expires could not be parsed"
    return None


def scan(domain):
    result = {"module": "security_txt", "domain": domain, "found": False,
              "url": None, "fields": {}, "problems": []}

    for path in ("/.well-known/security.txt", "/security.txt"):
        body, status = get(f"https://{domain}{path}", timeout=15)
        if status == 200 and body and b"ontact:" in body:
            text = body.decode("utf-8", "replace")
            fields = parse(text)
            if fields:
                result["found"] = True
                result["url"] = f"https://{domain}{path}"
                result["fields"] = fields
                break

    if result["found"]:
        problem = check_expiry(result["fields"])
        if problem:
            result["problems"].append(problem)
        if "contact" not in result["fields"]:
            result["problems"].append("no contact field")
    else:
        result["problems"].append("no security.txt found (tried /.well-known/ and root)")
    return result
