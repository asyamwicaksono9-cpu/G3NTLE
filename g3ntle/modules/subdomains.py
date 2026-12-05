# certificate transparency lookup via crt.sh
# this is the same trick I use when mapping attack surface before reading a VDP scope
from ..http import get


def clean_names(raw_names):
    out = set()
    for name in raw_names:
        name = name.lower().strip()
        # crt.sh returns entries like *.example.com, sometimes with weird whitespace
        if not name or "*" in name:
            continue
        out.add(name)
    return sorted(out)


def scan(domain, limit=2000):
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    data, status = get(url, timeout=90, as_json=True)
    if not data:
        return {"module": "subdomains", "source": "crt.sh", "status": status,
                "subdomains": [], "count": 0}

    names = set()
    for entry in data:
        for field in ("name_value", "common_name"):
            val = entry.get(field, "")
            for piece in str(val).splitlines():
                piece = piece.strip().lower()
                if piece.endswith("." + domain) or piece == domain:
                    names.add(piece)

    subs = clean_names(names)
    if len(subs) > limit:
        subs = subs[:limit]
    return {"module": "subdomains", "source": "crt.sh", "status": status,
            "subdomains": subs, "count": len(subs)}
