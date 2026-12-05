# wayback machine lookup (CDX api).
# old urls are where forgotten endpoints and id patterns live.
# passive, public data, the site already "published" these urls itself.
from ..http import get
from urllib.parse import urlparse

LIMIT_DEFAULT = 400


def extract_params(urls):
    params = {}
    for u in urls:
        try:
            q = urlparse(u).query
        except ValueError:
            continue
        for pair in q.split("&"):
            name = pair.split("=")[0]
            if name:
                params[name] = params.get(name, 0) + 1
    return dict(sorted(params.items(), key=lambda kv: -kv[1]))


def scan(domain, limit=LIMIT_DEFAULT):
    url = (f"https://web.archive.org/cdx/search/cdx?url=*.{domain}/*"
           f"&output=text&fl=original&collapse=urlkey&limit={limit}")
    body, status = get(url, timeout=60)
    urls = []
    if body:
        for line in body.decode("utf-8", "replace").splitlines():
            line = line.strip()
            if line and domain in line:
                urls.append(line)
    return {"module": "wayback", "source": "web.archive.org", "status": status,
            "urls": urls, "count": len(urls), "params": extract_params(urls)}
