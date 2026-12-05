# security response headers check. one GET, read the response, done.
# no brute force, no fuzzing, this is what you can see with curl yourself.
import urllib.error
import urllib.request

from ..http import USER_AGENT, _ctx

# headers worth having, with a short reason each. order = roughly how much I care.
WANTED = {
    "strict-transport-security": "forces https, stops ssl-strip on public wifi",
    "content-security-policy": "makes xss way harder to exploit",
    "x-content-type-options": "stops mime sniffing",
    "x-frame-options": "clickjacking protection (legacy but still useful)",
    "referrer-policy": "keeps urls (with ids/tokens) out of other sites logs",
    "permissions-policy": "limits browser features like camera/geolocation",
    "cross-origin-opener-policy": "process isolation, stops some xs-leak tricks",
}


def fetch_response(url):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=20, context=_ctx) as r:
            return dict(r.headers), r.status
    except urllib.error.HTTPError as e:
        return dict(e.headers or {}), e.code
    except Exception:
        return None, 0


def scan(url):
    if not url.startswith("http"):
        url = "https://" + url
    headers, status = fetch_response(url)
    if not headers:
        return {"module": "headers", "url": url, "status": 0,
                "present": {}, "missing": {}, "score": "unreachable"}

    headers = {k.lower(): v for k, v in headers.items()}
    result = {"module": "headers", "url": url, "status": status,
              "present": {}, "missing": {}}
    got = 0
    for wanted, why in WANTED.items():
        if wanted in headers:
            result["present"][wanted] = headers[wanted][:120]
            got += 1
        else:
            result["missing"][wanted] = why
    result["score"] = f"{got}/{len(WANTED)}"
    return result
