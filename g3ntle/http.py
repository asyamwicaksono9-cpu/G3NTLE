# tiny http helper. stdlib only on purpose, no requests needed.
import json
import urllib.request
import urllib.error
import ssl

USER_AGENT = "G3NTLE/0.1 (passive recon; contact: security researcher)"

# some CT log / archive endpoints still serve weird cert chains, don't die on that
_ctx = ssl.create_default_context()
_ctx.check_hostname = False
_ctx.verify_mode = ssl.CERT_NONE


def get(url, timeout=30, as_json=False):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "*/*"})
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=_ctx) as r:
            body = r.read()
            if as_json:
                try:
                    return json.loads(body.decode("utf-8", "replace")), r.status
                except ValueError:
                    return None, r.status
            return body, r.status
    except urllib.error.HTTPError as e:
        return (None, e.code) if as_json else (b"", e.code)
    except Exception:
        # network errors just mean "no data", callers handle empty results
        return (None, 0) if as_json else (b"", 0)
