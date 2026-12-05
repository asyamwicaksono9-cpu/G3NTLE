# optional AI summary. off by default, nothing breaks without it.
#
# works with any OpenAI-compatible endpoint (openai, groq, local llama.cpp server,
# whatever). set G3NTLE_API_BASE and G3NTLE_API_KEY and it talks to that.
# no key = the offline analyst does the job instead, which is fine honestly.
import json
import os
import urllib.request

from .http import _ctx

DEFAULT_TIMEOUT = 60


def available():
    return bool(os.environ.get("G3NTLE_API_BASE") and os.environ.get("G3NTLE_API_KEY"))


def summarize(findings, target):
    base = os.environ["G3NTLE_API_BASE"].rstrip("/")
    key = os.environ["G3NTLE_API_KEY"]

    prompt = (
        "You are helping a security researcher review passive recon output.\n"
        f"Target: {target}\n"
        "Data (json): " + json.dumps(findings)[:12000] + "\n\n"
        "Write a short markdown summary: what the target looks like, what stands out, "
        "and what would be worth checking manually first (max 12 lines). "
        "Be concrete, no filler, no markdown headers."
    )
    payload = json.dumps({
        "model": os.environ.get("G3NTLE_MODEL", "gpt-4o-mini"),
        "messages": [{"role": "user", "content": prompt}],
        "temperature": 0.2,
    }).encode()

    req = urllib.request.Request(
        base + "/chat/completions",
        data=payload,
        headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=DEFAULT_TIMEOUT, context=_ctx) as r:
            data = json.loads(r.read())
            return data["choices"][0]["message"]["content"].strip()
    except Exception as e:
        return None
