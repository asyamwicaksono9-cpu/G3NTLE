# G3NTLE

passive recon toolkit for bug bounty work. it reads public data (certificate
transparency logs, security.txt, response headers, wayback machine) and turns
it into a markdown report you can actually use. optionally an LLM can summarize
the results, but that part is optional and nothing breaks without it.

the name is the point: it only looks, never touches. no brute force, no
fuzzing, no login, nothing is sent to a target beyond one normal GET request.
the kind of traffic any visitor produces. if a target wouldn't allow it in
their VDP, don't run recon on that target at all.

I built this because I kept repeating the same four checks by hand at the
start of every engagement, on a laptop that is not fast. so: stdlib only,
zero dependencies, runs on almost anything (including a phone with termux).

> sedikit catatan dalam bahasa Indonesia: tool ini cuma baca data publik,
> gak nyerang apa-apa. tetap baca VDP target sebelum hunting.

## install

no dependencies, just python 3.8+:

```
git clone https://github.com/asyamwicaksono9-cpu/G3NTLE
cd G3NTLE
python -m g3ntle --help
```

## usage

full recon (subdomains + security.txt + headers + wayback) on a domain:

```
python -m g3ntle recon example.com --out out
```

this writes two files to `out/`: a `.json` (machine readable, good for diffing)
and a `.md` report.

my favorite part, `diff`: rescan a domain you monitored before and see what
changed since last time. new subdomains in CT logs = new attack surface, and
old urls resurfacing in wayback = forgotten endpoints:

```
python -m g3ntle diff example.com out/example.com-20261205-120000.json
```

print the analyst notes from an old scan without rescanning:

```
python -m g3ntle explain out/example.com-20261205-120000.json
```

## optional ai summary

if you have access to any OpenAI-compatible API, set two env vars and the
recon run will add a summary section to the report:

```
export G3NTLE_API_BASE="https://api.groq.com/openai/v1"   # example
export G3NTLE_API_KEY="gsk_..."
export G3NTLE_MODEL="llama-3.3-70b-versatile"             # optional
python -m g3ntle recon example.com
```

without these the offline analyst still produces notes (missing headers,
security.txt problems, suspicious subdomains, id-like wayback params). the
offline part is honestly where most of the value is, the LLM just words it
nicer.

## what the modules do

| module | source | what you get |
|---|---|---|
| subdomains | crt.sh (CT logs) | hostnames from issued certificates, flags test/dev/staging names |
| security.txt | RFC 9116 | where to report, expiry check, common mistakes |
| headers | one GET request | 7 security headers, present/missing + score |
| wayback | web.archive.org CDX | old urls, param frequency, id-like params to review |

## disclaimer

use only on targets you are allowed to test (VDP / bug bounty scope / your
own stuff). this tool performs passive, read-only lookups on public data, but
you are responsible for what you do with the results and where you point it.
