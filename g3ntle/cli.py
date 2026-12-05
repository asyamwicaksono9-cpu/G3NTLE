# g3ntle — cli entrypoint
#
# recon  = run all passive modules against a domain, save json + markdown
# diff   = compare a fresh scan against an older json, show what changed
# explain= offline analyst notes (and optional ai summary, if env is set)
import argparse
import json
import sys

from . import __version__
from .modules import subdomains, sectxt, headers, wayback
from . import analyst, ai as ai_mod, report


def run_recon(domain, outdir, limit, skip_wayback):
    print(f"[*] g3ntle {__version__} — passive recon on {domain} (read-only, nothing touched)")
    results = {"target": domain, "timestamp": None, "version": __version__}

    print("[*] subdomains via crt.sh ... (this can take a while, crt.sh is slow)")
    results["subdomains"] = subdomains.scan(domain)
    print(f"    {results['subdomains']['count']} unique hostnames")

    print("[*] security.txt ...")
    results["security_txt"] = sectxt.scan(domain)
    state = "found" if results["security_txt"]["found"] else "not found"
    print(f"    {state}")

    print("[*] security headers on https root ...")
    results["headers"] = headers.scan(domain)
    print(f"    score {results['headers'].get('score')}")

    if not skip_wayback:
        print("[*] wayback urls ...")
        results["wayback"] = wayback.scan(domain, limit=limit)
        print(f"    {results['wayback']['count']} urls, "
              f"{len(results['wayback']['params'])} distinct params")
    else:
        print("[*] skipping wayback (--skip-wayback)")

    print("[*] analyst notes ...")
    results["notes"] = analyst.run(results)

    if ai_mod.available():
        print("[*] ai summary (G3NTLE_API_BASE found) ...")
        s = ai_mod.summarize(results, domain)
        results["ai_summary"] = s
        print("    ok" if s else "    failed, continuing without it")
    else:
        print("[*] no G3NTLE_API_BASE set, using offline analyst only")

    jp = report.save(results, outdir, domain)
    mp = report.save_md(results, outdir, domain)
    print(f"[+] saved {jp}")
    print(f"[+] saved {mp}")
    return jp


def run_diff(old_path, outdir, domain, limit, skip_wayback):
    old = report.load(old_path)
    print(f"[*] comparing fresh scan of {domain} against {old_path}")
    fresh = {"target": domain, "version": __version__}
    results = {"target": domain, "version": __version__}

    print("[*] subdomains via crt.sh ...")
    fresh["subdomains"] = subdomains.scan(domain)
    results["subdomains"] = fresh["subdomains"]

    old_subs = set(old.get("subdomains", {}).get("subdomains", []))
    new_subs = set(fresh["subdomains"].get("subdomains", [])) - old_subs
    gone_subs = old_subs - set(fresh["subdomains"].get("subdomains", []))

    if not skip_wayback:
        print("[*] wayback urls ...")
        fresh["wayback"] = wayback.scan(domain, limit=limit)
        results["wayback"] = fresh["wayback"]
        old_urls = set(old.get("wayback", {}).get("urls", []))
        new_urls = [u for u in fresh["wayback"].get("urls", []) if u not in old_urls]
    else:
        new_urls = []

    print("")
    print(f"[+] new subdomains since last scan ({len(new_subs)}):")
    for s in sorted(new_subs)[:40]:
        print(f"    + {s}")
    if gone_subs:
        print(f"[*] {len(gone_subs)} hosts from last time are gone from CT logs "
              "(cert pulled, maybe decommissioned)")
    if not skip_wayback:
        print(f"[+] new wayback urls ({len(new_urls)}):")
        for u in new_urls[:25]:
            print(f"    + {u}")

    results["diff"] = {"new_subdomains": sorted(new_subs),
                       "gone_subdomains": sorted(gone_subs),
                       "new_wayback_urls": new_urls}
    jp = report.save(results, outdir, domain)
    print(f"[+] saved {jp}")
    return jp


def run_explain(path):
    data = report.load(path)
    domain = data.get("target", "?")
    print(f"[*] explaining {path}")
    for n in data.get("notes", []):
        print(f"  [{n['priority']}] {n['topic']}: {n['note']}")
    if "ai_summary" in data:
        print("\n--- ai summary ---")
        print(data["ai_summary"])
    else:
        print("\n(no ai summary in this file; run recon with G3NTLE_API_BASE set, "
              "or just read the analyst notes, they cover the basics)")


def main(argv=None):
    p = argparse.ArgumentParser(
        prog="g3ntle",
        description="passive recon toolkit. read-only by design: it only reads "
                    "public data (CT logs, security.txt, response headers, wayback). "
                    "it never attacks anything.")
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("recon", help="run all modules against a domain")
    r.add_argument("domain")
    r.add_argument("--out", default="out", help="output dir (default: ./out)")
    r.add_argument("--limit", type=int, default=400, help="wayback url limit")
    r.add_argument("--skip-wayback", action="store_true")

    d = sub.add_parser("diff", help="rescan and compare against an older json")
    d.add_argument("domain")
    d.add_argument("old", help="json from a previous recon")
    d.add_argument("--out", default="out")
    d.add_argument("--limit", type=int, default=400)
    d.add_argument("--skip-wayback", action="store_true")

    e = sub.add_parser("explain", help="print analyst notes from a saved json")
    e.add_argument("path")

    a = p.parse_args(argv)

    if a.cmd == "recon":
        run_recon(a.domain, a.out, a.limit, a.skip_wayback)
    elif a.cmd == "diff":
        run_diff(a.old, a.out, a.domain, a.limit, a.skip_wayback)
    elif a.cmd == "explain":
        run_explain(a.path)


if __name__ == "__main__":
    main()
