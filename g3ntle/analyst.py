# offline analyst. reads the collected json and turns it into simple notes.
# no magic here, just the stuff I look at manually anyway.


def run(results):
    notes = []
    subs = results.get("subdomains", {})
    if subs.get("count"):
        n = subs["count"]
        notes.append({
            "topic": "subdomains",
            "priority": "info",
            "note": f"{n} unique hostnames from CT logs. interesting ones to look at: "
                    "test/dev/staging/uat/api names, anything that smells like an "
                    "old environment. old environments are where bugs sleep.",
        })
        # flag the obvious suspects
        suspects = [s for s in subs.get("subdomains", [])
                    if any(w in s for w in ("test", "dev", "staging", "uat", "old", "beta", "demo"))]
        if suspects:
            notes.append({
                "topic": "subdomains",
                "priority": "medium",
                "note": f"{len(suspects)} hostnames look like non-production environments: "
                        + ", ".join(suspects[:8]),
            })

    st = results.get("security_txt", {})
    if st.get("found"):
        if st.get("problems"):
            notes.append({"topic": "security.txt", "priority": "low",
                          "note": "security.txt exists but: " + "; ".join(st["problems"])})
        else:
            notes.append({"topic": "security.txt", "priority": "info",
                          "note": "security.txt is fine, reporting goes to: "
                                  + ", ".join(st["fields"].get("contact", []))})
    else:
        notes.append({"topic": "security.txt", "priority": "low",
                      "note": "no security.txt. before touching this target, check if it "
                              "has a VDP page somewhere else (security. domain, /vdp, "
                              "/responsible-disclosure) or a listing on a platform."})

    h = results.get("headers", {})
    score = h.get("score")
    if isinstance(score, str) and "/" in score:
        got, total = score.split("/")
        got, total = int(got), int(total)
        if got <= total // 2:
            notes.append({"topic": "headers", "priority": "medium",
                          "note": f"header score {score} is weak. missing: "
                                  + ", ".join(h.get("missing", {}).keys())})
        else:
            notes.append({"topic": "headers", "priority": "info",
                          "note": f"header score {score}, decent hygiene. "
                                  "missing ones are hardening only, not bugs by themselves."})

    wb = results.get("wayback", {})
    if wb.get("params"):
        top = list(wb["params"].items())[:10]
        notes.append({
            "topic": "wayback",
            "priority": "info",
            "note": "old urls carry these params: "
                    + ", ".join(f"{k}({v})" for k, v in top)
                    + ". id-like params (uid, ref, doc_id...) are where IDOR hunting starts.",
        })

    return notes
