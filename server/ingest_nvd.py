"""Pull authoritative CVE data from the public NVD 2.0 API for every product in
data/vuln_db.json and merge it into the database.
Usage: python3 server/ingest_nvd.py [--api-key KEY] [--only chrome,putty]   (key optional; raises rate limit)
"""
import json, sys, time, urllib.request, urllib.parse
import db, matcher, versions

API = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def fetch(cpe_prefix, key=None):
    start, out = 0, []
    while True:
        q = urllib.parse.urlencode({"virtualMatchString": cpe_prefix, "startIndex": start, "resultsPerPage": 200})
        req = urllib.request.Request(f"{API}?{q}", headers={"apiKey": key} if key else {})
        data = json.load(urllib.request.urlopen(req, timeout=60))
        out += data.get("vulnerabilities", [])
        start += data["resultsPerPage"]
        if start >= data["totalResults"]:
            return out
        time.sleep(6 if not key else 0.7)


def ranges_for(cve, cpe_prefix):
    rs = []
    for cfg in cve.get("configurations", []):
        for node in cfg.get("nodes", []):
            for m in node.get("cpeMatch", []):
                if not m.get("vulnerable") or not m["criteria"].startswith(cpe_prefix):
                    continue
                r = {}
                ver = m["criteria"].split(":")[5] if m["criteria"].count(":") >= 5 else "*"
                if ver not in ("*", "-") and not any(m.get(k) for k in ("versionStartIncluding", "versionEndExcluding", "versionEndIncluding")):
                    r = {"start": ver, "end_incl": ver}   # exact-version CPE
                if m.get("versionStartIncluding"): r["start"] = m["versionStartIncluding"]
                if m.get("versionEndExcluding"): r["end_excl"] = m["versionEndExcluding"]
                if m.get("versionEndIncluding"): r["end_incl"] = m["versionEndIncluding"]
                if r: rs.append(r)
    return rs


def main(key=None, only=None, progress=None):
    if key is None and "--api-key" in sys.argv:
        key = sys.argv[sys.argv.index("--api-key") + 1]
    if only is None and "--only" in sys.argv:
        only = sys.argv[sys.argv.index("--only") + 1].split(",")
    progress = progress or (lambda m: print(m, flush=True))
    c = db.init()
    db.load_vuln_db(c)
    added = 0
    for p in c.execute("SELECT * FROM products").fetchall():
        if not p["cpe"] or (only and p["id"] not in only):
            continue
        progress("fetching " + p["id"])
        for item in fetch(p["cpe"], key):
            cve = item["cve"]
            rs = ranges_for(cve, p["cpe"])
            if not rs:
                continue
            m = cve.get("metrics", {})
            score = 0
            for k in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"):
                if m.get(k):
                    score = m[k][0]["cvssData"]["baseScore"]; break
            old = c.execute("SELECT product_id, fixed_in FROM cves WHERE id=?", (cve["id"],)).fetchone()
            if old and old["product_id"] != p["id"]:
                continue  # one CVE row per product in v1 (shared CVEs keep first product)
            fixed = (old["fixed_in"] if old else "") or ""
            if not fixed:
                ends = [r["end_excl"] for r in rs if r.get("end_excl")]
                fixed = max(ends, key=versions.parse) if ends else ""
            desc = next((d["value"] for d in cve["descriptions"] if d["lang"] == "en"), "")
            c.execute("INSERT OR REPLACE INTO cves VALUES(?,?,?,?,?,?,?,?,?)",
                      (cve["id"], p["id"], desc[:500], score, db.severity(score), json.dumps(rs), fixed,
                       cve.get("published", "")[:10], 1 if cve.get("cisaExploitAdded") else 0))
            added += 1
        c.commit()
        time.sleep(6 if not key else 0.7)
    matcher.invalidate()
    matcher.match_all(c)
    progress(f"ingested {added} CVEs; devices re-matched")
    return added


if __name__ == "__main__":
    main()
