"""Refresh the 'latest version' catalog used to flag OUTDATED / END-OF-LIFE software.
Sources: endoflife.date (release cycles), Google Version History (Chrome), GitHub releases.
Usage: python3 server/update_latest.py        (run daily via cron / the built-in scheduler)
Also writes data/latest_versions.json so fresh installs work offline."""
import json, os, re, sys, time, urllib.request
import db


def get(url):
    req = urllib.request.Request(url, headers={"User-Agent": "vulnwatch-updater", "Accept": "application/json"})
    return json.load(urllib.request.urlopen(req, timeout=30))


def rows_for(pid, src):
    t, mode = src["type"], src.get("mode", "single")
    if t == "chrome":
        v = get("https://versionhistory.googleapis.com/v1/chrome/platforms/win/channels/stable/versions?pageSize=1&orderBy=version%20desc")["versions"][0]["version"]
        return [(pid, "", v, "", "google-versionhistory")]
    if t == "github":
        tag = get(f"https://api.github.com/repos/{src['repo']}/releases/latest")["tag_name"]
        return [(pid, "", re.sub(r"(\.windows\.\d+)$", "", tag.lstrip("v")), "", "github:" + src["repo"])]
    items = get(f"https://endoflife.date/api/{src['slug']}.json")
    if mode == "single":
        return [(pid, "", items[0]["latest"].split("+")[0], "", "endoflife:" + src["slug"])]
    out = []
    for i in items:
        if i.get("latest"):
            out.append((pid, str(i["cycle"]), str(i["latest"]).split("+")[0], str(i.get("eol") or "").replace("False", "").replace("false", ""), "endoflife:" + src["slug"]))
    return out


def main():
    c = db.connect() if os.environ.get("VERCEL") else db.init()
    srcs = json.load(open(os.path.join(db.ROOT, "data", "latest_sources.json")))
    n, now = 0, db.now()
    for pid, src in srcs.items():
        try:
            rows = rows_for(pid, src)
        except Exception as e:
            print(f"  ! {pid}: {e}"); continue
        c.execute("DELETE FROM latest_versions WHERE product_id=?", (pid,))
        for r in rows:
            c.execute("INSERT INTO latest_versions VALUES(?,?,?,?,?,?)", r + (now,)); n += 1
        print(f"  {pid}: {rows[0][2]} ({len(rows)} rows)")
    c.commit()
    snap = [dict(r) for r in c.execute("SELECT * FROM latest_versions")]
    if not os.environ.get("TURSO_DATABASE_URL"):     # a hosted install keeps it in the database only
        json.dump(snap, open(os.path.join(db.ROOT, "data", "latest_versions.json"), "w"), indent=1)
    print("updated", n, "rows")
    return n


if __name__ == "__main__":
    main()
