"""Vulnerability matching engine: installed software (name+version) -> CVEs."""
import json, re, queue, threading
import db, versions

_cache = {"products": None}
_lock = threading.Lock()


def _load(c):
    prods = []
    by_product = {}
    for v in c.execute("SELECT * FROM cves"):
        by_product.setdefault(v["product_id"], []).append(dict(v, ranges=json.loads(v["ranges"])))
    for p in c.execute("SELECT * FROM products"):
        cves = by_product.get(p["id"], [])
        prods.append({"id": p["id"], "patterns": [re.compile(a, re.I) for a in json.loads(p["aliases"])], "cves": cves})
    return prods


def invalidate():
    with _lock:
        _cache["products"] = None


def products(c):
    with _lock:
        if _cache["products"] is None:
            _cache["products"] = _load(c)
        return _cache["products"]


def match_software(c, name, version):
    out = []
    n = (name or "").strip()
    for p in products(c):
        if any(pat.search(n) for pat in p["patterns"]):
            for cve in p["cves"]:
                if any(versions.in_range(version, r) for r in cve["ranges"]):
                    out.append(cve)
    return out


def product_for(c, name):
    n = (name or "").strip()
    for p in products(c):
        if any(pat.search(n) for pat in p["patterns"]):
            return p["id"]
    return None


def _latest_rows(c, pid):
    return c.execute("SELECT cycle,latest,eol FROM latest_versions WHERE product_id=?", (pid,)).fetchall()


def _eol_passed(eol):
    import datetime
    if not eol: return False
    if eol.lower() == "true": return True
    try: return datetime.date.fromisoformat(eol[:10]) <= datetime.date.today()
    except ValueError: return False


def outdated_status(c, name, version, latest_rows=None):
    """Return (kind, latest) where kind is 'outdated' | 'eol' | None."""
    pid = product_for(c, name)
    if not pid or not versions.parse(version):
        return None, None
    rows = latest_rows.get(pid) if latest_rows is not None else _latest_rows(c, pid)
    if not rows:
        return None, None
    single = [r for r in rows if r["cycle"] == ""]
    if single:
        return ("outdated", single[0]["latest"]) if versions.cmp(version, single[0]["latest"]) < 0 else (None, None)
    parts = versions.parse(version)
    by_cycle = {r["cycle"]: r for r in rows}
    for k in (2, 1):                       # try "3.12" then "3"
        r = by_cycle.get(".".join(str(x) for x in parts[:k]))
        if r:
            if _eol_passed(r["eol"]):
                newest = max(rows, key=lambda x: versions.parse(x["latest"]))
                return "eol", newest["latest"]
            return ("outdated", r["latest"]) if versions.cmp(version, r["latest"]) < 0 else (None, None)
    return None, None


def policy_hits(rules, name):
    n = (name or "").lower()
    return [p for p in rules
            if any(k.strip() and k.strip().lower() in n for k in p["keywords"].split(","))]


def match_device(c, device_id):
    """Recompute CVE findings, outdated/EOL flags and policy violations for a device.
    first_seen timestamps are preserved across rescans. Returns NEW critical findings and violations."""
    dev = c.execute("SELECT * FROM devices WHERE id=?", (device_id,)).fetchone()
    if not dev:
        return {"critical": [], "violations": []}
    old_f = {(r["software_id"], r["cve_id"]): r["first_seen"] for r in
             c.execute("SELECT software_id,cve_id,first_seen FROM findings WHERE device_id=?", (device_id,))}
    old_o = {(r["software_id"], r["kind"]): r["first_seen"] for r in
             c.execute("SELECT software_id,kind,first_seen FROM outdated WHERE device_id=?", (device_id,))}
    old_p = {(r["software_id"], r["policy_id"]): r["first_seen"] for r in
             c.execute("SELECT software_id,policy_id,first_seen FROM policy_hits WHERE device_id=?", (device_id,))}
    for t in ("findings", "outdated", "policy_hits"):
        c.execute(f"DELETE FROM {t} WHERE device_id=?", (device_id,))
    t = db.now()
    new_crit, new_viol, vuln_sw, crit, high, total = [], [], set(), 0, 0, 0
    rules = c.execute("SELECT * FROM policies WHERE tenant_id=? AND enabled=1", (dev["tenant_id"],)).fetchall()
    latest_rows = {}
    for r in c.execute("SELECT product_id,cycle,latest,eol FROM latest_versions").fetchall():
        latest_rows.setdefault(r["product_id"], []).append(r)
    add_f, add_o, add_p = [], [], []
    for sw in c.execute("SELECT * FROM software WHERE device_id=?", (device_id,)).fetchall():
        total += 1
        for cve in match_software(c, sw["name"], sw["version"]):
            key = (sw["id"], cve["id"])
            add_f.append((device_id, sw["id"], cve["id"], old_f.get(key, t)))
            vuln_sw.add(sw["id"])
            crit += cve["severity"] == "critical"
            high += cve["severity"] == "high"
            if key not in old_f and cve["severity"] == "critical":
                new_crit.append({"software": sw["name"], "version": sw["version"], "cve": cve["id"], "summary": cve["summary"], "fixed_in": cve["fixed_in"]})
        kind, latest = outdated_status(c, sw["name"], sw["version"], latest_rows)
        if kind:
            add_o.append((device_id, sw["id"], kind, sw["version"], latest, old_o.get((sw["id"], kind), t)))
        for p in policy_hits(rules, sw["name"]):
            add_p.append((device_id, sw["id"], p["id"], old_p.get((sw["id"], p["id"]), t)))
            if (sw["id"], p["id"]) not in old_p:
                new_viol.append({"software": sw["name"], "version": sw["version"], "policy": p["label"]})
    c.executemany("INSERT OR IGNORE INTO findings(device_id,software_id,cve_id,first_seen) VALUES(?,?,?,?)", add_f)
    c.executemany("INSERT OR IGNORE INTO outdated(device_id,software_id,kind,installed,latest,first_seen) VALUES(?,?,?,?,?,?)", add_o)
    c.executemany("INSERT OR IGNORE INTO policy_hits(device_id,software_id,policy_id,first_seen) VALUES(?,?,?,?)", add_p)
    c.execute("INSERT INTO scan_history(tenant_id,device_id,at,total,vulnerable,critical,high) VALUES(?,?,?,?,?,?,?)",
              (dev["tenant_id"], device_id, t, total, len(vuln_sw), crit, high))
    c.commit()
    return {"critical": new_crit, "violations": new_viol}


def match_all(c, tenant_id=None):
    q = "SELECT id FROM devices" + (" WHERE tenant_id=%d" % tenant_id if tenant_id else "")
    return [match_device(c, r["id"]) for r in c.execute(q).fetchall()]


# --- background worker so matching never blocks the agent's HTTP request ---
_q = queue.Queue()


_inline = None     # set on serverless hosts, where no background thread survives the request


def _match_and_notify(c, did, on_new_critical):
    res = match_device(c, did)
    if res["critical"] or res["violations"]:
        on_new_critical(c, did, res)


def use_inline(on_new_critical):
    global _inline
    _inline = on_new_critical


def enqueue(device_id):
    if not _inline:
        return _q.put(device_id)
    c = db.connect()
    try:
        _match_and_notify(c, device_id, _inline)
    finally:
        c.close()


def start_worker(on_new_critical):
    def run():
        c = db.connect()
        while True:
            did = _q.get()
            try:
                _match_and_notify(c, did, on_new_critical)
            except Exception as e:  # keep worker alive
                print("matcher error:", e)
    threading.Thread(target=run, daemon=True).start()
