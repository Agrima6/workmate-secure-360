"""VulnWatch server - stdlib only (no pip install needed).
Run:  python3 server/app.py   ->  http://localhost:8080
"""
import csv, hashlib, io, json, os, re, secrets, sys, threading, time, urllib.parse
import gzip
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import db, matcher, mailer  # noqa: E402

ROOT = db.ROOT
DASH = os.path.join(ROOT, "dashboard")
DIST = os.path.join(ROOT, "agent", "dist")
STALE_SECS = 3 * 86400
ROUTES = []


def route(method, pattern, auth=False):
    def deco(fn):
        ROUTES.append((method, re.compile("^" + pattern + "$"), auth, fn))
        return fn
    return deco


class HttpError(Exception):
    def __init__(self, code, msg):
        self.code, self.msg = code, msg


def hash_pw(pw, salt=None):
    salt = salt or secrets.token_hex(8)
    h = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt.encode(), 200_000).hex()
    return f"{salt}${h}"


def check_pw(pw, stored):
    salt, _ = stored.split("$")
    return secrets.compare_digest(hash_pw(pw, salt), stored)


def slugify(s):
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-") or "org"


class Ctx:
    def __init__(self, h, c, m, body, query):
        self.h, self.c, self.m, self.body, self.q = h, c, m, body, query
        self.admin = None
        self.sa = None

    @property
    def base(self):
        if os.environ.get("BASE_URL"):
            return os.environ["BASE_URL"].rstrip("/")
        pub = db.setting(self.c, "public_url")
        if pub:
            return pub.rstrip("/")
        proto = self.h.headers.get("X-Forwarded-Proto", "http")
        return f"{proto}://{self.h.headers.get('Host', 'localhost:8080')}"

    @property
    def tid(self):
        return self.admin["tenant_id"]


def tenant_public(t):
    return {"slug": t["slug"], "name": t["name"], "brand_name": t["brand_name"] or t["name"],
            "brand_color": t["brand_color"], "logo_url": t["logo_url"]}


# ------------------------------------------------------------------ auth
SESSION_TTL = 30 * 86400
SERVERLESS = bool(os.environ.get("VERCEL") or os.environ.get("SERVERLESS"))
_fails = {}


def client_ip(h):
    fwd = h.headers.get("CF-Connecting-IP") or (h.headers.get("X-Forwarded-For") or "").split(",")[0].strip()
    return fwd or h.client_address[0]


def rate_limited(key):
    now = db.now()
    _fails[key] = [t for t in _fails.get(key, []) if now - t < 600]
    return len(_fails[key]) >= 8


def new_session(c, admin_id):
    c.execute("DELETE FROM sessions WHERE created_at<?", (db.now() - SESSION_TTL,))
    tok = secrets.token_urlsafe(32)
    c.execute("INSERT INTO sessions VALUES(?,?,?)", (tok, admin_id, db.now()))
    c.commit()
    return tok


@route("POST", "/api/signup")
def signup(x):
    mode, b = db.signup_mode(x.c), x.body
    if mode == "closed":
        raise HttpError(403, "Signup is closed. Ask the platform administrator to create your company.")
    if mode == "approval":   # maker-checker: the requester is the maker, the super admin is the checker
        company, email, pw = (b.get("company") or "").strip()[:100], (b.get("email") or "").strip().lower()[:200], b.get("password") or ""
        if not company or "@" not in email or len(pw) < 8:
            raise HttpError(400, "Company, valid email and a password of 8+ characters are required")
        key = (client_ip(x.h), "req")
        if rate_limited(key): raise HttpError(429, "Too many requests - try again later")
        _fails.setdefault(key, []).append(db.now())
        if x.c.execute("SELECT 1 FROM admins WHERE email=?", (email,)).fetchone():
            raise HttpError(409, "An account with this email already exists - please sign in")
        if x.c.execute("SELECT 1 FROM access_requests WHERE email=? AND status='pending'", (email,)).fetchone():
            raise HttpError(409, "A request for this email is already waiting for approval")
        x.c.execute("INSERT INTO access_requests(company,email,pw_hash,note,ip,created_at) VALUES(?,?,?,?,?,?)",
                    (company, email, hash_pw(pw), (b.get("note") or "")[:300], client_ip(x.h), db.now()))
        x.c.commit()
        return {"pending": True, "message": "Request sent. You can sign in once the platform administrator approves it."}
    aid, slug = create_tenant(x.c, b.get("company"), b.get("email"), b.get("password"))
    return {"token": new_session(x.c, aid), "slug": slug}


def create_tenant(c, company, email, pw, pw_hash=None):
    company, email, pw = (company or "").strip(), (email or "").strip().lower(), pw or ""
    if not company or "@" not in email or (not pw_hash and len(pw) < 8):
        raise HttpError(400, "Company, valid email and a password of 8+ characters are required")
    if c.execute("SELECT 1 FROM admins WHERE email=?", (email,)).fetchone():
        raise HttpError(409, "An account with this email already exists")
    x = type("X", (), {"c": c})
    base = slug = slugify(company)
    n = 1
    while x.c.execute("SELECT 1 FROM tenants WHERE slug=?", (slug,)).fetchone():
        n += 1; slug = f"{base}-{n}"
    cur = x.c.execute("INSERT INTO tenants(name,slug,brand_name,brand_color,created_at,deploy_key) VALUES(?,?,?,?,?,?)", (company, slug, company, "#b80a0d", db.now(), secrets.token_urlsafe(24)))
    tid = cur.lastrowid
    db.seed_policies(x.c, tid)
    cur = x.c.execute("INSERT INTO admins(tenant_id,email,pw_hash,created_at) VALUES(?,?,?,?)", (tid, email, pw_hash or hash_pw(pw), db.now()))
    aid = cur.lastrowid
    x.c.commit()
    return aid, slug


@route("POST", "/api/login")
def login(x):
    email, pw = (x.body.get("email") or "").strip().lower(), x.body.get("password") or ""
    key = (client_ip(x.h), email)
    if rate_limited(key):
        raise HttpError(429, "Too many failed attempts - try again in 10 minutes")
    a = x.c.execute("SELECT a.*, t.slug FROM admins a JOIN tenants t ON t.id=a.tenant_id WHERE email=?", (email,)).fetchone()
    if not a or not check_pw(pw, a["pw_hash"]):
        _fails.setdefault(key, []).append(db.now())
        raise HttpError(401, "Invalid email or password")
    if x.c.execute("SELECT status FROM tenants WHERE id=?", (a["tenant_id"],)).fetchone()["status"] == "suspended":
        raise HttpError(403, "This company account is suspended. Contact your platform administrator.")
    return {"token": new_session(x.c, a["id"]), "slug": a["slug"]}


@route("GET", "/api/branding")
def branding_public(x):
    t = x.c.execute("SELECT * FROM tenants WHERE slug=?", (x.q.get("slug", [""])[0],)).fetchone()
    if not t:
        raise HttpError(404, "Unknown organisation")
    return tenant_public(t)


@route("GET", "/api/me", auth=True)
def me(x):
    t = x.c.execute("SELECT * FROM tenants WHERE id=?", (x.tid,)).fetchone()
    return {"email": x.admin["email"], "tenant": dict(tenant_public(t), deploy_key=t["deploy_key"])}


@route("PUT", "/api/branding", auth=True)
def branding_update(x):
    b = x.body
    color = b.get("brand_color") or "#b80a0d"
    if not re.match(r"^#[0-9a-fA-F]{6}$", color):
        raise HttpError(400, "brand_color must look like #1a2b3c")
    logo = (b.get("logo_url") or "").strip()
    if logo and not re.match(r"^https?://", logo):
        raise HttpError(400, "logo_url must be an http(s) URL")
    x.c.execute("UPDATE tenants SET brand_name=?, brand_color=?, logo_url=? WHERE id=?",
                ((b.get("brand_name") or "").strip() or None, color, logo or None, x.tid))
    x.c.commit()
    return me(x)


# ------------------------------------------------------------------ employees
def invite_email(x, t, emp):
    link = f"{x.base}/enroll/{emp['token']}"
    body = (f"Hi {emp['name'] or ''},\n\n{t['brand_name'] or t['name']} IT is asking you to install a small security "
            f"check-up tool on your work computer. It reports which applications and versions are installed, and whether basic security settings are on, so IT can "
            f"tell you when something needs updating. It does not read your files, browsing or email.\n\n"
            f"Install here: {link}\n\nThank you,\n{t['brand_name'] or t['name']} IT")
    mailer.send(x.c, t["id"], emp["email"], f"{t['brand_name'] or t['name']}: please install the security check-up", body,
                t["brand_name"] or t["name"])


@route("POST", "/api/employees", auth=True)
def invite(x):
    t = x.c.execute("SELECT * FROM tenants WHERE id=?", (x.tid,)).fetchone()
    raw = x.body.get("emails") or ""
    items = raw if isinstance(raw, list) else re.split(r"[,\n;]+", raw)
    added, skipped = [], []
    for it in items:
        it = it.strip()
        m = re.match(r"^(?:(.+?)\s*<)?([^<>\s@]+@[^<>\s@]+\.[^<>\s@]+)>?$", it)
        if not m:
            if it: skipped.append(it)
            continue
        name, email = (m.group(1) or "").strip(), m.group(2).lower()
        if x.c.execute("SELECT 1 FROM employees WHERE tenant_id=? AND email=?", (x.tid, email)).fetchone():
            skipped.append(email); continue
        tok = secrets.token_urlsafe(24)
        x.c.execute("INSERT INTO employees(tenant_id,name,email,token,invited_at) VALUES(?,?,?,?,?)",
                    (x.tid, name or email.split("@")[0], email, tok, db.now()))
        x.c.commit()
        emp = x.c.execute("SELECT * FROM employees WHERE token=?", (tok,)).fetchone()
        invite_email(x, t, emp)
        added.append(email)
    return {"invited": added, "skipped": skipped}


@route("GET", "/api/employees", auth=True)
def employees(x):
    rows = x.c.execute("""SELECT e.*, COUNT(DISTINCT d.id) devices, MAX(d.last_seen) last_seen,
        (SELECT COUNT(*) FROM findings f JOIN devices d2 ON d2.id=f.device_id WHERE d2.employee_id=e.id) findings
        FROM employees e LEFT JOIN devices d ON d.employee_id=e.id WHERE e.tenant_id=? GROUP BY e.id ORDER BY e.id DESC""",
        (x.tid,)).fetchall()
    return [dict(r, enroll_url=f"{x.base}/enroll/{r['token']}", enrolled=r["devices"] > 0) for r in rows]


@route("POST", r"/api/employees/(\d+)/resend", auth=True)
def resend(x, eid):
    t = x.c.execute("SELECT * FROM tenants WHERE id=?", (x.tid,)).fetchone()
    e = x.c.execute("SELECT * FROM employees WHERE id=? AND tenant_id=?", (eid, x.tid)).fetchone()
    if not e: raise HttpError(404, "Not found")
    invite_email(x, t, e)
    return {"ok": True}


@route("DELETE", r"/api/employees/(\d+)", auth=True)
def del_employee(x, eid):
    e = x.c.execute("SELECT 1 FROM employees WHERE id=? AND tenant_id=?", (eid, x.tid)).fetchone()
    if not e: raise HttpError(404, "Not found")
    x.c.execute("DELETE FROM devices WHERE employee_id=?", (eid,))
    x.c.execute("DELETE FROM employees WHERE id=?", (eid,))
    x.c.commit()
    return {"ok": True}


# ------------------------------------------------------------------ agent
CHECK_IDS = {"firewall", "antivirus", "disk_encryption", "os_updates", "restart_pending", "remote_desktop", "uac", "gatekeeper", "sip", "auto_update"}


@route("POST", "/api/agent/report")
def agent_report(x):
    b = x.body
    e = x.c.execute("SELECT * FROM employees WHERE token=?", (b.get("token") or "",)).fetchone() if b.get("token") else None
    if not e and b.get("deploy_key"):      # MDM/GPO mass-deploy: one tenant key, device owner = OS username
        t = x.c.execute("SELECT id FROM tenants WHERE deploy_key=?", (b["deploy_key"],)).fetchone()
        user = re.sub(r"[^\w.\-]", "", str(b.get("user") or "unknown").split("\\")[-1])[:60] or "unknown"
        if t:
            email = f"{user}@managed.local".lower()
            x.c.execute("INSERT OR IGNORE INTO employees(tenant_id,name,email,token,invited_at,managed) VALUES(?,?,?,?,?,1)",
                        (t["id"], user, email, secrets.token_urlsafe(24), db.now()))
            e = x.c.execute("SELECT * FROM employees WHERE tenant_id=? AND email=?", (t["id"], email)).fetchone()
    if not e: raise HttpError(401, "Invalid enrollment token")
    if x.c.execute("SELECT status FROM tenants WHERE id=?", (e["tenant_id"],)).fetchone()["status"] != "active":
        raise HttpError(401, "Company account suspended")
    host = (b.get("hostname") or "unknown")[:120]
    sw = b.get("software")
    if not isinstance(sw, list) or len(sw) > 5000: raise HttpError(400, "software must be a list (max 5000)")
    t = db.now()
    d = x.c.execute("SELECT id FROM devices WHERE employee_id=? AND hostname=?", (e["id"], host)).fetchone()
    if d:
        did = d["id"]
        x.c.execute("UPDATE devices SET username=?,os=?,os_version=?,agent_version=?,last_seen=? WHERE id=?",
                    (str(b.get("user", ""))[:60], str(b.get("os", ""))[:40], str(b.get("os_version", ""))[:80], str(b.get("agent_version", ""))[:20], t, did))
        x.c.execute("DELETE FROM software WHERE device_id=?", (did,))
    else:
        cur = x.c.execute("INSERT INTO devices(tenant_id,employee_id,hostname,os,os_version,agent_version,first_seen,last_seen) VALUES(?,?,?,?,?,?,?,?)",
                    (e["tenant_id"], e["id"], host, str(b.get("os", ""))[:40], str(b.get("os_version", ""))[:80], str(b.get("agent_version", ""))[:20], t, t))
        did = cur.lastrowid
    seen, rows = set(), []
    for s in sw:
        name, ver = str(s.get("name", "")).strip()[:200], str(s.get("version", "")).strip()[:80]
        if not name or (name, ver) in seen: continue
        seen.add((name, ver))
        rows.append((did, name, ver, str(s.get("publisher", ""))[:120]))
    x.c.executemany("INSERT INTO software(device_id,name,version,publisher) VALUES(?,?,?,?)", rows)
    checks = [{"id": k["id"], "status": k["status"], "detail": str(k.get("detail", ""))[:160]}
              for k in (b.get("checks") if isinstance(b.get("checks"), list) else [])[:30]
              if isinstance(k, dict) and k.get("id") in CHECK_IDS and k.get("status") in ("ok", "bad", "unknown")]
    x.c.execute("UPDATE devices SET checks=? WHERE id=?", (json.dumps(checks) if checks else None, did))
    x.c.commit()
    matcher.enqueue(did)   # matching happens off the request thread
    return {"ok": True, "device_id": did, "software": len(seen)}


def notify_new_critical(c, device_id, res):
    d = c.execute("""SELECT d.hostname, e.email emp_email, e.name emp_name, e.managed, t.id tid, t.name, t.brand_name
                     FROM devices d JOIN employees e ON e.id=d.employee_id JOIN tenants t ON t.id=d.tenant_id WHERE d.id=?""", (device_id,)).fetchone()
    org = d["brand_name"] or d["name"]
    admins = [a["email"] for a in c.execute("SELECT email FROM admins WHERE tenant_id=?", (d["tid"],)).fetchall()]
    crit, viol = res["critical"], res["violations"]
    if crit:
        lines = "\n".join(f"- {i['software']} {i['version']}: {i['cve']} ({i['summary']}) -> update to {i['fixed_in'] or 'latest'}" for i in crit)
        for a in admins:
            mailer.send(c, d["tid"], a, f"[{org}] {len(crit)} new CRITICAL vulnerabilit{'y' if len(crit)==1 else 'ies'} on {d['emp_name']}'s device",
                        f"Detected {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime())}\nDevice {d['hostname']} ({d['emp_email']}):\n{lines}", org)
        if not d["managed"]:
            mailer.send(c, d["tid"], d["emp_email"], f"[{org}] Please update software on {d['hostname']}",
                        f"Hi {d['emp_name']},\nIT found software on your computer that has a serious known security issue:\n{lines}\n\nPlease update it soon.", org)
    if viol:
        lines = "\n".join(f"- {i['software']} {i['version']}  (policy: {i['policy']})" for i in viol)
        for a in admins:
            mailer.send(c, d["tid"], a, f"[{org}] Policy violation on {d['emp_name']}'s device ({d['hostname']})",
                        f"Detected {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime())}\n{lines}", org)


# ------------------------------------------------------------------ dashboard data
SEV_ORDER = "CASE c.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END"


def finding_rows(x, where="", args=()):
    return x.c.execute(f"""SELECT f.id, f.first_seen, c.id cve, c.severity, c.cvss, c.summary, c.fixed_in, c.exploited,
        s.name software, s.version, d.id device_id, d.hostname, e.id employee_id, e.name employee, e.email
        FROM findings f JOIN cves c ON c.id=f.cve_id JOIN software s ON s.id=f.software_id
        JOIN devices d ON d.id=f.device_id JOIN employees e ON e.id=d.employee_id
        WHERE d.tenant_id=? {where} ORDER BY {SEV_ORDER}, c.cvss DESC, e.name""", (x.tid,) + tuple(args)).fetchall()


def outdated_rows(x, where="", args=()):
    return x.c.execute(f"""SELECT o.id, o.kind, o.installed, o.latest, o.first_seen, s.name software, d.id device_id, d.hostname,
        e.id employee_id, e.name employee, e.email FROM outdated o JOIN software s ON s.id=o.software_id
        JOIN devices d ON d.id=o.device_id JOIN employees e ON e.id=d.employee_id
        WHERE d.tenant_id=? {where} ORDER BY (o.kind='eol') DESC, e.name, s.name""", (x.tid,) + tuple(args)).fetchall()


def violation_rows(x, where="", args=()):
    return x.c.execute(f"""SELECT h.id, h.first_seen, p.label policy, p.category, s.name software, s.version, d.id device_id, d.hostname,
        e.id employee_id, e.name employee, e.email FROM policy_hits h JOIN policies p ON p.id=h.policy_id
        JOIN software s ON s.id=h.software_id JOIN devices d ON d.id=h.device_id JOIN employees e ON e.id=d.employee_id
        WHERE d.tenant_id=? {where} ORDER BY h.first_seen DESC""", (x.tid,) + tuple(args)).fetchall()


@route("GET", "/api/outdated", auth=True)
def outdated(x):
    return [dict(r) for r in outdated_rows(x)]


@route("GET", "/api/violations", auth=True)
def violations(x):
    return [dict(r) for r in violation_rows(x)]


@route("GET", "/api/summary", auth=True)
def summary(x):
    q = lambda sql, *a: x.c.execute(sql, a).fetchall()
    t = x.tid
    devices = q("SELECT id,last_seen FROM devices WHERE tenant_id=?", t)
    sev = {r["severity"]: r["n"] for r in q("""SELECT c.severity, COUNT(*) n FROM findings f JOIN cves c ON c.id=f.cve_id
                                              JOIN devices d ON d.id=f.device_id WHERE d.tenant_id=? GROUP BY c.severity""", t)}
    vuln_dev = q("SELECT COUNT(DISTINCT f.device_id) n FROM findings f JOIN devices d ON d.id=f.device_id WHERE d.tenant_id=?", t)[0]["n"]
    top = q("""SELECT s.name, s.version, c.severity, COUNT(DISTINCT d.id) devices FROM findings f JOIN cves c ON c.id=f.cve_id
               JOIN software s ON s.id=f.software_id JOIN devices d ON d.id=f.device_id WHERE d.tenant_id=?
               GROUP BY s.name, s.version ORDER BY MIN(%s), devices DESC LIMIT 8""" % SEV_ORDER, t)
    trend = q("""SELECT date(at,'unixepoch') day, COUNT(DISTINCT device_id) devices,
                 COUNT(DISTINCT CASE WHEN vulnerable>0 THEN device_id END) vulnerable
                 FROM scan_history WHERE tenant_id=? AND at>? GROUP BY day ORDER BY day""", t, db.now() - 30 * 86400)
    emp = q("SELECT COUNT(*) n, SUM(EXISTS(SELECT 1 FROM devices d WHERE d.employee_id=e.id)) enrolled FROM employees e WHERE tenant_id=?", t)[0]
    n = db.now()
    cnt = lambda sql: q(sql, t)[0]["n"]
    timeline = q("""SELECT * FROM (
        SELECT f.first_seen at, 'vulnerability' type, c.severity sev, c.id||' in '||s.name||' '||s.version what, e.name employee, d.hostname
          FROM findings f JOIN cves c ON c.id=f.cve_id JOIN software s ON s.id=f.software_id JOIN devices d ON d.id=f.device_id JOIN employees e ON e.id=d.employee_id WHERE d.tenant_id=?
        UNION ALL SELECT h.first_seen, 'policy', 'high', p.label||': '||s.name, e.name, d.hostname
          FROM policy_hits h JOIN policies p ON p.id=h.policy_id JOIN software s ON s.id=h.software_id JOIN devices d ON d.id=h.device_id JOIN employees e ON e.id=d.employee_id WHERE d.tenant_id=?)
        ORDER BY at DESC LIMIT 12""", t, t)
    return {"outdated": cnt("SELECT COUNT(*) n FROM outdated o JOIN devices d ON d.id=o.device_id WHERE d.tenant_id=? AND o.kind='outdated'"),
            "eol": cnt("SELECT COUNT(*) n FROM outdated o JOIN devices d ON d.id=o.device_id WHERE d.tenant_id=? AND o.kind='eol'"),
            "violations": cnt("SELECT COUNT(*) n FROM policy_hits h JOIN devices d ON d.id=h.device_id WHERE d.tenant_id=?"),
            "timeline": [dict(r) for r in timeline], "devices": len(devices), "vulnerable_devices": vuln_dev,
            "stale_devices": sum(1 for d in devices if n - d["last_seen"] > STALE_SECS),
            "employees": emp["n"], "enrolled": emp["enrolled"] or 0,
            "severity": {k: sev.get(k, 0) for k in ("critical", "high", "medium", "low")},
            "top_software": [dict(r) for r in top], "trend": [dict(r) for r in trend]}


@route("GET", "/api/devices", auth=True)
def devices(x):
    rows = x.c.execute("""SELECT d.*, e.name employee, e.email,
        (SELECT COUNT(*) FROM software s WHERE s.device_id=d.id) software_count,
        (SELECT COUNT(*) FROM findings f JOIN cves c ON c.id=f.cve_id WHERE f.device_id=d.id AND c.severity='critical') critical,
        (SELECT COUNT(*) FROM findings f JOIN cves c ON c.id=f.cve_id WHERE f.device_id=d.id AND c.severity='high') high,
        (SELECT COUNT(*) FROM findings f WHERE f.device_id=d.id) findings,
        (SELECT COUNT(*) FROM outdated o WHERE o.device_id=d.id) outdated,
        (SELECT COUNT(*) FROM policy_hits h WHERE h.device_id=d.id) violations
        FROM devices d JOIN employees e ON e.id=d.employee_id WHERE d.tenant_id=? ORDER BY critical DESC, high DESC, e.name""", (x.tid,)).fetchall()
    return [dict(r) for r in rows]


@route("GET", r"/api/devices/(\d+)", auth=True)
def device_detail(x, did):
    d = x.c.execute("SELECT d.*, e.name employee, e.email FROM devices d JOIN employees e ON e.id=d.employee_id WHERE d.id=? AND d.tenant_id=?", (did, x.tid)).fetchone()
    if not d: raise HttpError(404, "Not found")
    sw = x.c.execute("""SELECT s.name, s.version, s.publisher,
        (SELECT COUNT(*) FROM findings f WHERE f.software_id=s.id) findings FROM software s WHERE device_id=? ORDER BY findings DESC, name COLLATE NOCASE""", (did,)).fetchall()
    return {"device": dict(d), "software": [dict(r) for r in sw], "findings": [dict(r) for r in finding_rows(x, "AND d.id=?", (did,))],
            "outdated": [dict(r) for r in outdated_rows(x, "AND d.id=?", (did,))],
            "violations": [dict(r) for r in violation_rows(x, "AND d.id=?", (did,))]}


@route("GET", "/api/findings", auth=True)
def findings(x):
    sev = x.q.get("severity", [""])[0]
    rows = finding_rows(x, "AND c.severity=?" if sev else "", (sev,) if sev else ())
    return [dict(r) for r in rows]


@route("GET", "/api/export/findings.csv", auth=True)
def export_csv(x):
    out = io.StringIO()
    w = csv.writer(out)
    iso = lambda t: time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(t)) if t else ""
    w.writerow(["employee", "email", "device", "type", "software", "installed_version", "detail", "severity", "cvss", "fix_or_latest", "first_detected"])
    for r in finding_rows(x):
        w.writerow([r["employee"], r["email"], r["hostname"], "vulnerability", r["software"], r["version"], f"{r['cve']} {r['summary']}" + (" [known exploited]" if r["exploited"] else ""),
                    r["severity"], r["cvss"], r["fixed_in"], iso(r["first_seen"])])
    for r in outdated_rows(x):
        w.writerow([r["employee"], r["email"], r["hostname"], "end-of-life" if r["kind"] == "eol" else "outdated", r["software"], r["installed"],
                    "Release line no longer supported" if r["kind"] == "eol" else "Newer version available", "", "", r["latest"], iso(r["first_seen"])])
    for r in violation_rows(x):
        w.writerow([r["employee"], r["email"], r["hostname"], "policy", r["software"], r["version"], r["policy"], "", "", "remove / get approval", iso(r["first_seen"])])
    return ("text/csv", out.getvalue().encode(), {"Content-Disposition": "attachment; filename=security-report.csv"})


@route("GET", "/api/outbox", auth=True)
def outbox(x):
    return [dict(r) for r in x.c.execute("SELECT id,to_email,subject,body,created_at,sent FROM outbox WHERE tenant_id=? ORDER BY id DESC LIMIT 100", (x.tid,))]


# ------------------------------------------------------------------ policies / account / team
def rematch_tenant(x):
    for r in x.c.execute("SELECT id FROM devices WHERE tenant_id=?", (x.tid,)).fetchall():
        matcher.enqueue(r["id"])


@route("GET", "/api/policies", auth=True)
def policies(x):
    return [dict(r, hits=x.c.execute("SELECT COUNT(*) FROM policy_hits WHERE policy_id=?", (r["id"],)).fetchone()[0])
            for r in x.c.execute("SELECT * FROM policies WHERE tenant_id=? ORDER BY id", (x.tid,))]


@route("POST", "/api/policies", auth=True)
def policy_add(x):
    label, kw = (x.body.get("label") or "").strip()[:80], (x.body.get("keywords") or "").strip()[:500]
    if not label or not kw:
        raise HttpError(400, "Name and at least one keyword are required")
    x.c.execute("INSERT INTO policies(tenant_id,label,category,keywords) VALUES(?,?,?,?)", (x.tid, label, (x.body.get("category") or "custom")[:30], kw))
    x.c.commit(); rematch_tenant(x)
    return {"ok": True}


@route("PUT", r"/api/policies/(\d+)", auth=True)
def policy_update(x, pid):
    p = x.c.execute("SELECT * FROM policies WHERE id=? AND tenant_id=?", (pid, x.tid)).fetchone()
    if not p: raise HttpError(404, "Not found")
    b = x.body
    x.c.execute("UPDATE policies SET label=?, keywords=?, enabled=? WHERE id=?",
                ((b.get("label") or p["label"])[:80], (b.get("keywords") or p["keywords"])[:500], 1 if b.get("enabled", p["enabled"]) else 0, pid))
    x.c.commit(); rematch_tenant(x)
    return {"ok": True}


@route("DELETE", r"/api/policies/(\d+)", auth=True)
def policy_del(x, pid):
    x.c.execute("DELETE FROM policy_hits WHERE policy_id=?", (pid,))
    x.c.execute("DELETE FROM policies WHERE id=? AND tenant_id=?", (pid, x.tid))
    x.c.commit()
    return {"ok": True}


@route("GET", r"/api/employees/(\d+)", auth=True)
def employee_detail(x, eid):
    e = x.c.execute("SELECT id,name,email,invited_at,managed FROM employees WHERE id=? AND tenant_id=?", (eid, x.tid)).fetchone()
    if not e: raise HttpError(404, "Not found")
    w, a = "AND e.id=?", (eid,)
    devs = x.c.execute("SELECT id,hostname,os,os_version,username,last_seen,first_seen FROM devices WHERE employee_id=?", (eid,)).fetchall()
    return {"employee": dict(e), "devices": [dict(d) for d in devs], "findings": [dict(r) for r in finding_rows(x, w, a)],
            "outdated": [dict(r) for r in outdated_rows(x, w, a)], "violations": [dict(r) for r in violation_rows(x, w, a)]}


@route("POST", r"/api/employees/(\d+)/rotate", auth=True)
def rotate(x, eid):
    """Revoke the old install token (agents using it get 401) and issue a new one."""
    if not x.c.execute("SELECT 1 FROM employees WHERE id=? AND tenant_id=?", (eid, x.tid)).fetchone(): raise HttpError(404, "Not found")
    x.c.execute("UPDATE employees SET token=? WHERE id=?", (secrets.token_urlsafe(24), eid))
    x.c.commit()
    return {"ok": True}


@route("POST", "/api/deploykey/rotate", auth=True)
def rotate_deploy(x):
    x.c.execute("UPDATE tenants SET deploy_key=? WHERE id=?", (secrets.token_urlsafe(24), x.tid))
    x.c.commit()
    return me(x)


@route("POST", "/api/logout", auth=True)
def logout(x):
    x.c.execute("DELETE FROM sessions WHERE token=?", ((x.h.headers.get("Authorization") or "").replace("Bearer ", ""),))
    x.c.commit()
    return {"ok": True}


@route("POST", "/api/password", auth=True)
def change_pw(x):
    if not check_pw(x.body.get("old") or "", x.admin["pw_hash"]): raise HttpError(403, "Current password is wrong")
    new = x.body.get("new") or ""
    if len(new) < 8: raise HttpError(400, "New password must be 8+ characters")
    x.c.execute("UPDATE admins SET pw_hash=? WHERE id=?", (hash_pw(new), x.admin["id"]))
    tok = (x.h.headers.get("Authorization") or "").replace("Bearer ", "")
    x.c.execute("DELETE FROM sessions WHERE admin_id=? AND token<>?", (x.admin["id"], tok))   # sign out other devices
    x.c.commit()
    return {"ok": True}


@route("GET", "/api/admins", auth=True)
def admins(x):
    return [dict(r) for r in x.c.execute("SELECT id,email,created_at FROM admins WHERE tenant_id=? ORDER BY id", (x.tid,))]


@route("POST", "/api/admins", auth=True)
def admin_add(x):
    email, pw = (x.body.get("email") or "").strip().lower(), x.body.get("password") or ""
    if "@" not in email or len(pw) < 8: raise HttpError(400, "Valid email and 8+ character password required")
    if x.c.execute("SELECT 1 FROM admins WHERE email=?", (email,)).fetchone(): raise HttpError(409, "Email already in use")
    x.c.execute("INSERT INTO admins(tenant_id,email,pw_hash,created_at) VALUES(?,?,?,?)", (x.tid, email, hash_pw(pw), db.now()))
    x.c.commit()
    return {"ok": True}


@route("DELETE", r"/api/admins/(\d+)", auth=True)
def admin_del(x, aid):
    if aid == x.admin["id"]: raise HttpError(400, "You cannot remove yourself")
    x.c.execute("DELETE FROM sessions WHERE admin_id=?", (aid,))
    x.c.execute("DELETE FROM admins WHERE id=? AND tenant_id=?", (aid, x.tid))
    x.c.commit()
    return {"ok": True}


# ------------------------------------------------------------------ platform / super admin
@route("GET", "/api/platform")
def platform(x):
    return {"signup_mode": db.signup_mode(x.c), "allow_signup": db.signup_mode(x.c) != "closed",
            "needs_setup": x.c.execute("SELECT COUNT(*) FROM superadmins").fetchone()[0] == 0}


def is_local_request(h):
    host = (h.headers.get("Host") or "").split(":")[0]
    return host in ("localhost", "127.0.0.1", "[::1]") and not h.headers.get("X-Forwarded-For") and h.client_address[0] in ("127.0.0.1", "::1")


def new_super_session(c, sa_id):
    tok = secrets.token_urlsafe(32)
    c.execute("INSERT INTO super_sessions VALUES(?,?,?)", (tok, sa_id, db.now()))
    c.commit()
    return tok


@route("POST", "/api/super/setup")
def super_setup(x):
    """One-time creation of the first super admin. Only from the machine running the server (not via a public tunnel)."""
    if x.c.execute("SELECT COUNT(*) FROM superadmins").fetchone()[0]:
        raise HttpError(409, "Already set up")
    if os.environ.get("VERCEL") or not is_local_request(x.h):
        raise HttpError(403, "First-time setup must be done at http://localhost:%s/admin on the server machine" % os.environ.get("PORT", "8080"))
    email, pw = (x.body.get("email") or "").strip().lower(), x.body.get("password") or ""
    if "@" not in email or len(pw) < 10:
        raise HttpError(400, "Valid email and a password of 10+ characters are required")
    sid = x.c.execute("INSERT INTO superadmins(email,pw_hash,created_at) VALUES(?,?,?)", (email, hash_pw(pw), db.now())).lastrowid
    x.c.commit(); db.audit(x.c, email, "setup", "super admin created")
    return {"token": new_super_session(x.c, sid)}


@route("POST", "/api/super/login")
def super_login(x):
    email, pw = (x.body.get("email") or "").strip().lower(), x.body.get("password") or ""
    key = (client_ip(x.h), "super:" + email)
    if rate_limited(key): raise HttpError(429, "Too many failed attempts - try again in 10 minutes")
    a = x.c.execute("SELECT * FROM superadmins WHERE email=?", (email,)).fetchone()
    if not a or not check_pw(pw, a["pw_hash"]):
        _fails.setdefault(key, []).append(db.now())
        raise HttpError(401, "Invalid email or password")
    db.audit(x.c, email, "login", client_ip(x.h))
    return {"token": new_super_session(x.c, a["id"])}


@route("POST", "/api/super/logout", auth="super")
def super_logout(x):
    x.c.execute("DELETE FROM super_sessions WHERE token=?", ((x.h.headers.get("Authorization") or "").replace("Bearer ", ""),))
    x.c.commit()
    return {"ok": True}


@route("GET", "/api/super/me", auth="super")
def super_me(x):
    return {"email": x.sa["email"]}


@route("POST", "/api/super/password", auth="super")
def super_pw(x):
    if not check_pw(x.body.get("old") or "", x.sa["pw_hash"]): raise HttpError(403, "Current password is wrong")
    new = x.body.get("new") or ""
    if len(new) < 10: raise HttpError(400, "New password must be 10+ characters")
    x.c.execute("UPDATE superadmins SET pw_hash=? WHERE id=?", (hash_pw(new), x.sa["id"])); x.c.commit()
    db.audit(x.c, x.sa["email"], "password", "changed")
    return {"ok": True}


def tenant_stats(c):
    return [dict(r) for r in c.execute("""SELECT t.id, t.name, t.slug, t.status, t.created_at,
        (SELECT COUNT(*) FROM employees e WHERE e.tenant_id=t.id) employees,
        (SELECT COUNT(*) FROM devices d WHERE d.tenant_id=t.id) devices,
        (SELECT COUNT(DISTINCT f.device_id) FROM findings f JOIN devices d ON d.id=f.device_id WHERE d.tenant_id=t.id) at_risk,
        (SELECT COUNT(*) FROM findings f JOIN cves v ON v.id=f.cve_id JOIN devices d ON d.id=f.device_id WHERE d.tenant_id=t.id AND v.severity='critical') critical,
        (SELECT COUNT(*) FROM policy_hits h JOIN devices d ON d.id=h.device_id WHERE d.tenant_id=t.id) violations,
        (SELECT MAX(last_seen) FROM devices d WHERE d.tenant_id=t.id) last_seen,
        (SELECT email FROM admins a WHERE a.tenant_id=t.id ORDER BY a.id LIMIT 1) admin_email
        FROM tenants t ORDER BY t.id DESC""")]


JOBS = {"ingest": {"running": False, "log": [], "started": 0}, "latest": {"running": False, "log": [], "started": 0}}


def run_job(name):
    j = JOBS[name]
    if j["running"]: return False
    if SERVERLESS and name == "ingest":     # takes minutes and writes a file: not possible inside one web request
        j.update(running=False, log=["Run CVE refresh from your computer: python3 server/cloud_setup.py"])
        return True
    j.update(running=True, log=[], started=db.now())

    def work():
        try:
            if name == "ingest":
                import ingest_nvd
                ingest_nvd.main(key=os.environ.get("NVD_API_KEY"), progress=lambda m: j["log"].append(m))
            else:
                import update_latest
                n = update_latest.main()
                j["log"].append(f"updated {n} rows")
            c = db.connect(); db.set_setting(c, f"last_{name}", db.now())
            matcher.invalidate()
            for r in c.execute("SELECT id FROM devices").fetchall(): matcher.enqueue(r["id"])
        except Exception as e:
            j["log"].append("ERROR: %s" % e)
        finally:
            j["running"] = False
    if SERVERLESS:
        work()
    else:
        threading.Thread(target=work, daemon=True).start()
    return True


@route("GET", "/api/super/overview", auth="super")
def super_overview(x):
    one = lambda sql: x.c.execute(sql).fetchone()[0]
    sev = {r["severity"]: r["n"] for r in x.c.execute("SELECT v.severity, COUNT(*) n FROM findings f JOIN cves v ON v.id=f.cve_id GROUP BY 1")}
    return {"tenants": one("SELECT COUNT(*) FROM tenants"), "active_tenants": one("SELECT COUNT(*) FROM tenants WHERE status='active'"),
            "employees": one("SELECT COUNT(*) FROM employees"), "devices": one("SELECT COUNT(*) FROM devices"),
            "devices_24h": one("SELECT COUNT(*) FROM devices WHERE last_seen>%d" % (db.now() - 86400)),
            "findings": {k: sev.get(k, 0) for k in ("critical", "high", "medium", "low")},
            "violations": one("SELECT COUNT(*) FROM policy_hits"), "outdated": one("SELECT COUNT(*) FROM outdated"),
            "cves": one("SELECT COUNT(*) FROM cves"), "products": one("SELECT COUNT(*) FROM products"),
            "latest_rows": one("SELECT COUNT(*) FROM latest_versions"),
            "last_ingest": int(db.setting(x.c, "last_ingest", "0")), "last_latest": int(db.setting(x.c, "last_latest", "0")),
            "jobs": {k: dict(v, log=v["log"][-6:]) for k, v in JOBS.items()},
            "pending_requests": one("SELECT COUNT(*) FROM access_requests WHERE status='pending'"),
            "settings": {"signup_mode": db.signup_mode(x.c), "public_url": db.setting(x.c, "public_url"), "detected_base": x.base},
            "recent": tenant_stats(x.c)[:5]}


@route("GET", "/api/super/tenants", auth="super")
def super_tenants(x):
    return tenant_stats(x.c)


@route("POST", "/api/super/tenants", auth="super")
def super_create_tenant(x):
    aid, slug = create_tenant(x.c, x.body.get("company"), x.body.get("email"), x.body.get("password"))
    db.audit(x.c, x.sa["email"], "create_company", f"{x.body.get('company')} ({slug})")
    return {"ok": True, "slug": slug, "login_url": f"{x.base}/t/{slug}"}


def _tenant(x, tid):
    t = x.c.execute("SELECT * FROM tenants WHERE id=?", (tid,)).fetchone()
    if not t: raise HttpError(404, "Not found")
    return t


@route("POST", r"/api/super/tenants/(\d+)/status", auth="super")
def super_status(x, tid):
    t, st = _tenant(x, tid), x.body.get("status")
    if st not in ("active", "suspended"): raise HttpError(400, "status must be active or suspended")
    x.c.execute("UPDATE tenants SET status=? WHERE id=?", (st, tid))
    if st == "suspended":
        x.c.execute("DELETE FROM sessions WHERE admin_id IN (SELECT id FROM admins WHERE tenant_id=?)", (tid,))
    x.c.commit(); db.audit(x.c, x.sa["email"], st, t["name"])
    return {"ok": True}


@route("POST", r"/api/super/tenants/(\d+)/impersonate", auth="super")
def super_impersonate(x, tid):
    t = _tenant(x, tid)
    a = x.c.execute("SELECT id FROM admins WHERE tenant_id=? ORDER BY id LIMIT 1", (tid,)).fetchone()
    if not a: raise HttpError(400, "Company has no admin")
    db.audit(x.c, x.sa["email"], "open_as_company", t["name"])
    return {"token": new_session(x.c, a["id"]), "slug": t["slug"]}


@route("POST", r"/api/super/tenants/(\d+)/reset-password", auth="super")
def super_reset(x, tid):
    t, pw = _tenant(x, tid), x.body.get("password") or ""
    if len(pw) < 8: raise HttpError(400, "Password must be 8+ characters")
    x.c.execute("UPDATE admins SET pw_hash=? WHERE tenant_id=?", (hash_pw(pw), tid))
    x.c.execute("DELETE FROM sessions WHERE admin_id IN (SELECT id FROM admins WHERE tenant_id=?)", (tid,))
    x.c.commit(); db.audit(x.c, x.sa["email"], "reset_password", t["name"])
    return {"ok": True}


@route("DELETE", r"/api/super/tenants/(\d+)", auth="super")
def super_delete(x, tid):
    t = _tenant(x, tid)
    for sql in ("DELETE FROM sessions WHERE admin_id IN (SELECT id FROM admins WHERE tenant_id=?)",
                "DELETE FROM devices WHERE tenant_id=?", "DELETE FROM employees WHERE tenant_id=?", "DELETE FROM policies WHERE tenant_id=?",
                "DELETE FROM scan_history WHERE tenant_id=?", "DELETE FROM outbox WHERE tenant_id=?", "DELETE FROM admins WHERE tenant_id=?",
                "DELETE FROM tenants WHERE id=?"):
        x.c.execute(sql, (tid,))
    x.c.commit(); db.audit(x.c, x.sa["email"], "delete_company", t["name"])
    return {"ok": True}


@route("PUT", "/api/super/settings", auth="super")
def super_settings(x):
    b = x.body
    if "signup_mode" in b:
        if b["signup_mode"] not in ("approval", "open", "closed"): raise HttpError(400, "signup_mode must be approval, open or closed")
        db.set_setting(x.c, "signup_mode", b["signup_mode"])
    if "public_url" in b:
        u = (b["public_url"] or "").strip().rstrip("/")
        if u and not re.match(r"^https?://[\w.\-:]+$", u): raise HttpError(400, "Public URL must look like https://example.com")
        db.set_setting(x.c, "public_url", u)
    db.audit(x.c, x.sa["email"], "settings", json.dumps(b)[:200])
    return super_overview(x)


@route("POST", r"/api/super/jobs/(ingest|latest)", auth="super")
def super_job(x, name):
    ok = run_job(name)
    db.audit(x.c, x.sa["email"], "job_" + name, "started" if ok else "already running")
    return {"started": ok}


@route("GET", "/api/super/requests", auth="super")
def super_requests(x):
    return [dict(r) for r in x.c.execute("""SELECT id,company,email,note,ip,status,reason,created_at,decided_at,decided_by FROM access_requests
        ORDER BY (status='pending') DESC, id DESC LIMIT 200""")]


@route("POST", r"/api/super/requests/(\d+)/approve", auth="super")
def super_approve(x, rid):
    r = x.c.execute("SELECT * FROM access_requests WHERE id=? AND status='pending'", (rid,)).fetchone()
    if not r: raise HttpError(404, "Request not found or already decided")
    aid, slug = create_tenant(x.c, r["company"], r["email"], None, pw_hash=r["pw_hash"])
    x.c.execute("UPDATE access_requests SET status='approved', decided_at=?, decided_by=? WHERE id=?", (db.now(), x.sa["email"], rid))
    x.c.commit(); db.audit(x.c, x.sa["email"], "approve_request", f"{r['company']} <{r['email']}>")
    tid = x.c.execute("SELECT tenant_id FROM admins WHERE id=?", (aid,)).fetchone()[0]
    mailer.send(x.c, tid, r["email"], f"Your {r['company']} portal is approved",
                f"Good news - your access request was approved.\nSign in with the email and password you chose:\n{x.base}/t/{slug}", "Workmate Secure 360")
    return {"ok": True, "login_url": f"{x.base}/t/{slug}"}


@route("POST", r"/api/super/requests/(\d+)/reject", auth="super")
def super_reject(x, rid):
    r = x.c.execute("SELECT * FROM access_requests WHERE id=? AND status='pending'", (rid,)).fetchone()
    if not r: raise HttpError(404, "Request not found or already decided")
    x.c.execute("UPDATE access_requests SET status='rejected', reason=?, decided_at=?, decided_by=?, pw_hash='' WHERE id=?",
                ((x.body.get("reason") or "")[:200], db.now(), x.sa["email"], rid))
    x.c.commit(); db.audit(x.c, x.sa["email"], "reject_request", f"{r['company']} <{r['email']}>")
    return {"ok": True}


@route("GET", "/api/super/audit", auth="super")
def super_audit(x):
    return [dict(r) for r in x.c.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT 200")]


# ------------------------------------------------------------------ enrollment & downloads
AGENT_FILES = {"windows": "vulnwatch-agent-windows-amd64.exe", "darwin-arm64": "vulnwatch-agent-darwin-arm64",
               "darwin-amd64": "vulnwatch-agent-darwin-amd64", "linux": "vulnwatch-agent-linux-amd64"}


@route("GET", r"/download/([\w.\-]+)")
def download(x, name):
    if name not in AGENT_FILES.values():
        raise HttpError(404, "Not found")
    p = os.path.join(DIST, name)
    if not os.path.exists(p):
        raise HttpError(404, "Agent binary not built yet - run agent/build.sh")
    return ("application/octet-stream", open(p, "rb").read(), {"Content-Disposition": f"attachment; filename={name}"})


@route("GET", r"/i/([\w\-]+)\.(ps1|sh|cmd|zip)")
def install_script(x, tok, kind):
    e = x.c.execute("SELECT 1 FROM employees WHERE token=?", (tok,)).fetchone()
    if not e: raise HttpError(404, "Invalid token")
    base = x.base
    if kind == "zip":   # macOS: zip keeps the executable bit, so the .command file double-clicks after unzip
        import zipfile
        buf = io.BytesIO()
        script = f"#!/bin/sh\necho 'Installing the IT security check-up...'\ncurl -fsSL \"{base}/i/{tok}.sh\" | sh\necho; echo 'Done. You can close this window.'\n"
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            zi = zipfile.ZipInfo("Install Security Checkup.command", time.localtime()[:6])
            zi.external_attr = 0o755 << 16
            z.writestr(zi, script)
        return ("application/zip", buf.getvalue(), {"Content-Disposition": "attachment; filename=Install-Security-Checkup-Mac.zip"})
    if kind == "cmd":   # double-click installer for Windows employees (no typing)
        s = ("@echo off\r\necho Installing the IT security check-up...\r\n"
             f"powershell -NoProfile -ExecutionPolicy Bypass -Command \"irm {base}/i/{tok}.ps1 | iex\"\r\n"
             "echo.\r\necho Done. You can close this window.\r\npause\r\n")
        return ("application/octet-stream", s.encode(), {"Content-Disposition": "attachment; filename=Install-Security-Checkup.cmd"})
    if kind == "ps1":
        s = f"""$ErrorActionPreference = 'Stop'
$dir = Join-Path $env:LOCALAPPDATA 'VulnWatch'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$exe = Join-Path $dir 'vulnwatch-agent.exe'
Invoke-WebRequest -UseBasicParsing '{base}/download/{AGENT_FILES['windows']}' -OutFile $exe
& $exe install --server '{base}' --token '{tok}'
"""
    else:
        s = f"""#!/bin/sh
set -e
ARCH=$(uname -m); OS=$(uname -s)
if [ "$OS" = "Darwin" ]; then [ "$ARCH" = "arm64" ] && F={AGENT_FILES['darwin-arm64']} || F={AGENT_FILES['darwin-amd64']}; else F={AGENT_FILES['linux']}; fi
DIR="$HOME/.vulnwatch"; mkdir -p "$DIR"
curl -fsSL "{base}/download/$F" -o "$DIR/vulnwatch-agent"
chmod +x "$DIR/vulnwatch-agent"
"$DIR/vulnwatch-agent" install --server "{base}" --token "{tok}"
"""
    return ("text/plain; charset=utf-8", s.encode(), {})


@route("GET", r"/offline/([\w\-]+)\.(ps1|sh)")
def offline_script(x, tok, kind):
    if not x.c.execute("SELECT 1 FROM employees WHERE token=?", (tok,)).fetchone(): raise HttpError(404, "Invalid token")
    if kind == "ps1":
        s = r"""# Workmate Secure 360 - offline software list (Windows)
# This script only READS the installed programs (name, version, publisher) and whether basic security settings are on, and SAVES that to a file on your Desktop.
# It installs nothing, runs nothing in the background and sends nothing over the network. Open the file in Notepad to see exactly what it contains.
$paths = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*','HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*'
$apps = @(Get-ItemProperty $paths -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -and -not $_.SystemComponent } |
  Select-Object @{n='name';e={$_.DisplayName}}, @{n='version';e={$_.DisplayVersion}}, @{n='publisher';e={$_.Publisher}})
$os = (Get-CimInstance Win32_OperatingSystem)
$checks = @(& {
__CHECKS__
} | ConvertFrom-Json | ForEach-Object { $_ })
$out = [ordered]@{ hostname = $env:COMPUTERNAME; os = 'windows'; os_version = ($os.Caption + ' ' + $os.Version); user = $env:USERNAME; software = $apps; checks = $checks }
$file = Join-Path ([Environment]::GetFolderPath('Desktop')) ('software-list-' + $env:COMPUTERNAME + '.json')
$out | ConvertTo-Json -Depth 4 | Set-Content -Encoding UTF8 -Path $file
Write-Host ('Saved ' + $apps.Count + ' programs to ' + $file + ' - please send this file to your IT team.')
"""
    else:
        s = r"""#!/bin/sh
# Workmate Secure 360 - offline software list (macOS). Only reads app names, versions and whether basic security settings are on, and saves that to a file on your Desktop.
# It installs nothing and sends nothing over the network.
esc() { printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'; }
OUT="$HOME/Desktop/software-list-$(hostname -s).json"
{
printf '{"hostname":"%s","os":"macos","os_version":"macOS %s","user":"%s","software":[' "$(esc "$(hostname -s)")" "$(sw_vers -productVersion)" "$(esc "$USER")"
first=1
for a in /Applications/*.app /Applications/*/*.app "$HOME"/Applications/*.app; do
  [ -d "$a" ] || continue
  n=$(basename "$a" .app); v=$(plutil -extract CFBundleShortVersionString raw "$a/Contents/Info.plist" 2>/dev/null)
  [ $first = 1 ] || printf ','; first=0
  printf '{"name":"%s","version":"%s","publisher":""}' "$(esc "$n")" "$(esc "$v")"
done
printf '],"checks":'
(
__CHECKS__
)
printf '}'
} > "$OUT"
echo "Saved to $OUT - please send this file to your IT team."
"""
    with open(os.path.join(ROOT, "agent", "checks_windows.ps1" if kind == "ps1" else "checks_mac.sh"), encoding="utf-8") as f:
        s = s.replace("__CHECKS__", f.read().replace("#!/bin/sh\n", ""))
    return ("text/plain; charset=utf-8", s.encode(), {"Content-Disposition": "attachment; filename=Workmate-software-list." + kind})


@route("GET", r"/enroll/([\w\-]+)")
def enroll_page(x, tok):
    r = x.c.execute("SELECT e.name, t.brand_name, t.name tname, t.brand_color, t.logo_url FROM employees e JOIN tenants t ON t.id=e.tenant_id WHERE e.token=? AND t.status='active'", (tok,)).fetchone()
    if not r: raise HttpError(404, "This invite link is not valid.")
    esc = lambda s: (s or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")
    org, col = esc(r["brand_name"] or r["tname"]), esc(r["brand_color"])
    logo = f'<img src="{esc(r["logo_url"])}" style="height:40px;margin-bottom:12px">' if r["logo_url"] else '<img src="/static/mark.png" style="height:64px;margin-bottom:12px">'
    base = x.base
    html = f"""<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<title>{org} - install security check-up</title><link rel="icon" href="/static/mark.png">
<style>body{{font:16px/1.55 system-ui,sans-serif;background:linear-gradient(180deg,{col} 0 220px,#faf7f7 220px);margin:0;padding:1px 12px;color:#1f1416}}
main{{max-width:640px;margin:48px auto;background:#fff;padding:36px;border-radius:18px;box-shadow:0 20px 60px #3b050830}}
h1{{margin:0 0 6px}}code,pre{{background:#0f172a;color:#e2e8f0;border-radius:8px;padding:12px;display:block;overflow:auto;font-size:13px;white-space:pre-wrap;word-break:break-all}}
.card{{border:1px solid #eee3e4;border-radius:14px;padding:16px;margin:14px 0}} small{{color:#64748b}} h3{{margin:0 0 8px}}</style>
<main>{logo}<h1>Hi {esc(r['name'])} &#128075;</h1>
<p><b>{org}</b> IT asks you to install a small <b>security check-up</b> on your work computer.</p>
<div class=card><b>What it does</b><br>Once a day it lists installed applications and their version numbers, and checks whether basic security settings are on (firewall, antivirus, disk encryption, system updates, remote access). It sends only that to {org} IT, so they can tell you when something needs fixing.<br>
<b>What it does not do</b><br>It does not read your files, emails, browsing history or screen, and it cannot change anything on your computer. You can remove it any time with <code style="display:inline;padding:2px 6px;white-space:nowrap">vulnwatch-agent uninstall</code>.</div>
<div class=card><h3>Windows</h3><a href="{base}/i/{tok}.cmd" style="display:inline-block;background:{col};color:#fff;padding:10px 18px;border-radius:8px;text-decoration:none;font-weight:600">Download installer</a>
<p><small>Double-click the downloaded file and allow it to run. If Windows shows a blue SmartScreen box, choose <b>More info &rarr; Run anyway</b> (your IT team sent you this).</small></p>
Or open <b>PowerShell</b> (no admin needed) and run:<pre>irm {base}/i/{tok}.ps1 | iex</pre></div>
<div class=card><h3>macOS</h3><a href="{base}/i/{tok}.zip" style="display:inline-block;background:{col};color:#fff;padding:10px 18px;border-radius:8px;text-decoration:none;font-weight:600">Download installer</a>
<p><small>Open the downloaded zip, then <b>right-click &rarr; Open</b> on &ldquo;Install Security Checkup&rdquo; and confirm (macOS asks because the tool is not from the App Store).</small></p>
Or open <b>Terminal</b> and run:<pre>curl -fsSL {base}/i/{tok}.sh | sh</pre></div>
<div class=card><h3>Can't install it? (company antivirus blocks it)</h3><p>No problem - use the <b>no-install option</b>. It is a short, readable script that only saves your installed programs and security settings status to a file on your Desktop. It installs nothing and sends nothing; open the file in Notepad to see exactly what it holds. Then send that file to IT.</p>
<a href="{base}/offline/{tok}.ps1" style="color:{col};font-weight:600">Windows: download script</a> &nbsp;&middot;&nbsp; <a href="{base}/offline/{tok}.sh" style="color:{col};font-weight:600">Mac: download script</a>
<p><small>Windows: right-click the file &rarr; <b>Run with PowerShell</b>. Mac: in Terminal run <code style="display:inline;padding:2px 6px">sh ~/Downloads/Workmate-software-list.sh</code>. If your company blocks scripts too, ask IT to approve it (or run it for you).</small></p></div>
<small>This link is personal to you - please don't forward it.</small></main>"""
    return ("text/html; charset=utf-8", html.encode(), {})


# ------------------------------------------------------------------ static + dispatch
MIME = {".html": "text/html; charset=utf-8", ".js": "application/javascript", ".css": "text/css", ".svg": "image/svg+xml", ".png": "image/png", ".webp": "image/webp"}


class Handler(BaseHTTPRequestHandler):
    server_version = "WorkMateCheck"

    def log_message(self, fmt, *a):
        if os.environ.get("VULNWATCH_QUIET") != "1":
            sys.stderr.write("%s %s\n" % (self.command, self.path))

    def _send(self, code, ctype, data, extra=None):
        # compress large answers (hosts such as Vercel cap the response size)
        if len(data) > 100_000 and "gzip" in (self.headers.get("Accept-Encoding") or "") and not ctype.startswith("image/"):
            data, extra = gzip.compress(data, 5), dict(extra or {}, **{"Content-Encoding": "gzip"})
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def handle_any(self):
        u = urllib.parse.urlparse(self.path)
        path, query = u.path, urllib.parse.parse_qs(u.query)
        c = db.connect()
        try:
            for method, rx, auth, fn in ROUTES:
                m = rx.match(path)
                if m and method == self.command:
                    body = {}
                    if self.command in ("POST", "PUT"):
                        n = int(self.headers.get("Content-Length") or 0)
                        if n > 8_000_000: raise HttpError(413, "Body too large")
                        try: body = json.loads(self.rfile.read(n) or b"{}")
                        except ValueError: raise HttpError(400, "Invalid JSON")
                    x = Ctx(self, c, m, body, query)
                    if auth == "super":
                        tok = (self.headers.get("Authorization") or "").replace("Bearer ", "")
                        a = c.execute("SELECT a.* FROM super_sessions s JOIN superadmins a ON a.id=s.sa_id WHERE s.token=? AND s.created_at>?", (tok, db.now() - SESSION_TTL)).fetchone()
                        if not a: raise HttpError(401, "Not signed in")
                        x.sa = a
                    elif auth:
                        tok = (self.headers.get("Authorization") or "").replace("Bearer ", "")
                        a = c.execute("""SELECT a.* FROM sessions s JOIN admins a ON a.id=s.admin_id JOIN tenants t ON t.id=a.tenant_id
                                         WHERE s.token=? AND s.created_at>? AND t.status='active'""", (tok, db.now() - SESSION_TTL)).fetchone()
                        if not a: raise HttpError(401, "Not signed in")
                        x.admin = a
                    res = fn(x, *m.groups())
                    if isinstance(res, tuple):
                        return self._send(200, res[0], res[1], res[2])
                    return self._send(200, "application/json", json.dumps(res).encode())
            if self.command == "GET":
                return self.static(path)
            raise HttpError(404, "Not found")
        except HttpError as e:
            ct = "text/html; charset=utf-8" if not path.startswith("/api") else "application/json"
            self._send(e.code, ct, json.dumps({"error": e.msg}).encode() if ct == "application/json" else f"<h2>{e.msg}</h2>".encode())
        except Exception as e:
            import traceback; traceback.print_exc()
            self._send(500, "application/json", json.dumps({"error": "Internal error"}).encode())
        finally:
            c.close()

    def static(self, path):
        if path.startswith("/static/"):
            f = os.path.normpath(os.path.join(DASH, path[len("/static/"):]))
            if f.startswith(DASH + os.sep) and os.path.isfile(f):
                return self._send(200, MIME.get(os.path.splitext(f)[1], "application/octet-stream"), open(f, "rb").read())
            raise HttpError(404, "Not found")
        if path == "/admin" or path.startswith("/admin/"):
            return self._send(200, MIME[".html"], open(os.path.join(DASH, "admin.html"), "rb").read())
        if path == "/":
            return self._send(200, MIME[".html"], open(os.path.join(DASH, "landing.html"), "rb").read())
        # SPA: "/login", "/t/<slug>" and any other page
        return self._send(200, MIME[".html"], open(os.path.join(DASH, "index.html"), "rb").read())

    do_GET = do_POST = do_PUT = do_DELETE = handle_any


def digest_text(c, t):
    n = lambda sql: c.execute(sql, (t["id"],)).fetchone()[0]
    crit = n("SELECT COUNT(*) FROM findings f JOIN cves v ON v.id=f.cve_id JOIN devices d ON d.id=f.device_id WHERE d.tenant_id=? AND v.severity='critical'")
    high = n("SELECT COUNT(*) FROM findings f JOIN cves v ON v.id=f.cve_id JOIN devices d ON d.id=f.device_id WHERE d.tenant_id=? AND v.severity='high'")
    old = n("SELECT COUNT(*) FROM outdated o JOIN devices d ON d.id=o.device_id WHERE d.tenant_id=?")
    viol = n("SELECT COUNT(*) FROM policy_hits h JOIN devices d ON d.id=h.device_id WHERE d.tenant_id=?")
    stale = c.execute("SELECT COUNT(*) FROM devices WHERE tenant_id=? AND last_seen<?", (t["id"], db.now() - STALE_SECS)).fetchone()[0]
    pending = n("SELECT COUNT(*) FROM employees e WHERE tenant_id=? AND NOT EXISTS(SELECT 1 FROM devices d WHERE d.employee_id=e.id) AND managed=0")
    return (f"Weekly security summary\n\nCritical vulnerabilities: {crit}\nHigh vulnerabilities: {high}\nOutdated / end-of-life software: {old}\n"
            f"Policy violations: {viol}\nDevices not reporting for 3+ days: {stale}\nEmployees who have not installed yet: {pending}\n")


def send_digests(c):
    now = db.now()
    for t in c.execute("SELECT * FROM tenants WHERE COALESCE(last_digest,0)<? AND EXISTS(SELECT 1 FROM devices WHERE tenant_id=tenants.id)", (now - 7 * 86400,)).fetchall():
        org = t["brand_name"] or t["name"]
        for a in c.execute("SELECT email FROM admins WHERE tenant_id=?", (t["id"],)).fetchall():
            mailer.send(c, t["id"], a["email"], f"[{org}] Weekly security summary", digest_text(c, t), org)
        c.execute("UPDATE tenants SET last_digest=? WHERE id=?", (now, t["id"])); c.commit()


def refresh_latest(c):
    if os.environ.get("VULNWATCH_NO_UPDATES") == "1":
        return
    import update_latest
    update_latest.main()
    for r in c.execute("SELECT id FROM devices").fetchall(): matcher.enqueue(r["id"])


def start_background_jobs():
    def loop():
        c = db.connect()
        last_latest = 0
        while True:
            try:
                send_digests(c)
                if db.now() - last_latest > 86400:      # refresh latest-version catalog daily
                    last_latest = db.now()
                    refresh_latest(c)
            except Exception as e:
                print("background job error:", e)
            time.sleep(3600)
    threading.Thread(target=loop, daemon=True).start()


@route("GET", "/api/cron")
def cron(x):
    """Daily jobs for hosts without background threads. Vercel sends CRON_SECRET as a bearer token."""
    secret = os.environ.get("CRON_SECRET", "")
    if not secret or not secrets.compare_digest((x.h.headers.get("Authorization") or "").encode(), ("Bearer " + secret).encode()):
        raise HttpError(401, "Not allowed")
    send_digests(x.c)
    refresh_latest(x.c)
    return {"ok": True}


def init_serverless():
    """Called once per cold start. Tables and CVE data are created by cloud_setup.py, not here."""
    if not os.environ.get("TURSO_DATABASE_URL"):
        raise RuntimeError("Set TURSO_DATABASE_URL and TURSO_AUTH_TOKEN")
    matcher.use_inline(notify_new_critical)


def main():
    c = db.init()
    p, v = db.load_vuln_db(c)
    print(f"Vulnerability DB: {p} products, {v} CVEs")
    # Hosted servers have no "localhost" browser, so the first super admin can come from environment variables.
    email, pw = os.environ.get("SUPERADMIN_EMAIL", "").strip().lower(), os.environ.get("SUPERADMIN_PASSWORD", "")
    if email and len(pw) >= 10 and not c.execute("SELECT COUNT(*) FROM superadmins").fetchone()[0]:
        c.execute("INSERT INTO superadmins(email,pw_hash,created_at) VALUES(?,?,?)", (email, hash_pw(pw), db.now()))
        c.commit()
        print("Super admin created from environment variables")
    if SERVERLESS:                     # lets the tests run the serverless behaviour on this computer
        matcher.use_inline(notify_new_critical)
    else:
        matcher.start_worker(notify_new_critical)
        start_background_jobs()
    port = int(os.environ.get("PORT", "8080"))
    print(f"Workmate Secure 360 running on http://localhost:{port}")
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()


if __name__ == "__main__":
    main()
