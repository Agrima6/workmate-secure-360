import os, sqlite3, json, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_PATH = os.environ.get("VULNWATCH_DB", os.path.join(ROOT, "data", "vulnwatch.db"))

SCHEMA = """
CREATE TABLE IF NOT EXISTS tenants(
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, slug TEXT UNIQUE NOT NULL,
  brand_name TEXT, brand_color TEXT DEFAULT '#b80a0d', logo_url TEXT,
  created_at INTEGER);
CREATE TABLE IF NOT EXISTS admins(
  id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL REFERENCES tenants(id),
  email TEXT UNIQUE NOT NULL, pw_hash TEXT NOT NULL, created_at INTEGER);
CREATE TABLE IF NOT EXISTS sessions(
  token TEXT PRIMARY KEY, admin_id INTEGER NOT NULL, created_at INTEGER);
CREATE TABLE IF NOT EXISTS employees(
  id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL REFERENCES tenants(id),
  name TEXT, email TEXT NOT NULL, token TEXT UNIQUE NOT NULL,
  invited_at INTEGER, UNIQUE(tenant_id,email));
CREATE TABLE IF NOT EXISTS devices(
  id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL, employee_id INTEGER NOT NULL,
  hostname TEXT, os TEXT, os_version TEXT, agent_version TEXT,
  first_seen INTEGER, last_seen INTEGER, UNIQUE(employee_id,hostname));
CREATE TABLE IF NOT EXISTS software(
  id INTEGER PRIMARY KEY, device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  name TEXT, version TEXT, publisher TEXT);
CREATE INDEX IF NOT EXISTS ix_sw_dev ON software(device_id);
CREATE TABLE IF NOT EXISTS products(
  id TEXT PRIMARY KEY, vendor TEXT, product TEXT, cpe TEXT, aliases TEXT);
CREATE TABLE IF NOT EXISTS cves(
  id TEXT PRIMARY KEY, product_id TEXT NOT NULL, summary TEXT, cvss REAL,
  severity TEXT, ranges TEXT, fixed_in TEXT, published TEXT, exploited INTEGER DEFAULT 0);
CREATE INDEX IF NOT EXISTS ix_cve_prod ON cves(product_id);
CREATE TABLE IF NOT EXISTS findings(
  id INTEGER PRIMARY KEY, device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  software_id INTEGER NOT NULL, cve_id TEXT NOT NULL, first_seen INTEGER,
  UNIQUE(software_id,cve_id));
CREATE INDEX IF NOT EXISTS ix_find_dev ON findings(device_id);
CREATE TABLE IF NOT EXISTS scan_history(
  id INTEGER PRIMARY KEY, tenant_id INTEGER, device_id INTEGER, at INTEGER,
  total INTEGER, vulnerable INTEGER, critical INTEGER, high INTEGER);
CREATE TABLE IF NOT EXISTS policies(
  id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL, label TEXT NOT NULL, category TEXT,
  keywords TEXT NOT NULL, enabled INTEGER DEFAULT 1);
CREATE TABLE IF NOT EXISTS policy_hits(
  id INTEGER PRIMARY KEY, device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  software_id INTEGER NOT NULL, policy_id INTEGER NOT NULL, first_seen INTEGER,
  UNIQUE(software_id,policy_id));
CREATE TABLE IF NOT EXISTS latest_versions(
  product_id TEXT NOT NULL, cycle TEXT NOT NULL DEFAULT '', latest TEXT, eol TEXT DEFAULT '',
  source TEXT, checked_at INTEGER, PRIMARY KEY(product_id,cycle));
CREATE TABLE IF NOT EXISTS outdated(
  id INTEGER PRIMARY KEY, device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  software_id INTEGER NOT NULL, kind TEXT NOT NULL, installed TEXT, latest TEXT, first_seen INTEGER,
  UNIQUE(software_id,kind));
CREATE TABLE IF NOT EXISTS superadmins(
  id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL, pw_hash TEXT NOT NULL, created_at INTEGER);
CREATE TABLE IF NOT EXISTS super_sessions(
  token TEXT PRIMARY KEY, sa_id INTEGER NOT NULL, created_at INTEGER);
CREATE TABLE IF NOT EXISTS platform_settings(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS audit_log(
  id INTEGER PRIMARY KEY, at INTEGER, actor TEXT, action TEXT, detail TEXT);
CREATE TABLE IF NOT EXISTS access_requests(
  id INTEGER PRIMARY KEY, company TEXT, email TEXT, pw_hash TEXT, note TEXT, ip TEXT,
  status TEXT DEFAULT 'pending', reason TEXT, created_at INTEGER, decided_at INTEGER, decided_by TEXT);
CREATE TABLE IF NOT EXISTS outbox(
  id INTEGER PRIMARY KEY, tenant_id INTEGER, to_email TEXT, subject TEXT, body TEXT,
  created_at INTEGER, sent INTEGER DEFAULT 0);
"""


def connect():
    if os.environ.get("TURSO_DATABASE_URL"):
        import remote_db
        return remote_db.Connection(os.environ["TURSO_DATABASE_URL"], os.environ.get("TURSO_AUTH_TOKEN", ""))
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    c = sqlite3.connect(DB_PATH, timeout=30, check_same_thread=False)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("PRAGMA foreign_keys=ON")
    return c


def _add_col(c, table, col, decl):
    if col not in {r[1] for r in c.execute(f"PRAGMA table_info({table})")}:
        c.execute(f"ALTER TABLE {table} ADD COLUMN {col} {decl}")


def init():
    import secrets
    c = connect()
    c.executescript(SCHEMA)
    _add_col(c, "tenants", "deploy_key", "TEXT")
    _add_col(c, "devices", "checks", "TEXT")
    _add_col(c, "tenants", "last_digest", "INTEGER DEFAULT 0")
    _add_col(c, "tenants", "status", "TEXT DEFAULT 'active'")
    _add_col(c, "employees", "managed", "INTEGER DEFAULT 0")
    _add_col(c, "devices", "username", "TEXT")
    for t in c.execute("SELECT id FROM tenants WHERE deploy_key IS NULL").fetchall():
        c.execute("UPDATE tenants SET deploy_key=? WHERE id=?", (secrets.token_urlsafe(24), t["id"]))
    c.commit()
    load_latest_snapshot(c)
    return c


def load_latest_snapshot(c, path=None):
    """Seed latest_versions from the bundled snapshot so 'outdated' works offline."""
    path = path or os.path.join(ROOT, "data", "latest_versions.json")
    if not os.path.exists(path) or c.execute("SELECT 1 FROM latest_versions LIMIT 1").fetchone():
        return
    c.executemany("INSERT OR REPLACE INTO latest_versions VALUES(?,?,?,?,?,?)",
                  [(r["product_id"], r["cycle"], r["latest"], r.get("eol", ""), r.get("source", ""), r.get("checked_at", 0)) for r in json.load(open(path))])
    c.commit()


def seed_policies(c, tenant_id):
    path = os.path.join(ROOT, "data", "default_policies.json")
    c.executemany("INSERT INTO policies(tenant_id,label,category,keywords) VALUES(?,?,?,?)",
                  [(tenant_id, p["label"], p["category"], p["keywords"]) for p in json.load(open(path))])
    c.commit()


def now():
    return int(time.time())


def load_vuln_db(c, path=None):
    """(Re)load products + CVEs from the bundled JSON into SQLite."""
    path = path or os.path.join(ROOT, "data", "vuln_db.json")
    data = json.load(open(path))
    c.executemany("INSERT OR REPLACE INTO products VALUES(?,?,?,?,?)",
                  [(p["id"], p["vendor"], p["product"], p.get("cpe", ""), json.dumps(p["aliases"])) for p in data["products"]])
    c.executemany("INSERT OR REPLACE INTO cves VALUES(?,?,?,?,?,?,?,?,?)",
                  [(v["id"], v["product"], v["summary"], v["cvss"], severity(v["cvss"]), json.dumps(v["ranges"]),
                    v.get("fixed_in", ""), v.get("published", ""), 1 if v.get("exploited") else 0) for v in data["cves"]])
    c.commit()
    return len(data["products"]), len(data["cves"])


def severity(score):
    s = float(score or 0)
    return "critical" if s >= 9 else "high" if s >= 7 else "medium" if s >= 4 else "low"


def setting(c, key, default=""):
    r = c.execute("SELECT value FROM platform_settings WHERE key=?", (key,)).fetchone()
    return r["value"] if r else default


def set_setting(c, key, value):
    c.execute("INSERT OR REPLACE INTO platform_settings VALUES(?,?)", (key, str(value)))
    c.commit()


def audit(c, actor, action, detail=""):
    c.execute("INSERT INTO audit_log(at,actor,action,detail) VALUES(?,?,?,?)", (now(), actor, action, detail))
    c.commit()


def signup_mode(c):
    """approval (default: requests need super-admin approval) | open | closed"""
    return setting(c, "signup_mode", os.environ.get("SIGNUP_MODE", "approval"))
