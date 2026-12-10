"""One-time setup of the hosted database. Run from your computer, not on Vercel:

  TURSO_DATABASE_URL=libsql://... TURSO_AUTH_TOKEN=... python3 server/cloud_setup.py
"""
import getpass, os, sqlite3, sys
import app, db

if not os.environ.get("TURSO_DATABASE_URL"):
    sys.exit("Set TURSO_DATABASE_URL and TURSO_AUTH_TOKEN first.")
c = db.init()
print("Tables ready")
print("Loaded %d products and %d CVEs" % db.load_vuln_db(c))
# The full CVE list (downloaded from NVD) lives in this computer's database; copy it. No company or employee data is copied.
if os.path.exists(db.DB_PATH):
    local = sqlite3.connect(db.DB_PATH)
    for table in ("products", "cves"):
        rows = local.execute(f"SELECT * FROM {table}").fetchall()
        if rows:
            marks = ",".join("?" * len(rows[0]))
            c.executemany(f"INSERT OR REPLACE INTO {table} VALUES({marks})", rows)
        print(f"Copied {len(rows)} rows of {table} from this computer")
    local.close()
if not c.execute("SELECT COUNT(*) FROM superadmins").fetchone()[0]:
    email = input("Super admin email: ").strip().lower()
    pw = getpass.getpass("Super admin password (10+ characters): ")
    if "@" not in email or len(pw) < 10:
        sys.exit("Need a valid email and a password of 10+ characters. Run again.")
    c.execute("INSERT INTO superadmins(email,pw_hash,created_at) VALUES(?,?,?)", (email, app.hash_pw(pw), db.now()))
    c.commit()
    print("Super admin created")
print("Done")
