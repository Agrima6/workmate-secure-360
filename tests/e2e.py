"""End-to-end test: boots the server on a temp DB and exercises the whole flow.
Run: python3 tests/e2e.py"""
import json, os, subprocess, sys, tempfile, time, urllib.request, urllib.error

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "server"))
import versions  # noqa

PORT = 18080
B = f"http://127.0.0.1:{PORT}"
fails = []


def check(name, cond, extra=""):
    print(("PASS " if cond else "FAIL ") + name, extra if not cond else "")
    if not cond: fails.append(name)


def call(path, method="GET", body=None, token=None, raw=False, headers=None):
    req = urllib.request.Request(B + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Content-Type": "application/json", **({"Authorization": "Bearer " + token} if token else {}), **(headers or {})})
    try:
        r = urllib.request.urlopen(req)
        d = r.read()
        return (r.status, d if raw else json.loads(d))
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


# --- unit: version logic
check("ver: 21.07 <= 21.07", versions.in_range("21.07", {"end_incl": "21.07"}))
check("ver: 22.01 not vulnerable", not versions.in_range("22.01", {"end_incl": "21.07"}))
check("ver: 2.14.1 in log4j range", versions.in_range("2.14.1", {"start": "2.0", "end_excl": "2.15.0"}))
check("ver: 2.17.1 fixed", not versions.in_range("2.17.1", {"start": "2.0", "end_excl": "2.15.0"}))
check("ver: 17.0.2+8 java vulnerable", versions.in_range("17.0.2+8", {"start": "17.0", "end_excl": "17.0.3"}))
check("ver: empty version never matches", not versions.in_range("", {"end_excl": "9"}))

tmp = tempfile.mkdtemp()
env = dict(os.environ, VULNWATCH_DB=os.path.join(tmp, "t.db"), PORT=str(PORT), VULNWATCH_QUIET="1", VULNWATCH_NO_UPDATES="1", SIGNUP_MODE="open")
mock = None
if os.environ.get("E2E_REMOTE"):        # same tests through the hosted-database client, in serverless mode
    mock = subprocess.Popen([sys.executable, os.path.join(ROOT, "tests", "mock_turso.py"), "18090", env["VULNWATCH_DB"]])
    env.update(TURSO_DATABASE_URL="http://127.0.0.1:18090", TURSO_AUTH_TOKEN="test", SERVERLESS="1")
    time.sleep(0.7)
srv = subprocess.Popen([sys.executable, os.path.join(ROOT, "server", "app.py")], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
try:
    for _ in range(50):
        try: urllib.request.urlopen(B + "/"); break
        except Exception: time.sleep(0.2)

    s, d = call("/api/signup", "POST", {"company": "Acme Corp", "email": "it@acme.com", "password": "supersecret1"})
    check("signup", s == 200 and d["slug"] == "acme-corp"); tok = d["token"]
    s, _ = call("/api/signup", "POST", {"company": "X", "email": "it@acme.com", "password": "supersecret1"})
    check("duplicate email rejected", s == 409)
    s, _ = call("/api/login", "POST", {"email": "it@acme.com", "password": "wrong-pass"})
    check("bad password rejected", s == 401)
    s, _ = call("/api/summary")
    check("unauthenticated API blocked", s == 401)

    s, d = call("/api/branding", "PUT", {"brand_name": "Acme Shield", "brand_color": "#ff5500", "logo_url": ""}, tok)
    check("branding update", s == 200 and d["tenant"]["brand_color"] == "#ff5500")
    s, d = call("/api/branding?slug=acme-corp")
    check("public branding", d["brand_name"] == "Acme Shield")
    s, _ = call("/api/branding", "PUT", {"brand_color": "red"}, tok)
    check("bad colour rejected", s == 400)

    s, d = call("/api/employees", "POST", {"emails": "priya@acme.com\nRaj Kumar <raj@acme.com>, bad-email, priya@acme.com"}, tok)
    check("invite 2, skip dup+invalid", len(d["invited"]) == 2 and len(d["skipped"]) == 2, d)
    s, emps = call("/api/employees", token=tok)
    priya = next(e for e in emps if e["email"] == "priya@acme.com")
    s, html = call(priya["enroll_url"].replace(B, ""), raw=True)
    check("enroll page branded", s == 200 and b"Acme Shield" in html)
    s, ps = call(f"/i/{priya['token']}.ps1", raw=True)
    check("install script has token", s == 200 and priya["token"].encode() in ps)

    s, _ = call("/api/agent/report", "POST", {"token": "nope", "software": []})
    check("bad agent token rejected", s == 401)
    report = {"token": priya["token"], "hostname": "ACME-LT-01", "os": "windows", "os_version": "Windows 11", "agent_version": "0.1.0",
              "software": [{"name": "7-Zip 21.07 (x64)", "version": "21.07"}, {"name": "Google Chrome", "version": "110.0.5481.100"},
                           {"name": "Apache Log4j Core", "version": "2.14.1"}, {"name": "Mozilla Firefox (x64 en-US)", "version": "133.0"},
                           {"name": "7-Zip", "version": "24.08"}, {"name": "Microsoft Edge", "version": "120.0"}]}
    s, d = call("/api/agent/report", "POST", report)
    check("report accepted", s == 200 and d["software"] == 6, d)
    for _ in range(40):
        s, f = call("/api/findings", token=tok)
        if f: break
        time.sleep(0.25)
    cves = {(x["software"], x["cve"]) for x in f}
    check("Chrome 110 flagged", ("Google Chrome", "CVE-2023-4863") in cves and ("Google Chrome", "CVE-2024-4671") in cves)
    check("Log4Shell flagged critical", any(x["cve"] == "CVE-2021-44228" and x["severity"] == "critical" for x in f))
    check("7-Zip 21.07 flagged", ("7-Zip 21.07 (x64)", "CVE-2022-29072") in cves)
    check("7-Zip 24.08 NOT flagged", not any(x["software"] == "7-Zip" for x in f))
    check("Firefox 133 NOT flagged", not any("Firefox" in x["software"] for x in f))
    check("sorted critical first", f[0]["severity"] == "critical")

    s, sm = call("/api/summary", token=tok)
    check("summary counts", sm["devices"] == 1 and sm["vulnerable_devices"] == 1 and sm["enrolled"] == 1 and sm["employees"] == 2, sm)
    s, outb = call("/api/outbox", token=tok)
    check("critical alert emailed", any("CRITICAL" in m["subject"] for m in outb))

    # re-report after "patching": findings must clear
    report["software"] = [{"name": "Google Chrome", "version": "130.0.6723.92"}, {"name": "7-Zip", "version": "24.08"}]
    call("/api/agent/report", "POST", report); time.sleep(1.2)
    s, f = call("/api/findings", token=tok)
    check("findings clear after update", f == [], f)

    # tenant isolation
    s, d2 = call("/api/signup", "POST", {"company": "Other Inc", "email": "it@other.com", "password": "supersecret1"})
    s, dv = call("/api/devices", token=d2["token"]); s2, ev = call("/api/employees", token=d2["token"])
    check("tenant isolation (devices/employees)", dv == [] and ev == [])
    s, _ = call(f"/api/devices/{1}", token=d2["token"])
    check("cross-tenant device 404", s == 404)

    s, csvb = call("/api/export/findings.csv", token=tok, raw=True)
    check("csv export", s == 200 and csvb.startswith(b"employee,"))

    # --- outdated / EOL / policy / timestamps
    report["software"] = [{"name": "Google Chrome", "version": "130.0.6723.92"}, {"name": "Python 3.8.10 (64-bit)", "version": "3.8.10"},
                          {"name": "qBittorrent", "version": "4.6.2"}, {"name": "AnyDesk", "version": "8.0"}, {"name": "Mozilla Firefox", "version": "9999.0"}]
    call("/api/agent/report", "POST", report)
    for _ in range(40):
        s, ov = call("/api/outdated", token=tok)
        if ov: break
        time.sleep(0.25)
    time.sleep(0.5)
    s, ov = call("/api/outdated", token=tok)
    kinds = {(o["software"], o["kind"]) for o in ov}
    check("Chrome 130 flagged outdated", ("Google Chrome", "outdated") in kinds, kinds)
    check("Python 3.8 flagged end-of-life", ("Python 3.8.10 (64-bit)", "eol") in kinds, kinds)
    check("Newer-than-latest not flagged", not any("Firefox" in k[0] for k in kinds))
    s, vi = call("/api/violations", token=tok)
    check("torrent + remote-access policy hits", {v["software"] for v in vi} == {"qBittorrent", "AnyDesk"}, vi)
    check("violations have timestamps", all(v["first_seen"] > 1_700_000_000 for v in vi))
    first = {v["software"]: v["first_seen"] for v in vi}
    time.sleep(1.1); call("/api/agent/report", "POST", report); time.sleep(1.2)
    s, vi2 = call("/api/violations", token=tok)
    check("first_seen preserved across rescans", {v["software"]: v["first_seen"] for v in vi2} == first)
    s, pol = call("/api/policies", token=tok)
    check("default policies seeded", len(pol) >= 5)
    s, _ = call("/api/policies", "POST", {"label": "Chrome ban", "keywords": "google chrome"}, tok); time.sleep(1.2)
    s, vi3 = call("/api/violations", token=tok)
    check("new rule re-evaluates existing devices", any(v["policy"] == "Chrome ban" for v in vi3))
    anyd = next(p for p in pol if "emote" in p["label"])
    call(f"/api/policies/{anyd['id']}", "PUT", {"enabled": 0}, tok); time.sleep(1.2)
    s, vi4 = call("/api/violations", token=tok)
    check("disabled rule stops flagging", not any(v["software"] == "AnyDesk" for v in vi4))
    s, sm = call("/api/summary", token=tok)
    check("summary has outdated/eol/violations/timeline", sm["eol"] >= 1 and sm["outdated"] >= 1 and sm["violations"] >= 2 and len(sm["timeline"]) >= 1, sm)
    s, csvb = call("/api/export/findings.csv", token=tok, raw=True)
    check("csv has all types + timestamps", all(k in csvb for k in (b"policy", b"end-of-life", b"outdated", b"UTC")))
    s, ed = call(f"/api/employees/{priya['id']}", token=tok)
    check("employee detail", len(ed["devices"]) == 1 and len(ed["violations"]) >= 1)
    s, dd = call("/api/devices", token=tok)
    check("device list counts", dd[0]["violations"] >= 1 and dd[0]["outdated"] >= 1)

    # --- MDM deploy key (no personal token)
    s, me_ = call("/api/me", token=tok); key = me_["tenant"]["deploy_key"]
    s, d = call("/api/agent/report", "POST", {"deploy_key": key, "user": "CORP\\\\jdoe", "hostname": "MDM-PC-7", "os": "windows", "software": [{"name": "7-Zip", "version": "19.00"}]})
    check("deploy-key report accepted", s == 200, d)
    s, emps = call("/api/employees", token=tok)
    check("managed employee auto-created from OS user", any(e["name"] == "jdoe" and e["managed"] for e in emps), emps)
    s, _ = call("/api/agent/report", "POST", {"deploy_key": "wrong", "user": "x", "hostname": "h", "software": []})
    check("wrong deploy key rejected", s == 401)
    s, me2 = call("/api/deploykey/rotate", "POST", {}, tok)
    s, _ = call("/api/agent/report", "POST", {"deploy_key": key, "user": "x", "hostname": "h", "software": []})
    check("rotated deploy key revoked", s == 401)

    # --- token rotation, installer, account security
    old_tok = priya["token"]
    call(f"/api/employees/{priya['id']}/rotate", "POST", {}, tok)
    s, _ = call("/api/agent/report", "POST", {**report, "token": old_tok})
    check("rotated employee token revoked", s == 401)
    s, cmdb = call(f"/i/{next(e for e in call('/api/employees', token=tok)[1] if e['email']=='raj@acme.com')['token']}.cmd", raw=True)
    check("windows .cmd installer", s == 200 and b"powershell" in cmdb)
    s, _ = call("/api/password", "POST", {"old": "bad", "new": "newpassword1"}, tok)
    check("password change needs current password", s == 403)
    s, _ = call("/api/password", "POST", {"old": "supersecret1", "new": "newpassword1"}, tok)
    check("password change", s == 200)
    s, _ = call("/api/login", "POST", {"email": "it@acme.com", "password": "newpassword1"})
    check("login with new password", s == 200)
    s, _ = call("/api/admins", "POST", {"email": "second@acme.com", "password": "secondpass1"}, tok)
    s, adm = call("/api/admins", token=tok)
    check("second admin added", len(adm) == 2)
    codes = [call("/api/login", "POST", {"email": "brute@acme.com", "password": "x" * 9})[0] for _ in range(10)]
    check("login rate-limited", codes[-1] == 429, codes)
    s, _ = call("/api/logout", "POST", {}, tok)
    s, _ = call("/api/summary", token=tok)
    check("logout invalidates session", s == 401)

    # --- super admin / platform
    s, pl = call("/api/platform")
    check("platform needs setup", pl["needs_setup"] is True and pl["allow_signup"] is True)
    s, _ = call("/api/super/setup", "POST", {"email": "root@vw.com", "password": "rootpassword1"}, headers={"X-Forwarded-For": "8.8.8.8"})
    check("setup blocked via proxy/tunnel", s == 403)
    s, _ = call("/api/super/setup", "POST", {"email": "root@vw.com", "password": "short"})
    check("setup needs strong password", s == 400)
    s, d = call("/api/super/setup", "POST", {"email": "root@vw.com", "password": "rootpassword1"})
    sa = d["token"]; check("super admin setup (localhost)", s == 200)
    s, _ = call("/api/super/setup", "POST", {"email": "x@vw.com", "password": "rootpassword1"})
    check("setup only once", s == 409)
    s, _ = call("/api/super/overview", token=tok)
    check("company token cannot use super API", s == 401)
    s, _ = call("/api/summary", token=sa)
    check("super token cannot use company API", s == 401)
    s, _ = call("/api/super/login", "POST", {"email": "root@vw.com", "password": "nope"})
    check("super bad password", s == 401)
    s, d = call("/api/super/login", "POST", {"email": "root@vw.com", "password": "rootpassword1"}); sa = d["token"]
    s, ov = call("/api/super/overview", token=sa)
    check("super overview counts all tenants", ov["tenants"] == 2 and ov["devices"] >= 1 and ov["cves"] > 0, ov)
    s, d = call("/api/super/tenants", "POST", {"company": "Globex", "email": "boss@globex.com", "password": "globexpass1"}, sa)
    check("super creates company", s == 200 and d["login_url"].endswith("/t/globex"), d)
    s, lg = call("/api/login", "POST", {"email": "boss@globex.com", "password": "globexpass1"})
    check("company admin can log in", s == 200 and lg["slug"] == "globex")
    s, ts = call("/api/super/tenants", token=sa); gid = next(t["id"] for t in ts if t["slug"] == "globex")
    call(f"/api/super/tenants/{gid}/status", "POST", {"status": "suspended"}, sa)
    s, _ = call("/api/login", "POST", {"email": "boss@globex.com", "password": "globexpass1"})
    check("suspended company cannot log in", s == 403)
    s, _ = call("/api/summary", token=lg["token"])
    check("suspended company session killed", s == 401)
    call(f"/api/super/tenants/{gid}/status", "POST", {"status": "active"}, sa)
    s, im = call(f"/api/super/tenants/{gid}/impersonate", "POST", {}, sa)
    s, m = call("/api/me", token=im["token"])
    check("open-as-company works", s == 200 and m["email"] == "boss@globex.com")
    call(f"/api/super/tenants/{gid}/reset-password", "POST", {"password": "resetpass99"}, sa)
    s, _ = call("/api/login", "POST", {"email": "boss@globex.com", "password": "resetpass99"})
    check("super resets company password", s == 200)
    s, lg2 = call("/api/login", "POST", {"email": "it@acme.com", "password": "newpassword1"}); tok = lg2["token"]
    s, emps = call("/api/employees", token=tok)
    call("/api/super/settings", "PUT", {"signup_mode": "closed", "public_url": "https://vw.example.org/"}, sa)
    s, _ = call("/api/signup", "POST", {"company": "Nope", "email": "n@n.com", "password": "nopenope1"})
    check("closed mode blocks signup", s == 403)
    s, _ = call("/api/super/settings", "PUT", {"public_url": "javascript:alert(1)"}, sa)
    check("bad public url rejected", s == 400)
    s, emps2 = call("/api/employees", token=tok)
    check("public URL used in invite links", all(e["enroll_url"].startswith("https://vw.example.org/enroll/") for e in emps2), emps2[:1])
    call("/api/super/settings", "PUT", {"signup_mode": "approval", "public_url": ""}, sa)
    # --- maker-checker: access requests
    s, pl = call("/api/platform"); check("platform reports approval mode", pl["signup_mode"] == "approval")
    s, d = call("/api/signup", "POST", {"company": "Initech", "email": "bill@initech.com", "password": "initechpass1", "note": "test"})
    check("signup becomes a pending request", s == 200 and d.get("pending") is True, d)
    s, _ = call("/api/signup", "POST", {"company": "Initech", "email": "bill@initech.com", "password": "initechpass1"})
    check("duplicate pending request rejected", s == 409)
    s, _ = call("/api/login", "POST", {"email": "bill@initech.com", "password": "initechpass1"})
    check("pending requester cannot log in", s == 401)
    s, rq = call("/api/super/requests", token=sa)
    check("super sees pending request", len(rq) == 1 and rq[0]["status"] == "pending" and "pw_hash" not in rq[0], rq)
    s, ov = call("/api/super/overview", token=sa); check("overview counts pending", ov["pending_requests"] == 1)
    s, _ = call("/api/super/requests", token=tok); check("company cannot see requests", s == 401)
    call("/api/signup", "POST", {"company": "Spammy", "email": "spam@x.com", "password": "spammypass1"})
    s, rq = call("/api/super/requests", token=sa)
    s, d = call(f"/api/super/requests/{next(r['id'] for r in rq if r['company']=='Initech')}/approve", "POST", {}, sa)
    check("approve creates the company", s == 200 and d["login_url"].endswith("/t/initech"), d)
    s, lg = call("/api/login", "POST", {"email": "bill@initech.com", "password": "initechpass1"})
    check("approved requester logs in with own password", s == 200 and lg["slug"] == "initech")
    s, _ = call(f"/api/super/requests/{next(r['id'] for r in rq if r['company']=='Initech')}/approve", "POST", {}, sa)
    check("cannot approve twice", s == 404)
    s, _ = call(f"/api/super/requests/{next(r['id'] for r in rq if r['company']=='Spammy')}/reject", "POST", {"reason": "spam"}, sa)
    s, _ = call("/api/login", "POST", {"email": "spam@x.com", "password": "spammypass1"})
    check("rejected requester cannot log in", s == 401)
    call("/api/super/settings", "PUT", {"signup_mode": "open"}, sa)
    import zipfile, io
    s, zb = call(f"/i/{emps[0]['token']}.zip", raw=True)
    zi = zipfile.ZipFile(io.BytesIO(zb)).infolist()[0]
    check("mac installer zip keeps executable bit", s == 200 and zi.filename.endswith(".command") and (zi.external_attr >> 16) & 0o111)
    s, _ = call("/api/super/jobs/latest", "POST", {}, sa)
    check("super can trigger data refresh job", s == 200)
    call(f"/api/super/tenants/{gid}", "DELETE", {}, sa)
    s, _ = call("/api/login", "POST", {"email": "boss@globex.com", "password": "resetpass99"})
    check("deleted company gone", s == 401)
    s, au = call("/api/super/audit", token=sa)
    check("audit log records actions", {"create_company", "suspended", "delete_company", "open_as_company"} <= {a["action"] for a in au}, au[:3])

    # real agent binary -> real server (no persistence: flags only)
    bins = [f for f in os.listdir(os.path.join(ROOT, "agent", "dist")) if "darwin-arm64" in f and sys.platform == "darwin"]
    if bins:
        r = subprocess.run([os.path.join(ROOT, "agent", "dist", bins[0]), "scan", "--server", B, "--token", next(e for e in emps if e["email"] == "raj@acme.com")["token"]], capture_output=True, text=True)
        check("real agent scan reports", r.returncode == 0 and "reported" in r.stdout, r.stderr)
        raj = next(e for e in emps if e["email"] == "raj@acme.com")
        s, dv = call("/api/devices", token=tok)
        mine = [d for d in dv if d["employee_id"] == raj["id"] and d["agent_version"] == "0.2.0"]
        check("agent health checks are stored", bool(mine) and "disk_encryption" in (mine[0]["checks"] or ""), dv[:1])
        call("/api/agent/report", "POST", {"token": raj["token"], "hostname": "CHK", "software": [], "checks": [{"id": "firewall", "status": "bad", "detail": "x"}, {"id": "<script>", "status": "bad"}, "junk"]})
        s, dv = call("/api/devices", token=tok)
        c = next(d for d in dv if d["hostname"] == "CHK")["checks"]
        check("unknown checks are dropped", "firewall" in c and "script" not in c, c)
finally:
    if mock: mock.terminate()
    srv.terminate()

print("\nALL PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
