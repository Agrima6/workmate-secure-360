"""Fill a running server with a demo company + fake devices.
Usage: python3 tests/demo_seed.py [http://localhost:8080]   login: demo@workmatecheck.com / demo-password-1"""
import json, sys, urllib.request
B = (sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8080").rstrip("/")

def call(p, m="POST", b=None, t=None):
    r = urllib.request.Request(B + p, method=m, data=json.dumps(b).encode() if b is not None else None,
                               headers={"Content-Type": "application/json", **({"Authorization": "Bearer " + t} if t else {})})
    return json.load(urllib.request.urlopen(r))

try:
    r = call("/api/signup", b={"company": "Workmate Secure 360", "email": "demo@workmatecheck.com", "password": "demo-password-1"})
    if r.get("pending"): sys.exit("Signup needs approval: approve the Workmate Secure 360 request in /admin, or start the server with SIGNUP_MODE=open, then rerun.")
    t = r["token"]
except Exception: t = call("/api/login", b={"email": "demo@workmatecheck.com", "password": "demo-password-1"})["token"]
call("/api/branding", "PUT", {"brand_name": "Workmate Secure 360", "brand_color": "#b80a0d", "logo_url": ""}, t)
people = ["Priya Sharma", "Raj Kumar", "Anita Desai", "Vikram Singh", "Meera Nair"]
call("/api/employees", b={"emails": "\n".join(f"{p} <{p.split()[0].lower()}@workmatecheck.com>" for p in people)}, t=t)
base = [("Microsoft Edge", "131.0"), ("Slack", "4.41.97"), ("Notepad++", "8.6")]
bad = [[("Google Chrome", "110.0.5481.100"), ("7-Zip 21.07 (x64)", "21.07"), ("Apache Log4j Core", "2.14.1")],
       [("Zoom Workplace", "5.15.2"), ("WinRAR 6.11", "6.11"), ("VLC media player", "3.0.7.1")],
       [("Adobe Acrobat Reader DC", "22.003.20282"), ("Git", "2.40.0"), ("PuTTY release 0.78", "0.78")],
       [("Google Chrome", "131.0.6778.205"), ("7-Zip", "24.08"), ("qBittorrent", "4.6.2"), ("Python 3.9.13 (64-bit)", "3.9.13"), ("AnyDesk", "8.0.8")], [("Mozilla Firefox", "129.0"), ("Java(TM) SE Development Kit 17.0.2", "17.0.2")]]
def sample_checks(who):          # made-up health results so the demo report has something to show
    bad = {"Priya": {"firewall": "Off for: Public", "os_updates": "Last Windows update 96 days ago"}, "Vikram": {"disk_encryption": "BitLocker off", "remote_desktop": "Remote Desktop is on"},
           "Meera": {"restart_pending": "Restart needed to finish updates"}}.get(who.split()[0], {})
    return [{"id": i, "status": "bad" if i in bad else "ok", "detail": bad.get(i, "On")} for i in ("firewall", "antivirus", "disk_encryption", "os_updates", "restart_pending", "remote_desktop", "uac")]

for e, sw in zip(call("/api/employees", "GET", t=t)[::-1], bad):
    call("/api/agent/report", b={"token": e["token"], "hostname": e["name"].split()[0].upper() + "-LAPTOP", "os": "windows",
         "os_version": "Windows 11 23H2", "agent_version": "0.2.0", "checks": sample_checks(e["name"]), "software": [{"name": n, "version": v} for n, v in sw + base]})
print("seeded. Login at", B, "as demo@workmatecheck.com / demo-password-1")
