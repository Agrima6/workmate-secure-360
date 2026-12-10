# VulnWatch — white-label vulnerability & outdated-software monitoring

An IT head signs up, brands their own portal, invites employees by email, employees install a tiny
agent, and the IT head sees **per-employee, per-device** lists of installed software with known CVEs,
severity and the version to upgrade to.

```
Employee laptop            VulnWatch server (Python, stdlib only)        IT head
 Go agent  ──HTTPS JSON──►  /api/agent/report ─► SQLite ─► matcher worker ─► Dashboard (branded)
 (name+version only)                                  ▲ CVE DB (seed JSON or NVD ingest)   + CSV, email alerts
```

## Quick start (your Mac)
1. **Double-click `Start VulnWatch.command`** (or `./run.sh`). It opens http://localhost:8080/admin.
2. **First time only:** create your **super admin** login there (works only on this computer).
3. In **Companies → Create a company**: company name + IT head email + temporary password. Or let people sign up at http://localhost:8080.
4. Open the company login (`/t/<company>`, or click **Open as company**), go to **Employees**, paste emails, send the links.
5. To let friends on other computers install it: **double-click `Share Publicly.command`** (or `./share.sh`). It prints a public
   `https://….trycloudflare.com` link. **Open the dashboard through that link** (company login and `/admin`) so every invite/installer
   points to it. Keep the window open while they install; Ctrl+C stops sharing. Needs `cloudflared` (`brew install cloudflared`).
   While shared, turn off *self-signup* in Admin → Settings if you do not want strangers creating companies.

```bash
./run.sh                       # server only, http://localhost:8080
python3 tests/demo_seed.py     # optional demo company: demo@acme.com / demo-password-1
python3 tests/e2e.py           # ~100 end-to-end checks (boots its own server + temp DB)
```

## Three levels
| Who | URL | Can do |
|---|---|---|
| **Super admin** (you) | `/admin` | all companies, create/suspend/delete, *open as company*, reset passwords, platform totals, refresh CVE/latest-version data, audit log, signup toggle, public URL |
| **Company IT head** | `/` or `/t/<slug>` | white-label portal, invite employees, devices, vulnerabilities, outdated, software policy, reports, team admins |
| **Employee** | personal `/enroll/<token>` link | installs the agent (Windows `.cmd` double-click · macOS `.zip` → right-click Open · or one-line command) |

## Flow
1. **Sign up** → tenant + admin (default software-policy rules are created). **Settings**: name, colour, logo, team admins, password.
2. **Employees**: paste emails → each gets a personal link `/enroll/<token>` (emailed, also copyable). Windows employees click
   *Download installer* (`.cmd`, double-click); macOS/Linux paste one line. The page tells them exactly what is collected.
3. **Managed laptops (Intune / Jamf / GPO)**: no per-person links; push the agent and run
   `vulnwatch-agent install --server URL --key <deploy key>` (key shown in Settings). Devices are filed under the OS username.
4. The agent schedules itself (Task Scheduler / launchd, per-user, no admin) and reports daily: installed apps + versions only.
5. The server's background worker produces, with **first-detected timestamps** that survive rescans:
   - **Vulnerabilities** (CVE, CVSS, known-exploited flag, version to upgrade to)
   - **Outdated / end-of-life** apps (latest-version catalog from endoflife.date, Google, GitHub; refreshed daily)
   - **Policy violations** (IT-defined keyword rules, e.g. torrent clients, miners, unapproved remote-access tools)
6. **Alerts**: new critical vulnerability and new policy violation → email IT; critical → email the employee; weekly summary digest.
7. **Dashboard**: Overview (+ recent detections timeline), Employees (per-person drawer), Devices, Vulnerabilities, Outdated, Software policy,
   Email log, Settings. **Print / save PDF report** and **CSV export** include every finding type with timestamps.

## Layout
- `server/` app.py (API+static), matcher.py, versions.py, db.py, mailer.py, ingest_nvd.py (CVEs), update_latest.py (latest versions)
- `agent/` Go source, `build.sh` → `agent/dist/*` for Windows/macOS/Linux · `dashboard/` vanilla JS SPA
- `data/` vuln_db.json (seed CVEs), latest_sources.json, latest_versions.json (offline snapshot), default_policies.json · `tests/`
- `Dockerfile`, `docker-compose.yml` for deployment

## Configuration (env vars)
`PORT`, `VULNWATCH_DB`, `BASE_URL` (public https URL used in invite links/scripts), `SMTP_HOST/PORT/USER/PASS/FROM`
(without SMTP, emails are kept in the *Email log* tab).

## Operations
```bash
python3 server/ingest_nvd.py [--api-key KEY]   # pull live CVEs from NVD for every product (slow without a key; run nightly)
python3 server/update_latest.py                # refresh latest-version catalog (the server also does this itself daily)
```
Add coverage by appending a product (`aliases` = regexes on the installed app name, `cpe` = NVD CPE prefix) to `data/vuln_db.json`
and, if there is a version feed, a line in `data/latest_sources.json`.

## Security built in
PBKDF2 password hashing, login rate-limiting (8 fails/10 min), 30-day session expiry + logout, password change signs out other sessions,
per-tenant data isolation on every query, revocable employee tokens ("New link"), rotatable deploy key, HTML-escaped UI, parameterised SQL,
policy keywords matched as plain substrings (no admin-supplied regex).

## Be aware — what is NOT production-ready yet
- **Windows agent compiles and mirrors the macOS logic that was tested here, but has not been run on a real Windows PC.** First step:
  `vulnwatch-agent-windows-amd64.exe dump` on Windows and check the list.
- **Unsigned binaries**: SmartScreen/AV will warn (the enroll page explains "Run anyway"). Buy an Authenticode cert + Apple Developer ID
  and sign before rollout. `.msi`/`.pkg` packaging and agent self-update are not built.
- **CVE matching**: name→product aliases and exact version ranges need tuning against real fleets (false positives/negatives). One CVE row is
  stored per product, so a CVE shared by two products is attributed to the first. Latest-version coverage is ~14 products.
- **Scale**: SQLite is fine for hundreds of devices; move to Postgres and put the server behind HTTPS (set `BASE_URL`) for production.
- **Consent / legal**: the agent is deliberately transparent (employees are told what is collected and can uninstall). Get a written policy
  per customer; do not repurpose it for covert monitoring.
