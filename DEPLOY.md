# Hosting VulnWatch publicly (always on)

**Quick/demo (free, laptop must stay on):** `./share.sh` → temporary https link (changes every run).

**Always-on (recommended for customers):** any host that runs a Docker container with a persistent disk:
1. Put this folder in a Git repo (GitHub). `Dockerfile` builds the Windows/Mac/Linux agents itself.
2. Create a web service from the repo on Railway / Render / Fly.io / a VPS (≈ $5–7/month).
   - Mount a persistent volume at `/data` (otherwise the database is lost on redeploy).
   - Env: `BASE_URL=https://your-domain` · optional `SMTP_HOST/PORT/USER/PASS/FROM` for real emails · `NVD_API_KEY` (free from nvd.nist.gov).
3. Open `https://your-domain/admin`. **Create the super admin first** — the first-time setup page only works from `localhost`,
   so on a hosted server create it via env: run once `docker exec` / shell:
   `python3 -c "import sys;sys.path.insert(0,'server');import db,app;c=db.init();c.execute('INSERT INTO superadmins(email,pw_hash,created_at) VALUES(?,?,?)',('you@example.com',app.hash_pw('choose-a-long-password'),db.now()));c.commit()"`
4. Signups default to **approval mode**: companies request access, you approve under Admin → Approvals.
