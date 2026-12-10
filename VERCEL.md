# Putting Workmate Secure 360 on Vercel

Vercel cannot keep a database file, so the online version uses **Turso** (hosted SQLite).
Without the `TURSO_DATABASE_URL` setting the app behaves as before: local file, `localhost`.

## You do (accounts and secrets)
1. Create an account at https://turso.tech, create a database, copy its **URL** and **token**.
2. Create an account at https://vercel.com.

## Then
```sh
# 1. fill the online database (once; asks for the super admin email and password)
export TURSO_DATABASE_URL=libsql://your-db.turso.io
export TURSO_AUTH_TOKEN=your-token
python3 server/cloud_setup.py

# 2. build the files Vercel serves directly
sh vercel_prepare.sh

# 3. deploy
npx vercel --prod
```
In the Vercel project settings add: `TURSO_DATABASE_URL`, `TURSO_AUTH_TOKEN`, `CRON_SECRET` (any long random text)
and `BASE_URL` (your Vercel address). Redeploy after adding them.

## Differences from the local version
- Matching happens while the laptop is reporting, not in the background.
- Daily jobs run once a day through Vercel Cron.
- "Refresh CVE data" is not available online. Refresh locally, then run `cloud_setup.py` again.
- The failed-login limit is counted per server instance, so it is weaker than on one machine.

## Not yet verified
Tested here against a stand-in for Turso's API (`E2E_REMOTE=1 python3 tests/e2e.py`).
Not yet run on real Vercel or real Turso. First scans may be slow because the server loads about
16,500 CVEs from the database after it has been idle.
