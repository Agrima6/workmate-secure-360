# Workmate Secure 360 – plain-English overview & pitch

## What it is
A small program (the "agent") sits on each employee laptop (Windows or Mac). Once a day it writes down which apps are installed
and their version numbers, and sends only that list to the company's IT head. The IT head sees one dashboard that says
**who is running risky, old or unwanted software, and what to do about it.** Nothing else is read: no files, emails, screen or browsing.

## How it is made (simple)
1. **Agent** (Go program, one small file per OS) – reads the list of installed apps, sends it over the internet to the server.
2. **Server** (Python + a database) – stores the lists per company and per employee. Each company's data is kept separate.
3. **Checker** – compares every app + version against:
   - a database of ~16,500 known security holes (CVEs from the US government's NVD), 
   - a list of the newest versions and "no longer supported" versions of common apps (updated daily),
   - the company's own "not allowed" list (torrent clients, crypto miners, remote-access tools...).
4. **Dashboards** – three levels: platform owner (you), company IT head, employee (just installs, then forgets).
5. **Alerts** – email to the IT head the moment something critical or forbidden shows up, plus a weekly summary.

## What it checks
| Check | Example | Why the business cares |
|---|---|---|
| Known vulnerabilities | Chrome 110 has an exploited bug; fix = update to 116+ | Attackers use exactly these old bugs to get in |
| Outdated software | Firefox is 5 versions behind | Easy risk to fix before it becomes a bug list |
| End-of-life software | Python 3.8 no longer gets security fixes | Will never be patched |
| Policy violations | qBittorrent, AnyDesk found on a laptop | Data leaks, malware, compliance |
| Every finding has a timestamp | "first detected 6 Dec, 1:50 pm" | Proof for audits, and shows how long a risk stayed open |

## Business pitch
- **Problem:** Most breaches use a known, already-fixed hole on a laptop nobody checked. IT heads in small and mid-size
  companies have no cheap way to see every laptop's software. Big tools (Qualys, Tenable, CrowdStrike) cost a lot and need security staff.
- **Solution:** Install-in-a-minute agent + a simple dashboard that answers "where are we at risk this week, and who must update what?"
- **Why now / why us:** white-label (the customer's logo and colours), employee-friendly and transparent, priced for companies of 20-500 people.
- **Who buys:** IT heads at factories, hospitals, schools, agencies, any company that must show security evidence (ISO 27001, SOC 2, DPDP).
- **Business model ideas:** per-device per-month price; resellers/MSPs use the white-label to serve many clients (the super-admin console is built for that).
- **Honest limits today:** it covers ~28 popular apps and the checks are a first version; it is not antivirus and does not block attacks, it
  tells you where you are exposed. Windows agent needs a real-PC test; installers need code-signing before wide rollout.
- **Demo story (3 minutes):** (1) open the demo company dashboard, (2) show a laptop with critical findings and the exact fix version,
  (3) show the "policy violation" for a torrent client, (4) invite an employee live and watch their device appear, (5) show the white-label settings and the super-admin console.
