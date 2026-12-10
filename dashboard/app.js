const $ = (s, r = document) => r.querySelector(s);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const ago = t => { if (!t) return 'never'; const s = Date.now()/1000 - t; return s < 90 ? 'just now' : s < 5400 ? Math.round(s/60)+' min ago' : s < 129600 ? Math.round(s/3600)+' h ago' : Math.round(s/86400)+' d ago'; };
const dt = t => t ? new Date(t * 1000).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' }) : '—';
const state = { token: localStorage.vw_token || '', me: null, view: 'overview', brand: null };
const slugFromPath = (location.pathname.match(/^\/t\/([\w-]+)/) || [])[1];

async function api(path, method = 'GET', body) {
  const r = await fetch('/api' + path, { method, headers: { 'Content-Type': 'application/json', ...(state.token ? { Authorization: 'Bearer ' + state.token } : {}) }, body: body ? JSON.stringify(body) : undefined });
  if (r.status === 401 && state.token) { logout(); throw new Error('Session expired'); }
  const d = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(d.error || 'Request failed');
  return d;
}
function applyBrand(b) {
  state.brand = b; document.documentElement.style.setProperty('--brand', b?.brand_color || '#b80a0d');
  document.title = (b?.brand_name || 'Workmate Secure 360') + ' – Security';
}
function toast(m) { const t = document.createElement('div'); t.className = 'toast'; t.textContent = m; document.body.append(t); setTimeout(() => t.remove(), 2600); }
function logout() { localStorage.removeItem('vw_token'); state.token = ''; state.me = null; boot(); }
const pill = s => `<span class="pill ${esc(s)}">${esc(s)}</span>`;

// ---------- auth ----------
async function authScreen(mode = 'login') {
  let b = null;
  if (slugFromPath) { try { b = await api('/branding?slug=' + slugFromPath); } catch {} }
  applyBrand(b);
  const plat = await api('/platform').catch(() => ({ allow_signup: true }));
  if (mode === 'signup' && !plat.allow_signup) mode = 'login';
  $('#root').innerHTML = `<div class="login"><div class="hero"><div class="logobox"><img src="/static/logo-full.png" alt="Workmate Secure 360"></div><h2>Know which laptop needs attention</h2><p>Vulnerable, outdated and unapproved software across your company, in one dashboard.</p><div class="chips"><span>Vulnerability checks</span><span>Outdated apps</span><span>Software policy</span></div></div><div class="pane"><div class="auth"><img class="logo" src="${esc(b?.logo_url || '/static/mark.png')}" alt="">
    <h1>${esc(b?.brand_name || 'Workmate Secure 360')}</h1><div class="mute">${mode === 'login' ? 'Sign in to your security portal' : plat.signup_mode === 'approval' ? 'Request a portal for your company — the platform admin approves it' : 'Create your IT-admin portal'}</div>
    <form id="f">${mode === 'signup' ? '<label>Company name</label><input name="company" required>' : ''}
    <label>Work email</label><input name="email" type="email" required><label>Password</label><input name="password" type="password" minlength="8" required>
    ${mode === 'signup' && plat.signup_mode === 'approval' ? '<label>Note for the approver (optional)</label><input name="note" placeholder="e.g. 50-person factory in Pune">' : ''}
    <div class="err" id="err"></div><button class="btn" style="width:100%">${mode === 'login' ? 'Sign in' : plat.signup_mode === 'approval' ? 'Request access' : 'Create portal'}</button></form>
    <p class="mute" style="text-align:center">${mode === 'login' ? (plat.allow_signup ? `New company? <a href="#" id="sw">${plat.signup_mode === 'approval' ? 'Request access' : 'Create a portal'}</a>` : '') : `Have an account? <a href="#" id="sw">Sign in</a>`}</p></div></div></div>`;
  if ($('#sw')) $('#sw').onclick = e => { e.preventDefault(); authScreen(mode === 'login' ? 'signup' : 'login'); };
  $('#f').onsubmit = async e => {
    e.preventDefault();
    try {
      const d = await api(mode === 'login' ? '/login' : '/signup', 'POST', Object.fromEntries(new FormData(e.target)));
      if (d.pending) { $('#f').innerHTML = `<div class="card" style="margin-top:14px;border-color:var(--ok)"><b>✅ Request sent</b><p class="mute">${esc(d.message)}</p></div>`; return; }
      state.token = d.token; localStorage.vw_token = d.token; boot();
    } catch (x) { $('#err').textContent = x.message; }
  };
}

// ---------- shell ----------
const NAV = [['overview','Overview'],['employees','Employees'],['devices','Devices'],['vulns','Vulnerabilities'],['outdated','Outdated software'],['policy','Software policy'],['alerts','Email log'],['settings','Settings']];
const ico = p => `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">${p}</svg>`;
const ICON = {
  overview: '<rect x="3" y="3" width="7" height="9"/><rect x="14" y="3" width="7" height="5"/><rect x="14" y="12" width="7" height="9"/><rect x="3" y="16" width="7" height="5"/>',
  employees: '<circle cx="9" cy="8" r="4"/><path d="M2 21c0-4 3-6 7-6s7 2 7 6M17 4a4 4 0 010 8M22 21c0-3-1-5-4-6"/>',
  devices: '<rect x="4" y="5" width="16" height="11" rx="1"/><path d="M2 20h20"/>',
  vulns: '<path d="M12 2l8 3v6c0 5-3.500 9-8 11-4.500-2-8-6-8-11V5zM12 8v5M12 16.500v.1"/>',
  outdated: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l4 2"/>',
  policy: '<circle cx="12" cy="12" r="9"/><path d="M5.600 5.600l12.800 12.800"/>',
  alerts: '<rect x="3" y="5" width="18" height="14" rx="2"/><path d="M3 7l9 7 9-7"/>',
  settings: '<path d="M4 7h10M18 7h2M4 17h2M10 17h10"/><circle cx="16" cy="7" r="2"/><circle cx="8" cy="17" r="2"/>',
  out: '<path d="M9 21H5V3h4M16 17l5-5-5-5M21 12H9"/>',
};
function shell() {
  const t = state.me.tenant;
  $('#root').innerHTML = `<div class="shell"><nav><div class="brand"><img src="${esc(t.logo_url || '/static/mark.png')}" alt="">${esc(t.brand_name)}</div>
    ${NAV.map(([k, l]) => `<a data-v="${k}" class="${state.view === k ? 'on' : ''}">${ico(ICON[k])}${l}</a>`).join('')}<div class="sp"></div>
    <small>${esc(state.me.email)}</small><a id="lo">${ico(ICON.out)}Sign out</a></nav><main id="main"></main></div>`;
  document.querySelectorAll('nav a[data-v]').forEach(a => a.onclick = () => { state.view = a.dataset.v; shell(); });
  $('#lo').onclick = () => { api('/logout', 'POST').catch(() => {}).finally(logout); };
  const main = $('#main'); VIEWS[state.view](main).catch(e => main.innerHTML = `<div class="empty">${esc(e.message)}</div>`);
}

// ---------- shared: device health and "what to do" grouping ----------
const CHECKS = {
  firewall: ['Firewall', 'Turn the firewall on'], antivirus: ['Antivirus', 'Switch on antivirus protection'],
  disk_encryption: ['Disk encryption', 'Turn on BitLocker / FileVault'], os_updates: ['System updates', 'Install pending system updates'],
  restart_pending: ['Pending restart', 'Restart the computer'], remote_desktop: ['Remote Desktop', 'Turn off Remote Desktop if not needed'],
  uac: ['Account control', 'Turn User Account Control on'], gatekeeper: ['Gatekeeper', 'Turn Gatekeeper on'],
  sip: ['System protection', 'Re-enable System Integrity Protection'], auto_update: ['Automatic updates', 'Turn on automatic update checks'],
};
const checksOf = d => { try { return JSON.parse(d.checks || '[]'); } catch { return []; } };
const issuesOf = d => checksOf(d).filter(c => c.status === 'bad');
const SEVS = ['critical', 'high', 'medium', 'low'];
const newer = (a, b) => !a || (b && b.localeCompare(a, undefined, { numeric: true }) > 0) ? b : a;
// One entry per application and version instead of one row per CVE.
function groupApps(findings) {
  const m = new Map();
  for (const r of findings) {
    const k = r.software + '\u0000' + r.version;
    const g = m.get(k) || m.set(k, { software: r.software, version: r.version, fix: '', exploited: 0, first: r.first_seen, count: { critical: 0, high: 0, medium: 0, low: 0 }, who: new Map(), cves: new Map() }).get(k);
    g.fix = newer(g.fix, r.fixed_in); g.first = Math.min(g.first, r.first_seen); g.who.set(r.device_id, `${r.employee} (${r.hostname})`);
    if (!g.cves.has(r.cve)) { g.cves.set(r.cve, r); g.count[r.severity]++; g.exploited += r.exploited ? 1 : 0; }
  }
  return [...m.values()].sort((a, b) => !!b.exploited - !!a.exploited || b.count.critical - a.count.critical || b.count.high - a.count.high || b.cves.size - a.cves.size);
}
const worst = g => SEVS.find(k => g.count[k]) || 'low';
const action = g => g.fix ? `Update to <b>${esc(g.fix)}</b> or newer` : 'Update to the latest version';
const riskPills = g => `${g.count.critical ? `<span class="pill critical">${g.count.critical} critical</span> ` : ''}${g.count.high ? `<span class="pill high">${g.count.high} high</span> ` : ''}${g.count.medium + g.count.low ? `<span class="pill mute">${g.count.medium + g.count.low} other</span> ` : ''}${g.exploited ? '<span class="pill kev">being attacked</span>' : ''}`;
const cveRows = g => [...g.cves.values()].sort((a, b) => b.exploited - a.exploited || b.cvss - a.cvss).slice(0, 10).map(r => `<p style="margin:8px 0">${pill(r.severity)} <b>${esc(r.cve)}</b> <span class="mute">${esc(r.summary)}</span></p>`).join('');
const appRows = (groups, showWho) => `<table><tr><th>Application</th><th>Risk</th>${showWho ? '<th>Who has it</th>' : ''}<th>What to do</th></tr>${groups.map(g => `<tr>
  <td><b>${esc(g.software)}</b><br><span class="mute">v${esc(g.version)}</span></td>
  <td>${riskPills(g)}<details><summary class="mute">Show the ${g.cves.size > 10 ? 'top 10 of ' + g.cves.size.toLocaleString() : g.cves.size} security flaw${g.cves.size > 1 ? 's' : ''}</summary>${cveRows(g)}</details></td>
  ${showWho ? `<td>${[...g.who.values()].map(esc).join('<br>')}</td>` : ''}<td>${action(g)}<br><span class="mute">First seen ${dt(g.first)}</span></td></tr>`).join('')}</table>`;
const healthTable = d => { const c = checksOf(d); return c.length ? `<table>${c.sort((a, b) => (a.status !== 'bad') - (b.status !== 'bad')).map(k => `<tr><td><b>${esc(CHECKS[k.id]?.[0] || k.id)}</b></td>
  <td>${k.status === 'ok' ? '<span class="pill ok">ok</span>' : k.status === 'bad' ? '<span class="pill critical">needs fixing</span>' : '<span class="pill mute">could not check</span>'}</td><td>${esc(k.detail)}${k.status === 'bad' ? `<br><span class="mute">${esc(CHECKS[k.id]?.[1] || '')}</span>` : ''}</td></tr>`).join('')}</table>` : '<div class="card empty">No health data yet. The employee needs the latest agent (use their link to install again).</div>'; };

// ---------- views ----------
const VIEWS = {
  async overview(el) {
    const s = await api('/summary'); const max = Math.max(1, ...Object.values(s.severity));
    const colors = { critical: 'var(--crit)', high: 'var(--high)', medium: 'var(--med)', low: 'var(--low)' };
    const tmax = Math.max(1, ...s.trend.map(t => t.devices));
    el.innerHTML = `<div class="row sb"><h2>Security overview</h2><button class="btn ghost" id="print">Print / save PDF report</button></div><div class="grid">
      <div class="card stat"><b>${s.devices}</b><span>Devices reporting</span></div>
      <div class="card stat"><b style="color:${s.vulnerable_devices ? 'var(--crit)' : 'var(--ok)'}">${s.vulnerable_devices}</b><span>Devices at risk</span></div>
      <div class="card stat"><b>${s.enrolled}/${s.employees}</b><span>Employees enrolled</span></div>
      <div class="card stat"><b style="color:${s.stale_devices ? 'var(--high)' : 'inherit'}">${s.stale_devices}</b><span>Not seen in 3 days</span></div>
      <div class="card stat"><b style="color:${s.outdated ? 'var(--med)' : 'inherit'}">${s.outdated}</b><span>Outdated apps</span></div>
      <div class="card stat"><b style="color:${s.eol ? 'var(--high)' : 'inherit'}">${s.eol}</b><span>End-of-life apps</span></div>
      <div class="card stat"><b style="color:${s.violations ? 'var(--crit)' : 'inherit'}">${s.violations}</b><span>Policy violations</span></div></div>
      <div class="two"><div class="card"><b>Open findings by severity</b><div class="bars">${Object.entries(s.severity).map(([k, v]) =>
        `<div class="b"><span>${k}</span><i style="width:${v / max * 70}%;background:${colors[k]}"></i><b>${v}</b></div>`).join('')}</div></div>
      <div class="card"><b>Most widespread vulnerable software</b>${s.top_software.length ? `<table style="border:0;margin-top:8px">${s.top_software.map(t =>
        `<tr><td style="padding:6px 0">${esc(t.name)} <span class="mute">${esc(t.version)}</span></td><td style="padding:6px 0">${pill(t.severity)}</td><td style="padding:6px 0">${t.devices} device${t.devices > 1 ? 's' : ''}</td></tr>`).join('')}</table>` : '<div class="empty">Nothing vulnerable found 🎉</div>'}</div></div>
      <div class="card" style="margin-top:14px"><b>Recent detections</b>${s.timeline.length ? `<table style="border:0;margin-top:8px">${s.timeline.map(t =>
        `<tr><td style="padding:6px 0;white-space:nowrap" class="mute">${dt(t.at)}</td><td style="padding:6px 8px">${t.type === 'policy' ? '<span class="pill kev">policy</span>' : pill(t.sev)}</td><td style="padding:6px 0">${esc(t.what)}<br><span class="mute">${esc(t.employee)} · ${esc(t.hostname)}</span></td></tr>`).join('')}</table>` : '<div class="empty">No detections yet.</div>'}</div>
      <div class="card" style="margin-top:14px"><b>Devices scanned per day (last 30 days)</b>${s.trend.length ? `<div class="spark">${s.trend.map(t =>
        `<div title="${t.day}: ${t.devices} scanned, ${t.vulnerable} at risk" style="height:${t.devices / tmax * 100}%;${t.vulnerable ? 'background:var(--brand)' : ''}"></div>`).join('')}</div>
        <div class="mute" style="margin-top:6px">Green = no device at risk that day · Accent colour = at-risk devices found</div>` : '<div class="empty">No scans yet. Invite employees to get started.</div>'}</div>`;
    el.querySelector('#print').onclick = printReport;
  },

  async employees(el) {
    const list = await api('/employees');
    const local = ['localhost', '127.0.0.1'].includes(location.hostname);
    el.innerHTML = `<h2>Employees</h2>${local ? `<div class="card" style="margin-bottom:14px;border-color:var(--high)"><b>⚠ You are on localhost.</b> Install links created here only work on this computer. To invite people on other computers, start a public link with <code>./share.sh</code> and open this dashboard through the https address it prints (or ask your platform admin to set the Public URL).</div>` : ''}<div class="card" style="margin-bottom:18px"><b>Invite employees</b>
      <p class="mute" style="margin:4px 0 8px">One email per line (or comma-separated). Optionally <code>Name &lt;email&gt;</code>. Each gets a personal install link. If a company antivirus blocks the install, their link page also offers a <b>no-install</b> option: they send you a small file and you click <b>Import file</b>.</p>
      <textarea id="em" rows="3" placeholder="priya@company.com&#10;Raj Kumar <raj@company.com>"></textarea><div class="row" style="margin-top:10px"><button class="btn" id="inv">Send invites</button><span id="res" class="mute"></span></div></div>
      ${list.length ? `<table><tr><th>Employee</th><th>Status</th><th>Devices</th><th>Findings</th><th>Last seen</th><th></th></tr>${list.map(e => `<tr>
        <td><a href="#" data-emp="${e.id}"><b>${esc(e.name)}</b></a> ${e.managed ? '<span class="pill mute">managed</span>' : ''}<br><span class="mute">${esc(e.email)}</span></td>
        <td>${e.enrolled ? '<span class="pill ok">installed</span>' : '<span class="pill mute">invited</span>'}</td><td>${e.devices}</td>
        <td>${e.findings ? `<b style="color:var(--crit)">${e.findings}</b>` : '0'}</td><td>${ago(e.last_seen)}</td>
        <td style="white-space:nowrap"><button class="btn ghost sm" data-copy="${esc(e.enroll_url)}">Copy link</button> <button class="btn ghost sm" data-imp="${e.id}" title="Upload the file the employee sent from the no-install script">Import file</button> ${e.managed ? '' : `<button class="btn ghost sm" data-re="${e.id}">Resend</button> <button class="btn ghost sm" data-rot="${e.id}" title="Revoke old link and issue a new one">New link</button>`} <button class="btn ghost sm" data-del="${e.id}">Remove</button></td></tr>`).join('')}</table>`
        : '<div class="card empty">No employees yet.</div>'}`;
    $('#inv').onclick = async () => {
      const r = await api('/employees', 'POST', { emails: $('#em').value });
      toast(`${r.invited.length} invited${r.skipped.length ? `, ${r.skipped.length} skipped` : ''}`); VIEWS.employees(el);
    };
    el.querySelectorAll('[data-copy]').forEach(b => b.onclick = () => { navigator.clipboard.writeText(b.dataset.copy); toast('Install link copied'); });
    el.querySelectorAll('[data-imp]').forEach(b => b.onclick = () => {
      const f = document.createElement('input'); f.type = 'file'; f.accept = '.json'; f.onchange = async () => {
        try {
          const d = JSON.parse((await f.files[0].text()).replace(/^\uFEFF/, '')); const emp = list.find(x => x.id == b.dataset.imp);
          if (!Array.isArray(d.software)) throw new Error('This is not a software-list file');
          await api('/agent/report', 'POST', { token: emp.token, hostname: d.hostname, os: d.os, os_version: d.os_version, user: d.user, agent_version: 'offline-file', software: d.software, checks: d.checks });
          toast(`Imported ${d.software.length} programs from ${d.hostname}`); setTimeout(() => VIEWS.employees(el), 1500);
        } catch (e) { toast(e.message || 'Could not read that file'); }
      }; f.click();
    });
    el.querySelectorAll('[data-emp]').forEach(a => a.onclick = ev => { ev.preventDefault(); employeeDrawer(a.dataset.emp); });
    el.querySelectorAll('[data-rot]').forEach(b => b.onclick = async () => { if (confirm('Revoke the old install link? Their agent will stop reporting until reinstalled with the new link.')) { await api(`/employees/${b.dataset.rot}/rotate`, 'POST'); toast('New link issued'); VIEWS.employees(el); } });
    el.querySelectorAll('[data-re]').forEach(b => b.onclick = async () => { await api(`/employees/${b.dataset.re}/resend`, 'POST'); toast('Invite resent'); });
    el.querySelectorAll('[data-del]').forEach(b => b.onclick = async () => { if (confirm('Remove employee and their devices?')) { await api('/employees/' + b.dataset.del, 'DELETE'); VIEWS.employees(el); } });
  },

  async devices(el) {
    const ds = await api('/devices');
    el.innerHTML = `<h2>Devices</h2>${ds.length ? `<table><tr><th>Employee</th><th>Device</th><th>OS</th><th>Software</th><th>Risk</th><th>Last scan</th></tr>${ds.map(d => `<tr class="click" data-id="${d.id}">
      <td><b>${esc(d.employee)}</b><br><span class="mute">${esc(d.email)}</span></td><td>${esc(d.hostname)}</td><td>${esc(d.os)} <span class="mute">${esc(d.os_version)}</span></td><td>${d.software_count}</td>
      <td>${d.critical ? `<span class="pill critical">${d.critical} critical</span> ` : ''}${d.high ? `<span class="pill high">${d.high} high</span> ` : ''}${d.findings ? '' : '<span class="pill ok">clean</span>'}${d.findings && !d.critical && !d.high ? `<span class="pill medium">${d.findings} lower</span>` : ''}${issuesOf(d).length ? ` <span class="pill high">${issuesOf(d).length} setting${issuesOf(d).length > 1 ? 's' : ''} to fix</span>` : ''}${d.violations ? ` <span class="pill kev">${d.violations} policy</span>` : ''}${d.outdated ? ` <span class="pill mute">${d.outdated} outdated</span>` : ''}</td>
      <td>${ago(d.last_seen)}</td></tr>`).join('')}</table>` : '<div class="card empty">No devices have reported yet.</div>'}`;
    el.querySelectorAll('tr.click').forEach(r => r.onclick = () => deviceDrawer(r.dataset.id));
  },

  async vulns(el) {
    const f = await api('/findings');
    el.innerHTML = `<div class="row sb"><h2>Vulnerabilities</h2><button class="btn ghost" id="csv">Export CSV (every flaw)</button></div>
      <p class="mute" style="margin:-8px 0 14px">One row per application. Updating it clears all of its flaws.</p>
      <div class="row" style="margin-bottom:12px"><input id="flt" placeholder="Filter by employee, software or CVE…" style="max-width:360px"><select id="sv"><option value="">All severities</option><option>critical</option><option>high</option><option>medium</option><option>low</option></select></div><div id="tb"></div>`;
    const draw = () => {
      const q = $('#flt').value.toLowerCase(), sv = $('#sv').value;
      const groups = groupApps(f.filter(r => (!sv || r.severity === sv) && (r.employee + r.software + r.cve + r.hostname).toLowerCase().includes(q)));
      $('#tb').innerHTML = groups.length ? appRows(groups, true) : '<div class="card empty">No matching findings.</div>';
    };
    $('#flt').oninput = $('#sv').onchange = draw; draw();
    $('#csv').onclick = async () => {
      const r = await fetch('/api/export/findings.csv', { headers: { Authorization: 'Bearer ' + state.token } });
      const a = document.createElement('a'); a.href = URL.createObjectURL(await r.blob()); a.download = 'security-report.csv'; a.click();
    };
  },

  async outdated(el) {
    const o = await api('/outdated');
    el.innerHTML = `<h2>Outdated &amp; end-of-life software</h2><p class="mute">Versions older than the latest release (or a release line the vendor no longer supports), from a continuously refreshed catalog of common business apps.</p>
      ${o.length ? `<table><tr><th>Type</th><th>Software</th><th>Installed</th><th>Latest</th><th>Employee / device</th><th>First detected</th></tr>${o.map(r => `<tr>
        <td>${r.kind === 'eol' ? '<span class="pill critical">end-of-life</span>' : '<span class="pill medium">outdated</span>'}</td><td><b>${esc(r.software)}</b></td><td>${esc(r.installed)}</td><td><b>${esc(r.latest)}</b></td>
        <td>${esc(r.employee)}<br><span class="mute">${esc(r.hostname)}</span></td><td class="mute">${dt(r.first_seen)}</td></tr>`).join('')}</table>` : '<div class="card empty">Everything tracked is up to date 🎉</div>'}`;
  },

  async policy(el) {
    const [ps, vs] = await Promise.all([api('/policies'), api('/violations')]);
    el.innerHTML = `<h2>Software policy</h2><p class="mute">Define apps your company does not allow. The agent reads the installed-applications list, so a match appears here with the time it was first seen. It never inspects files, downloads folders or browsing.</p>
      <table style="margin-bottom:18px"><tr><th>Rule</th><th>Keywords (matched in app name)</th><th>Hits</th><th></th></tr>${ps.map(p => `<tr>
        <td><b>${esc(p.label)}</b><br><span class="mute">${esc(p.category)}</span></td><td class="mute">${esc(p.keywords)}</td><td>${p.hits}</td>
        <td style="white-space:nowrap"><button class="btn ghost sm" data-tg="${p.id}" data-en="${p.enabled}">${p.enabled ? 'Disable' : 'Enable'}</button> <button class="btn ghost sm" data-rm="${p.id}">Delete</button></td></tr>`).join('')}</table>
      <div class="card" style="margin-bottom:18px"><b>Add a rule</b><div class="row" style="margin-top:8px"><input id="pl" placeholder="Rule name, e.g. Games" style="max-width:240px"><input id="pk" placeholder="keywords, comma separated: steam, epic games" style="flex:1"><button class="btn" id="pa">Add</button></div></div>
      <h3>Violations (${vs.length})</h3>${vs.length ? `<table><tr><th>Software</th><th>Rule</th><th>Employee / device</th><th>First detected</th></tr>${vs.map(r => `<tr><td><b>${esc(r.software)}</b><br><span class="mute">v${esc(r.version)}</span></td>
        <td><span class="pill kev">${esc(r.policy)}</span></td><td>${esc(r.employee)}<br><span class="mute">${esc(r.hostname)}</span></td><td class="mute">${dt(r.first_seen)}</td></tr>`).join('')}</table>` : '<div class="card empty">No violations 🎉</div>'}`;
    $('#pa').onclick = async () => { try { await api('/policies', 'POST', { label: $('#pl').value, keywords: $('#pk').value }); toast('Rule added'); setTimeout(() => VIEWS.policy(el), 600); } catch (e) { toast(e.message); } };
    el.querySelectorAll('[data-rm]').forEach(b => b.onclick = async () => { await api('/policies/' + b.dataset.rm, 'DELETE'); VIEWS.policy(el); });
    el.querySelectorAll('[data-tg]').forEach(b => b.onclick = async () => { await api('/policies/' + b.dataset.tg, 'PUT', { enabled: b.dataset.en === '1' ? 0 : 1 }); toast('Updated'); setTimeout(() => VIEWS.policy(el), 600); });
  },

  async alerts(el) {
    const o = await api('/outbox');
    el.innerHTML = `<h2>Email log</h2><p class="mute">Invites and critical alerts. Messages are delivered when SMTP is configured on the server (see README); otherwise they are kept here.</p>
      ${o.length ? `<table><tr><th>To</th><th>Subject</th><th>When</th><th>Delivered</th></tr>${o.map(m => `<tr><td>${esc(m.to_email)}</td><td><b>${esc(m.subject)}</b><br><span class="mute" style="white-space:pre-wrap">${esc(m.body.slice(0, 300))}</span></td><td>${ago(m.created_at)}</td><td>${m.sent ? '✅' : '—'}</td></tr>`).join('')}</table>` : '<div class="card empty">Nothing yet.</div>'}`;
  },

  async settings(el) {
    const t = state.me.tenant, team = await api('/admins');
    const cmd = `vulnwatch-agent install --server ${location.origin} --key ${t.deploy_key}`;
    el.innerHTML = `<h2>Settings</h2><div class="two"><div class="card"><b>White-label branding</b><label>Portal name</label><input id="bn" value="${esc(t.brand_name)}">
      <label>Accent colour</label><input id="bc" type="color" value="${esc(t.brand_color)}" style="height:42px;padding:3px"><label>Logo URL (optional)</label><input id="bl" value="${esc(t.logo_url || '')}" placeholder="https://…/logo.png">
      <p class="mute">Employees see this on their invite and install page. Branded sign-in: <code>${location.origin}/t/${esc(t.slug)}</code></p><button class="btn" id="sv">Save</button></div>
      <div class="card"><b>Silent rollout for managed laptops (Intune / Jamf / Group Policy)</b>
      <p class="mute">No personal links needed: push the agent and run this once per machine. Devices are filed under the logged-in OS username. Keep this key secret.</p><code style="display:block;word-break:break-all;padding:10px">${esc(cmd)}</code>
      <div class="row" style="margin-top:10px"><button class="btn ghost sm" id="cp">Copy command</button><button class="btn ghost sm" id="rk">Regenerate key</button></div></div></div>
      <div class="two" style="margin-top:14px"><div class="card"><b>Admins</b><table style="border:0;margin:8px 0">${team.map(a => `<tr><td style="padding:5px 0">${esc(a.email)}</td><td style="padding:5px 0;text-align:right">${a.email === state.me.email ? '<span class="mute">you</span>' : `<button class="btn ghost sm" data-da="${a.id}">Remove</button>`}</td></tr>`).join('')}</table>
      <div class="row"><input id="ae" placeholder="new admin email" style="flex:1"><input id="ap" type="password" placeholder="password (8+)" style="flex:1"><button class="btn sm" id="aa">Add</button></div></div>
      <div class="card"><b>Change password</b><label>Current</label><input id="op" type="password"><label>New (8+ characters)</label><input id="np" type="password"><div style="margin-top:12px"><button class="btn" id="cpw">Update password</button></div></div></div>`;
    $('#sv').onclick = async () => { state.me = await api('/branding', 'PUT', { brand_name: $('#bn').value, brand_color: $('#bc').value, logo_url: $('#bl').value }); applyBrand(state.me.tenant); toast('Saved'); shell(); };
    $('#cp').onclick = () => { navigator.clipboard.writeText(cmd); toast('Copied'); };
    $('#rk').onclick = async () => { if (confirm('Existing rollouts using the old key will stop reporting. Continue?')) { state.me = await api('/deploykey/rotate', 'POST'); shell(); } };
    $('#aa').onclick = async () => { try { await api('/admins', 'POST', { email: $('#ae').value, password: $('#ap').value }); VIEWS.settings(el); } catch (e) { toast(e.message); } };
    el.querySelectorAll('[data-da]').forEach(b => b.onclick = async () => { await api('/admins/' + b.dataset.da, 'DELETE'); VIEWS.settings(el); });
    $('#cpw').onclick = async () => { try { await api('/password', 'POST', { old: $('#op').value, new: $('#np').value }); toast('Password updated'); $('#op').value = $('#np').value = ''; } catch (e) { toast(e.message); } };
  },
};

function detailTables(d) {
  const groups = groupApps(d.findings);
  const f = groups.length ? `<h3>Apps to update (${groups.length})</h3>${appRows(groups, false)}` : '<h3>Apps to update</h3><div class="card empty">No known vulnerabilities 🎉</div>';
  const o = d.outdated.length ? `<h3>Outdated / end-of-life (${d.outdated.length})</h3><table>${d.outdated.map(r => `<tr><td>${r.kind === 'eol' ? '<span class="pill critical">end-of-life</span>' : '<span class="pill medium">outdated</span>'}</td><td>${esc(r.software)}</td><td>${esc(r.installed)} → <b>${esc(r.latest)}</b></td><td class="mute">${dt(r.first_seen)}</td></tr>`).join('')}</table>` : '';
  const v = d.violations.length ? `<h3>Policy violations (${d.violations.length})</h3><table>${d.violations.map(r => `<tr><td><span class="pill kev">${esc(r.policy)}</span></td><td>${esc(r.software)} v${esc(r.version)}</td><td class="mute">${dt(r.first_seen)}</td></tr>`).join('')}</table>` : '';
  return f + o + v;
}
function drawer(html) { const m = document.createElement('div'); m.className = 'modal'; m.innerHTML = `<div class="drawer">${html}</div>`; m.onclick = e => { if (e.target === m || e.target.dataset.x) m.remove(); }; document.body.append(m); }

async function employeeDrawer(id) {
  const d = await api('/employees/' + id);
  drawer(`<div class="row sb"><h2 style="margin:0">${esc(d.employee.name)}</h2><button class="btn ghost sm" data-x="1">Close</button></div><p class="mute">${esc(d.employee.email)} · ${d.devices.length} device(s)</p>
    ${d.devices.map(x => `<div class="card" style="margin-bottom:8px"><b>${esc(x.hostname)}</b> <span class="mute">${esc(x.os)} ${esc(x.os_version)} · user ${esc(x.username || '?')}<br>Installed ${dt(x.first_seen)} · last scan ${dt(x.last_seen)}</span></div><h3>Device health: ${esc(x.hostname)}</h3>${healthTable(x)}`).join('') || '<div class="card empty">Has not installed the agent yet.</div>'}${detailTables(d)}`);
}

async function printReport() {
  const w = window.open('', '_blank');
  const [s, f, o, v, devs] = await Promise.all([api('/summary'), api('/findings'), api('/outdated'), api('/violations'), api('/devices')]);
  const t = state.me.tenant, groups = groupApps(f);
  const row = (...c) => `<tr>${c.map(x => `<td>${x}</td>`).join('')}</tr>`;
  const table = (head, rows) => rows.length ? `<table><tr>${head.map(h => `<th>${h}</th>`).join('')}</tr>${rows.join('')}</table>` : '<p class="none">Nothing to report.</p>';
  const counts = g => [g.count.critical && `<b class="r">${g.count.critical} critical</b>`, g.count.high && `${g.count.high} high`, g.count.medium + g.count.low && `${g.count.medium + g.count.low} other`, g.exploited && '<b class="r">being attacked now</b>'].filter(Boolean).join(', ');
  const urgent = new Set(f.filter(r => r.severity === 'critical' || r.exploited).map(r => r.device_id));
  const unhealthy = devs.filter(d => issuesOf(d).length), checked = devs.filter(d => checksOf(d).length);
  const people = devs.map(d => {
    const apps = groupApps(f.filter(r => r.device_id === d.id)), old = o.filter(r => r.device_id === d.id), bad = issuesOf(d), pol = v.filter(r => r.device_id === d.id);
    const todo = [
      ...apps.slice(0, 8).map(g => `Update <b>${esc(g.software)}</b> ${esc(g.version)} → ${esc(g.fix || 'latest')} <span class="m">(${counts(g)})</span>`),
      ...old.filter(r => !apps.some(g => g.software === r.software)).map(r => `Update <b>${esc(r.software)}</b> ${esc(r.installed)} → ${esc(r.latest)} <span class="m">(${r.kind === 'eol' ? 'no longer supported' : 'outdated'})</span>`),
      ...bad.map(c => `${esc(CHECKS[c.id]?.[1] || c.id)} <span class="m">(${esc(c.detail)})</span>`),
      ...pol.map(r => `Remove <b>${esc(r.software)}</b> <span class="m">(not allowed: ${esc(r.policy)})</span>`),
    ];
    return `<div class="p"><h3>${esc(d.employee)} <span class="m">· ${esc(d.hostname)} · ${esc(d.os_version)} · last scan ${dt(d.last_seen)}</span></h3>${todo.length ? `<ul>${todo.map(x => `<li>${x}</li>`).join('')}</ul>${apps.length > 8 ? `<p class="m">+ ${apps.length - 8} more apps with flaws</p>` : ''}` : '<p class="none">No action needed.</p>'}</div>`;
  });
  w.document.write(`<!doctype html><meta charset="utf-8"><title>${esc(t.brand_name)} security report</title><style>
    body{font:12.5px/1.5 system-ui,sans-serif;color:#1a1a22;max-width:900px;margin:28px auto;padding:0 20px}h1{font-size:23px;margin:0}header{display:flex;gap:14px;align-items:center;border-bottom:3px solid ${esc(t.brand_color)};padding-bottom:12px}header img{height:48px}
    h2{font-size:16px;margin:28px 0 8px;color:${esc(t.brand_color)}}h3{font-size:13.5px;margin:0 0 4px}table{border-collapse:collapse;width:100%}th,td{border:1px solid #ddd;padding:6px 8px;text-align:left;vertical-align:top}th{background:#f6f2f2;font-size:11px;text-transform:uppercase}
    .k{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin:12px 0}.k div{border:1px solid #ddd;border-radius:8px;padding:10px}.k b{display:block;font-size:22px}.m{color:#6b6b76;font-weight:400}.r{color:#b80a0d}.none{color:#15803d}.p{border:1px solid #ddd;border-radius:8px;padding:10px 14px;margin-bottom:10px;break-inside:avoid}ul{margin:4px 0;padding-left:18px}tr{break-inside:avoid}@media print{body{margin:0}}</style>
    <header><img src="${esc(t.logo_url || location.origin + '/static/mark.png')}" alt=""><div><h1>${esc(t.brand_name)} · Security report</h1><span class="m">Generated ${new Date().toLocaleString()}</span></div></header>
    <h2>1. Summary</h2><p><b>${urgent.size} of ${devs.length} devices need urgent action</b> (a critical flaw, or one attackers are already using).</p>
    <div class="k"><div><b>${groups.length}</b>apps with security flaws</div><div><b>${s.outdated + s.eol}</b>outdated or unsupported apps</div><div><b>${checked.length ? unhealthy.length : '–'}</b>devices with unsafe settings</div><div><b>${s.violations}</b>policy violations</div></div>
    <h2>2. Fix these first</h2>${table(['#', 'Application', 'Devices', 'Risk', 'What to do'], groups.slice(0, 10).map((g, i) => row(i + 1, `<b>${esc(g.software)}</b><br><span class="m">v${esc(g.version)}</span>`, g.who.size, counts(g), action(g))))}
    <h2>3. Device health</h2>${table(['Employee', 'Device', 'Settings to fix', 'Passed'], devs.map(d => { const c = checksOf(d); return row(esc(d.employee), esc(d.hostname), !c.length ? '<span class="m">Not checked yet</span>' : issuesOf(d).map(k => `<b class="r">${esc(CHECKS[k.id]?.[0] || k.id)}</b>: ${esc(k.detail)}`).join('<br>') || '<span class="none">None</span>', c.length ? `${c.filter(k => k.status === 'ok').length} of ${c.length}` : '–'); }))}
    <h2>4. Action list by employee</h2>${people.join('') || '<p>No devices yet.</p>'}
    <p class="m">The full list of every security flaw is in the dashboard under Vulnerabilities, Export CSV. Matches are made from application names and versions and should be confirmed before disciplinary or audit use.</p>`);
  w.document.close(); setTimeout(() => w.print(), 600);
}

async function deviceDrawer(id) {
  const d = await api('/devices/' + id);
  drawer(`<div class="row sb"><h2 style="margin:0">${esc(d.device.hostname)}</h2><button class="btn ghost sm" data-x="1">Close</button></div>
    <p class="mute">${esc(d.device.employee)} · ${esc(d.device.os)} ${esc(d.device.os_version)} · agent ${esc(d.device.agent_version)}<br>First seen ${dt(d.device.first_seen)} · last scan ${dt(d.device.last_seen)}</p><h3>Device health</h3>${healthTable(d.device)}${detailTables(d)}
    <details style="margin-top:22px"><summary><b>All installed software (${d.software.length})</b></summary><table><tr><th>Name</th><th>Version</th><th>Publisher</th><th></th></tr>${d.software.map(s => `<tr><td>${esc(s.name)}</td><td>${esc(s.version)}</td><td class="mute">${esc(s.publisher)}</td><td>${s.findings ? `<span class="pill critical">${s.findings}</span>` : ''}</td></tr>`).join('')}</table></details>`);
}

async function boot() {
  if (!state.token) return authScreen(location.search === '?signup' ? 'signup' : 'login');
  try { state.me = await api('/me'); applyBrand(state.me.tenant); shell(); } catch { if (state.token) logout(); else authScreen(); }
}
boot();
