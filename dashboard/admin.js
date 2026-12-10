// Super-admin console: manage companies (tenants) across the platform.
const $ = (s, r = document) => r.querySelector(s);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const dt = t => t ? new Date(t * 1000).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' }) : '—';
const ago = t => { if (!t) return 'never'; const s = Date.now() / 1000 - t; return s < 90 ? 'just now' : s < 5400 ? Math.round(s / 60) + ' min ago' : s < 129600 ? Math.round(s / 3600) + ' h ago' : Math.round(s / 86400) + ' d ago'; };
const S = { token: localStorage.sa_token || '', me: null, view: 'overview' };
document.documentElement.style.setProperty('--brand', '#b80a0d');

async function api(path, method = 'GET', body) {
  const r = await fetch('/api' + path, { method, headers: { 'Content-Type': 'application/json', ...(S.token ? { Authorization: 'Bearer ' + S.token } : {}) }, body: body ? JSON.stringify(body) : undefined });
  if (r.status === 401 && S.token) { localStorage.removeItem('sa_token'); S.token = ''; boot(); throw new Error('Session expired'); }
  const d = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(d.error || 'Request failed');
  return d;
}
function toast(m) { const t = document.createElement('div'); t.className = 'toast'; t.textContent = m; document.body.append(t); setTimeout(() => t.remove(), 3000); }

async function authScreen() {
  const p = await api('/platform');
  $('#root').innerHTML = `<div class="login"><div class="hero"><div class="logobox"><img src="/static/logo-full.png" alt="Workmate Secure 360"></div><h2>Know which laptop needs attention</h2><p>Vulnerable, outdated and unapproved software across your company, in one dashboard.</p><div class="chips"><span>Vulnerability checks</span><span>Outdated apps</span><span>Software policy</span></div></div><div class="pane"><div class="auth"><img class="logo" src="/static/mark.png" alt=""><h1>Platform admin</h1><div class="mute">${p.needs_setup ? 'First-time setup: create the super admin account' : 'Sign in to manage all companies'}</div>
    <form id="f"><label>Email</label><input name="email" type="email" required><label>Password${p.needs_setup ? ' (10+ characters)' : ''}</label><input name="password" type="password" minlength="${p.needs_setup ? 10 : 1}" required>
    <div class="err" id="err"></div><button class="btn" style="width:100%">${p.needs_setup ? 'Create super admin' : 'Sign in'}</button></form>
    ${p.needs_setup ? '<p class="mute">Setup only works from http://localhost on the server computer.</p>' : ''}</div></div></div>`;
  $('#f').onsubmit = async e => {
    e.preventDefault();
    try { const d = await api(p.needs_setup ? '/super/setup' : '/super/login', 'POST', Object.fromEntries(new FormData(e.target))); S.token = d.token; localStorage.sa_token = d.token; boot(); }
    catch (x) { $('#err').textContent = x.message; }
  };
}

const NAV = [['overview', 'Platform overview'], ['approvals', 'Approvals'], ['companies', 'Companies'], ['data', 'Threat data'], ['audit', 'Audit log'], ['settings', 'Settings']];
function shell() {
  const pend = S.pending || 0;
  $('#root').innerHTML = `<div class="shell"><nav><div class="brand"><img src="/static/mark.png" alt="">Workmate Secure 360<br>Admin</div>${NAV.map(([k, l]) => `<a data-v="${k}" class="${S.view === k ? 'on' : ''}">${l}${k === 'approvals' && pend ? ` <span class="pill critical" style="margin-left:6px">${pend}</span>` : ''}</a>`).join('')}
    <div class="sp"></div><small>${esc(S.me.email)}</small><a id="lo">Sign out</a></nav><main id="main"></main></div>`;
  document.querySelectorAll('nav a[data-v]').forEach(a => a.onclick = () => { S.view = a.dataset.v; shell(); });
  $('#lo').onclick = () => api('/super/logout', 'POST').catch(() => {}).finally(() => { localStorage.removeItem('sa_token'); S.token = ''; boot(); });
  const main = $('#main'); VIEWS[S.view](main).catch(e => main.innerHTML = `<div class="empty">${esc(e.message)}</div>`);
}
const statusPill = s => `<span class="pill ${s === 'active' ? 'ok' : 'critical'}">${esc(s)}</span>`;

const VIEWS = {
  async overview(el) {
    const o = await api('/super/overview');
    el.innerHTML = `<h2>Platform overview</h2>${o.pending_requests ? `<div class="card" style="margin-bottom:14px;border-color:var(--high)"><b>${o.pending_requests} access request${o.pending_requests > 1 ? 's' : ''} waiting for your approval.</b> Open <b>Approvals</b> in the menu.</div>` : ''}<div class="grid">
      <div class="card stat"><b>${o.active_tenants}<span style="font-size:14px;color:var(--mute)">/${o.tenants}</span></b><span>Active companies</span></div>
      <div class="card stat"><b>${o.employees}</b><span>Employees invited</span></div>
      <div class="card stat"><b>${o.devices}</b><span>Devices (${o.devices_24h} seen in 24h)</span></div>
      <div class="card stat"><b style="color:var(--crit)">${o.findings.critical}</b><span>Critical findings</span></div>
      <div class="card stat"><b style="color:var(--high)">${o.findings.high}</b><span>High findings</span></div>
      <div class="card stat"><b>${o.violations}</b><span>Policy violations</span></div>
      <div class="card stat"><b>${o.outdated}</b><span>Outdated apps</span></div></div>
      <div class="card"><b>Newest companies</b>${o.recent.length ? `<table style="border:0;margin-top:8px"><tr><th>Company</th><th>Admin</th><th>Devices</th><th>Created</th></tr>${o.recent.map(t => `<tr><td><b>${esc(t.name)}</b></td><td>${esc(t.admin_email)}</td><td>${t.devices}</td><td class="mute">${dt(t.created_at)}</td></tr>`).join('')}</table>` : '<div class="empty">No companies yet — create one under Companies.</div>'}</div>`;
  },

  async approvals(el) {
    const rs = await api('/super/requests'); S.pending = rs.filter(r => r.status === 'pending').length;
    const pend = rs.filter(r => r.status === 'pending'), done = rs.filter(r => r.status !== 'pending');
    el.innerHTML = `<h2>Approvals</h2><p class="mute">Companies that asked for access. Nothing is created until you approve: the requester is the maker, you are the checker.</p>
      <h3>Waiting for you (${pend.length})</h3>${pend.length ? `<table><tr><th>Company</th><th>Requested by</th><th>Note</th><th>From IP</th><th>When</th><th></th></tr>${pend.map(r => `<tr>
        <td><b>${esc(r.company)}</b></td><td>${esc(r.email)}</td><td class="mute">${esc(r.note)}</td><td class="mute">${esc(r.ip)}</td><td class="mute">${dt(r.created_at)}</td>
        <td style="white-space:nowrap"><button class="btn sm" data-ap="${r.id}">Approve</button> <button class="btn ghost sm" data-rj="${r.id}">Reject</button></td></tr>`).join('')}</table>` : '<div class="card empty">No pending requests 🎉</div>'}
      ${done.length ? `<h3 style="margin-top:22px">History</h3><table><tr><th>Company</th><th>Email</th><th>Decision</th><th>By</th><th>When</th></tr>${done.map(r => `<tr><td>${esc(r.company)}</td><td>${esc(r.email)}</td>
        <td><span class="pill ${r.status === 'approved' ? 'ok' : 'critical'}">${esc(r.status)}</span> <span class="mute">${esc(r.reason)}</span></td><td class="mute">${esc(r.decided_by)}</td><td class="mute">${dt(r.decided_at)}</td></tr>`).join('')}</table>` : ''}`;
    el.querySelectorAll('[data-ap]').forEach(b => b.onclick = async () => { try { const r = await api(`/super/requests/${b.dataset.ap}/approve`, 'POST'); toast('Approved - they can sign in at ' + r.login_url); } catch (e) { toast(e.message); } shell(); });
    el.querySelectorAll('[data-rj]').forEach(b => b.onclick = async () => { const why = prompt('Reason (optional):'); if (why === null) return; await api(`/super/requests/${b.dataset.rj}/reject`, 'POST', { reason: why }); shell(); });
  },

  async companies(el) {
    const ts = await api('/super/tenants'); const o = await api('/super/overview');
    el.innerHTML = `<div class="row sb"><h2>Companies</h2></div>
      <div class="card" style="margin-bottom:16px"><b>Create a company</b><p class="mute" style="margin:4px 0 8px">Creates the company and its first IT-admin login. Send them their sign-in link.</p>
      <div class="row"><input id="cn" placeholder="Company name" style="flex:1;min-width:160px"><input id="ce" type="email" placeholder="IT head email" style="flex:1;min-width:160px"><input id="cp" type="password" placeholder="Temporary password (8+)" style="flex:1;min-width:160px"><button class="btn" id="cc">Create</button></div><div id="cr" class="mute" style="margin-top:8px"></div></div>
      ${ts.length ? `<table><tr><th>Company</th><th>IT admin</th><th>Employees</th><th>Devices</th><th>Risk</th><th>Last report</th><th>Status</th><th></th></tr>${ts.map(t => `<tr>
        <td><b>${esc(t.name)}</b><br><span class="mute">/t/${esc(t.slug)}</span></td><td>${esc(t.admin_email)}</td><td>${t.employees}</td><td>${t.devices}</td>
        <td>${t.critical ? `<span class="pill critical">${t.critical} critical</span> ` : ''}${t.violations ? `<span class="pill kev">${t.violations} policy</span>` : ''}${!t.critical && !t.violations ? '<span class="pill ok">clean</span>' : ''}</td>
        <td>${ago(t.last_seen)}</td><td>${statusPill(t.status)}</td>
        <td style="white-space:nowrap"><button class="btn sm" data-open="${t.id}">Open as company</button> <button class="btn ghost sm" data-rst="${t.id}">Reset pw</button>
        <button class="btn ghost sm" data-sus="${t.id}" data-st="${t.status}">${t.status === 'active' ? 'Suspend' : 'Reactivate'}</button> <button class="btn ghost sm" data-del="${t.id}" data-n="${esc(t.name)}">Delete</button></td></tr>`).join('')}</table>` : '<div class="card empty">No companies yet.</div>'}`;
    $('#cc').onclick = async () => {
      try { const r = await api('/super/tenants', 'POST', { company: $('#cn').value, email: $('#ce').value, password: $('#cp').value });
        $('#cr').innerHTML = `✅ Created. Sign-in link to send: <code>${esc(r.login_url)}</code>`; setTimeout(() => VIEWS.companies(el), 3500); } catch (e) { $('#cr').textContent = e.message; }
    };
    el.querySelectorAll('[data-open]').forEach(b => b.onclick = async () => {
      const r = await api(`/super/tenants/${b.dataset.open}/impersonate`, 'POST'); localStorage.vw_token = r.token; window.open('/login', '_blank');
    });
    el.querySelectorAll('[data-rst]').forEach(b => b.onclick = async () => { const p = prompt('New password for this company’s admins (8+ characters):'); if (p) { try { await api(`/super/tenants/${b.dataset.rst}/reset-password`, 'POST', { password: p }); toast('Password reset'); } catch (e) { toast(e.message); } } });
    el.querySelectorAll('[data-sus]').forEach(b => b.onclick = async () => { await api(`/super/tenants/${b.dataset.sus}/status`, 'POST', { status: b.dataset.st === 'active' ? 'suspended' : 'active' }); VIEWS.companies(el); });
    el.querySelectorAll('[data-del]').forEach(b => b.onclick = async () => { if (prompt(`This permanently deletes ${b.dataset.n}, all its employees, devices and reports. Type DELETE to confirm:`) === 'DELETE') { await api('/super/tenants/' + b.dataset.del, 'DELETE'); VIEWS.companies(el); } });
  },

  async data(el) {
    const o = await api('/super/overview');
    const job = (k, label, desc) => { const j = o.jobs[k]; return `<div class="card"><b>${label}</b><p class="mute">${desc}</p><p>Last run: <b>${dt(o[k === 'ingest' ? 'last_ingest' : 'last_latest'])}</b></p>
      <button class="btn" data-job="${k}" ${j.running ? 'disabled' : ''}>${j.running ? 'Running…' : 'Run now'}</button>${j.log.length ? `<pre style="background:#0f172a;color:#e2e8f0;padding:10px;border-radius:8px;font-size:12px;margin-top:10px;white-space:pre-wrap">${esc(j.log.join('\n'))}</pre>` : ''}</div>`; };
    el.innerHTML = `<h2>Threat data</h2><div class="grid"><div class="card stat"><b>${o.cves}</b><span>CVEs in database</span></div><div class="card stat"><b>${o.products}</b><span>Products tracked</span></div><div class="card stat"><b>${o.latest_rows}</b><span>Latest-version records</span></div></div>
      <div class="two">${job('ingest', 'Refresh CVE data from NVD', 'Downloads known vulnerabilities for every tracked product and re-scans all devices. Takes several minutes (set NVD_API_KEY on the server to speed it up).')}
      ${job('latest', 'Refresh latest-version catalog', 'Fetches current releases to flag outdated and end-of-life software. Runs automatically every day.')}</div>`;
    el.querySelectorAll('[data-job]').forEach(b => b.onclick = async () => { await api('/super/jobs/' + b.dataset.job, 'POST'); toast('Started'); setTimeout(() => VIEWS.data(el), 800); });
    if (Object.values(o.jobs).some(j => j.running)) setTimeout(() => { if (S.view === 'data') VIEWS.data(el); }, 3000);
  },

  async audit(el) {
    const a = await api('/super/audit');
    el.innerHTML = `<h2>Audit log</h2>${a.length ? `<table><tr><th>When</th><th>Who</th><th>Action</th><th>Detail</th></tr>${a.map(r => `<tr><td class="mute">${dt(r.at)}</td><td>${esc(r.actor)}</td><td><b>${esc(r.action)}</b></td><td class="mute">${esc(r.detail)}</td></tr>`).join('')}</table>` : '<div class="card empty">Nothing yet.</div>'}`;
  },

  async settings(el) {
    const o = await api('/super/overview'), s = o.settings;
    el.innerHTML = `<h2>Settings</h2><div class="two"><div class="card"><b>New company signups</b><p class="mute">Who can get a company portal from the public home page.</p>
      <select id="su" style="width:100%;padding:9px;border-radius:8px;border:1px solid var(--line)"><option value="approval" ${s.signup_mode === 'approval' ? 'selected' : ''}>Request access — I approve each one (recommended)</option>
      <option value="closed" ${s.signup_mode === 'closed' ? 'selected' : ''}>Closed — only I create companies</option><option value="open" ${s.signup_mode === 'open' ? 'selected' : ''}>Open — anyone can create instantly</option></select></div>
      <div class="card"><b>Public URL</b><p class="mute">Address employees use to reach this server; it goes into every invite and installer. Leave blank to auto-detect (currently <code>${esc(s.detected_base)}</code>). Start a public link on your laptop with <code>./share.sh</code>.</p>
      <input id="pu" value="${esc(s.public_url)}" placeholder="https://your-name.trycloudflare.com"></div></div>
      <div style="margin:14px 0"><button class="btn" id="sv">Save settings</button></div>
      <div class="card" style="max-width:480px"><b>Change super-admin password</b><label>Current</label><input id="op" type="password"><label>New (10+ characters)</label><input id="np" type="password"><div style="margin-top:12px"><button class="btn" id="cpw">Update password</button></div></div>`;
    $('#sv').onclick = async () => { try { await api('/super/settings', 'PUT', { signup_mode: $('#su').value, public_url: $('#pu').value }); toast('Saved'); } catch (e) { toast(e.message); } };
    $('#cpw').onclick = async () => { try { await api('/super/password', 'POST', { old: $('#op').value, new: $('#np').value }); toast('Password updated'); } catch (e) { toast(e.message); } };
  },
};

async function boot() {
  if (!S.token) return authScreen();
  try { S.me = await api('/super/me'); S.pending = (await api('/super/overview')).pending_requests; shell(); } catch { authScreen(); }
}
boot();
