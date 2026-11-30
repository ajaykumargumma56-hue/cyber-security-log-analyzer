const $ = (s, r = document) => r.querySelector(s);
const csrf = $('meta[name=csrf]').content;
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
let A = new URLSearchParams(location.search).get('a') || '';
const qs = o => new URLSearchParams(Object.fromEntries(Object.entries(o).filter(([, v]) => v !== '' && v != null))).toString();
const sevBadge = s => s ? `<span class="sev sev-${esc(s)}">${esc(s)}</span>` : '';
const SEVC = {Critical: '#ff3b5c', High: '#ff8a3d', Medium: '#ffd23f', Low: '#2cb5ff'};
const fmtSize = n => n > 1048576 ? (n / 1048576).toFixed(2) + ' MB' : (n / 1024).toFixed(1) + ' KB';
function toast(msg, type = 'danger') { const d = document.createElement('div'); d.className = `alert alert-${type}`; d.textContent = msg; $('#flash').append(d); setTimeout(() => d.remove(), 7000); }
async function api(url, opt = {}) {
  opt.headers = {...(opt.headers || {}), 'X-CSRF-Token': csrf};
  const r = await fetch(url, opt); const d = await r.json().catch(() => ({error: 'Unexpected server response.'}));
  if (!r.ok) throw new Error(d.error || 'Request failed.'); return d;
}
function count(el, n) { let c = 0; const st = Math.max(1, Math.ceil(n / 40)); const t = setInterval(() => { c = Math.min(n, c + st); el.textContent = c.toLocaleString(); if (c >= n) clearInterval(t); }, 20); }
Chart.defaults.color = '#9fb3c8'; Chart.defaults.borderColor = 'rgba(120,160,200,.12)';
const charts = {};
function draw(id, cfg) { const el = document.getElementById(id); if (!el) return; charts[id]?.destroy(); cfg.options = {maintainAspectRatio: false, ...(cfg.options || {})}; charts[id] = new Chart(el, cfg); }
function renderCharts(s) {
  const a = s.analysis;
  draw('cPie', {type: 'pie', data: {labels: ['Normal', 'Suspicious'], datasets: [{data: [a.normal, a.suspicious], backgroundColor: ['#00ff9c', '#ff3b5c'], borderWidth: 0}]}});
  draw('cBar', {type: 'bar', data: {labels: s.categories.map(c => c.category), datasets: [{label: 'Events', data: s.categories.map(c => c.n), backgroundColor: ['#ff3b5c', '#ff8a3d', '#ffd23f', '#2cb5ff', '#00ff9c', '#a78bfa', '#f472b6']}]}, options: {plugins: {legend: {display: false}}, scales: {y: {beginAtZero: true}}}});
  draw('cLine', {type: 'line', data: {labels: s.timeline.map(t => t.b), datasets: [
    {label: 'Normal', data: s.timeline.map(t => t.normal), borderColor: '#00ff9c', backgroundColor: 'rgba(0,255,156,.12)', fill: true, tension: .35},
    {label: 'Suspicious', data: s.timeline.map(t => t.suspicious), borderColor: '#ff3b5c', backgroundColor: 'rgba(255,59,92,.15)', fill: true, tension: .35}]}, options: {scales: {y: {beginAtZero: true}}}});
}
function ipRows(s, risk) {
  $('#ips').innerHTML = s.top_ips.map(i => risk
    ? `<tr><td>${esc(i.ip)}</td><td><div class="risk"><i style="width:${i.risk}%"></i></div><small>${i.risk}</small></td><td>${sevBadge(i.threat === 'High' ? 'High' : i.threat === 'Medium' ? 'Medium' : 'Low')}</td></tr>`
    : `<tr><td>${esc(i.ip)}</td><td>${i.events}</td><td>${i.suspicious}</td><td>${i.risk}</td><td>${sevBadge(i.threat)}</td></tr>`).join('');
}
async function dashboard() {
  const s = await api('/api/summary?' + qs({a: A}));
  if (s.empty) { $('#empty').classList.remove('d-none'); $('#main').classList.add('d-none'); return; }
  const a = s.analysis; $('#src').textContent = `Source: ${a.filename} · analyzed ${a.created_at} UTC`;
  count($('#s-total'), a.total); count($('#s-normal'), a.normal); count($('#s-sus'), a.suspicious); count($('#s-crit'), a.critical);
  renderCharts(s); ipRows(s, false);
  $('#timeline').innerHTML = s.recent.map(e => `<li style="--c:${SEVC[e.severity]}"><b>${esc(e.ts)}</b> ${sevBadge(e.severity)}<br>${esc(e.category)} from ${esc(e.ip)}</li>`).join('') || '<li>No suspicious events.</li>';
}
function logTable(defaultLabel = '', sort = '') {
  let page = 1; const body = $('#logBody'); if (defaultLabel) $('#label').value = defaultLabel;
  async function load() {
    const d = await api('/api/logs?' + qs({a: A, q: $('#q').value, label: $('#label').value, page, per: 20, sort}));
    body.innerHTML = d.rows.map(r => `<tr data-id="${r.id}" class="${r.label === 'Suspicious' ? 'row-sus' : ''}"><td>${esc(r.ts)}</td><td>${esc(r.ip)}</td><td>${esc(r.account)}</td><td>${esc(r.event)}</td><td>${r.status || '-'}</td><td class="lab-${esc(r.label)}">${esc(r.label)}</td><td>${r.score}</td></tr>`).join('') || '<tr><td colspan="7" class="text-center text-muted py-4">No logs match.</td></tr>';
    $('#pageInfo').textContent = `Page ${d.page}/${d.pages} · ${d.total} logs`; $('#prev').disabled = page <= 1; $('#next').disabled = page >= d.pages; window._pages = d.pages;
  }
  let t; $('#q').oninput = () => { clearTimeout(t); t = setTimeout(() => { page = 1; load().catch(e => toast(e.message)); }, 300); };
  $('#label').onchange = () => { page = 1; load().catch(e => toast(e.message)); };
  $('#prev').onclick = () => { page--; load(); }; $('#next').onclick = () => { page++; load(); };
  body.onclick = async e => {
    const tr = e.target.closest('tr[data-id]'); if (!tr) return;
    try {
      const r = await api('/api/log/' + tr.dataset.id);
      $('#logDetail').innerHTML = Object.entries({Time: r.ts, 'Source IP': r.ip, User: r.account, Event: r.event, Status: r.status, Result: r.label, 'Anomaly score': r.score, Category: r.category || '-', Severity: r.severity || '-', Message: r.message}).map(([k, v]) => `<dt class="col-sm-3">${k}</dt><dd class="col-sm-9 text-break">${esc(v)}</dd>`).join('');
      new bootstrap.Modal(document.getElementById('logModal')).show();
    } catch (er) { toast(er.message); }
  };
  return load;
}
function uploadPage() {
  const input = $('#file'), drop = $('#drop'), go = $('#go'); let file = null;
  const pick = f => {
    if (!f) return; const ext = f.name.split('.').pop().toLowerCase();
    if (!['txt', 'csv', 'json'].includes(ext)) return toast('Only .txt, .csv and .json files are allowed.');
    if (f.size > 5 * 1048576) return toast('File exceeds the 5 MB limit.');
    file = f; go.disabled = false; const i = $('#fileInfo'); i.classList.remove('d-none');
    i.innerHTML = `<b>File:</b> ${esc(f.name)} &nbsp; <b>Type:</b> ${ext.toUpperCase()} &nbsp; <b>Size:</b> ${fmtSize(f.size)}`;
  };
  drop.onclick = () => input.click(); drop.onkeydown = e => { if (e.key === 'Enter') input.click(); };
  input.onchange = () => pick(input.files[0]);
  drop.ondragover = e => { e.preventDefault(); drop.classList.add('over'); }; drop.ondragleave = () => drop.classList.remove('over');
  drop.ondrop = e => { e.preventDefault(); drop.classList.remove('over'); pick(e.dataTransfer.files[0]); };
  const bar = (p, txt) => { $('#progWrap').classList.remove('d-none'); $('#prog').style.width = p + '%'; $('#prog').textContent = Math.round(p) + '%'; $('#stage').textContent = txt; };
  async function show(d) {
    A = d.id; $('#result').classList.remove('d-none');
    $('#resCards').innerHTML = [['File', d.filename, 'blue'], ['Records', d.total, 'blue'], ['Normal', d.normal, 'green'], ['Suspicious', d.suspicious, 'orange'], ['Alerts', d.alerts, 'red']].map(([l, v, c]) => `<div class="col-6 col-md"><div class="panel stat ${c}"><div class="lbl">${l}</div><div class="fs-5 fw-bold text-break">${esc(v)}</div></div></div>`).join('');
    $('#resLinks').innerHTML = ['dashboard', 'threats', 'alerts', 'reports'].map(p => `<a class="btn btn-sm btn-outline-info" href="/${p}?a=${d.id}">${p[0].toUpperCase() + p.slice(1)} &rarr;</a>`).join('');
    await logs();
  }
  const logs = logTable();
  go.onclick = () => {
    const fd = new FormData(); fd.append('file', file); go.disabled = true;
    const x = new XMLHttpRequest(); x.open('POST', '/api/upload'); x.setRequestHeader('X-CSRF-Token', csrf);
    x.upload.onprogress = e => e.lengthComputable && bar(e.loaded / e.total * 60, 'Uploading...');
    x.upload.onload = () => bar(70, 'Parsing logs & running ML analysis...');
    x.onload = async () => {
      let d = {}; try { d = JSON.parse(x.responseText); } catch (e) { d = {error: 'Unexpected server response.'}; }
      go.disabled = false;
      if (x.status !== 200) { bar(0, ''); $('#progWrap').classList.add('d-none'); return toast(d.error || 'Upload failed.'); }
      bar(100, 'Analysis complete.'); show(d).catch(e => toast(e.message));
    };
    x.onerror = () => { go.disabled = false; toast('Network error during upload.'); }; x.send(fd);
  };
  $('#sample').onclick = async () => {
    try { bar(60, 'Analyzing demo dataset...'); const d = await api('/api/sample', {method: 'POST'}); bar(100, 'Analysis complete.'); await show(d); }
    catch (e) { toast(e.message); }
  };
}
async function threats() {
  const s = await api('/api/summary?' + qs({a: A}));
  if (s.empty) { $('#model').innerHTML = 'No analysis yet. <a href="/upload">Upload logs</a> first.'; return; }
  $('#model').textContent = `Model: ${s.analysis.model} · File: ${s.analysis.filename}`;
  renderCharts(s); ipRows(s, true); await logTable('Suspicious', 'score')();
}
async function alerts() {
  let sev = '';
  async function load() {
    const d = await api('/api/alerts?' + qs({a: A, severity: sev}));
    $('#alertBody').innerHTML = d.rows.map(r => `<tr><td class="text-nowrap">${esc(r.alert_id)}</td><td class="text-nowrap">${esc(r.ts)}</td><td>${esc(r.ip)}</td><td>${esc(r.event_type)}</td><td>${sevBadge(r.severity)}</td><td class="td-desc">${esc(r.description)}</td><td class="td-desc">${esc(r.action)}</td></tr>`).join('') || '<tr><td colspan="7" class="text-center text-muted py-4">No alerts found. Upload and analyze logs first.</td></tr>';
  }
  $('#sevFilter').onclick = e => { const b = e.target.closest('button'); if (!b) return; document.querySelectorAll('#sevFilter button').forEach(x => x.classList.remove('active')); b.classList.add('active'); sev = b.dataset.sev; load().catch(er => toast(er.message)); };
  await load();
}
async function reports() {
  const s = await api('/api/summary?' + qs({a: A})); if (s.empty) return;
  const a = s.analysis; $('#rep').classList.remove('d-none');
  $('#sum').innerHTML = `<b>${esc(a.filename)}</b><br>Total logs: ${a.total}<br>Normal: ${a.normal}<br>Suspicious: ${a.suspicious}<br>Critical events: ${a.critical}<br>Alerts: ${Object.values(s.severity).reduce((x, y) => x + y, 0)} events across ${sevList(s.severity)}`;
  renderCharts(s);
}
const sevList = o => Object.entries(o).map(([k, v]) => `${k}: ${v}`).join(', ') || 'none';
document.addEventListener('DOMContentLoaded', () => {
  const p = document.body.dataset.page, fn = {dashboard, upload: uploadPage, threats, alerts, reports}[p];
  if (fn) Promise.resolve().then(fn).catch(e => toast(e.message));
});
