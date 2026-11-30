'use strict';

// ---------------------------------------------------------------- plumbing
const TAURI = window.__TAURI__;
const invoke = (cmd, args) => TAURI.core.invoke(cmd, args);
const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
// Every string that came from the file system or registry goes through esc().
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const ltr = (s) => '‎' + esc(s) + '‎';

const CATS = [
  { key: 'threat', label: 'Threats', empty: 'No known malware found.' },
  { key: 'suspicious', label: 'Suspicious', empty: 'Nothing suspicious found.' },
  { key: 'startup', label: 'Startup items', empty: 'Startup items were not checked in this scan.' },
  { key: 'program', label: 'Programs', empty: 'Installed programs were not checked in this scan.' },
  { key: 'junk', label: 'Junk files', empty: 'No junk files found.' },
  { key: 'duplicate', label: 'Duplicates', empty: 'No duplicate files found (or duplicate search was off).' },
  { key: 'large_file', label: 'Large files', empty: 'No very large files found (or the check was off).' },
];
const CAT_LABEL = Object.fromEntries(CATS.map((c) => [c.key, c.label]));

const ACTIONS = {
  quarantine: { label: 'Quarantine', confirm: true },
  recycle: { label: 'Move to Recycle Bin', confirm: true },
  delete: { label: 'Delete permanently', confirm: true, danger: true },
  clean: { label: 'Clean', confirm: true },
  uninstall: { label: 'Uninstall…', confirm: true },
  remove_startup_entry: { label: 'Disable at startup', confirm: true },
  verify_defender: { label: 'Check with Defender' },
  open_location: { label: 'Show in Explorer' },
  ignore: { label: 'Ignore', confirm: true },
};
const BULK_ACTIONS = ['quarantine', 'clean', 'recycle', 'remove_startup_entry', 'ignore'];
const STATUS = {
  quarantined: 'Quarantined', recycled: 'In Recycle Bin', deleted: 'Deleted', cleaned: 'Cleaned',
  partially_cleaned: 'Partly cleaned', uninstall_started: 'Uninstaller started', removed: 'Removed from startup', ignored: 'Ignored',
};
const PHASES = {
  preparing: 'Preparing…', files: 'Checking files…', duplicates: 'Comparing possible duplicates…',
  startup: 'Checking startup items…', programs: 'Listing installed programs…', reviewing: 'Reviewing findings…', done: 'Finishing up…',
};
const SIG = { signed: ['Valid signature', 'ok'], unsigned: ['Not signed', 'warn'], invalid: ['Broken signature', 'warn'], untrusted: ['Untrusted signature', 'warn'], unknown: ['Signature unknown', ''] };
const MODE_DEFAULTS = {
  quick: { threats: 1, streams: 1, startup: 1, programs: 1, junk: 1, duplicates: 0, large: 0 },
  full: { threats: 1, streams: 1, startup: 1, programs: 1, junk: 1, duplicates: 0, large: 1 },
  custom: { threats: 1, streams: 1, startup: 0, programs: 0, junk: 1, duplicates: 1, large: 1 },
};

const state = {
  env: null,
  report: null,
  cat: 'threat',
  selected: null,
  checked: new Set(),
  filter: '',
  flaggedOnly: false,
  folders: [],
  scanning: false,
  busy: false,
  memberSel: new Map(),
  defender: new Map(),
};

// ---------------------------------------------------------------- formatting
function bytes(n) {
  n = Number(n || 0);
  const u = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return i === 0 ? `${n} B` : `${n.toFixed(n < 10 ? 1 : 0)} ${u[i]}`;
}
const num = (n) => Number(n || 0).toLocaleString();
function dur(ms) {
  const s = Math.floor(ms / 1000), h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60), r = s % 60;
  return h ? `${h}:${String(m).padStart(2, '0')}:${String(r).padStart(2, '0')}` : `${m}:${String(r).padStart(2, '0')}`;
}
const when = (secs) => (secs ? new Date(secs * 1000).toLocaleString() : '—');
const sevPill = (s) => `<span class="sev sev-${esc(s)}">${esc(s)}</span>`;
const fname = (p) => String(p || '').split(/[\\/]/).pop();

function toast(msg, isError = false) {
  const t = document.createElement('div');
  t.className = 'toast' + (isError ? ' error' : '');
  t.textContent = msg;
  $('#toasts').appendChild(t);
  setTimeout(() => t.remove(), isError ? 9000 : 5000);
}

function modal({ title, html, ok = 'OK', danger = false, cancel = 'Cancel' }) {
  return new Promise((resolve) => {
    $('#modal-title').textContent = title;
    $('#modal-body').innerHTML = html;
    const okBtn = $('#modal-ok');
    okBtn.textContent = ok;
    okBtn.className = 'btn primary' + (danger ? ' danger' : '');
    $('#modal-cancel').textContent = cancel;
    $('#modal-cancel').hidden = cancel === null;
    $('#modal').hidden = false;
    okBtn.focus();
    const done = (v) => {
      $('#modal').hidden = true;
      okBtn.onclick = null; $('#modal-cancel').onclick = null; document.onkeydown = null;
      resolve(v);
    };
    okBtn.onclick = () => done(true);
    $('#modal-cancel').onclick = () => done(false);
    document.onkeydown = (e) => { if (e.key === 'Escape') done(false); };
  });
}

// ---------------------------------------------------------------- navigation
function show(view) {
  $$('.view').forEach((v) => v.classList.toggle('active', v.id === 'view-' + view));
  $$('.nav-item').forEach((b) => b.classList.toggle('active', b.dataset.view === view));
  if (view === 'quarantine') loadQuarantine();
  if (view === 'settings') loadSettings();
}

// ---------------------------------------------------------------- scan setup
function currentMode() { return $('input[name=mode]:checked').value; }

function applyModeDefaults(mode) {
  const d = MODE_DEFAULTS[mode];
  $('#opt-threats').checked = !!d.threats;
  $('#opt-streams').checked = !!d.streams;
  $('#opt-startup').checked = !!d.startup;
  $('#opt-programs').checked = !!d.programs;
  $('#opt-junk').checked = !!d.junk;
  $('#opt-duplicates').checked = !!d.duplicates;
  $('#opt-large').checked = !!d.large;
  $('#custom-panel').hidden = mode !== 'custom';
  $('#scan-hint').textContent = mode === 'full' && state.env && !state.env.elevated
    ? 'Tip: restart as administrator first so system folders can be checked too.' : '';
}

function renderFolders() {
  const ul = $('#folder-list');
  if (!state.folders.length) {
    ul.innerHTML = '<li class="empty">No folders yet. Add one, or create a test folder to try ByteCheck safely.</li>';
    return;
  }
  ul.innerHTML = state.folders.map((f, i) => `<li><span>${esc(f)}</span><button class="btn small" data-remove="${i}">Remove</button></li>`).join('');
}

async function startScan() {
  const mode = currentMode();
  if (mode === 'custom' && !state.folders.length) { toast('Add at least one folder to scan.', true); return; }
  const options = {
    mode,
    paths: mode === 'custom' ? state.folders : [],
    threats: $('#opt-threats').checked,
    hidden_streams: $('#opt-streams').checked,
    startup: $('#opt-startup').checked,
    programs: $('#opt-programs').checked,
    junk: $('#opt-junk').checked,
    duplicates: $('#opt-duplicates').checked,
    large_files: $('#opt-large').checked,
    large_file_mb: Math.max(50, Number($('#opt-large-mb').value) || 1024),
    max_content_mb: 32,
    duplicate_min_kb: 1024,
    exclude: [],
  };
  if (!Object.entries(options).some(([k, v]) => v === true && k !== 'hidden_streams')) {
    toast('Choose at least one thing to look for.', true);
    return;
  }
  state.scanning = true;
  $('#scan-setup').hidden = true;
  $('#scan-progress').hidden = false;
  $('#p-phase').textContent = PHASES.preparing;
  $('#p-current').textContent = '';
  ['#p-files', '#p-content', '#p-findings'].forEach((s) => ($(s).textContent = '0'));
  $('#p-elapsed').textContent = '0:00';
  try {
    const report = await invoke('start_scan', { options });
    setReport(report, true);
    show('results');
    if (report.cancelled) toast('Scan cancelled. Showing what was found so far.');
  } catch (e) {
    toast('Scan failed: ' + e, true);
  } finally {
    state.scanning = false;
    $('#scan-setup').hidden = false;
    $('#scan-progress').hidden = true;
  }
}

function onProgress(p) {
  if (!state.scanning) return;
  $('#p-phase').textContent = PHASES[p.phase] || p.phase;
  $('#p-current').textContent = p.phase === 'files' ? p.current : '';
  $('#p-files').textContent = num(p.files);
  $('#p-content').textContent = num(p.content_scanned);
  $('#p-findings').textContent = num(p.findings);
  $('#p-elapsed').textContent = dur(p.elapsed_ms);
}

// ---------------------------------------------------------------- results
function setReport(report, fresh) {
  state.report = report;
  state.checked.clear();
  if (fresh) {
    state.memberSel.clear();
    state.defender.clear();
    state.selected = null;
    const counts = countsByCat();
    const flaggedStartup = report.findings.some((f) => f.category === 'startup' && f.severity !== 'info');
    state.cat = counts.threat ? 'threat' : counts.suspicious ? 'suspicious' : flaggedStartup ? 'startup'
      : counts.junk ? 'junk' : (CATS.find((c) => counts[c.key]) || CATS[0]).key;
    state.flaggedOnly = false;
  }
  renderResults();
}

function countsByCat() {
  const c = {};
  for (const f of state.report?.findings || []) c[f.category] = (c[f.category] || 0) + 1;
  return c;
}

function isOpen(f) { return f.status === 'open' || f.status === 'partially_cleaned'; }

function renderResults() {
  const r = state.report;
  $('#export-report').disabled = !r;
  const navCount = r ? r.findings.filter((f) => isOpen(f) && (f.category === 'threat' || f.category === 'suspicious')).length : 0;
  $('#nav-results').textContent = navCount ? String(navCount) : '';
  if (!r) return;

  const s = r.stats;
  $('#results-meta').textContent =
    `${num(s.files_seen)} files (${bytes(s.bytes_seen)}) checked in ${dur(s.elapsed_ms)} · ${num(s.content_scanned)} inspected in depth · ` +
    `${num(s.hidden_files)} hidden files included · finished ${when(r.finished_at)}`;

  const notes = [];
  if (r.cancelled) notes.push('This scan was cancelled, so results are incomplete.');
  if (!r.elevated && s.access_errors > 0) notes.push(`${num(s.access_errors)} items could not be read without administrator rights.`);
  if (s.cloud_placeholders_skipped) notes.push(`${num(s.cloud_placeholders_skipped)} cloud-only files were not downloaded for inspection.`);
  const notice = $('#results-notice');
  notice.hidden = !notes.length;
  notice.innerHTML = `<span>${notes.map(esc).join(' ')}</span>` +
    (!r.elevated && s.access_errors > 0 && state.env?.windows ? '<button class="btn small" data-elevate>Restart as administrator</button>' : '');

  renderSummary();
  $('#results-body').hidden = false;
  $('#flagged-wrap').hidden = !['startup', 'program'].includes(state.cat);
  $('#flagged-only').checked = state.flaggedOnly;
  renderList();
  renderBulk();
  renderDetail();
}

function renderSummary() {
  const counts = countsByCat();
  const fs = state.report.findings;
  $('#summary').innerHTML = CATS.map((c) => {
    const n = counts[c.key] || 0;
    let extra = '';
    if (c.key === 'junk' || c.key === 'duplicate' || c.key === 'large_file') {
      const total = fs.filter((f) => f.category === c.key && isOpen(f)).reduce((a, f) => a + f.size_bytes, 0);
      extra = n ? bytes(total) + (c.key === 'large_file' ? ' total' : ' reclaimable') : '';
    } else if (c.key === 'startup' || c.key === 'program') {
      const flagged = fs.filter((f) => f.category === c.key && f.severity !== 'info').length;
      extra = n ? `${flagged} flagged` : '';
    } else {
      const open = fs.filter((f) => f.category === c.key && isOpen(f)).length;
      extra = n ? `${open} need attention` : 'none';
    }
    const cls = !n ? 'zero' : c.key === 'threat' ? 'alert' : c.key === 'suspicious' ? 'warn' : '';
    return `<button class="sum-card ${cls} ${state.cat === c.key ? 'active' : ''}" data-cat="${c.key}">
      <span class="n">${num(n)}</span><span class="l">${esc(c.label)}</span><span class="x">${esc(extra)}</span></button>`;
  }).join('');
}

function visibleFindings() {
  const q = state.filter.trim().toLowerCase();
  return (state.report?.findings || []).filter((f) => {
    if (f.category !== state.cat) return false;
    if (state.flaggedOnly && f.severity === 'info') return false;
    if (!q) return true;
    const hay = [f.title, f.path, f.program?.publisher, f.startup?.command, f.file_info?.company].join(' ').toLowerCase();
    return hay.includes(q);
  });
}

function renderList() {
  const list = visibleFindings();
  const el = $('#finding-list');
  if (!list.length) {
    const c = CATS.find((x) => x.key === state.cat);
    el.innerHTML = `<div class="empty">${esc(state.filter || state.flaggedOnly ? 'Nothing matches the filter.' : c.empty)}</div>`;
    return;
  }
  if (!list.some((f) => f.id === state.selected)) state.selected = list[0].id;
  el.innerHTML = list.map((f) => {
    const tags = [sevPill(f.severity)];
    if (f.hidden) tags.push('<span class="tag warn">hidden</span>');
    if (f.file_info?.signature === 'invalid') tags.push('<span class="tag warn">broken signature</span>');
    if (!isOpen(f) || f.status === 'partially_cleaned') tags.push(`<span class="status">${esc(STATUS[f.status] || f.status)}</span>`);
    const sub = f.category === 'program' ? (f.program?.publisher || '') : f.category === 'startup' ? (f.startup?.command || '') : (f.path || '');
    const size = f.size_bytes ? bytes(f.size_bytes) : '';
    const count = f.file_count > 1 ? `${num(f.file_count)} files` : '';
    return `<div class="item ${f.id === state.selected ? 'selected' : ''} ${isOpen(f) ? '' : 'done'}" data-id="${f.id}" role="option" aria-selected="${f.id === state.selected}">
      <input type="checkbox" data-check="${f.id}" ${state.checked.has(f.id) ? 'checked' : ''} ${isOpen(f) ? '' : 'disabled'} aria-label="Select">
      <div class="item-main"><div class="t" title="${esc(f.title)}">${esc(f.title)}</div>
        <div class="p" title="${esc(sub)}">${ltr(sub)}</div><div class="item-tags">${tags.join('')}</div></div>
      <div class="meta"><span>${esc(size)}</span><span>${esc(count)}</span></div></div>`;
  }).join('');
}

function findingById(id) { return state.report?.findings.find((f) => f.id === id); }

function renderBulk() {
  const bulk = $('#bulk');
  const chosen = [...state.checked].map(findingById).filter((f) => f && isOpen(f));
  if (!chosen.length) { bulk.hidden = true; return; }
  const common = BULK_ACTIONS.filter((a) => chosen.every((f) => f.actions.includes(a)));
  bulk.hidden = false;
  bulk.innerHTML = `<span class="count">${chosen.length} selected</span>` +
    common.map((a) => `<button class="btn small" data-bulk="${a}">${esc(ACTIONS[a].label)}</button>`).join('') +
    '<button class="btn small ghost" data-bulk-clear>Clear</button>';
}

function factRows(rows) {
  return rows.filter(([, v]) => v !== undefined && v !== null && v !== '')
    .map(([k, v, mono]) => `<dt>${esc(k)}</dt><dd class="${mono ? 'mono' : ''}">${esc(v)}</dd>`).join('');
}

function renderDetail() {
  const el = $('#detail');
  const f = findingById(state.selected);
  if (!f) { el.innerHTML = '<div class="detail-empty">Select an item to see what it is and what you can do.</div>'; return; }
  const x = f.explanation || {};
  const fi = f.file_info || {};
  const open = isOpen(f);

  const actionBtns = f.actions
    .filter((a) => open || a === 'open_location' || a === 'verify_defender')
    .map((a) => {
      const meta = ACTIONS[a] || { label: a };
      const cls = a === f.recommended && open ? 'primary' : meta.danger ? 'danger' : '';
      return `<button class="btn ${cls}" data-act="${a}" ${state.busy ? 'disabled' : ''}>${esc(meta.label)}${a === f.recommended && open ? ' (recommended)' : ''}</button>`;
    }).join('');

  const verdict = state.defender.get(f.id);
  let verdictHtml = '';
  if (verdict) {
    if (verdict.verdict === 'clean') verdictHtml = '<div class="verdict clean">Microsoft Defender found no threats in this file.</div>';
    else if (verdict.verdict === 'threat') verdictHtml = `<div class="verdict threat">Microsoft Defender detected: ${esc(verdict.name)}</div>`;
    else verdictHtml = `<div class="verdict na">Defender check unavailable: ${esc(verdict.reason)}</div>`;
  }

  const evidence = (f.evidence || []).map((e) => {
    const re = e.startsWith('(reassuring) ');
    return `<li class="${re ? 'reassure' : ''}">${esc(re ? e.slice(13) : e)}</li>`;
  }).join('');

  const chips = [];
  if (f.hidden) chips.push('<span class="tag warn">hidden</span>');
  if (fi.signature) { const [l, c] = SIG[fi.signature] || [fi.signature, '']; chips.push(`<span class="tag ${c}">${esc(l)}</span>`); }
  if (f.size_bytes) chips.push(`<span class="tag">${esc(bytes(f.size_bytes))}</span>`);
  if (f.file_count > 1) chips.push(`<span class="tag">${esc(num(f.file_count))} files</span>`);
  if (fi.zone === 3) chips.push('<span class="tag">downloaded from the internet</span>');

  let facts = factRows([
    ['Publisher (from file)', fi.company], ['Product', fi.product], ['Description', fi.description],
    ['Original file name', fi.original_filename], ['Downloaded from', fi.origin_url, true], ['Referring page', fi.referrer_url, true],
    ['Created', fi.created ? when(fi.created) : ''], ['Modified', fi.modified ? when(fi.modified) : ''],
    ['Entropy', fi.entropy ? `${fi.entropy.toFixed(2)} bits/byte` : ''], ['SHA-256', f.sha256, true],
  ]);
  if (f.program) {
    const p = f.program;
    const d = p.install_date && p.install_date.length === 8 ? `${p.install_date.slice(0, 4)}-${p.install_date.slice(4, 6)}-${p.install_date.slice(6)}` : '';
    facts += factRows([
      ['Publisher', p.publisher], ['Version', p.version], ['Installed', d],
      ['Size', p.estimated_size_kb ? bytes(p.estimated_size_kb * 1024) : ''], ['Installed for', p.scope],
      ['Folder', p.install_location, true], ['Uninstall command', p.uninstall_string, true], ['Registry', p.registry_key, true],
    ]);
  }
  if (f.startup) {
    const s = f.startup;
    facts += factRows([
      ['Registered in', s.location, true], ['Entry name', s.name], ['Command', s.command, true],
      ['Target', s.target ? `${s.target}${s.target_exists ? '' : '  (missing)'}` : '', true],
    ]);
  }
  facts += factRows([['Rule', f.rule_id, true], ['Score', f.score ? String(f.score) : '']]);

  let members = '';
  if (f.items?.length) {
    const dup = f.category === 'duplicate';
    if (dup && !state.memberSel.has(f.id)) state.memberSel.set(f.id, new Set(f.items.map((_, i) => i).filter((i) => i > 0)));
    const sel = state.memberSel.get(f.id);
    const more = f.file_count > f.items.length ? `<p class="hint">Showing ${num(f.items.length)} of ${num(f.file_count)} files (largest first). Clean applies to all of them.</p>` : '';
    members = `<div class="d-section"><h3>${dup ? 'Copies — choose which to remove' : 'Files'}</h3>${more}<div class="members">` +
      f.items.map((it, i) => `<div class="member ${dup && i === 0 ? 'first' : ''}">
        ${dup ? `<input type="checkbox" data-member="${i}" ${sel.has(i) ? 'checked' : ''} ${open ? '' : 'disabled'}>` : '<span></span>'}
        <span class="mp">${esc(it.path)}</span><span class="ms">${esc(bytes(it.size))}</span></div>`).join('') + '</div></div>';
  }

  // A newly selected item starts at the top; re-renders of the same item keep their place.
  if (el.dataset.shown !== String(f.id)) { el.scrollTop = 0; el.dataset.shown = String(f.id); }
  el.innerHTML = `
    <div class="d-head">
      <div class="row">${sevPill(f.severity)}<span class="tag">${esc(CAT_LABEL[f.category] || f.category)}</span>
        ${open && f.status !== 'partially_cleaned' ? '' : `<span class="status">${esc(STATUS[f.status] || f.status)}</span>`}</div>
      <h2>${esc(f.title)}</h2>
      <div class="row gap">${chips.join('')}</div>
    </div>
    ${f.path ? `<div class="d-path"><span style="flex:1">${esc(f.path)}</span><button class="btn small" data-copy>Copy</button></div>` : ''}
    <div class="d-actions">${actionBtns}</div>
    ${verdictHtml}
    <div class="d-section"><h3>Why it was flagged</h3><ul>${evidence || '<li>Listed for review.</li>'}</ul></div>
    ${members}
    ${x.summary ? `<div class="d-section"><h3>What this means</h3><dl class="explain">
      <dt>What it is</dt><dd>${esc(x.summary)}</dd>
      <dt>Why ByteCheck flags it</dt><dd>${esc(x.why_flagged)}</dd>
      <dt>If you keep it</dt><dd>${esc(x.if_kept)}</dd>
      <dt>If you remove it</dt><dd>${esc(x.if_removed)}</dd>
      <dt>Recommendation</dt><dd class="rec">${esc(x.recommendation)}</dd></dl></div>` : ''}
    <div class="d-section"><h3>Details</h3><dl class="facts">${facts}</dl></div>`;
}

// ---------------------------------------------------------------- actions
function describeTargets(f, action) {
  if (f.category === 'duplicate' && action === 'recycle') {
    const sel = state.memberSel.get(f.id) || new Set();
    const size = [...sel].reduce((a, i) => a + (f.items[i]?.size || 0), 0);
    return { count: sel.size, size };
  }
  return { count: Math.max(1, f.file_count || 1), size: f.size_bytes };
}

function confirmHtml(f, action) {
  const x = f.explanation || {};
  const { count, size } = describeTargets(f, action);
  const files = `${num(count)} file${count === 1 ? '' : 's'}${size ? ` (${bytes(size)})` : ''}`;
  const name = f.path ? fname(f.path) : f.title;
  const removed = x.if_removed ? `<div class="callout"><b>If you remove it:</b> ${esc(x.if_removed)}</div>` : '';
  switch (action) {
    case 'quarantine':
      return { title: `Quarantine ${name}?`, ok: 'Quarantine', html: `<p>The file is moved out of its folder and stored, disabled, in ByteCheck's quarantine. You can restore it exactly as it was from the Quarantine page.</p>${removed}` };
    case 'recycle':
      return { title: `Move ${files} to the Recycle Bin?`, ok: 'Move to Recycle Bin', html: `<p>You can get them back from the Recycle Bin until it is emptied.</p>${removed}` };
    case 'delete':
      return { title: `Permanently delete ${name}?`, ok: 'Delete permanently', danger: true, html: `<div class="callout danger"><b>This cannot be undone.</b> The file does not go to the Recycle Bin or to quarantine. Prefer Quarantine or Recycle Bin unless you are certain.</div>${removed}` };
    case 'clean':
      return { title: `Clean ${files}?`, ok: 'Clean', html: `<p>These files are deleted permanently; apps recreate what they need. Files that are in use are skipped automatically.</p>${removed}` };
    case 'uninstall':
      return { title: `Uninstall ${f.program?.display_name || name}?`, ok: 'Start uninstaller', html: `<p>ByteCheck starts the program's own uninstaller. Windows may ask for permission; follow the uninstaller's steps, then run a new scan to confirm it is gone.</p>${removed}` };
    case 'remove_startup_entry': {
      const svc = f.startup?.source?.type === 'service';
      return { title: `Stop ${f.startup?.name || name} from starting automatically?`, ok: svc ? 'Disable service' : 'Disable at startup',
        html: `<p>${svc ? 'The service is set to Disabled. This needs administrator rights.' : 'The startup entry is removed.'} A backup is kept in Quarantine so you can undo this.</p>${removed}` };
    }
    case 'ignore':
      return { title: 'Ignore this item?', ok: 'Ignore', html: `<p>ByteCheck will stop showing <b>${esc(f.title)}</b> in the ${esc(CAT_LABEL[f.category])} list on future scans. You can undo this under Settings → Ignored items.</p>` };
    default:
      return { title: ACTIONS[action]?.label || action, ok: 'Continue', html: '' };
  }
}

function replaceFinding(nf) {
  const i = state.report.findings.findIndex((f) => f.id === nf.id);
  if (i >= 0) state.report.findings[i] = nf;
  if (!isOpen(nf)) state.checked.delete(nf.id);
}

function selectionFor(f, action) {
  if (f.category === 'duplicate' && action === 'recycle') {
    if (!state.memberSel.has(f.id)) state.memberSel.set(f.id, new Set(f.items.map((_, i) => i).filter((i) => i > 0)));
    return [...state.memberSel.get(f.id)].sort((a, b) => a - b);
  }
  return null;
}

function setBusy(b) {
  state.busy = b;
  $$('#detail [data-act]').forEach((x) => (x.disabled = b));
  document.body.style.cursor = b ? 'progress' : '';
}

async function runAction(f, action, { skipConfirm = false, quiet = false } = {}) {
  const selection = selectionFor(f, action);
  if (selection && !selection.length) { toast('Select at least one copy to remove.', true); return false; }
  if (ACTIONS[action]?.confirm && !skipConfirm) {
    const c = confirmHtml(f, action);
    if (!(await modal(c))) return false;
  }
  if (action === 'verify_defender') toast('Asking Microsoft Defender… this can take a few seconds.');
  setBusy(true);
  try {
    const res = await invoke('act', { id: f.id, action, selection });
    if (res.finding) replaceFinding(res.finding);
    if (res.defender) state.defender.set(f.id, res.defender);
    if (action === 'recycle' && f.category === 'duplicate') state.memberSel.delete(f.id);
    if (!quiet) toast(res.message);
    if (['quarantine', 'remove_startup_entry'].includes(action)) refreshQuarantineCount();
    return true;
  } catch (e) {
    if (!quiet) toast(String(e), true);
    return String(e);
  } finally {
    setBusy(false);
    renderResults();
  }
}

async function runBulk(action) {
  const chosen = [...state.checked].map(findingById).filter((f) => f && isOpen(f) && f.actions.includes(action));
  if (!chosen.length) return;
  const label = ACTIONS[action].label;
  const total = chosen.reduce((a, f) => a + (f.size_bytes || 0), 0);
  const ok = await modal({
    title: `${label}: ${chosen.length} item${chosen.length === 1 ? '' : 's'}?`,
    ok: label,
    danger: false,
    html: `<p>${esc(label)} will be applied to each selected item${total ? ` (${bytes(total)} in total)` : ''}. ` +
      (action === 'clean' ? 'Junk files are deleted permanently; files in use are skipped.' : action === 'ignore' ? 'You can undo this in Settings.' : 'You can undo this from the Quarantine page or the Recycle Bin.') + '</p>' +
      `<ul>${chosen.slice(0, 8).map((f) => `<li>${esc(f.title)}</li>`).join('')}${chosen.length > 8 ? `<li>…and ${chosen.length - 8} more</li>` : ''}</ul>`,
  });
  if (!ok) return;
  let done = 0; const failures = [];
  for (const f of chosen) {
    const r = await runAction(f, action, { skipConfirm: true, quiet: true });
    if (r === true) done++; else if (typeof r === 'string') failures.push(`${f.title}: ${r}`);
  }
  state.checked.clear();
  renderResults();
  toast(`${label}: ${done} done${failures.length ? `, ${failures.length} failed` : ''}.`, failures.length > 0 && done === 0);
  if (failures.length) await modal({ title: 'Some items could not be processed', html: `<ul>${failures.slice(0, 15).map((x) => `<li>${esc(x)}</li>`).join('')}</ul>`, ok: 'Close', cancel: null });
}

// ---------------------------------------------------------------- quarantine & settings
async function refreshQuarantineCount() {
  try {
    const list = await invoke('list_quarantine');
    $('#nav-quarantine').textContent = list.length ? String(list.length) : '';
    return list;
  } catch { return []; }
}

async function loadQuarantine() {
  const list = await refreshQuarantineCount();
  const el = $('#quarantine-list');
  if (!list.length) { el.innerHTML = '<div class="empty-state">Quarantine is empty.</div>'; return; }
  el.innerHTML = list.map((e) => {
    const where = e.original_path || (e.registry ? `${e.registry.hive}\\${e.registry.key} → ${e.registry.value}` : '');
    const kind = e.kind === 'registry_value' ? 'Startup entry backup' : bytes(e.size);
    return `<div class="trow"><div><div class="t">${esc(e.title)}</div><div class="s">${esc(where)}</div>
      <div class="hint">${esc(kind)} · ${esc(when(e.quarantined_at))} · ${esc(e.rule_id)}</div></div>
      <div class="row gap"><button class="btn" data-restore="${esc(e.id)}">Restore</button><button class="btn danger" data-purge="${esc(e.id)}">Delete permanently</button></div></div>`;
  }).join('');
}

async function loadSettings() {
  const env = state.env;
  if (env) {
    $('#engine-facts').innerHTML = factRows([
      ['YARA engine', env.yara_enabled ? 'Enabled' : 'Not included in this build'],
      ['YARA rules loaded', num(env.yara_rules)], ['Known-malware hashes', num(env.known_hashes)],
      ['Explanations', num(env.explanations)], ['Rules folder', env.rules_dir, true], ['Hash lists folder', env.hashes_dir, true],
    ]);
    $('#engine-warnings').innerHTML = (env.warnings || []).map((w) => `<div>⚠ ${esc(w)}</div>`).join('');
    $('#about-version').textContent = env.version;
  }
  const ignored = await invoke('list_ignored').catch(() => []);
  $('#ignored-list').innerHTML = ignored.length
    ? ignored.map((e, i) => `<div class="trow"><div><div class="t">${esc(e.title)}</div><div class="s">${esc(CAT_LABEL[e.category] || e.category)} · ${esc(e.key)}</div></div>
        <button class="btn small" data-unignore="${i}">Stop ignoring</button></div>`).join('')
    : '<div class="hint">Nothing ignored.</div>';
  $('#ignored-list').dataset.items = JSON.stringify(ignored);
}

function renderEnv() {
  const env = state.env;
  const foot = $('#elevation');
  if (!env) return;
  foot.innerHTML = env.elevated
    ? '<span>Running as administrator</span>'
    : (env.windows ? '<span>Running without administrator rights: some system folders and machine-wide settings are skipped.</span><button class="btn small" data-elevate>Restart as administrator</button>' : '');
  applyModeDefaults(currentMode());
}

// ---------------------------------------------------------------- events
function bind() {
  $$('.nav-item').forEach((b) => b.addEventListener('click', () => show(b.dataset.view)));
  $$('input[name=mode]').forEach((r) => r.addEventListener('change', () => applyModeDefaults(r.value)));
  $('#start-scan').addEventListener('click', startScan);
  $('#cancel-scan').addEventListener('click', () => { invoke('cancel_scan'); $('#p-phase').textContent = 'Cancelling…'; });
  $('#scan-again').addEventListener('click', () => show('scan'));
  $('#export-report').addEventListener('click', async () => {
    try { const p = await invoke('export_report'); if (p) toast('Report saved to ' + p); } catch (e) { toast(String(e), true); }
  });

  $('#add-folder').addEventListener('click', async () => {
    const p = await invoke('pick_folder').catch((e) => { toast(String(e), true); return null; });
    if (p && !state.folders.includes(p)) { state.folders.push(p); renderFolders(); }
  });
  $('#add-test').addEventListener('click', async () => {
    try {
      const p = await invoke('create_test_file');
      if (!state.folders.includes(p)) state.folders.push(p);
      renderFolders();
      toast('Created a test folder with two harmless files that ByteCheck will flag.');
    } catch (e) { toast(String(e), true); }
  });
  $('#folder-list').addEventListener('click', (e) => {
    const b = e.target.closest('[data-remove]');
    if (b) { state.folders.splice(Number(b.dataset.remove), 1); renderFolders(); }
  });

  $('#summary').addEventListener('click', (e) => {
    const b = e.target.closest('[data-cat]');
    if (!b) return;
    state.cat = b.dataset.cat; state.selected = null; state.checked.clear(); state.flaggedOnly = false;
    renderResults();
  });
  $('#filter').addEventListener('input', (e) => { state.filter = e.target.value; renderList(); renderDetail(); });
  $('#flagged-only').addEventListener('change', (e) => { state.flaggedOnly = e.target.checked; renderList(); renderDetail(); });

  $('#finding-list').addEventListener('click', (e) => {
    const cb = e.target.closest('[data-check]');
    if (cb) {
      const id = Number(cb.dataset.check);
      cb.checked ? state.checked.add(id) : state.checked.delete(id);
      renderBulk();
      return;
    }
    const row = e.target.closest('.item');
    if (row) { state.selected = Number(row.dataset.id); renderList(); renderDetail(); }
  });
  $('#finding-list').tabIndex = 0;
  $('#finding-list').addEventListener('keydown', (e) => {
    if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return;
    e.preventDefault();
    const list = visibleFindings();
    const i = list.findIndex((f) => f.id === state.selected);
    const next = list[Math.min(list.length - 1, Math.max(0, i + (e.key === 'ArrowDown' ? 1 : -1)))];
    if (next) { state.selected = next.id; renderList(); renderDetail(); $('.item.selected')?.scrollIntoView({ block: 'nearest' }); }
  });

  $('#bulk').addEventListener('click', (e) => {
    if (e.target.closest('[data-bulk-clear]')) { state.checked.clear(); renderList(); renderBulk(); return; }
    const b = e.target.closest('[data-bulk]');
    if (b) runBulk(b.dataset.bulk);
  });

  $('#detail').addEventListener('click', async (e) => {
    const f = findingById(state.selected);
    if (!f) return;
    const a = e.target.closest('[data-act]');
    if (a && !state.busy) { runAction(f, a.dataset.act); return; }
    if (e.target.closest('[data-copy]')) {
      try { await navigator.clipboard.writeText(f.path); toast('Path copied'); } catch { toast('Could not copy', true); }
    }
  });
  $('#detail').addEventListener('change', (e) => {
    const m = e.target.closest('[data-member]');
    if (!m) return;
    const sel = state.memberSel.get(state.selected);
    const i = Number(m.dataset.member);
    m.checked ? sel.add(i) : sel.delete(i);
  });

  $('#quarantine-list').addEventListener('click', async (e) => {
    const r = e.target.closest('[data-restore]');
    const p = e.target.closest('[data-purge]');
    try {
      if (r) { toast(await invoke('restore_quarantine', { id: r.dataset.restore })); await loadQuarantine(); }
      if (p) {
        const ok = await modal({ title: 'Delete permanently?', danger: true, ok: 'Delete permanently', html: '<div class="callout danger"><b>This cannot be undone.</b> The quarantined copy (or startup-entry backup) is erased and can no longer be restored.</div>' });
        if (ok) { await invoke('purge_quarantine', { id: p.dataset.purge }); toast('Deleted'); await loadQuarantine(); }
      }
    } catch (err) { toast(String(err), true); }
  });
  $('#open-quarantine-folder').addEventListener('click', () => invoke('open_data_folder', { which: 'quarantine' }).catch((e) => toast(String(e), true)));
  $$('[data-open]').forEach((b) => b.addEventListener('click', () => invoke('open_data_folder', { which: b.dataset.open }).catch((e) => toast(String(e), true))));
  $('#reload-rules').addEventListener('click', async () => {
    try { state.env = await invoke('reload_rules'); renderEnv(); loadSettings(); toast(`Rules reloaded: ${num(state.env.yara_rules)} YARA rules, ${num(state.env.known_hashes)} hashes.`); }
    catch (e) { toast(String(e), true); }
  });
  $('#ignored-list').addEventListener('click', async (e) => {
    const b = e.target.closest('[data-unignore]');
    if (!b) return;
    const items = JSON.parse($('#ignored-list').dataset.items || '[]');
    const it = items[Number(b.dataset.unignore)];
    if (it) { await invoke('unignore', { key: it.key, category: it.category }).catch((err) => toast(String(err), true)); loadSettings(); }
  });

  document.addEventListener('click', async (e) => {
    if (!e.target.closest('[data-elevate]')) return;
    const ok = await modal({ title: 'Restart as administrator?', ok: 'Restart', html: '<p>ByteCheck will close and reopen with administrator rights (Windows will ask you to confirm). Current results are not kept, so you will need to scan again.</p>' });
    if (ok) invoke('relaunch_as_admin').catch((err) => toast(String(err), true));
  });
}

async function init() {
  if (!TAURI) {
    document.body.innerHTML = '<p style="padding:30px">ByteCheck\'s interface must run inside the ByteCheck app.</p>';
    return;
  }
  bind();
  renderFolders();
  applyModeDefaults('quick');
  await TAURI.event.listen('scan-progress', (e) => onProgress(e.payload));
  try {
    state.env = await invoke('get_environment');
    renderEnv();
  } catch (e) {
    toast('Could not load detection rules: ' + e, true);
  }
  const r = await invoke('get_report').catch(() => null);
  if (r) setReport(r, true);
  refreshQuarantineCount();
}

init();
