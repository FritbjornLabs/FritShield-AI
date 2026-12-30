// FritShield MobileMan PWA — main UI controller.
// Rule: server-supplied text is only ever inserted via textContent / text nodes (never innerHTML).

import { ensureKey, loadKey, forgetKey, hasWebCrypto, sha256Hex } from './crypto.js';
import { api, hello, publicPost, askStream, Poller, ApiError, setDeviceId, onAuthFailure, normTsMs } from './api.js';
import { fetchVerifiedWanEndpoint, registerWanWebPush, loadWanNonSecretCfg, saveWanNonSecretCfg } from './wan.js';

// ---------------------------------------------------------------- constants
const CFG_KEY = 'fsmm.cfg.v1';
const EVENTS_KEY = 'fsmm.events.v1';
const ROOM = 'fleet';
const LONGPOLL_WAIT = 25;
const HEARTBEAT_MS = 60000;
const MAX_EVENTS = 250;
const MAX_CHAT = 1000;
const EVENT_KINDS = ['node_online', 'node_offline', 'posture_change', 'correlation_alert', 'ai_advisory', 'quarantine',
  'clam_result', 'node_revoked', 'node_paired', 'device_paired', 'lan_new_device', 'phone_silent', 'mobile_action', 'ledger'];
const NODE_ACTIONS = [
  { action: 'endpoint_check', label: 'Endpoint check' },
  { action: 'clam_scan', label: 'ClamAV scan' },
  { action: 'attest', label: 'Attest' },
  { action: 'suite_update', label: 'Suite update (pull)', destructive: true },
  { action: 'lockdown', label: 'Lockdown', destructive: true },
  { action: 'revoke_node', label: 'Revoke', destructive: true },
];
const ACTION_LABELS = Object.fromEntries(NODE_ACTIONS.map((a) => [a.action, a.label]));

// ---------------------------------------------------------------- DOM helpers
const $ = (id) => document.getElementById(id);
function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  if (props) {
    for (const [k, v] of Object.entries(props)) {
      if (v == null || v === false) continue;
      if (k === 'class') el.className = v;
      else if (k === 'text') el.textContent = String(v);
      else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
      else el.setAttribute(k, v === true ? '' : String(v));
    }
  }
  for (const c of kids.flat(Infinity)) {
    if (c == null || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}
const show = (el, on = true) => el && el.classList.toggle('hidden', !on);

function str(v, max = 400) {
  if (v == null) return '';
  let s;
  if (typeof v === 'string') s = v;
  else if (typeof v === 'number' || typeof v === 'boolean') s = String(v);
  else { try { s = JSON.stringify(v); } catch (_) { s = String(v); } }
  return s.length > max ? `${s.slice(0, max)}…` : s;
}
function summarize(item) {
  if (item == null) return '';
  if (typeof item !== 'object') return str(item);
  return str(item.title || item.summary || item.message || item.text || item.detail || item.rule || item.kind || item, 300);
}
function fmtTime(ts) {
  const ms = normTsMs(ts);
  if (!ms) return '';
  const d = new Date(ms);
  const sameDay = d.toDateString() === new Date().toDateString();
  return sameDay ? d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) : d.toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}
function fmtAgo(ts) {
  const ms = normTsMs(ts);
  if (!ms) return '—';
  const s = Math.max(0, Math.round((Date.now() - ms) / 1000));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.round(s / 60)}m ago`;
  if (s < 86400) return `${Math.round(s / 3600)}h ago`;
  return `${Math.round(s / 86400)}d ago`;
}
function groupHex(hex, n = 4) { return (hex || '').match(new RegExp(`.{1,${n}}`, 'g'))?.join(':') || ''; }
function normFp(fp) { return String(fp || '').replace(/[^0-9a-fA-F]/g, '').toLowerCase(); }

function toast(text, kind = '') {
  const el = h('div', { class: `toast ${kind}`, role: 'status', text });
  $('toasts').append(el);
  setTimeout(() => el.remove(), kind === 'bad' ? 6000 : 3800);
  el.addEventListener('click', () => el.remove());
}
function errText(err) {
  if (err instanceof ApiError) {
    const map = {
      forbidden_role: 'Operator role required for this action.',
      rate_limited: 'Rate limited by Host — slow down.',
      revoked: 'This device has been revoked.',
      unauthorized: 'Device not recognised by Host.',
      bad_signature: 'Signature rejected by Host.',
      stale_timestamp: 'Clock skew too large — check phone time.',
    };
    return map[err.code] || err.data?.detail || err.message;
  }
  if (err && err.name === 'TypeError') return 'Host unreachable (network).';
  return (err && err.message) || String(err);
}

function platformName() {
  const ua = navigator.userAgent || '';
  if (/iPhone|iPad|iPod/i.test(ua) || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1)) return 'ios';
  if (/Android/i.test(ua)) return 'android';
  const p = (navigator.userAgentData && navigator.userAgentData.platform) || navigator.platform || 'web';
  return String(p).toLowerCase().slice(0, 32);
}
const isIOS = () => platformName() === 'ios';

// ---------------------------------------------------------------- state
function loadCfg() {
  try {
    const c = JSON.parse(localStorage.getItem(CFG_KEY) || '{}');
    if (c && typeof c === 'object') return c;
  } catch (_) { /* ignore */ }
  return {};
}
const S = {
  cfg: Object.assign({ geo: false, quiet: { enabled: false, start: '22:00', end: '07:00', criticalBypass: true } }, loadCfg()),
  key: null,
  status: null,
  events: [],
  eventsSynced: false,
  unseenAlerts: 0,
  sevFilter: 'all',
  kindFilter: '',
  chat: [],
  chatSeen: new Set(),
  chatNext: 0,
  chatSynced: false,
  pendingFp: null,
  updating: false,
  participants: [],
  floor: null,
  mode: 'room',
  askHistory: [],
  askCtrl: null,
  tab: 'fleet',
  battery: null,
  lastGeo: null,
  lastHB: null,
  lastHBSentAt: 0,
  localVersion: null,
  serverVersion: null,
  lastVersionCheck: 0,
  installEvt: null,
  authBroken: false,
  hostReachable: null,
  lastLanSyncAt: 0,
  wanVerifiedFp: '',
  wanPollTimer: null,
};
function saveCfg() { try { localStorage.setItem(CFG_KEY, JSON.stringify(S.cfg)); } catch (_) { /* quota */ } }
const paired = () => !!(S.cfg.device_id && S.cfg.role && S.key);
const isOperator = () => S.cfg.role === 'mobile_operator';

try {
  const ev = JSON.parse(localStorage.getItem(EVENTS_KEY) || '[]');
  if (Array.isArray(ev)) S.events = ev.slice(0, MAX_EVENTS);
} catch (_) { /* ignore */ }
function saveEvents() { try { localStorage.setItem(EVENTS_KEY, JSON.stringify(S.events.slice(0, MAX_EVENTS))); } catch (_) { /* ignore */ } }

// ---------------------------------------------------------------- connection pill
function setConn(state, text) {
  const pill = $('conn-pill');
  const dot = $('conn-dot');
  pill.className = `pill ${state === 'ok' ? 'ok' : state === 'bad' ? 'bad' : state === 'warn' ? 'warn' : state === 'info' ? 'info' : ''}`;
  dot.className = `dot ${state === 'ok' ? 'ok' : state === 'bad' ? 'bad' : state === 'off' ? 'off' : ''}`;
  $('conn-text').textContent = text;
}
function refreshConn() {
  const offLanBanner = $('banner-offlan');
  if (S.tab === 'wan' && S.wanVerifiedFp) {
    show(offLanBanner, false);
    return setConn('info', 'WAN · Read-Only');
  }
  if (!paired()) { show(offLanBanner, false); return setConn('off', 'Unpaired'); }
  if (S.authBroken) { show(offLanBanner, false); return setConn('bad', 'Unauthorized'); }
  if (!navigator.onLine) { show(offLanBanner, false); return setConn('warn', 'Offline'); }
  if (S.hostReachable === false) {
    const syncNote = S.lastLanSyncAt ? ` (last LAN sync ${fmtAgo(S.lastLanSyncAt)})` : '';
    const txt = $('banner-offlan-text');
    if (txt) txt.textContent = `Not on Host LAN — showing cached data${syncNote}.`;
    show(offLanBanner, S.tab !== 'wan');
    return setConn('warn', 'Off LAN');
  }
  if (S.hostReachable === true) {
    show(offLanBanner, false);
    return setConn('ok', S.cfg.role === 'mobile_operator' ? 'LAN · Operator' : 'LAN · Viewer');
  }
  show(offLanBanner, false);
  return setConn('warn', 'Connecting…');
}
function markReachable(ok) {
  if (ok) S.lastLanSyncAt = Date.now();
  if (S.hostReachable !== ok) { S.hostReachable = ok; refreshConn(); }
}

// ---------------------------------------------------------------- tabs
const TABS = ['fleet', 'chat', 'alerts', 'wan', 'sensors', 'device'];
function setTab(tab) {
  if (!TABS.includes(tab)) tab = 'fleet';
  S.tab = tab;
  for (const t of TABS) {
    show($(`panel-${t}`), t === tab);
    const b = $(`tab-${t}`);
    b.classList.toggle('active', t === tab);
    b.setAttribute('aria-selected', String(t === tab));
  }
  if (tab === 'alerts') { S.unseenAlerts = 0; renderBadge(); }
  if (tab === 'chat' && paired()) { loadRooms(); scrollChat(true); }
  if (tab === 'sensors') renderSensors();
  if (tab === 'device') { renderDevice(); if (isOperator()) loadDevices(); }
  if (tab === 'fleet' && paired()) refreshStatus();
  refreshConn();
}

function renderPairGates() {
  document.querySelectorAll('.needs-pair').forEach((el) => {
    el.replaceChildren();
    if (paired()) { show(el, false); return; }
    el.append(h('div', { class: 'card' },
      h('div', { class: 'kicker', text: 'Not paired' }),
      h('p', { class: 'muted', text: 'Pair this phone with your Host first.' }),
      h('button', { class: 'btn btn-emerald btn-sm', type: 'button', onclick: () => setTab('device'), text: 'Go to pairing' })));
    show(el, true);
  });
  for (const id of ['host-card']) show($(id), paired());
  document.querySelectorAll('#panel-fleet > .card:not(#host-card), #panel-chat > .card, #panel-alerts > .card')
    .forEach((el) => show(el, paired()));
}

// ---------------------------------------------------------------- fleet
async function refreshStatus() {
  if (!paired() || S.authBroken) return;
  try {
    const d = await api.status();
    S.status = d;
    markReachable(true);
    if (d.caller && d.caller.role && d.caller.role !== S.cfg.role) { S.cfg.role = d.caller.role; saveCfg(); refreshConn(); }
    renderFleet();
  } catch (err) {
    if (!(err instanceof ApiError)) markReachable(false);
    if (S.tab === 'fleet') toast(`Status: ${errText(err)}`, 'warn');
  }
}

function postureClass(p) {
  const s = String(p || '').toLowerCase();
  if (/(ok|good|secure|green|healthy|normal|hardened)/.test(s)) return 'ok';
  if (/(crit|bad|compromis|red|quarant|lock|fail)/.test(s)) return 'bad';
  if (s) return 'warn';
  return '';
}

function renderFleet() {
  const d = S.status;
  if (!d) return;
  const posture = d.posture || {};
  $('host-title').textContent = str(d.host || S.cfg.host || 'Host', 80);
  const body = $('host-body');
  body.replaceChildren();
  const connected = Array.isArray(d.connected_nodes) ? d.connected_nodes.length : 0;
  body.append(
    h('div', { class: 'btn-row' },
      h('span', { class: `pill ${postureClass(posture.host_posture)}`, text: `posture: ${str(posture.host_posture || 'unknown', 40)}` }),
      h('span', { class: 'pill info', text: `rules: ${str(d.rule_version ?? '—', 40)}` }),
      h('span', { class: 'pill', text: `${connected}/${str(d.node_count ?? (d.registered_nodes || []).length)} online` })),
  );
  const alerts = Array.isArray(d.correlation_alerts) ? d.correlation_alerts : [];
  const adv = Array.isArray(d.ai_advisories) ? d.ai_advisories : [];
  if (alerts.length) {
    body.append(h('h3', { text: `Correlation alerts (${alerts.length})` }),
      h('div', { class: 'list' }, alerts.slice(0, 5).map((a) => h('div', { class: 'list-item' }, summarize(a),
        a && typeof a === 'object' && (a.ts || a.node) ? h('div', { class: 'sub', text: [a.node, fmtTime(a.ts)].filter(Boolean).join(' · ') }) : null))));
  }
  if (adv.length) {
    body.append(h('h3', { text: `AI advisories (${adv.length})` }),
      h('div', { class: 'list' }, adv.slice(0, 5).map((a) => h('div', { class: 'list-item', text: summarize(a) }))));
  }
  if (isOperator()) {
    body.append(h('div', { class: 'btn-row mt' },
      h('button', { class: 'btn btn-cyan btn-sm', type: 'button', text: 'Check all nodes', onclick: () => fanOut('endpoint_check') })));
  }

  const nodes = Array.isArray(d.registered_nodes) ? d.registered_nodes : [];
  $('node-count').textContent = `${nodes.length}`;
  const list = $('node-list');
  list.replaceChildren();
  if (!nodes.length) { list.append(h('div', { class: 'empty', text: 'No registered nodes yet.' })); return; }
  const sorted = [...nodes].sort((a, b) => (b.online === true) - (a.online === true) || String(a.node_id).localeCompare(String(b.node_id)));
  for (const n of sorted) {
    const isSelf = n.node_id === S.cfg.device_id;
    list.append(h('button', { class: 'subcard', type: 'button', onclick: () => openNode(n.node_id) },
      h('div', { class: 'title' }, h('span', { class: `dot ${n.online ? 'ok' : 'off'}` }), h('span', { text: str(n.node_id, 64) }), isSelf ? h('span', { class: 'tag', text: 'this phone' }) : null),
      h('div', { class: 'meta' },
        h('span', { class: `pill ${n.kind === 'mobile' ? 'info' : ''}`, text: n.kind === 'mobile' ? '📱 mobile' : '🖥 node' }),
        n.posture != null ? h('span', { class: `pill ${postureClass(summarize(n.posture))}`, text: str(typeof n.posture === 'object' ? (n.posture.posture || n.posture.state || summarize(n.posture)) : n.posture, 30) }) : null,
        h('span', { class: 'pill', text: n.online ? 'online' : `seen ${fmtAgo(n.last_seen || n.last_heartbeat)}` }))));
  }
}

async function fanOut(action) {
  const nodes = (S.status?.registered_nodes || []).filter((n) => n.online && n.kind !== 'mobile');
  if (!nodes.length) { toast('No online nodes.', 'warn'); return; }
  toast(`${ACTION_LABELS[action] || action} → ${nodes.length} node(s)…`);
  for (const n of nodes) await runCommand(action, n.node_id, { quiet: true });
  toast(`${ACTION_LABELS[action] || action} dispatched.`, 'ok');
}

function kvRows(obj, skip = []) {
  const rows = [];
  for (const [k, v] of Object.entries(obj || {})) {
    if (skip.includes(k)) continue;
    rows.push(h('div', { class: 'k', text: k }), h('div', { class: 'v', text: str(v, 300) }));
  }
  return rows;
}

async function openNode(id) {
  const body = $('sheet-body');
  $('sheet-title').textContent = str(id, 64);
  body.replaceChildren(h('div', { class: 'empty', text: 'Loading…' }));
  show($('sheet'), true);
  try {
    const d = await api.node(id);
    const node = d.node || {};
    body.replaceChildren();
    body.append(h('div', { class: 'kv' }, kvRows(node, ['sensors'])));
    if (node.sensors && typeof node.sensors === 'object') {
      body.append(h('h3', { text: 'Sensors' }), h('div', { class: 'kv' }, kvRows(node.sensors)));
    }
    if (isOperator()) {
      const acts = node.kind === 'mobile' ? NODE_ACTIONS.filter((a) => a.action === 'revoke_node') : NODE_ACTIONS;
      body.append(h('h3', { text: 'Actions' }), h('div', { class: 'btn-row' }, acts.map((a) =>
        h('button', { class: `btn btn-sm ${a.destructive ? 'btn-danger' : 'btn-outline'}`, type: 'button', text: a.label, onclick: () => runCommand(a.action, id) }))));
    } else {
      body.append(h('p', { class: 'muted mt', text: 'Viewer role: actions require a mobile_operator pairing.' }));
    }
    const evs = Array.isArray(d.recent_events) ? d.recent_events : [];
    body.append(h('h3', { text: `Recent events (${evs.length})` }));
    body.append(evs.length ? h('div', { class: 'alert-list' }, evs.slice(0, 30).map(renderEvent)) : h('div', { class: 'empty', text: 'None.' }));
    const tasks = Array.isArray(d.tasks) ? d.tasks : [];
    if (tasks.length) {
      body.append(h('h3', { text: `Tasks (${tasks.length})` }), h('div', { class: 'list' }, tasks.slice(0, 30).map((t) =>
        h('div', { class: 'list-item' }, summarize(t.action || t.kind || t), h('div', { class: 'sub', text: [t.status || t.state, fmtTime(t.ts || t.created_at)].filter(Boolean).map((x) => str(x, 40)).join(' · ') })))));
    }
  } catch (err) {
    body.replaceChildren(h('div', { class: 'note bad', text: errText(err) }));
  }
}

// ---------------------------------------------------------------- commands + confirm flow
async function runCommand(action, target, { quiet = false } = {}) {
  if (!isOperator()) { toast('Operator role required.', 'warn'); return null; }
  const body = { action, target_node: target };
  try {
    let r = await api.command(body);
    if (r.status === 202 && r.data && r.data.confirm_required) {
      const ok = await confirmDialog(action, target, r.data);
      if (!ok) { toast('Cancelled.'); return null; }
      r = await api.command({ ...body, confirm_id: r.data.confirm_id });
    }
    const d = r.data || {};
    if (d.ok) {
      if (!quiet) toast(`${ACTION_LABELS[action] || action} → ${target}: ${summarize(d.result) || 'ok'}`, 'ok');
      return d;
    }
    toast(`${action}: ${str(d.error || 'failed', 120)}`, 'bad');
  } catch (err) {
    toast(`${action}: ${errText(err)}`, 'bad');
  }
  return null;
}

let confirmState = null;
function confirmDialog(action, target, data) {
  if (confirmState) confirmState.finish(false);
  return new Promise((resolve) => {
    const total = Math.max(1, Math.min(600, Number(data.expires_in) || 60));
    const deadline = Date.now() + total * 1000;
    let step = 1;
    const next = $('confirm-next');
    $('confirm-title').textContent = `${ACTION_LABELS[action] || action} → ${str(target, 64)}`;
    $('confirm-summary').textContent = str(data.summary || `${action} on ${target}`, 2000);
    const setStep = () => {
      $('confirm-step').textContent = step === 1
        ? 'Step 1 of 2 — review what the Host will do.'
        : 'Step 2 of 2 — tap Execute to run this now. This cannot be undone from the phone.';
      next.textContent = step === 1 ? 'I understand, continue' : 'Execute';
      next.classList.toggle('armed', step === 2);
    };
    const tick = () => {
      const left = Math.max(0, Math.ceil((deadline - Date.now()) / 1000));
      $('confirm-timer').textContent = left ? `Confirmation expires in ${left}s` : 'Expired — request again.';
      $('confirm-bar').style.width = `${(left / total) * 100}%`;
      if (!left) { next.disabled = true; }
    };
    const finish = (val) => {
      clearInterval(timer);
      next.removeEventListener('click', onNext);
      $('confirm-cancel').removeEventListener('click', onCancel);
      show($('confirm'), false);
      next.disabled = false;
      confirmState = null;
      resolve(val);
    };
    const onNext = () => {
      if (Date.now() >= deadline) return;
      if (step === 1) { step = 2; setStep(); return; }
      finish(true);
    };
    const onCancel = () => finish(false);
    next.disabled = false;
    next.addEventListener('click', onNext);
    $('confirm-cancel').addEventListener('click', onCancel);
    setStep();
    tick();
    const timer = setInterval(tick, 1000);
    confirmState = { finish };
    show($('confirm'), true);
    $('confirm-cancel').focus();
  });
}

// ---------------------------------------------------------------- events / alerts
function sevRank(s) { return s === 'critical' ? 2 : s === 'warning' ? 1 : 0; }

function renderEvent(ev) {
  const sev = ['info', 'warning', 'critical'].includes(ev.severity) ? ev.severity : 'info';
  return h('div', { class: `alert sev-${sev}` },
    h('div', { class: 'at', text: str(ev.title || ev.kind || 'event', 200) }),
    ev.detail ? h('div', { class: 'ad', text: str(ev.detail, 800) }) : null,
    h('div', { class: 'am' },
      h('span', { text: sev.toUpperCase() }),
      ev.kind ? h('span', { text: str(ev.kind, 40) }) : null,
      ev.node ? h('span', { text: `@${str(ev.node, 64)}` }) : null,
      h('span', { text: fmtTime(ev.ts) })));
}

function renderAlerts() {
  const list = $('alert-list');
  list.replaceChildren();
  const min = S.sevFilter === 'critical' ? 2 : S.sevFilter === 'warning' ? 1 : 0;
  const rows = S.events.filter((e) => sevRank(e.severity) >= min && (!S.kindFilter || e.kind === S.kindFilter));
  if (!rows.length) { list.append(h('div', { class: 'empty', text: 'No events match.' })); return; }
  for (const e of rows.slice(0, 150)) list.append(renderEvent(e));
}
function renderBadge() {
  const b = $('alert-badge');
  b.textContent = S.unseenAlerts > 99 ? '99+' : String(S.unseenAlerts);
  show(b, S.unseenAlerts > 0);
}

function inQuietHours() {
  const q = S.cfg.quiet || {};
  if (!q.enabled) return false;
  const toMin = (t) => { const [a, b] = String(t || '0:0').split(':').map(Number); return (a || 0) * 60 + (b || 0); };
  const now = new Date();
  const m = now.getHours() * 60 + now.getMinutes();
  const s = toMin(q.start); const e = toMin(q.end);
  return s <= e ? (m >= s && m < e) : (m >= s || m < e);
}

async function notifyEvent(ev) {
  const sev = ev.severity;
  if (sev !== 'warning' && sev !== 'critical') return;
  const quiet = inQuietHours() && !(sev === 'critical' && S.cfg.quiet?.criticalBypass !== false);
  if (quiet) return;
  const title = `${sev === 'critical' ? '🛑' : '⚠️'} ${str(ev.title || ev.kind || 'FritShield alert', 100)}`;
  const body = [ev.node ? `@${ev.node}` : '', str(ev.detail || '', 240)].filter(Boolean).join(' — ');
  if ('Notification' in window && Notification.permission === 'granted' && 'serviceWorker' in navigator) {
    try {
      const reg = await navigator.serviceWorker.ready;
      await reg.showNotification(title, {
        body, tag: `fs-ev-${ev.seq}`, icon: '/app/icons/icon-192.png', badge: '/app/icons/icon-192.png',
        requireInteraction: sev === 'critical', data: { url: '/app/#alerts' },
      });
      return;
    } catch (_) { /* fall through to toast */ }
  }
  toast(`${title}${body ? ` — ${body}` : ''}`, sev === 'critical' ? 'bad' : 'warn');
}

async function pollEventsOnce(signal) {
  const since = S.cfg.eventsNext ?? 0;
  const firstSync = !S.eventsSynced;
  const d = await api.events(since, firstSync ? 0 : LONGPOLL_WAIT, signal);
  markReachable(true);
  const evs = Array.isArray(d.events) ? d.events : [];
  const known = new Set(S.events.map((e) => e.seq));
  const fresh = evs.filter((e) => e && e.seq != null && !known.has(e.seq));
  if (fresh.length) {
    fresh.sort((a, b) => b.seq - a.seq);
    S.events = [...fresh, ...S.events].sort((a, b) => b.seq - a.seq).slice(0, MAX_EVENTS);
    saveEvents();
    // Notify only for events newer than our last cursor (backlog on very first sync is silent).
    if (S.cfg.eventsNext != null) {
      let notified = 0;
      for (const e of [...fresh].reverse()) {
        if (sevRank(e.severity) >= 1 && notified++ < 5) notifyEvent(e);
        if (sevRank(e.severity) >= 1 && S.tab !== 'alerts') S.unseenAlerts++;
      }
      renderBadge();
    }
    if (fresh.some((e) => /node_|posture|quarantine|revoked|paired/.test(e.kind || ''))) refreshStatus();
    renderAlerts();
  }
  if (d.next != null) { S.cfg.eventsNext = d.next; saveCfg(); }
  S.eventsSynced = true;
}

// ---------------------------------------------------------------- chat (room relay)
function textWithMentions(text) {
  const parts = String(text || '').split(/(@[A-Za-z0-9._-]+)/g);
  return parts.map((p, i) => (i % 2 ? h('span', { class: 'mention', text: p }) : p));
}

function renderChatMsg(m) {
  const type = ['human', 'ai', 'system'].includes(m.from_type) ? m.from_type : 'human';
  const self = type === 'human' && m.from === S.cfg.device_id;
  if (type === 'system') {
    return h('div', { class: 'msg msg-system' }, `${fmtTime(m.ts)} · `, textWithMentions(m.text));
  }
  return h('div', { class: `msg ${self ? 'msg-self' : `msg-${type}`}` },
    h('div', { class: 'mh' },
      h('span', { class: 'who', text: `${type === 'ai' ? '🤖 ' : ''}${self ? 'you' : str(m.from || '?', 64)}` }),
      h('span', { text: fmtTime(m.ts) }),
      m.hop ? h('span', { class: 'tag', text: `hop ${str(m.hop, 4)}` }) : null,
      m.floor ? h('span', { class: 'tag', text: `🎙 ${str(m.floor, 40)}` }) : null),
    textWithMentions(m.text));
}

function nearBottom(el) { return el.scrollHeight - el.scrollTop - el.clientHeight < 80; }
function scrollChat(force) {
  const el = S.mode === 'ask' ? $('ask-log') : $('chat-log');
  if (force || nearBottom(el)) requestAnimationFrame(() => { el.scrollTop = el.scrollHeight; });
}

function addChatMessages(msgs) {
  const log = $('chat-log');
  const stick = nearBottom(log);
  let added = 0;
  for (const m of msgs) {
    if (!m) continue;
    const k = m.id != null ? `id:${m.id}` : `seq:${m.seq}`;
    if (S.chatSeen.has(k)) continue;
    S.chatSeen.add(k);
    S.chat.push(m);
    if (log.querySelector('.empty')) log.replaceChildren();
    log.append(renderChatMsg(m));
    added++;
  }
  while (S.chat.length > MAX_CHAT) { S.chat.shift(); log.firstElementChild?.remove(); }
  if (added && (stick || S.mode === 'room')) scrollChat(stick);
}

function renderFloor() {
  const el = $('floor');
  const f = S.floor;
  if (!f || !f.holder || S.mode !== 'room') { show(el, false); return; }
  const q = Array.isArray(f.queue) && f.queue.length ? ` · queue: ${f.queue.map((x) => str(x, 32)).join(', ')}` : '';
  el.textContent = `🎙 ${str(f.holder, 64)} is answering…${q}`;
  show(el, true);
}

async function pollChatOnce(signal) {
  const first = !S.chatSynced;
  const d = await api.chatPoll(ROOM, S.chatNext, first ? 0 : LONGPOLL_WAIT, signal);
  markReachable(true);
  S.chatSynced = true;
  if (Array.isArray(d.messages)) addChatMessages(d.messages);
  if (d.next != null) S.chatNext = d.next;
  S.floor = d.floor || null;
  renderFloor();
  if (first && !S.chat.length) $('chat-log').replaceChildren(h('div', { class: 'empty', text: 'No messages yet. Say hi to the fleet — @host answers by default.' }));
}

async function loadRooms() {
  try {
    const d = await api.rooms();
    S.participants = Array.isArray(d.participants) ? d.participants : [];
    renderParticipants();
  } catch (_) { /* non-critical */ }
}
function renderParticipants() {
  const el = $('participants');
  el.replaceChildren();
  for (const p of S.participants) {
    el.append(h('span', { class: `pill ${p.online ? (p.type === 'ai' ? 'info' : 'ok') : ''}` },
      h('span', { class: `dot ${p.online ? 'ok' : 'off'}` }), `${p.type === 'ai' ? '🤖 ' : ''}${str(p.id, 40)}`));
  }
}

// @mention autocomplete
const mention = { open: false, items: [], sel: 0, start: -1 };
function mentionCandidates(prefix) {
  const base = [{ id: 'host', type: 'ai' }, { id: 'all', type: 'all AIs' }];
  const seen = new Set();
  const all = [...base, ...S.participants.map((p) => ({ id: String(p.id || ''), type: p.type || '' }))]
    .filter((c) => c.id && /^[A-Za-z0-9._-]+$/.test(c.id) && c.id !== S.cfg.device_id && !seen.has(c.id) && seen.add(c.id));
  const p = prefix.toLowerCase();
  return all.filter((c) => c.id.toLowerCase().startsWith(p)).slice(0, 6);
}
function updateMention() {
  const inp = $('chat-input');
  if (S.mode !== 'room') return closeMention();
  const caret = inp.selectionStart ?? inp.value.length;
  const before = inp.value.slice(0, caret);
  const m = before.match(/(^|\s)@([A-Za-z0-9._-]*)$/);
  if (!m) return closeMention();
  mention.items = mentionCandidates(m[2]);
  mention.start = caret - m[2].length - 1;
  if (!mention.items.length) return closeMention();
  mention.sel = Math.min(mention.sel, mention.items.length - 1);
  mention.open = true;
  const pop = $('mention-pop');
  pop.replaceChildren(...mention.items.map((c, i) => h('button', {
    class: `mention-opt ${i === mention.sel ? 'sel' : ''}`, type: 'button', role: 'option',
    onmousedown: (e) => e.preventDefault(), onclick: () => applyMention(i),
  }, h('span', { text: `@${c.id}` }), h('span', { class: 't', text: c.type }))));
  show(pop, true);
}
function closeMention() { mention.open = false; mention.sel = 0; show($('mention-pop'), false); }
function applyMention(i) {
  const inp = $('chat-input');
  const c = mention.items[i];
  if (!c) return;
  const caret = inp.selectionStart ?? inp.value.length;
  const v = inp.value;
  const insert = `@${c.id} `;
  inp.value = v.slice(0, mention.start) + insert + v.slice(caret);
  const pos = mention.start + insert.length;
  inp.setSelectionRange(pos, pos);
  closeMention();
  inp.focus();
}

// ---------------------------------------------------------------- Ask Host directly (NDJSON stream)
function setMode(mode) {
  S.mode = mode;
  $('mode-room').classList.toggle('active', mode === 'room');
  $('mode-ask').classList.toggle('active', mode === 'ask');
  $('mode-room').setAttribute('aria-selected', String(mode === 'room'));
  $('mode-ask').setAttribute('aria-selected', String(mode === 'ask'));
  show($('chat-log'), mode === 'room');
  show($('ask-log'), mode === 'ask');
  show($('participants'), mode === 'room');
  $('chat-input').placeholder = mode === 'room' ? 'Message the fleet (@host, @all, @node)…' : 'Ask the Host AI directly…';
  if (mode === 'ask' && !$('ask-log').childElementCount) {
    $('ask-log').append(h('div', { class: 'msg msg-system', text: 'Private Q&A with the Host AI (streamed). Suggested actions go through the confirm flow.' }));
  }
  closeMention();
  renderFloor();
  scrollChat(true);
}

async function sendAsk(prompt) {
  const log = $('ask-log');
  log.append(h('div', { class: 'msg msg-self' }, h('div', { class: 'mh' }, h('span', { class: 'who', text: 'you' })), prompt));
  const chips = h('div', { class: 'chips hidden' });
  const text = h('span', { class: 'cursor' });
  const actions = h('div', { class: 'actions hidden' });
  const footer = h('div', { class: 'provider hidden' });
  const bubble = h('div', { class: 'msg msg-ai' }, h('div', { class: 'mh' }, h('span', { class: 'who', text: '🤖 host' })), chips, text, actions, footer);
  log.append(bubble);
  scrollChat(true);

  const ctrl = new AbortController();
  S.askCtrl = ctrl;
  show($('btn-ask-stop'), true);
  $('btn-chat-send').disabled = true;
  let answer = '';
  try {
    await askStream(prompt, S.askHistory.slice(-12), (ev) => {
      if (!ev || typeof ev !== 'object') return;
      if (ev.type === 'tool') {
        chips.append(h('span', { class: 'chip', title: str(ev.summary || '', 300), text: `🔧 ${str(ev.name || 'tool', 40)}${ev.summary ? ` · ${str(ev.summary, 80)}` : ''}` }));
        show(chips, true);
      } else if (ev.type === 'delta') {
        answer += String(ev.text ?? '');
        text.textContent = answer;
      } else if (ev.type === 'done') {
        if (ev.provider) { footer.textContent = `via ${str(ev.provider, 60)}`; show(footer, true); }
        const sa = Array.isArray(ev.suggested_actions) ? ev.suggested_actions : [];
        for (const a of sa) {
          if (!a || !a.action) continue;
          const label = str(a.label || `${ACTION_LABELS[a.action] || a.action} → ${a.target_node || ''}`, 60);
          actions.append(h('button', {
            class: `btn btn-sm ${NODE_ACTIONS.find((x) => x.action === a.action)?.destructive ? 'btn-danger' : 'btn-outline'}`,
            type: 'button', text: label, disabled: !isOperator(), title: isOperator() ? '' : 'Operator role required',
            onclick: () => runCommand(String(a.action), String(a.target_node || '')),
          }));
        }
        show(actions, actions.childElementCount > 0);
      } else if (ev.type === 'error') {
        bubble.append(h('div', { class: 'note bad', text: str(ev.error || 'error', 300) }));
      }
      scrollChat();
    }, ctrl.signal);
    markReachable(true);
  } catch (err) {
    if (err.name !== 'AbortError') bubble.append(h('div', { class: 'note bad', text: errText(err) }));
    else bubble.append(h('div', { class: 'provider', text: '(stopped)' }));
  } finally {
    text.classList.remove('cursor');
    if (!answer && !text.textContent) text.textContent = '';
    if (answer) {
      S.askHistory.push({ role: 'user', content: prompt }, { role: 'assistant', content: answer });
      S.askHistory = S.askHistory.slice(-20);
    }
    S.askCtrl = null;
    show($('btn-ask-stop'), false);
    $('btn-chat-send').disabled = false;
    scrollChat();
  }
}

async function onChatSubmit(e) {
  e.preventDefault();
  const inp = $('chat-input');
  const text = inp.value.trim();
  if (!text || !paired()) return;
  closeMention();
  inp.value = '';
  if (S.mode === 'ask') { sendAsk(text); return; }
  $('btn-chat-send').disabled = true;
  try {
    const d = await api.chatPost(ROOM, text);
    if (d.message) addChatMessages([d.message]);
    scrollChat(true);
  } catch (err) {
    inp.value = text;
    toast(`Send failed: ${errText(err)}`, 'bad');
  } finally {
    $('btn-chat-send').disabled = false;
  }
}

// ---------------------------------------------------------------- sensors + heartbeat
function connInfo() {
  const c = navigator.connection || navigator.mozConnection || navigator.webkitConnection;
  if (!c) return { connection_type: 'unknown', effective_type: 'unknown', downlink_mbps: null, rtt_ms: null };
  return {
    connection_type: c.type || 'unknown',
    effective_type: c.effectiveType || 'unknown',
    downlink_mbps: typeof c.downlink === 'number' ? c.downlink : null,
    rtt_ms: typeof c.rtt === 'number' ? c.rtt : null,
  };
}

function getGeo() {
  return new Promise((resolve) => {
    if (!S.cfg.geo || !('geolocation' in navigator)) { resolve(null); return; }
    navigator.geolocation.getCurrentPosition(
      (p) => { S.lastGeo = { lat: +p.coords.latitude.toFixed(6), lon: +p.coords.longitude.toFixed(6), acc: Math.round(p.coords.accuracy) }; resolve(S.lastGeo); },
      () => resolve(S.lastGeo),
      { enableHighAccuracy: false, maximumAge: 120000, timeout: 8000 });
  });
}

async function collectSensors({ withGeo = true } = {}) {
  const b = S.battery;
  return {
    battery_level: b && typeof b.level === 'number' ? Math.round(b.level * 100) / 100 : null,
    charging: b && typeof b.charging === 'boolean' ? b.charging : null,
    online: navigator.onLine,
    ...connInfo(),
    visible: document.visibilityState === 'visible',
    platform: platformName(),
    user_agent: navigator.userAgent.slice(0, 300),
    app_version: S.localVersion || 'unknown',
    geo: withGeo && S.cfg.geo ? await getGeo() : (S.cfg.geo ? S.lastGeo : null),
  };
}

async function renderSensors(pre) {
  const s = pre || await collectSensors({ withGeo: false });
  const fmt = (k, v) => {
    if (v == null) return k === 'geo' ? (S.cfg.geo ? 'pending…' : 'off') : 'not available';
    if (k === 'battery_level') return `${Math.round(v * 100)}%`;
    if (k === 'geo') return `${v.lat}, ${v.lon} (±${v.acc} m)`;
    return str(v, 200);
  };
  const el = $('sensor-table');
  el.replaceChildren();
  for (const [k, v] of Object.entries(s)) el.append(h('div', { class: 'k', text: k }), h('div', { class: 'v', text: fmt(k, v) }));
  if (isIOS()) el.append(h('div', { class: 'k', text: 'note' }), h('div', { class: 'v', text: 'iOS Safari does not expose battery or network-type APIs.' }));
  $('tg-geo').checked = !!S.cfg.geo;
}

let hbTimer = null;
let hbPending = null;
async function sendHeartbeat(reason = 'interval', { keepalive = false } = {}) {
  if (!paired() || S.authBroken) return;
  if (!navigator.onLine && reason !== 'manual') return;
  if (reason !== 'interval' && reason !== 'manual' && reason !== 'hidden' && Date.now() - S.lastHBSentAt < 5000) {
    clearTimeout(hbPending);
    hbPending = setTimeout(() => sendHeartbeat(reason), 5000);
    return;
  }
  S.lastHBSentAt = Date.now();
  try {
    const sensors = await collectSensors({ withGeo: !keepalive });
    const d = await api.heartbeat(sensors, { keepalive });
    S.lastHB = { at: Date.now(), reason, ok: true, server_ts: d.server_ts, hint: d.host_rtt_hint };
    markReachable(true);
    if (S.tab === 'sensors') renderSensors(sensors);
  } catch (err) {
    S.lastHB = { at: Date.now(), reason, ok: false, error: errText(err) };
    if (!(err instanceof ApiError)) markReachable(false);
  }
  renderHB();
}
function renderHB() {
  const hb = S.lastHB;
  if (!hb) return;
  $('hb-status').textContent = hb.ok
    ? `✓ ${new Date(hb.at).toLocaleTimeString()} (${hb.reason})${hb.hint != null ? ` · host rtt hint: ${str(hb.hint, 40)}` : ''}`
    : `✗ ${new Date(hb.at).toLocaleTimeString()} (${hb.reason}) — ${hb.error}`;
}
function startHeartbeat() {
  stopHeartbeat();
  hbTimer = setInterval(() => { if (document.visibilityState === 'visible') sendHeartbeat('interval'); }, HEARTBEAT_MS);
}
function stopHeartbeat() { clearInterval(hbTimer); hbTimer = null; }

async function initBattery() {
  if (typeof navigator.getBattery !== 'function') return;
  try {
    S.battery = await navigator.getBattery();
    const onChange = () => { if (S.tab === 'sensors') renderSensors(); sendHeartbeat('battery'); };
    S.battery.addEventListener('levelchange', onChange);
    S.battery.addEventListener('chargingchange', onChange);
  } catch (_) { S.battery = null; }
}

// ---------------------------------------------------------------- lifecycle: pollers & visibility
const eventsPoller = new Poller('events', pollEventsOnce, { onError: onPollError });
const chatPoller = new Poller('chat', pollChatOnce, { onError: onPollError });
function onPollError(err) {
  if (!(err instanceof ApiError)) markReachable(false);
}
function startLive() {
  if (!paired() || S.authBroken || document.visibilityState !== 'visible') return;
  eventsPoller.start();
  chatPoller.start();
  startHeartbeat();
}
function stopLive() {
  eventsPoller.stop();
  chatPoller.stop();
  stopHeartbeat();
}

document.addEventListener('visibilitychange', () => {
  if (document.visibilityState === 'visible') {
    startLive();
    if (paired()) { sendHeartbeat('visible'); refreshStatus(); }
    checkVersion(false);
  } else {
    sendHeartbeat('hidden', { keepalive: true });
    stopLive();
  }
});
window.addEventListener('online', () => { show($('banner-offline'), false); refreshConn(); sendHeartbeat('online'); startLive(); refreshStatus(); });
window.addEventListener('offline', () => { show($('banner-offline'), true); refreshConn(); });
{
  const c = navigator.connection || navigator.webkitConnection;
  if (c && typeof c.addEventListener === 'function') c.addEventListener('change', () => { if (S.tab === 'sensors') renderSensors(); sendHeartbeat('connection'); });
}

onAuthFailure((err) => {
  if (S.authBroken) return;
  S.authBroken = true;
  stopLive();
  $('banner-auth-text').textContent = err.code === 'revoked'
    ? 'This device was revoked by the Host. Forget keys and pair again.'
    : `Host rejected this device (${err.code}). Re-pair from the Device tab.`;
  show($('banner-auth'), true);
  refreshConn();
});

// ---------------------------------------------------------------- notifications
function updateNotifButtons() {
  const supported = 'Notification' in window && 'serviceWorker' in navigator;
  const perm = supported ? Notification.permission : 'unsupported';
  for (const id of ['btn-notif', 'btn-notif-2']) {
    const b = $(id);
    b.disabled = !supported || perm !== 'default';
    b.textContent = !supported ? (isIOS() ? 'Install to Home Screen for notifications' : 'Notifications unsupported')
      : perm === 'granted' ? 'Notifications on' : perm === 'denied' ? 'Notifications blocked' : 'Enable notifications';
  }
  $('btn-notif-test').disabled = perm !== 'granted';
}
async function requestNotif() {
  if (!('Notification' in window)) return;
  try { await Notification.requestPermission(); } catch (_) { /* older Safari callback form */ }
  S.cfg.notifAsked = true;
  saveCfg();
  updateNotifButtons();
}

// ---------------------------------------------------------------- device / pairing
async function renderDevice() {
  const key = S.key || await loadKey().catch(() => null);
  show($('pair-card'), !paired());
  show($('devices-card'), paired() && isOperator());
  $('device-title').textContent = paired() ? str(S.cfg.device_id, 64) : 'This device (unpaired)';
  const rows = [
    ['status', paired() ? (S.authBroken ? 'unauthorized' : 'paired') : 'not paired'],
    ['role', S.cfg.role || '—'],
    ['host', S.cfg.host || '—'],
    ['paired_at', S.cfg.paired_at ? new Date(S.cfg.paired_at).toLocaleString() : '—'],
    ['key alg', key ? key.alg : (hasWebCrypto() ? 'generated on pairing' : 'WebCrypto unavailable (needs HTTPS)')],
    ['key fingerprint', key ? groupHex(key.fingerprint.slice(0, 32)) : '—'],
    ['public key', key ? key.pubkey : '—'],
    ['Host CA fingerprint', S.cfg.ca_fp ? groupHex(normFp(S.cfg.ca_fp).toUpperCase(), 2) : '—'],
    ['app version', S.localVersion || '—'],
    ['platform', platformName()],
  ];
  const kv = $('device-kv');
  kv.replaceChildren();
  for (const [k, v] of rows) kv.append(h('div', { class: 'k', text: k }), h('div', { class: 'v', text: v }));
  const q = S.cfg.quiet || {};
  $('tg-quiet').checked = !!q.enabled;
  $('quiet-start').value = q.start || '22:00';
  $('quiet-end').value = q.end || '07:00';
  $('tg-critical-bypass').checked = q.criticalBypass !== false;
  updateNotifButtons();

  const sshCard = $('ssh-login-card');
  if (sshCard) {
    show(sshCard, paired());
    if (paired()) {
      const sshUser = S.cfg.ssh_user || 'someone';
      const sshHost = S.cfg.host || location.hostname;
      const sshPort = S.cfg.ssh_port || 22;
      const sshRows = [
        ['SSH command', `ssh ${sshUser}@${sshHost} -p ${sshPort}`],
        ['authorized status', S.cfg.ssh_authorized || 'not configured'],
      ];
      const sshKv = $('ssh-login-info');
      if (sshKv) {
        sshKv.replaceChildren();
        for (const [k, v] of sshRows) sshKv.append(h('div', { class: 'k', text: k }), h('div', { class: 'v', text: v }));
      }
    }
  }
}

async function loadDevices() {
  if (!paired() || !isOperator()) return;
  const el = $('devices-list');
  try {
    const d = await api.devices();
    const devs = Array.isArray(d.devices) ? d.devices : [];
    el.replaceChildren(devs.length ? h('div', { class: 'list' }, devs.map((x) => h('div', { class: 'list-item' },
      h('div', {}, h('strong', { text: str(x.label || x.device_id, 64) }), ' ', h('span', { class: 'tag', text: str(x.role, 30) }), x.device_id === S.cfg.device_id ? h('span', { class: 'tag', text: 'this phone' }) : null),
      h('div', { class: 'sub', text: `${str(x.device_id, 64)} · ${str(x.platform || '?', 20)} · seen ${fmtAgo(x.last_seen)}${x.sensors && x.sensors.battery_level != null ? ` · 🔋${Math.round(x.sensors.battery_level * 100)}%` : ''}` }))))
      : h('div', { class: 'empty', text: 'No paired phones.' }));
  } catch (err) {
    el.replaceChildren(h('div', { class: 'note bad', text: errText(err) }));
  }
}

function parseHash() {
  const raw = (location.hash || '').replace(/^#/, '');
  if (!raw.includes('=')) return { tab: raw };
  const p = new URLSearchParams(raw);
  return {
    pair: p.get('pair'),
    fp: p.get('fp'),
    tab: p.get('tab'),
    ssh_user: p.get('ssh_user'),
    ssh_host: p.get('ssh_host'),
    ssh_port: p.get('ssh_port'),
    ssh_key: p.get('ssh_key'),
    wan_relay: p.get('wan_relay'),
    wan_device: p.get('wan_device'),
    wan_pubkey: p.get('wan_pubkey'),
    wan_vapid: p.get('wan_vapid'),
    wan_key: p.get('wan_key'),
  };
}

async function defaultDeviceId() {
  try {
    const k = await ensureKey();
    S.key = k;
    return `mobileman-${k.fingerprint.slice(0, 4)}`;
  } catch (_) {
    const r = new Uint8Array(2); crypto.getRandomValues(r);
    return `mobileman-${[...r].map((b) => b.toString(16).padStart(2, '0')).join('')}`;
  }
}

async function onPair(e) {
  e.preventDefault();
  const note = $('pair-fp-note');
  const btn = $('btn-pair');
  const code = $('inp-code').value.trim().toUpperCase().replace(/\s+/g, '');
  const deviceId = $('inp-device').value.trim();
  const label = $('inp-label').value.trim().slice(0, 64) || `${platformName()} phone`;
  if (!/^[A-Za-z0-9._-]{1,64}$/.test(deviceId)) { toast('Device ID: letters, digits, . _ - (max 64).', 'bad'); return; }
  if (!code) { toast('Enter the pairing code.', 'bad'); return; }
  btn.disabled = true;
  btn.textContent = 'Pairing…';
  try {
    if (!hasWebCrypto()) throw new Error('This page must be opened over HTTPS (install the FritShield CA first).');
    const key = await ensureKey();
    S.key = key;
    const hi = await hello();
    const expectFp = normFp(parseHash().fp || S.pendingFp || '');
    const gotFp = normFp(hi.ca_fingerprint);
    if (expectFp && gotFp && !gotFp.startsWith(expectFp)) {
      note.className = 'note bad';
      note.textContent = `CA fingerprint mismatch! Expected ${expectFp}…, Host reports ${gotFp.slice(0, 16)}…. Pairing aborted.`;
      show(note, true);
      return;
    }
    const sshInput = $('inp-ssh-key');
    const sshPubkey = sshInput ? sshInput.value.trim() : '';
    const pairBody = {
      pair_code: code, device_id: deviceId, pubkey: key.pubkey, alg: key.alg, label, platform: platformName(),
    };
    if (sshPubkey) pairBody.ssh_pubkey = sshPubkey;
    const res = await publicPost('/hive/v1/mobile/pair', pairBody);
    Object.assign(S.cfg, {
      device_id: res.device_id || deviceId,
      role: res.role || 'mobile_viewer',
      host: res.host || hi.host || location.hostname,
      ca_fp: hi.ca_fingerprint || '',
      label,
      paired_at: Date.now(),
      alg: key.alg,
      eventsNext: undefined,
      ssh_authorized: res.ssh_authorized || (sshPubkey ? 'installed' : undefined),
    });
    saveCfg();
    S.authBroken = false;
    show($('banner-auth'), false);
    setDeviceId(S.cfg.device_id);
    history.replaceState(null, '', location.pathname + location.search);
    toast(`Paired as ${S.cfg.role.replace('mobile_', '')}.`, 'ok');
    afterPaired();
    setTab('fleet');
  } catch (err) {
    const codes = { invalid_code: 'Invalid or expired pairing code.', expired: 'Pairing code expired.', device_exists: 'Device ID already in use.' };
    toast(`Pairing failed: ${codes[err.code] || errText(err)}`, 'bad');
  } finally {
    btn.disabled = false;
    btn.textContent = 'Pair & connect';
  }
}

async function forgetDevice() {
  if (!window.confirm('Delete this phone\'s private key and all local MobileMan data?')) return;
  stopLive();
  try { await forgetKey(); } catch (_) { /* ignore */ }
  localStorage.removeItem(CFG_KEY);
  localStorage.removeItem(EVENTS_KEY);
  location.replace(location.pathname);
}

function afterPaired() {
  renderPairGates();
  refreshConn();
  $('brand-sub').textContent = `${S.cfg.device_id} · ${S.cfg.host || ''}`;
  refreshStatus();
  loadRooms();
  renderAlerts();
  startLive();
  sendHeartbeat('startup');
}

// ---------------------------------------------------------------- service worker + updates
async function registerSW() {
  if (!('serviceWorker' in navigator)) return;
  try {
    const reg = await navigator.serviceWorker.register('/app/sw.js', { scope: '/app/', updateViaCache: 'none' });
    let reloading = false;
    navigator.serviceWorker.addEventListener('controllerchange', () => {
      if (S.updating && !reloading) { reloading = true; location.reload(); }
    });
    navigator.serviceWorker.addEventListener('message', (e) => {
      if (e.data && e.data.type === 'open-tab' && TABS.includes(e.data.tab)) setTab(e.data.tab);
    });
    return reg;
  } catch (_) { return null; }
}

async function loadLocalVersion() {
  try {
    const r = await fetch('/app/version.json'); // served cache-first by SW → reflects installed version
    const d = await r.json();
    S.localVersion = String(d.app_version || '');
  } catch (_) { S.localVersion = null; }
}

async function checkVersion(force) {
  if (!force && Date.now() - S.lastVersionCheck < 10 * 60 * 1000) return;
  S.lastVersionCheck = Date.now();
  try {
    const d = await api.version();
    S.serverVersion = d.app_version ? String(d.app_version) : null;
    if (S.serverVersion && S.localVersion && S.serverVersion !== S.localVersion) {
      $('banner-update-text').textContent = `Update available: ${str(S.localVersion, 20)} → ${str(S.serverVersion, 20)}`;
      show($('banner-update'), true);
    }
  } catch (_) { /* offline or host down */ }
}

async function applyUpdate() {
  const btn = $('btn-update');
  btn.disabled = true;
  btn.textContent = 'Updating…';
  S.updating = true;
  try {
    const reg = await navigator.serviceWorker?.getRegistration('/app/');
    if (!reg) { location.reload(); return; }
    await reg.update().catch(() => {});
    const waitInstalled = (w) => new Promise((resolve) => {
      if (!w || w.state === 'installed' || w.state === 'activated') { resolve(); return; }
      const t = setTimeout(resolve, 15000);
      w.addEventListener('statechange', () => { if (w.state === 'installed' || w.state === 'redundant') { clearTimeout(t); resolve(); } });
    });
    const nw = reg.installing || reg.waiting;
    if (nw) {
      await waitInstalled(nw);
      const w = reg.waiting;
      if (w) { w.postMessage({ type: 'SKIP_WAITING' }); setTimeout(() => location.reload(), 4000); return; }
    }
    // sw.js unchanged → ask the active worker to re-fetch the app shell into its cache.
    if (reg.active) {
      await new Promise((resolve) => {
        const ch = new MessageChannel();
        const t = setTimeout(resolve, 15000);
        ch.port1.onmessage = () => { clearTimeout(t); resolve(); };
        reg.active.postMessage({ type: 'REFRESH' }, [ch.port2]);
      });
    }
    location.reload();
  } catch (_) {
    location.reload();
  }
}

// ---------------------------------------------------------------- install prompt
window.addEventListener('beforeinstallprompt', (e) => {
  e.preventDefault();
  S.installEvt = e;
  show($('btn-install'), true);
});
window.addEventListener('appinstalled', () => { S.installEvt = null; show($('btn-install'), false); });
function onInstall() {
  if (S.installEvt) {
    S.installEvt.prompt();
    S.installEvt.userChoice.finally(() => { S.installEvt = null; show($('btn-install'), false); });
  } else if (isIOS()) {
    toast('iOS: tap Share ⬆︎ then “Add to Home Screen”.');
  }
}

// ---------------------------------------------------------------- wiring
function wire() {
  document.querySelectorAll('.tab').forEach((b) => b.addEventListener('click', () => setTab(b.dataset.tab)));
  $('btn-refresh-fleet').addEventListener('click', refreshStatus);
  $('sheet-close').addEventListener('click', () => show($('sheet'), false));
  $('sheet').addEventListener('click', (e) => { if (e.target === $('sheet')) show($('sheet'), false); });
  document.addEventListener('keydown', (e) => {
    if (e.key !== 'Escape') return;
    if (confirmState) confirmState.finish(false);
    else show($('sheet'), false);
  });

  $('mode-room').addEventListener('click', () => setMode('room'));
  $('mode-ask').addEventListener('click', () => setMode('ask'));
  $('chat-form').addEventListener('submit', onChatSubmit);
  $('btn-ask-stop').addEventListener('click', () => S.askCtrl && S.askCtrl.abort());
  const inp = $('chat-input');
  inp.addEventListener('input', updateMention);
  inp.addEventListener('click', updateMention);
  inp.addEventListener('blur', () => setTimeout(closeMention, 150));
  inp.addEventListener('keydown', (e) => {
    if (!mention.open) return;
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      mention.sel = (mention.sel + (e.key === 'ArrowDown' ? 1 : -1) + mention.items.length) % mention.items.length;
      updateMention();
    } else if (e.key === 'Enter' || e.key === 'Tab') {
      e.preventDefault();
      applyMention(mention.sel);
    } else if (e.key === 'Escape') {
      e.stopPropagation();
      closeMention();
    }
  });

  $('sev-filter').addEventListener('click', (e) => {
    const b = e.target.closest('[data-sev]');
    if (!b) return;
    S.sevFilter = b.dataset.sev;
    $('sev-filter').querySelectorAll('.seg-btn').forEach((x) => x.classList.toggle('active', x === b));
    renderAlerts();
  });
  const kf = $('kind-filter');
  for (const k of EVENT_KINDS) kf.append(h('option', { value: k, text: k.replace(/_/g, ' ') }));
  kf.addEventListener('change', () => { S.kindFilter = kf.value; renderAlerts(); });
  $('btn-notif').addEventListener('click', requestNotif);
  $('btn-notif-2').addEventListener('click', requestNotif);
  $('btn-notif-test').addEventListener('click', () => notifyEvent({ seq: `test-${Date.now()}`, severity: 'warning', title: 'Test notification', detail: 'MobileMan notifications work.' }));

  $('btn-heartbeat').addEventListener('click', () => sendHeartbeat('manual'));
  $('tg-geo').addEventListener('change', (e) => {
    if (!e.target.checked) { S.cfg.geo = false; S.lastGeo = null; saveCfg(); renderSensors(); return; }
    if (!('geolocation' in navigator)) { e.target.checked = false; toast('Geolocation unavailable.', 'warn'); return; }
    navigator.geolocation.getCurrentPosition(
      (p) => {
        S.cfg.geo = true; saveCfg();
        S.lastGeo = { lat: +p.coords.latitude.toFixed(6), lon: +p.coords.longitude.toFixed(6), acc: Math.round(p.coords.accuracy) };
        renderSensors();
        sendHeartbeat('manual');
      },
      () => { e.target.checked = false; S.cfg.geo = false; saveCfg(); toast('Location permission denied.', 'warn'); },
      { enableHighAccuracy: false, timeout: 15000, maximumAge: 60000 });
  });

  $('pair-form').addEventListener('submit', onPair);
  $('btn-forget').addEventListener('click', forgetDevice);
  $('btn-devices').addEventListener('click', loadDevices);
  const saveQuiet = () => {
    S.cfg.quiet = { enabled: $('tg-quiet').checked, start: $('quiet-start').value || '22:00', end: $('quiet-end').value || '07:00', criticalBypass: $('tg-critical-bypass').checked };
    saveCfg();
  };
  ['tg-quiet', 'quiet-start', 'quiet-end', 'tg-critical-bypass'].forEach((id) => $(id).addEventListener('change', saveQuiet));

  $('btn-install').addEventListener('click', onInstall);
  $('btn-update').addEventListener('click', applyUpdate);
  $('btn-auth-device').addEventListener('click', () => setTab('device'));
  $('btn-offlan-wan')?.addEventListener('click', () => setTab('wan'));
  $('btn-offlan-retry')?.addEventListener('click', () => {
    setConn('warn', 'Connecting…');
    refreshStatus();
  });

  // WAN Read-Only Pilot controls
  const wanCfg = loadWanNonSecretCfg();
  if ($('wan-relay-url') && wanCfg.relayUrl) $('wan-relay-url').value = wanCfg.relayUrl;
  if ($('wan-device-id')) $('wan-device-id').value = wanCfg.deviceId || S.cfg.device_id || '';
  if ($('wan-host-pubkey') && wanCfg.hostPubkeyB64) $('wan-host-pubkey').value = wanCfg.hostPubkeyB64;
  if ($('wan-vapid-pubkey') && wanCfg.vapidPubkey) $('wan-vapid-pubkey').value = wanCfg.vapidPubkey;

  const getWanCreds = () => {
    const creds = {
      relayBaseUrl: ($('wan-relay-url')?.value || '').trim(),
      deviceId: ($('wan-device-id')?.value || '').trim(),
      deviceHmacKey: ($('wan-device-key')?.value || '').trim(),
      hostPubkeyB64: ($('wan-host-pubkey')?.value || '').trim(),
      vapidPubkey: ($('wan-vapid-pubkey')?.value || '').trim(),
    };
    saveWanNonSecretCfg({
      relayUrl: creds.relayBaseUrl,
      deviceId: creds.deviceId,
      hostPubkeyB64: creds.hostPubkeyB64,
      vapidPubkey: creds.vapidPubkey,
    });
    return creds;
  };

  const pollWan = async () => {
    const errEl = $('wan-error');
    const pill = $('wan-verify-pill');
    const creds = getWanCreds();
    if (!creds.relayBaseUrl || !creds.deviceId || !creds.deviceHmacKey || !creds.hostPubkeyB64) {
      if (errEl) { errEl.textContent = 'Enter Relay URL (https://), Device ID, Device HMAC Key, and Pinned Host Ed25519 Public Key.'; show(errEl, true); }
      return;
    }
    const btn = $('btn-wan-refresh');
    if (btn) btn.disabled = true;
    show(errEl, false);
    try {
      const [stRes, ndRes, evRes] = await Promise.all([
        fetchVerifiedWanEndpoint({ ...creds, route: '/wan/v1/status' }),
        fetchVerifiedWanEndpoint({ ...creds, route: '/wan/v1/nodes' }),
        fetchVerifiedWanEndpoint({ ...creds, route: '/wan/v1/events' }),
      ]);
      const fail = !stRes.ok ? stRes : (!ndRes.ok ? ndRes : (!evRes.ok ? evRes : null));
      if (fail) {
        S.wanVerifiedFp = '';
        if (pill) { pill.className = 'pill bad'; pill.textContent = 'UNVERIFIED / ERROR'; }
        if (errEl) { errEl.textContent = fail.error; show(errEl, true); }
        refreshConn();
        return;
      }
      S.wanVerifiedFp = stRes.hostFingerprint || 'verified';
      if (pill) { pill.className = 'pill info'; pill.textContent = `Ed25519 VERIFIED · ${S.wanVerifiedFp.slice(0, 12)}`; }
      const ls = $('wan-last-sync');
      if (ls) { ls.textContent = `Last verified sync: ${new Date().toLocaleTimeString()}`; show(ls, true); }

      const st = stRes.data || {};
      const kv = $('wan-status-kv');
      if (kv) {
        kv.replaceChildren(
          h('div', {}, 'Host posture'), h('div', {}, str(st.host_posture || '—')),
          h('div', {}, 'Safe mode'), h('div', {}, st.safe_mode ? 'ENGAGED' : 'OFF'),
          h('div', {}, 'Nodes online'), h('div', {}, `${str(st.nodes_online ?? 0)} / ${str(st.nodes_total ?? 0)}`),
          h('div', {}, 'Rule version'), h('div', {}, `v${str(st.rule_version ?? 0)}`),
        );
        show($('wan-status-card'), true);
      }

      const nodes = Array.isArray(ndRes.data?.nodes) ? ndRes.data.nodes : [];
      const nl = $('wan-nodes-list');
      if (nl) {
        nl.replaceChildren(...(nodes.length
          ? nodes.map((n) => h('div', { class: 'list-item' },
              `${str(n.node_id)} — ${str(n.posture)} (${str(n.verdict)})`,
              h('div', { class: 'sub', text: `${n.online ? 'online' : 'offline'} · score=${str(n.attestation_score)}` })))
          : [h('div', { class: 'empty', text: 'No nodes reported.' })]));
        show($('wan-nodes-card'), true);
      }

      const evs = Array.isArray(evRes.data?.events) ? evRes.data.events : [];
      const el = $('wan-events-list');
      if (el) {
        el.replaceChildren(...(evs.length
          ? evs.map((ev) => h('div', { class: 'list-item' },
              `[${str(ev.severity).toUpperCase()}] ${str(ev.title)}`,
              h('div', { class: 'sub', text: [ev.category, fmtTime(ev.timestamp)].filter(Boolean).join(' · ') })))
          : [h('div', { class: 'empty', text: 'No recent WAN alerts.' })]));
        show($('wan-events-card'), true);
      }
      refreshConn();
    } catch (err) {
      if (errEl) { errEl.textContent = `WAN poll failed: ${errText(err)}`; show(errEl, true); }
    } finally {
      if (btn) btn.disabled = false;
    }
  };

  $('btn-wan-refresh')?.addEventListener('click', pollWan);
  $('tg-wan-poll')?.addEventListener('change', (e) => {
    if (S.wanPollTimer) { clearInterval(S.wanPollTimer); S.wanPollTimer = null; }
    if (e.target.checked) {
      pollWan();
      S.wanPollTimer = setInterval(() => { if (!document.hidden) pollWan(); }, 30000);
    }
  });
  $('btn-wan-push')?.addEventListener('click', async () => {
    const creds = getWanCreds();
    const st = $('wan-push-status');
    if (!creds.relayBaseUrl || !creds.deviceId || !creds.deviceHmacKey || !creds.hostPubkeyB64 || !creds.vapidPubkey) {
      if (st) { st.textContent = 'Fill Relay URL, Device ID, Device HMAC Key, Host Public Key, and VAPID Public Key first.'; show(st, true); }
      return;
    }
    if (st) { st.textContent = 'Registering wake-up push...'; show(st, true); }
    const res = await registerWanWebPush({
      relayBaseUrl: creds.relayBaseUrl,
      vapidPublicKey: creds.vapidPubkey,
      deviceId: creds.deviceId,
      deviceHmacKey: creds.deviceHmacKey,
      hostPubkeyB64: creds.hostPubkeyB64,
    });
    if (st) {
      st.textContent = res.ok
        ? 'Wake-up push enabled (generic lock-screen-safe alerts only).'
        : `Push registration failed: ${res.error}`;
      show(st, true);
    }
  });
  $('btn-save-ssh-key')?.addEventListener('click', async () => {
    const val = $('inp-update-ssh-key').value.trim();
    if (!val) { toast('Enter an OpenSSH public key.', 'bad'); return; }
    try {
      const res = await authedPost('/hive/v1/mobile/ssh_key', { ssh_pubkey: val });
      S.cfg.ssh_authorized = res.status || 'installed';
      saveCfg();
      toast('SSH public key authorized on Host!', 'ok');
      renderDevice();
    } catch (err) {
      toast(`Failed to authorize SSH key: ${errText(err)}`, 'bad');
    }
  });
  window.addEventListener('hashchange', () => {
    const hs = parseHash();
    if (hs.pair) { $('inp-code').value = hs.pair; S.pendingFp = hs.fp; setTab('device'); } else if (TABS.includes(hs.tab)) setTab(hs.tab);
  });
}

// ---------------------------------------------------------------- boot
async function boot() {
  wire();
  if (!navigator.onLine) show($('banner-offline'), true);
  await Promise.all([registerSW(), loadLocalVersion(), initBattery()]);
  try { S.key = await loadKey(); } catch (_) { S.key = null; }
  if (S.cfg.device_id) setDeviceId(S.cfg.device_id);

  const hs = parseHash();
  if (hs.wan_relay || hs.wan_device || hs.wan_pubkey || hs.wan_vapid || hs.wan_key) {
    if (hs.wan_relay && $('wan-relay-url')) $('wan-relay-url').value = hs.wan_relay;
    if (hs.wan_device && $('wan-device-id')) $('wan-device-id').value = hs.wan_device;
    if (hs.wan_pubkey && $('wan-host-pubkey')) $('wan-host-pubkey').value = hs.wan_pubkey;
    if (hs.wan_vapid && $('wan-vapid-pubkey')) $('wan-vapid-pubkey').value = hs.wan_vapid;
    if (hs.wan_key && $('wan-device-key')) $('wan-device-key').value = hs.wan_key;
    saveWanNonSecretCfg({
      relayUrl: ($('wan-relay-url')?.value || '').trim(),
      deviceId: ($('wan-device-id')?.value || '').trim(),
      hostPubkeyB64: ($('wan-host-pubkey')?.value || '').trim(),
      vapidPubkey: ($('wan-vapid-pubkey')?.value || '').trim(),
    });
    try { history.replaceState(null, '', `${location.pathname}#wan`); } catch (_) { /* ignore */ }
    toast('WAN Read-Only settings prefilled from Host QR (key kept in memory only).', 'ok');
  }
  if (hs.pair) {
    $('inp-code').value = hs.pair;
    S.pendingFp = hs.fp || null;
    if (hs.fp) {
      const note = $('pair-fp-note');
      note.className = 'note';
      note.textContent = `Expected Host CA fingerprint starts with ${normFp(hs.fp).slice(0, 16)} — verified automatically before pairing.`;
      show(note, true);
    }
  }
  if (hs.ssh_user || hs.ssh_host || hs.ssh_key) {
    show($('ssh-pair-section'), true);
    if (hs.ssh_user) S.cfg.ssh_user = hs.ssh_user;
    if (hs.ssh_port) S.cfg.ssh_port = hs.ssh_port;
    if (hs.ssh_key && $('inp-ssh-key')) {
      $('inp-ssh-key').value = decodeURIComponent(hs.ssh_key);
    }
    const hint = $('ssh-hint-note');
    if (hint) {
      hint.textContent = `SSH login prefilled: ssh ${hs.ssh_user || 'user'}@${hs.ssh_host || location.hostname} -p ${hs.ssh_port || 22}`;
    }
  }
  if (!paired()) {
    $('inp-device').value = S.cfg.device_id || await defaultDeviceId();
    $('inp-label').value = S.cfg.label || '';
    if (!hasWebCrypto()) {
      const note = $('pair-fp-note');
      note.className = 'note bad';
      note.textContent = 'Not a secure context: open this app via https:// after installing the FritShield CA (see http://<host>:8790/mobileman).';
      show(note, true);
    }
  }

  renderPairGates();
  renderAlerts();
  refreshConn();
  setMode('room');
  updateNotifButtons();
  // Clock sync via public hello (bounded wait so offline launches stay instant).
  await Promise.race([hello().catch(() => {}), new Promise((r) => setTimeout(r, 2500))]);

  if (hs.wan_relay || hs.wan_device || hs.wan_pubkey || hs.tab === 'wan') {
    setTab('wan');
  } else if (paired()) {
    $('brand-sub').textContent = `${S.cfg.device_id} · ${S.cfg.host || ''}`;
    setTab(TABS.includes(hs.tab) ? hs.tab : 'fleet');
    afterPaired();
  } else {
    setTab('device');
  }
  checkVersion(true);
}

boot();
