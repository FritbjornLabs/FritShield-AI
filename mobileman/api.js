// FritShield MobileMan — same-origin API client (signed requests, NDJSON stream, long-poll loops).
// All URLs are relative to the page origin; nothing ever leaves the LAN Host.

import { signRequest } from './crypto.js';

let deviceId = null;
let clockOffsetMs = 0; // serverTime - localTime
const listeners = { auth: [] };

export function setDeviceId(id) { deviceId = id || null; }
export function onAuthFailure(fn) { listeners.auth.push(fn); }

export function normTsMs(ts) {
  if (ts == null || ts === '') return null;
  if (typeof ts === 'number') return ts < 1e12 ? ts * 1000 : ts;
  const n = Number(ts);
  if (Number.isFinite(n)) return n < 1e12 ? n * 1000 : n;
  const p = Date.parse(ts);
  return Number.isFinite(p) ? p : null;
}

export function syncClock(serverTs) {
  const ms = normTsMs(serverTs);
  if (ms) clockOffsetMs = ms - Date.now();
}

export class ApiError extends Error {
  constructor(status, data, message) {
    super(message || (data && data.error) || `HTTP ${status}`);
    this.status = status;
    this.data = data || {};
    this.code = (data && data.error) || null;
  }
  get fatal() {
    return this.status === 401 && ['revoked', 'unauthorized', 'bad_signature'].includes(this.code);
  }
}

async function readJson(resp) {
  const text = await resp.text();
  if (!text) return {};
  try { return JSON.parse(text); } catch (_) { return { ok: false, error: 'invalid_json', raw: text.slice(0, 200) }; }
}

const DEFAULT_TIMEOUT_MS = 5000;

function fetchWithGuard(path, init = {}, timeoutMs = DEFAULT_TIMEOUT_MS) {
  if (init.signal) return fetch(path, init);
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  return fetch(path, { ...init, signal: ctrl.signal })
    .catch((err) => {
      if (err && err.name === 'AbortError') {
        const te = new Error('Host unreachable (off LAN or timeout).');
        te.name = 'TimeoutError';
        throw te;
      }
      throw err;
    })
    .finally(() => clearTimeout(timer));
}

// ---------- public endpoints ----------
export async function publicGet(path, opts = {}) {
  const resp = await fetchWithGuard(path, { cache: 'no-store', credentials: 'same-origin', signal: opts.signal }, opts.timeoutMs || DEFAULT_TIMEOUT_MS);
  const data = await readJson(resp);
  if (!resp.ok) throw new ApiError(resp.status, data);
  return data;
}

export async function publicPost(path, body, opts = {}) {
  const resp = await fetchWithGuard(path, {
    method: 'POST',
    cache: 'no-store',
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
    signal: opts.signal,
  }, opts.timeoutMs || DEFAULT_TIMEOUT_MS);
  const data = await readJson(resp);
  if (!resp.ok || data.ok === false) throw new ApiError(resp.status, data);
  return data;
}

export async function hello() {
  const d = await publicGet('/hive/v1/mobile/hello');
  if (d.server_ts != null) syncClock(d.server_ts);
  return d;
}

// ---------- signed endpoints ----------
// Returns the raw Response. `path` must include the query string exactly as sent.
export async function signedFetch(method, path, bodyObj, opts = {}) {
  if (!deviceId) throw new ApiError(401, { ok: false, error: 'unauthorized' }, 'Device not paired');
  const body = bodyObj === undefined ? '' : JSON.stringify(bodyObj);
  const ts = String(Math.round(Date.now() + clockOffsetMs));
  const { nonce, sig } = await signRequest(method, path, body, ts);
  const headers = {
    'X-FS-Device': deviceId,
    'X-FS-Ts': ts,
    'X-FS-Nonce': nonce,
    'X-FS-Sig': sig,
    Accept: opts.accept || 'application/json',
  };
  if (body) headers['Content-Type'] = 'application/json';
  return fetchWithGuard(path, {
    method,
    headers,
    body: body || undefined,
    cache: 'no-store',
    credentials: 'same-origin',
    signal: opts.signal,
    keepalive: !!opts.keepalive,
  }, opts.timeoutMs || DEFAULT_TIMEOUT_MS);
}

// JSON helper with one automatic retry on stale_timestamp / replay. Returns {status, data}.
// Throws ApiError on non-2xx (202 is returned, not thrown, so callers can handle confirm flows).
export async function signedJson(method, path, bodyObj, opts = {}) {
  for (let attempt = 0; attempt < 2; attempt++) {
    const resp = await signedFetch(method, path, bodyObj, opts);
    const data = await readJson(resp);
    if (resp.ok) return { status: resp.status, data };
    const err = new ApiError(resp.status, data);
    if (attempt === 0 && resp.status === 401 && err.code === 'stale_timestamp') {
      try { await hello(); } catch (_) { /* ignore */ }
      continue;
    }
    if (attempt === 0 && resp.status === 401 && err.code === 'replay') continue;
    if (err.fatal) listeners.auth.forEach((fn) => fn(err));
    throw err;
  }
  throw new ApiError(0, { ok: false, error: 'retry_exhausted' });
}

export const api = {
  status: () => signedJson('GET', '/hive/v1/mobile/status').then((r) => r.data),
  node: (id) => signedJson('GET', `/hive/v1/mobile/node?id=${encodeURIComponent(id)}`).then((r) => r.data),
  heartbeat: (sensors, opts) => signedJson('POST', '/hive/v1/mobile/heartbeat', { sensors }, opts).then((r) => r.data),
  delegationStatus: (opts) => signedJson('GET', '/hive/v1/delegation/status', null, opts).then((r) => r.data),
  confirmDelegatedAction: (approvalId, approved, opts) =>
    signedJson('POST', '/hive/v1/delegation/confirm', { approval_id: approvalId, approved: !!approved }, opts).then((r) => r.data),
  command: (body) => signedJson('POST', '/hive/v1/mobile/command', body),
  devices: () => signedJson('GET', '/hive/v1/mobile/devices').then((r) => r.data),
  rooms: () => signedJson('GET', '/hive/v1/chat/rooms').then((r) => r.data),
  chatPost: (room, text) => signedJson('POST', '/hive/v1/chat/post', { room, text }).then((r) => r.data),
  events: (since, wait, signal) =>
    signedJson('GET', `/hive/v1/mobile/events?since=${encodeURIComponent(since)}&wait=${wait}`, undefined, { signal }).then((r) => r.data),
  chatPoll: (room, since, wait, signal) =>
    signedJson('GET', `/hive/v1/chat/poll?room=${encodeURIComponent(room)}&since=${encodeURIComponent(since)}&wait=${wait}`, undefined, { signal }).then((r) => r.data),
  sshKey: (sshPubkey) => signedJson('POST', '/hive/v1/mobile/ssh_key', { ssh_pubkey: sshPubkey }).then((r) => r.data),
  version: () => publicGet('/hive/v1/mobile/version'),
};

// ---------- NDJSON streaming (/hive/v1/mobile/ask) ----------
export async function askStream(prompt, history, onEvent, signal) {
  const resp = await signedFetch('POST', '/hive/v1/mobile/ask', { prompt, history }, { signal, accept: 'application/x-ndjson' });
  if (!resp.ok) {
    const data = await readJson(resp);
    const err = new ApiError(resp.status, data);
    if (err.fatal) listeners.auth.forEach((fn) => fn(err));
    throw err;
  }
  const handleLine = (line) => {
    const t = line.trim();
    if (!t) return;
    try { onEvent(JSON.parse(t)); } catch (_) { /* skip malformed line */ }
  };
  if (!resp.body || typeof resp.body.getReader !== 'function') {
    (await resp.text()).split('\n').forEach(handleLine);
    return;
  }
  const reader = resp.body.getReader();
  const dec = new TextDecoder();
  let buf = '';
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += dec.decode(value, { stream: true });
      let i;
      while ((i = buf.indexOf('\n')) >= 0) {
        handleLine(buf.slice(0, i));
        buf = buf.slice(i + 1);
      }
    }
    buf += dec.decode();
    handleLine(buf);
  } finally {
    try { reader.releaseLock(); } catch (_) { /* ignore */ }
  }
}

// ---------- long-poll loop with exponential backoff ----------
const sleep = (ms, signal) => new Promise((resolve) => {
  const t = setTimeout(resolve, ms);
  if (signal) signal.addEventListener('abort', () => { clearTimeout(t); resolve(); }, { once: true });
});

export class Poller {
  constructor(name, fn, { onError, minIntervalMs = 400 } = {}) {
    this.name = name;
    this.fn = fn; // async (signal) => void ; should perform one long-poll request
    this.onError = onError;
    this.minIntervalMs = minIntervalMs;
    this.ctrl = null;
    this.backoff = 1000;
  }
  get running() { return !!this.ctrl; }
  start() {
    if (this.ctrl) return;
    const ctrl = new AbortController();
    this.ctrl = ctrl;
    this.loop(ctrl);
  }
  stop() {
    if (this.ctrl) { this.ctrl.abort(); this.ctrl = null; }
  }
  async loop(ctrl) {
    const { signal } = ctrl;
    while (!signal.aborted) {
      const started = Date.now();
      // Hard timeout guard in case the server ignores `wait`.
      const tctrl = new AbortController();
      const onAbort = () => tctrl.abort();
      signal.addEventListener('abort', onAbort, { once: true });
      const timer = setTimeout(() => tctrl.abort(), 40000);
      try {
        await this.fn(tctrl.signal);
        this.backoff = 1000;
        const elapsed = Date.now() - started;
        if (elapsed < this.minIntervalMs) await sleep(this.minIntervalMs - elapsed, signal);
      } catch (err) {
        if (signal.aborted) break;
        if (err && err.name === 'AbortError') continue; // our 40 s guard fired → just re-poll
        if (this.onError) this.onError(err);
        if (err instanceof ApiError && err.fatal) { if (this.ctrl === ctrl) this.ctrl = null; break; }
        const jitter = Math.random() * 0.3 * this.backoff;
        await sleep(this.backoff + jitter, signal);
        const mult = err instanceof ApiError && err.status === 429 ? 3 : 2;
        this.backoff = Math.min(this.backoff * mult, 60000);
      } finally {
        clearTimeout(timer);
        signal.removeEventListener('abort', onAbort);
      }
    }
  }
}
