// FritShield MobileMan — WAN Read-Only Pilot client (WebCrypto HMAC + Ed25519 verify + Web Push).
// Rule: server-supplied text is only ever inserted via textContent / text nodes (never innerHTML).

const WAN_REQ_DOMAIN = 'FRITSHIELD_WAN_REQ_V1\0';
const WAN_RESP_DOMAIN = 'FRITSHIELD_WAN_RESP_V1\0';
const WAN_CFG_KEY = 'fsmm.wan.v1'; // stores non-secret relayUrl, deviceId, hostPubkeyB64, vapidPubkey (NEVER device HMAC key)
const WAN_TIMEOUT_MS = 8000;

function bytesToHex(buf) {
  const arr = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  return Array.from(arr, (b) => b.toString(16).padStart(2, '0')).join('');
}

function base64ToBytes(b64) {
  const bin = atob(String(b64 || '').trim());
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function urlBase64ToUint8Array(base64String) {
  const padding = '='.repeat((4 - (base64String.length % 4)) % 4);
  const base64 = (base64String + padding).replace(/-/g, '+').replace(/_/g, '/');
  return base64ToBytes(base64);
}

function canonicalJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map((v) => canonicalJson(v)).join(',') + ']';
  const keys = Object.keys(value).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalJson(value[k])).join(',') + '}';
}

function generateNonceHex(bytes = 16) {
  const arr = new Uint8Array(bytes);
  crypto.getRandomValues(arr);
  return bytesToHex(arr);
}

async function fetchWithTimeout(url, opts = {}, ms = WAN_TIMEOUT_MS) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), ms);
  try {
    return await fetch(url, { ...opts, signal: ctrl.signal });
  } catch (err) {
    if (err && err.name === 'AbortError') {
      throw new Error('Relay request timed out (check VPS relay or internet connection).');
    }
    throw err;
  } finally {
    clearTimeout(timer);
  }
}

export async function signWanDeviceRequest({ method, route, deviceId, nonce, timestamp, body = {}, deviceHmacKey }) {
  const enc = new TextEncoder();
  const bodyJson = canonicalJson(body || {});
  const bodyHashBuf = await crypto.subtle.digest('SHA-256', enc.encode(bodyJson));
  const bodySha = bytesToHex(bodyHashBuf);
  const tsRounded = Math.round(timestamp * 1000) / 1000;
  const msg = `${WAN_REQ_DOMAIN}${method.toUpperCase()}|${route}|${deviceId}|${nonce}|${tsRounded}|${bodySha}`;

  const key = await crypto.subtle.importKey(
    'raw',
    enc.encode(deviceHmacKey),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(msg));
  return bytesToHex(sig);
}

export async function verifyWanHostResponse(envelope, { hostPubkeyB64, expectedRequestNonce, expectedDeviceId, maxAgeSec = 120 }) {
  if (!envelope || typeof envelope !== 'object') return { ok: false, reason: 'invalid_response_envelope' };
  if (envelope.zone !== 'wan') return { ok: false, reason: 'invalid_zone' };
  if (envelope.device_id !== expectedDeviceId) return { ok: false, reason: 'device_id_mismatch' };
  if (envelope.request_nonce !== expectedRequestNonce) return { ok: false, reason: 'request_nonce_mismatch' };
  const nowSec = Date.now() / 1000;
  if (typeof envelope.issued_at !== 'number' || Math.abs(nowSec - envelope.issued_at) > maxAgeSec) {
    return { ok: false, reason: 'response_stale_or_skewed' };
  }
  if (!envelope.host_signature_b64) return { ok: false, reason: 'missing_host_signature' };

  try {
    const pubBytes = base64ToBytes(hostPubkeyB64);
    const sigBytes = base64ToBytes(envelope.host_signature_b64);
    const pubKey = await crypto.subtle.importKey('raw', pubBytes, { name: 'Ed25519' }, false, ['verify']);
    const unsignedBody = { ...envelope };
    delete unsignedBody.host_signature_b64;
    const payloadBytes = new TextEncoder().encode(WAN_RESP_DOMAIN + canonicalJson(unsignedBody));
    const valid = await crypto.subtle.verify('Ed25519', pubKey, sigBytes, payloadBytes);
    if (!valid) return { ok: false, reason: 'invalid_host_ed25519_signature' };
    return { ok: true, reason: 'verified' };
  } catch (err) {
    return { ok: false, reason: `verify_error:${String(err)}` };
  }
}

export async function fetchVerifiedWanEndpoint({ relayBaseUrl, route, deviceId, deviceHmacKey, hostPubkeyB64 }) {
  const base = String(relayBaseUrl || '').trim().replace(/\/+$/, '');
  if (!base.startsWith('https://')) {
    return { ok: false, error: 'Relay URL must use https:// (publicly trusted TLS required).' };
  }
  const nonce = generateNonceHex(16);
  const timestamp = Date.now() / 1000;
  const sig = await signWanDeviceRequest({
    method: 'GET',
    route,
    deviceId,
    nonce,
    timestamp,
    body: {},
    deviceHmacKey,
  });

  const resp = await fetchWithTimeout(`${base}${route}`, {
    method: 'GET',
    headers: {
      'X-FS-Device-Id': deviceId,
      'X-FS-Nonce': nonce,
      'X-FS-Timestamp': String(Math.round(timestamp * 1000) / 1000),
      'X-FS-Signature': sig,
    },
    cache: 'no-store',
  });
  const rawJson = await resp.json().catch(() => ({}));
  if (!resp.ok) return { ok: false, error: String(rawJson?.error || `HTTP ${resp.status}`) };

  const check = await verifyWanHostResponse(rawJson, {
    hostPubkeyB64,
    expectedRequestNonce: nonce,
    expectedDeviceId: deviceId,
  });
  if (!check.ok) return { ok: false, error: `UNVERIFIED / POSSIBLE RELAY TAMPERING (${check.reason})` };
  return { ok: true, data: rawJson.data, hostFingerprint: rawJson.host_fingerprint || '' };
}

export async function registerWanWebPush({ relayBaseUrl, vapidPublicKey, deviceId, deviceHmacKey, hostPubkeyB64 }) {
  if (!('serviceWorker' in navigator) || !('PushManager' in window)) {
    return { ok: false, error: 'Web Push is not supported in this browser.' };
  }
  const base = String(relayBaseUrl || '').trim().replace(/\/+$/, '');
  if (!base.startsWith('https://')) return { ok: false, error: 'Relay URL must use https://.' };
  const perm = await Notification.requestPermission();
  if (perm !== 'granted') return { ok: false, error: 'Notification permission was not granted.' };

  const reg = await navigator.serviceWorker.ready;
  const sub = await reg.pushManager.subscribe({
    userVisibleOnly: true,
    applicationServerKey: urlBase64ToUint8Array(vapidPublicKey.trim()),
  });
  const subJson = sub.toJSON();
  const body = { endpoint: subJson.endpoint || '', keys: subJson.keys || {} };

  const nonce = generateNonceHex(16);
  const timestamp = Date.now() / 1000;
  const sig = await signWanDeviceRequest({
    method: 'POST',
    route: '/wan/v1/push/register',
    deviceId,
    nonce,
    timestamp,
    body,
    deviceHmacKey,
  });

  const resp = await fetchWithTimeout(`${base}/wan/v1/push/register`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-FS-Device-Id': deviceId,
      'X-FS-Nonce': nonce,
      'X-FS-Timestamp': String(Math.round(timestamp * 1000) / 1000),
      'X-FS-Signature': sig,
    },
    body: JSON.stringify(body),
    cache: 'no-store',
  });
  const rawJson = await resp.json().catch(() => ({}));
  if (!resp.ok) return { ok: false, error: String(rawJson?.error || `HTTP ${resp.status}`) };

  const check = await verifyWanHostResponse(rawJson, {
    hostPubkeyB64,
    expectedRequestNonce: nonce,
    expectedDeviceId: deviceId,
  });
  if (!check.ok) return { ok: false, error: `Push registration unverified (${check.reason})` };
  return { ok: true };
}

export function loadWanNonSecretCfg() {
  try {
    const raw = JSON.parse(localStorage.getItem(WAN_CFG_KEY) || '{}');
    return raw && typeof raw === 'object' ? raw : {};
  } catch (_) {
    return {};
  }
}

export function saveWanNonSecretCfg(cfg) {
  try {
    localStorage.setItem(WAN_CFG_KEY, JSON.stringify({
      relayUrl: String(cfg.relayUrl || '').trim(),
      deviceId: String(cfg.deviceId || '').trim(),
      hostPubkeyB64: String(cfg.hostPubkeyB64 || '').trim(),
      vapidPubkey: String(cfg.vapidPubkey || '').trim(),
    }));
  } catch (_) { /* quota */ }
}
