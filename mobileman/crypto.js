// FritShield MobileMan — device identity & request signing (WebCrypto, non-extractable keys).
// Contract: docs/MOBILEMAN_API.md — IndexedDB db "fritshield-mobileman", store "keys", key "device".

const DB_NAME = 'fritshield-mobileman';
const STORE = 'keys';
const KEY_ID = 'device';

const enc = new TextEncoder();

function openDb() {
  return new Promise((resolve, reject) => {
    if (!('indexedDB' in self)) { reject(new Error('IndexedDB unavailable')); return; }
    const req = indexedDB.open(DB_NAME, 1);
    req.onupgradeneeded = () => {
      if (!req.result.objectStoreNames.contains(STORE)) req.result.createObjectStore(STORE);
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function idb(mode, fn) {
  const db = await openDb();
  try {
    return await new Promise((resolve, reject) => {
      const tx = db.transaction(STORE, mode);
      const store = tx.objectStore(STORE);
      const req = fn(store);
      let result;
      if (req) req.onsuccess = () => { result = req.result; };
      tx.oncomplete = () => resolve(result);
      tx.onerror = () => reject(tx.error);
      tx.onabort = () => reject(tx.error || new Error('IndexedDB transaction aborted'));
    });
  } finally {
    db.close();
  }
}

export const idbGet = (k) => idb('readonly', (s) => s.get(k));
export const idbPut = (k, v) => idb('readwrite', (s) => s.put(v, k));
export const idbDel = (k) => idb('readwrite', (s) => s.delete(k));

// ---------- encoding helpers ----------
export function bytesToB64(bytes) {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let bin = '';
  for (let i = 0; i < u8.length; i += 0x8000) {
    bin += String.fromCharCode.apply(null, u8.subarray(i, i + 0x8000));
  }
  return btoa(bin); // standard base64 with padding
}

export function bytesToHex(bytes) {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let out = '';
  for (const b of u8) out += b.toString(16).padStart(2, '0');
  return out;
}

export function randomHex(nBytes) {
  const u8 = new Uint8Array(nBytes);
  crypto.getRandomValues(u8);
  return bytesToHex(u8);
}

export async function sha256Hex(data) {
  const bytes = typeof data === 'string' ? enc.encode(data) : data;
  return bytesToHex(await crypto.subtle.digest('SHA-256', bytes));
}

export function hasWebCrypto() {
  return !!(self.isSecureContext && self.crypto && crypto.subtle);
}

// ---------- key management ----------
const ALGS = {
  Ed25519: { gen: { name: 'Ed25519' }, sign: { name: 'Ed25519' }, wire: 'Ed25519' },
  'ECDSA-P256': {
    gen: { name: 'ECDSA', namedCurve: 'P-256' },
    sign: { name: 'ECDSA', hash: 'SHA-256' },
    wire: 'ECDSA-P256',
  },
};

async function generate(algKey) {
  const a = ALGS[algKey];
  // extractable=false → private key can never leave the browser. Public key is always exportable.
  const pair = await crypto.subtle.generateKey(a.gen, false, ['sign', 'verify']);
  // Sanity: make sure signing actually works with this algorithm.
  await crypto.subtle.sign(a.sign, pair.privateKey, enc.encode('probe'));
  const raw = await crypto.subtle.exportKey('raw', pair.publicKey);
  const record = {
    alg: a.wire,
    privateKey: pair.privateKey,
    publicKey: pair.publicKey,
    pubkey: bytesToB64(raw),
    fingerprint: await sha256Hex(new Uint8Array(raw)),
    created_at: Date.now(),
  };
  await idbPut(KEY_ID, record); // throws if the browser can't structured-clone this key type
  return record;
}

let cached = null;

export async function loadKey() {
  if (cached) return cached;
  const rec = await idbGet(KEY_ID);
  if (rec && rec.privateKey && rec.pubkey && ALGS[rec.alg]) cached = rec;
  return cached;
}

export async function ensureKey() {
  const existing = await loadKey();
  if (existing) return existing;
  if (!hasWebCrypto()) throw new Error('WebCrypto requires HTTPS (secure context). Install the FritShield CA and open via https://.');
  try {
    cached = await generate('Ed25519');
  } catch (_) {
    cached = await generate('ECDSA-P256');
  }
  return cached;
}

export async function forgetKey() {
  cached = null;
  await idbDel(KEY_ID);
}

// ---------- signing ----------
// Canonical string: FSv1\n{METHOD}\n{PATH_WITH_QUERY}\n{TS}\n{NONCE}\n{SHA256_HEX(body or "")}
export async function signRequest(method, pathWithQuery, body, ts) {
  const key = await loadKey();
  if (!key) throw new Error('No device key');
  const nonce = randomHex(16); // 32 hex chars
  const bodyHash = await sha256Hex(body || '');
  const canonical = `FSv1\n${method.toUpperCase()}\n${pathWithQuery}\n${ts}\n${nonce}\n${bodyHash}`;
  const sig = await crypto.subtle.sign(ALGS[key.alg].sign, key.privateKey, enc.encode(canonical));
  return { nonce, sig: bytesToB64(sig) };
}
