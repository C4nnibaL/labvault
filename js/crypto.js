// LabVault crypto core — WebCrypto only, no third-party code.
// Vault file = JSON header + AES-256-GCM ciphertext. Header is bound as AAD,
// so tampering with KDF params / IV / salt makes decryption fail.

const te = new TextEncoder();
const td = new TextDecoder();

export const KDF_ITER = 600000;          // OWASP 2023 guidance for PBKDF2-HMAC-SHA256
const MIN_ITER = 300000;                  // refuse weakened vault files
const MAX_ITER = 5000000;                 // refuse DoS-sized params
const FORMAT_VERSION = 1;

export function b64(buf) {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let s = '';
  const CHUNK = 0x8000;
  for (let i = 0; i < bytes.length; i += CHUNK) {
    s += String.fromCharCode.apply(null, bytes.subarray(i, i + CHUNK));
  }
  return btoa(s);
}

export function unb64(str) {
  if (typeof str !== 'string' || !/^[A-Za-z0-9+/]*={0,2}$/.test(str)) throw new Error('Invalid base64');
  const bin = atob(str);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function randomBytes(n) {
  return crypto.getRandomValues(new Uint8Array(n));
}

export async function deriveKey(passphrase, salt, iterations) {
  const base = await crypto.subtle.importKey(
    'raw', te.encode(passphrase.normalize('NFC')), 'PBKDF2', false, ['deriveKey']);
  // non-extractable: key material can't be exported from the CryptoKey object
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', hash: 'SHA-256', salt, iterations },
    base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

function headerAAD(h) {
  // canonical order — must match on encrypt and decrypt
  return te.encode(JSON.stringify({ v: h.v, kdf: h.kdf, iter: h.iter, salt: h.salt, iv: h.iv }));
}

export async function encryptVault(obj, session) {
  const iv = randomBytes(12); // fresh 96-bit IV on every save
  const header = { v: FORMAT_VERSION, kdf: 'PBKDF2-SHA256', iter: session.iter, salt: b64(session.salt), iv: b64(iv) };
  const ct = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: headerAAD(header), tagLength: 128 },
    session.key, te.encode(JSON.stringify(obj)));
  return JSON.stringify({ ...header, ct: b64(ct) });
}

export function parseVaultFile(text) {
  let h;
  try { h = JSON.parse(text); } catch { throw new Error('Vault file is not valid JSON'); }
  if (!h || h.v !== FORMAT_VERSION || h.kdf !== 'PBKDF2-SHA256') throw new Error('Unsupported vault format');
  if (!Number.isInteger(h.iter) || h.iter < MIN_ITER || h.iter > MAX_ITER) throw new Error('Vault KDF parameters rejected');
  const salt = unb64(h.salt), iv = unb64(h.iv);
  if (salt.length < 16 || iv.length !== 12) throw new Error('Vault header rejected');
  return h;
}

// Returns { data, session } or throws on wrong passphrase / tampering.
export async function unlockVault(text, passphrase) {
  const h = parseVaultFile(text);
  const salt = unb64(h.salt);
  const key = await deriveKey(passphrase, salt, h.iter);
  const data = await decryptWithKey(h, key);
  return { data, session: { key, salt, iter: h.iter } };
}

export async function decryptWithKey(h, key) {
  let pt;
  try {
    pt = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: unb64(h.iv), additionalData: headerAAD(h), tagLength: 128 },
      key, unb64(h.ct));
  } catch {
    throw new Error('Wrong passphrase or vault was modified');
  }
  return JSON.parse(td.decode(pt));
}

export async function newSession(passphrase) {
  const salt = randomBytes(16);
  const key = await deriveKey(passphrase, salt, KDF_ITER);
  return { key, salt, iter: KDF_ITER };
}

// Rough entropy estimate — deliberately conservative. Vault is publicly
// downloadable, so the passphrase is the only thing stopping offline guessing.
export function passphraseStrength(p) {
  if (!p) return { bits: 0, ok: false, msg: 'Enter a passphrase' };
  const words = p.trim().split(/[\s\-_.]+/).filter(Boolean);
  let pool = 0;
  if (/[a-z]/.test(p)) pool += 26;
  if (/[A-Z]/.test(p)) pool += 26;
  if (/[0-9]/.test(p)) pool += 10;
  if (/[^A-Za-z0-9]/.test(p)) pool += 33;
  const charBits = p.length * Math.log2(Math.max(pool, 1)) * 0.6; // penalise human patterns
  const wordBits = words.length >= 4 ? words.length * 11 : 0;      // ~diceware-ish lower bound
  const bits = Math.round(Math.max(charBits, wordBits));
  const ok = p.length >= 16 && bits >= 70;
  let msg = ok ? 'Strong enough' : 'Too weak: use 16+ chars, ideally 5–6 random words';
  if (/(.)\1{3,}/.test(p)) return { bits: Math.min(bits, 30), ok: false, msg: 'Too many repeated characters' };
  return { bits, ok, msg };
}

// ---- small-secret sealing (used to optionally remember the GitHub token on a device) ----
const SEAL_AAD = te.encode('labvault-token-v1');

export async function sealString(text, passphrase) {
  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const key = await deriveKey(passphrase, salt, KDF_ITER);
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: SEAL_AAD }, key, te.encode(text));
  return JSON.stringify({ v: 1, iter: KDF_ITER, salt: b64(salt), iv: b64(iv), ct: b64(ct) });
}

export async function openString(blob, passphrase) {
  const o = JSON.parse(blob);
  if (!o || o.v !== 1 || !Number.isInteger(o.iter) || o.iter < MIN_ITER || o.iter > MAX_ITER) throw new Error('Unsupported sealed blob');
  const key = await deriveKey(passphrase, unb64(o.salt), o.iter);
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(o.iv), additionalData: SEAL_AAD }, key, unb64(o.ct));
  return td.decode(pt);
}
