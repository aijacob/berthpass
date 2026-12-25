// Security primitives: encryption at rest, key hashing, password hashing,
// TOTP two-factor codes and IP allowlists. Node crypto only.
import crypto from 'node:crypto';
import { config } from './config.js';

// ---- Encryption at rest (AES-256-GCM) ------------------------------------
const encKey = crypto.createHash('sha256').update('berthpass:enc:' + config.appSecret).digest();

export function encrypt(plain) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', encKey, iv);
  const ct = Buffer.concat([c.update(String(plain), 'utf8'), c.final()]);
  return 'v1:' + Buffer.concat([iv, c.getAuthTag(), ct]).toString('base64url');
}

export function decrypt(blob) {
  if (!blob || !String(blob).startsWith('v1:')) return null;
  const raw = Buffer.from(String(blob).slice(3), 'base64url');
  const d = crypto.createDecipheriv('aes-256-gcm', encKey, raw.subarray(0, 12), { authTagLength: 16 });
  d.setAuthTag(raw.subarray(12, 28));
  return Buffer.concat([d.update(raw.subarray(28)), d.final()]).toString('utf8');
}

// ---- API key hashing ------------------------------------------------------
// Secret API keys are never stored. We keep a peppered hash and a short hint.
export const hashKey = (key) => crypto.createHmac('sha256', config.appSecret).update('key:' + key).digest('hex');
export const keyHint = (key) => key.slice(0, 3) + '…' + key.slice(-4);

// ---- Passwords (scrypt) ------------------------------------------------------
const SCRYPT = { N: 16384, r: 8, p: 1 };
export function hashPassword(pw) {
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(String(pw), salt, 32, SCRYPT);
  return `scrypt$${SCRYPT.N}$${SCRYPT.r}$${SCRYPT.p}$${salt.toString('base64url')}$${hash.toString('base64url')}`;
}
export function verifyPassword(pw, stored) {
  const parts = String(stored || '').split('$');
  if (parts.length !== 6 || parts[0] !== 'scrypt') return false;
  const [, N, r, p, salt, hash] = parts;
  const expected = Buffer.from(hash, 'base64url');
  const got = crypto.scryptSync(String(pw), Buffer.from(salt, 'base64url'), expected.length, { N: +N, r: +r, p: +p });
  return crypto.timingSafeEqual(got, expected);
}

// ---- TOTP (RFC 6238, SHA-1, 30s, 6 digits) -----------------------------------
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
export function base32Encode(buf) {
  let bits = 0, value = 0, out = '';
  for (const byte of buf) {
    value = (value << 8) | byte; bits += 8;
    while (bits >= 5) { out += B32[(value >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}
export function base32Decode(str) {
  const clean = String(str).toUpperCase().replace(/[^A-Z2-7]/g, '');
  let bits = 0, value = 0;
  const out = [];
  for (const ch of clean) {
    value = (value << 5) | B32.indexOf(ch); bits += 5;
    if (bits >= 8) { out.push((value >>> (bits - 8)) & 255); bits -= 8; }
  }
  return Buffer.from(out);
}
export const newTotpSecret = () => base32Encode(crypto.randomBytes(20));

function hotp(secret, counter) {
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(BigInt(counter));
  const h = crypto.createHmac('sha1', base32Decode(secret)).update(buf).digest();
  const o = h[h.length - 1] & 15;
  const n = ((h[o] & 127) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3];
  return String(n % 1e6).padStart(6, '0');
}
export function totpNow(secret, at = Date.now()) {
  return hotp(secret, Math.floor(at / 30000));
}
// Accepts the current window and one on each side for clock drift.
export function totpVerify(secret, code, at = Date.now()) {
  const c = String(code || '').replace(/\D/g, '');
  if (c.length !== 6) return false;
  const step = Math.floor(at / 30000);
  let ok = false;
  for (const d of [-1, 0, 1]) {
    const expect = Buffer.from(hotp(secret, step + d));
    if (crypto.timingSafeEqual(expect, Buffer.from(c))) ok = true;
  }
  return ok;
}
export function otpauthUri(secret, account, issuer = 'berthpass') {
  return `otpauth://totp/${encodeURIComponent(issuer)}:${encodeURIComponent(account)}?secret=${secret}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=6&period=30`;
}

// ---- IP allowlists -------------------------------------------------------------
function ipv4ToInt(ip) {
  const p = ip.split('.').map(Number);
  if (p.length !== 4 || p.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return ((p[0] << 24) >>> 0) + (p[1] << 16) + (p[2] << 8) + p[3];
}
export function normalizeIpList(input) {
  const arr = Array.isArray(input) ? input : String(input || '').split(/[\s,]+/);
  const out = [];
  for (const raw of arr) {
    const v = raw.trim();
    if (!v) continue;
    const [ip, bits] = v.split('/');
    if (ipv4ToInt(ip) !== null && (bits === undefined || (+bits >= 0 && +bits <= 32))) out.push(v);
    else if (ip.includes(':') && bits === undefined) out.push(ip.toLowerCase());
  }
  return [...new Set(out)].join(',');
}
export function ipAllowed(ip, list) {
  if (!list) return true;
  const addr = String(ip).replace(/^::ffff:/, '');
  for (const entry of list.split(',')) {
    if (!entry) continue;
    if (entry.includes(':')) { if (entry === addr.toLowerCase()) return true; continue; }
    const [base, bits = '32'] = entry.split('/');
    const a = ipv4ToInt(addr);
    const b = ipv4ToInt(base);
    if (a === null || b === null) continue;
    const mask = +bits === 0 ? 0 : (~0 << (32 - +bits)) >>> 0;
    if ((a & mask) === (b & mask)) return true;
  }
  return false;
}

export const randomToken = (bytes = 32) => crypto.randomBytes(bytes).toString('base64url');
export const sha256 = (s) => crypto.createHash('sha256').update(String(s)).digest('hex');
