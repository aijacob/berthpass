import crypto from 'node:crypto';

const ALNUM = 'abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789';
// Inbound codes avoid look-alike characters so users can type them if needed.
const INBOUND_ALPHABET = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';

function pick(alphabet, len) {
  const out = [];
  const max = 256 - (256 % alphabet.length);
  while (out.length < len) {
    for (const b of crypto.randomBytes(len * 2)) {
      if (b < max) out.push(alphabet[b % alphabet.length]);
      if (out.length === len) break;
    }
  }
  return out.join('');
}

export const randomId = (len = 16) => pick(ALNUM, len);
export const randomKey = (len = 32) => pick(ALNUM, len);
export const inboundCode = (len = 6) => pick(INBOUND_ALPHABET, len);
export const numericCode = (len = 6) => {
  let s = '';
  while (s.length < len) s += crypto.randomInt(0, 10).toString();
  return s;
};

export const hmac = (key, data) => crypto.createHmac('sha256', key).update(data).digest('hex');
export const b64url = (buf) => Buffer.from(buf).toString('base64url');

export function safeEqual(a, b) {
  const x = Buffer.from(String(a));
  const y = Buffer.from(String(b));
  if (x.length !== y.length) {
    crypto.timingSafeEqual(x, x); // keep timing roughly constant
    return false;
  }
  return crypto.timingSafeEqual(x, y);
}

// ---- Phone numbers -------------------------------------------------------
// Returns E.164 digits without the plus sign, or null when it cannot be valid.
export function normalizePhone(input, defaultCountry = '971') {
  if (input === undefined || input === null) return null;
  let s = String(input).trim();
  const plus = s.startsWith('+');
  s = s.replace(/\D/g, '');
  if (!s) return null;
  if (!plus) {
    if (s.startsWith('00')) s = s.slice(2);
    else if (s.startsWith('0')) s = defaultCountry + s.replace(/^0+/, '');
    else if (s.length <= 9) s = defaultCountry + s;
  }
  if (s.length < 8 || s.length > 15) return null;
  return s;
}

export function phoneAllowed(e164, allowed) {
  if (!allowed.length || allowed.includes('*')) return true;
  return allowed.some((code) => code && e164.startsWith(code));
}

export const displayPhone = (e164) => (e164 ? '+' + e164 : '');

export function maskIdentity(id) {
  if (!id) return '';
  if (id.includes('@')) {
    const [u, d] = id.split('@');
    return (u.length <= 2 ? u[0] + '*' : u.slice(0, 2) + '*'.repeat(Math.min(u.length - 2, 6))) + '@' + d;
  }
  return '+' + id.slice(0, Math.max(3, id.length - 7)) + '****' + id.slice(-3);
}

// ---- Email ---------------------------------------------------------------
const DISPOSABLE = new Set([
  'mailinator.com', 'guerrillamail.com', 'guerrillamail.net', 'sharklasers.com', '10minutemail.com',
  'tempmail.com', 'temp-mail.org', 'yopmail.com', 'trashmail.com', 'getnada.com', 'dispostable.com',
  'maildrop.cc', 'mintemail.com', 'throwawaymail.com', 'fakeinbox.com', 'moakt.com', 'emailondeck.com',
  'mohmal.com', 'tempail.com', 'mailnesia.com', 'burnermail.io', 'spamgourmet.com', 'tempr.email',
  'discard.email', 'mailcatch.com', 'inboxkitten.com', 'tmpmail.org', 'tmail.ws', 'mail.tm', '1secmail.com',
]);

export function normalizeEmail(input) {
  const s = String(input || '').trim().toLowerCase();
  if (s.length > 254) return null;
  if (!/^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(s)) return null;
  return s;
}
export const isDisposable = (email) => DISPOSABLE.has(email.split('@')[1]);

// ---- Rate limiting (in-memory sliding windows) ---------------------------
const buckets = new Map();
export function rateHit(key, limit, windowMs) {
  const t = Date.now();
  let arr = buckets.get(key);
  if (!arr) { arr = []; buckets.set(key, arr); }
  while (arr.length && arr[0] <= t - windowMs) arr.shift();
  if (arr.length >= limit) return { ok: false, retryAfter: Math.ceil((arr[0] + windowMs - t) / 1000) };
  arr.push(t);
  return { ok: true };
}
setInterval(() => {
  const t = Date.now();
  for (const [k, arr] of buckets) if (!arr.length || arr[arr.length - 1] < t - 86400000) buckets.delete(k);
}, 600000).unref();

// ---- HTTP helpers --------------------------------------------------------
export function readBody(req, limit = 65536) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (c) => {
      size += c.length;
      // Stop reading and answer 413; the error handler closes the connection after the response.
      if (size > limit) { req.pause(); req.removeAllListeners('data'); reject(Object.assign(new Error('Payload too large'), { status: 413, close: true })); return; }
      chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

export function parseJson(buf) {
  if (!buf || !buf.length) return {};
  let v;
  try { v = JSON.parse(buf.toString('utf8')); } catch { throw Object.assign(new Error('Invalid JSON body'), { status: 400 }); }
  if (!v || typeof v !== 'object' || Array.isArray(v)) throw Object.assign(new Error('Send a JSON object'), { status: 400 });
  return v;
}

export function send(res, status, body, headers = {}) {
  if (res.headersSent) return;
  const isBuf = Buffer.isBuffer(body) || typeof body === 'string';
  const payload = isBuf ? body : JSON.stringify(body);
  res.writeHead(status, {
    'Content-Type': isBuf ? 'text/plain; charset=utf-8' : 'application/json; charset=utf-8',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'strict-origin-when-cross-origin',
    ...headers,
  });
  res.end(payload);
}

export function httpError(status, message, extra = {}) {
  return Object.assign(new Error(message), { status, extra });
}

// Loopback, private, link-local and unique-local ranges: where a reverse proxy usually sits.
export function isPrivateIp(ip) {
  const v = String(ip || '').replace(/^::ffff:/, '');
  if (/^(127\.|10\.|192\.168\.|169\.254\.)/.test(v)) return true;
  const m = v.match(/^172\.(\d+)\./); if (m && +m[1] >= 16 && +m[1] <= 31) return true;
  if (/^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./.test(v)) return true; // carrier-grade NAT, used by some PaaS
  return v === '::1' || /^f[cd][0-9a-f]{2}:/i.test(v) || /^fe80:/i.test(v);
}

// Client IP for rate limits. Forwarding headers are client-controlled, so they are only read when
// the connection comes from a proxy we trust, and X-Forwarded-For is read from the right, skipping
// our own proxies, so a forged left-most entry is ignored.
//   TRUST_PROXY=auto        (default) trust headers only from loopback or private peers
//   TRUST_PROXY=cloudflare  also trust CF-Connecting-IP (lock the origin to Cloudflare IPs)
//   TRUST_PROXY=true        trust headers from any peer (only if nothing else can reach the port)
//   TRUST_PROXY=false       always use the socket address
export function clientIp(req, mode = 'auto') {
  const peer = (req.socket.remoteAddress || '').replace(/^::ffff:/, '');
  if (mode === 'false') return peer;
  if (mode === 'cloudflare' && req.headers['cf-connecting-ip']) return String(req.headers['cf-connecting-ip']).trim();
  if (mode !== 'true' && mode !== 'cloudflare' && !isPrivateIp(peer)) return peer;
  const hops = String(req.headers['x-forwarded-for'] || '').split(',').map((s) => s.trim()).filter(Boolean);
  for (let i = hops.length - 1; i >= 0; i--) if (!isPrivateIp(hops[i])) return hops[i];
  if (hops.length) return hops[0];
  const xr = req.headers['x-real-ip'];
  return xr ? String(xr).trim() : peer;
}

export function parseCookies(req) {
  const out = {};
  for (const part of String(req.headers.cookie || '').split(';')) {
    const i = part.indexOf('=');
    if (i < 1) continue;
    const raw = part.slice(i + 1).trim();
    try { out[part.slice(0, i).trim()] = decodeURIComponent(raw); } catch { out[part.slice(0, i).trim()] = raw; }
  }
  return out;
}

export const clip = (v, n = 200) => (v === undefined || v === null ? null : String(v).slice(0, n) || null);

// CSV cell with formula-injection guard for spreadsheet apps.
export function csvCell(v) {
  if (v === null || v === undefined) return '';
  let s = String(v);
  if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
  return /[",\n\r]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
}

export const escapeHtml = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
