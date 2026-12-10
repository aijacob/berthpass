// berthpass Node SDK. Zero dependencies, Node 18+.
//
//   import { Berthpass } from './berthpass.mjs';
//   const berthpass = new Berthpass({ baseUrl: process.env.BERTHPASS_URL, secretKey: process.env.BERTHPASS_SECRET_KEY });
//   const v = await berthpass.send({ channel: 'email', to: 'user@example.com', ref: 'user_42' });
//   const r = await berthpass.check({ id: v.id, code: '123456' });
//   if (r.valid) { /* mark the user verified */ }
import crypto from 'node:crypto';

export class BerthpassError extends Error {
  constructor(message, status, body) {
    super(message);
    this.name = 'BerthpassError';
    this.status = status;
    this.reason = body?.reason;
    this.body = body;
  }
}

export class Berthpass {
  constructor({ baseUrl, secretKey, signingSecret, timeoutMs = 15000, allowInsecure = false } = {}) {
    if (!baseUrl) throw new Error('berthpass: baseUrl is required');
    // The secret key travels in every request, so plain http is only accepted for local development.
    const u = new URL(baseUrl);
    if (u.protocol !== 'https:' && !allowInsecure && !['localhost', '127.0.0.1', '[::1]'].includes(u.hostname)) {
      throw new Error('berthpass: use an https:// baseUrl (or pass allowInsecure: true for a trusted private network)');
    }
    if (!secretKey || !secretKey.startsWith('sk_')) throw new Error('berthpass: secretKey (sk_...) is required');
    this.baseUrl = baseUrl.replace(/\/+$/, '');
    this.secretKey = secretKey;
    this.signingSecret = signingSecret;
    this.timeoutMs = timeoutMs;
  }

  async request(method, path, body) {
    const res = await fetch(this.baseUrl + path, {
      method,
      headers: { Authorization: `Bearer ${this.secretKey}`, 'Content-Type': 'application/json', 'User-Agent': 'berthpass-node/1.1' },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    const json = await res.json().catch(() => ({}));
    if (!res.ok) throw new BerthpassError(json.error || `HTTP ${res.status}`, res.status, json);
    return json;
  }

  /** Start a verification. channel: 'email' | 'whatsapp' | 'sms'. Pass the end user's IP as `ip` for per-person rate limits. */
  send({ channel, to, ref, metadata, ip, userAgent } = {}) {
    return this.request('POST', '/api/v1/verifications', { channel, to, ref, metadata, ip, userAgent });
  }

  /** Check a code by verification id, or by destination (`to`). Resolves { valid, status, ... }. */
  check({ id, to, code } = {}) {
    return this.request('POST', '/api/v1/verifications/check', { id, to, code });
  }

  get(id) { return this.request('GET', `/api/v1/verifications/${encodeURIComponent(id)}`); }
  resend(id) { return this.request('POST', `/api/v1/verifications/${encodeURIComponent(id)}/resend`); }
  cancel(id) { return this.request('POST', `/api/v1/verifications/${encodeURIComponent(id)}/cancel`); }

  /** Ask the server to check a widget token. consume=true makes it single use. */
  verifyToken(token, { consume = true } = {}) {
    return this.request('POST', '/api/v1/token/verify', { token, consume });
  }

  /** Verify a widget token locally with the app's signing secret (whsec_...). Returns claims or null. */
  verifyTokenLocally(token, signingSecret = this.signingSecret) {
    return Berthpass.verifyTokenLocally(token, signingSecret);
  }

  static verifyTokenLocally(token, signingSecret) {
    const [v, payload, sig] = String(token || '').split('.');
    if (v !== 'bp1' || !payload || !sig || !signingSecret) return null;
    const expected = crypto.createHmac('sha256', signingSecret).update('bp1.' + payload).digest('base64url');
    if (sig.length !== expected.length || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null;
    const claims = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    return claims.exp >= Date.now() / 1000 ? claims : null;
  }

  /** Verify an incoming webhook. Pass the raw body string and the X-Berthpass-Signature header. Returns the parsed event or null. */
  static verifyWebhook(rawBody, signatureHeader, signingSecret, toleranceSeconds = 300) {
    const parts = Object.fromEntries(String(signatureHeader || '').split(',').map((kv) => kv.trim().split('=')));
    const t = Number(parts.t);
    if (!t || !parts.v1 || !signingSecret) return null;
    if (Math.abs(Date.now() / 1000 - t) > toleranceSeconds) return null;
    const expected = crypto.createHmac('sha256', signingSecret).update(`${t}.${rawBody}`).digest('hex');
    if (expected.length !== parts.v1.length || !crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(parts.v1))) return null;
    return JSON.parse(rawBody);
  }
}

export default Berthpass;
