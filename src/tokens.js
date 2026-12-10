// Verification tokens: bp1.<base64url(json claims)>.<base64url(hmac-sha256)>
// Signed with the app's signing secret (whsec_...), never with the API key,
// so an app can verify tokens locally without holding its API key in that code path.
import crypto from 'node:crypto';
import { config } from './config.js';
import { signingSecret } from './db.js';

export function signToken(site, claims) {
  const iat = Math.floor(Date.now() / 1000);
  const body = { v: 1, sid: site.id, iat, exp: iat + config.otp.tokenTtl, ...claims };
  const payload = Buffer.from(JSON.stringify(body)).toString('base64url');
  const sig = crypto.createHmac('sha256', signingSecret(site)).update('bp1.' + payload).digest('base64url');
  return `bp1.${payload}.${sig}`;
}

export function readToken(token) {
  const parts = String(token || '').split('.');
  if (parts.length !== 3 || parts[0] !== 'bp1' || parts[1].length > 4000) return null;
  try {
    return { payload: parts[1], sig: parts[2], claims: JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8')) };
  } catch { return null; }
}

export function verifyToken(site, token) {
  const t = readToken(token);
  if (!t) return { valid: false, reason: 'malformed' };
  const expect = crypto.createHmac('sha256', signingSecret(site)).update('bp1.' + t.payload).digest();
  const got = Buffer.from(t.sig, 'base64url');
  if (got.length !== expect.length || !crypto.timingSafeEqual(got, expect)) return { valid: false, reason: 'bad_signature' };
  if (t.claims.sid !== site.id) return { valid: false, reason: 'wrong_app' };
  if (t.claims.exp < Math.floor(Date.now() / 1000)) return { valid: false, reason: 'expired' };
  return { valid: true, claims: t.claims };
}
