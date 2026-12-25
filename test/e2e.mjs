// End-to-end test: boots real servers in dry-run mode and drives every flow over HTTP,
// including the server API, security controls, the widget API and all three SDKs.
// Run: npm test
import { spawn, execFileSync } from 'node:child_process';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import { Berthpass } from '../sdk/node/berthpass.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
let passed = 0;
const ok = (name) => { passed++; console.log('  \u2713 ' + name); };
const PW = 'correct-horse-battery-staple';

function boot(port, extraEnv = {}) {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'berthpass-'));
  const env = {
    PATH: process.env.PATH, PORT: String(port), HOST: '127.0.0.1', PUBLIC_URL: `http://127.0.0.1:${port}`,
    DATA_DIR: dataDir, DRY_RUN: 'true', ADMIN_EMAIL: 'admin@test.local', ADMIN_PASSWORD: PW,
    BERTHPASS_ENV_FILE: '/nonexistent', DEFAULT_COUNTRY: '971', SMS_ALLOWED_COUNTRIES: '971', ALLOW_LOCAL_WEBHOOKS: 'true',
    WA_MODE: 'inbound', WA_BUSINESS_NUMBER: '971500000001', WA_VERIFY_TOKEN: 'verify-me', WA_APP_SECRET: 'meta-app-secret',
    SMS_MODE: 'gateway', RESEND_COOLDOWN_SECONDS: '2', ...extraEnv,
  };
  const child = spawn(process.execPath, ['--disable-warning=ExperimentalWarning', 'src/server.js'], { cwd: root, env, stdio: ['ignore', 'pipe', 'pipe'] });
  let log = '';
  child.stdout.on('data', (d) => { log += d; });
  child.stderr.on('data', (d) => { log += d; });
  const base = `http://127.0.0.1:${port}`;
  return new Promise((resolve, reject) => {
    const t0 = Date.now();
    const tick = async () => {
      try { const r = await fetch(base + '/healthz'); if (r.ok) return resolve({ child, base, log: () => log }); } catch { /* not yet */ }
      if (Date.now() - t0 > 8000) { child.kill(); reject(new Error('Server did not start:\n' + log)); } else setTimeout(tick, 100);
    };
    tick();
  });
}

// Dashboard client: keeps the session cookie and sends the CSRF headers on writes.
function adminClient(base) {
  let cookie = '';
  return async (method, p, body, extra = {}) => {
    const h = { ...extra };
    if (cookie) h.Cookie = cookie;
    if (method !== 'GET') { h.Origin = h.Origin ?? base; h['X-Berthpass'] = h['X-Berthpass'] ?? '1'; }
    if (body !== undefined) h['Content-Type'] = 'application/json';
    const r = await fetch(base + p, { method, headers: h, body: body === undefined ? undefined : JSON.stringify(body) });
    const set = r.headers.get('set-cookie');
    if (set) cookie = set.split(';')[0];
    const text = await r.text();
    let json; try { json = JSON.parse(text); } catch { json = text; }
    return { status: r.status, json, headers: r.headers, text };
  };
}
async function raw(base, method, p, { body, headers = {} } = {}) {
  const h = { ...headers };
  if (body !== undefined) h['Content-Type'] = 'application/json';
  const r = await fetch(base + p, { method, headers: h, body: body === undefined ? undefined : (typeof body === 'string' ? body : JSON.stringify(body)) });
  const text = await r.text();
  let json; try { json = JSON.parse(text); } catch { json = text; }
  return { status: r.status, json, headers: r.headers, text };
}

const lastCode = async (admin, channel, len = 6) => {
  const c = await admin('GET', '/api/admin/channels');
  const item = c.json.outbox.find((o) => o.channel === channel);
  return item?.text.match(new RegExp(`\\b(\\d{${len}})\\b`))?.[1];
};
const metaPayload = (from, text) => ({
  object: 'whatsapp_business_account',
  entry: [{ id: '1', changes: [{ field: 'messages', value: { messaging_product: 'whatsapp', contacts: [{ wa_id: from, profile: { name: 'Tester' } }], messages: [{ from, id: 'wamid.' + Date.now(), type: 'text', text: { body: text } }] } }] }],
});
const metaSign = (body) => 'sha256=' + crypto.createHmac('sha256', 'meta-app-secret').update(body).digest('hex');

// Minimal TOTP for the 2FA test (same algorithm as src/security.js).
function b32(s) { const A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; let bits = 0, v = 0; const out = []; for (const c of s.replace(/[^A-Z2-7]/g, '')) { v = (v << 5) | A.indexOf(c); bits += 5; if (bits >= 8) { out.push((v >>> (bits - 8)) & 255); bits -= 8; } } return Buffer.from(out); }
function totp(secret) { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000))); const h = crypto.createHmac('sha1', b32(secret)).update(b).digest(); const o = h[19] & 15; return String((((h[o] & 127) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3]) % 1e6).padStart(6, '0'); }

async function main() {
  console.log('\nberthpass end-to-end\n');

  const hooks = [];
  const hookServer = http.createServer((req, res) => {
    let b = ''; req.on('data', (c) => { b += c; }); req.on('end', () => { hooks.push({ headers: req.headers, body: b }); res.end('ok'); });
  });
  await new Promise((r) => hookServer.listen(0, '127.0.0.1', r));
  const hookUrl = `http://127.0.0.1:${hookServer.address().port}/hook`;

  const shopCalls = [];
  const shopServer = http.createServer((req, res) => {
    let b = ''; req.on('data', (c) => { b += c; }); req.on('end', () => { shopCalls.push({ url: req.url, headers: req.headers, body: JSON.parse(b || '{}') }); res.setHeader('Content-Type', 'application/json'); res.end(JSON.stringify({ data: { tagsAdd: { userErrors: [] } } })); });
  });
  await new Promise((r) => shopServer.listen(0, '127.0.0.1', r));

  const A = await boot(18787, { SHOPIFY_API_BASE: `http://127.0.0.1:${shopServer.address().port}` });
  const admin = adminClient(A.base);
  try {
    // ---- Boot output and admin auth ----
    assert.match(A.log(), /secret key sk_[A-Za-z0-9]{40}/);
    assert.equal((await admin('GET', '/api/admin/apps')).status, 401);
    assert.equal((await admin('POST', '/api/admin/login', { email: 'admin@test.local', password: 'nope' })).status, 401);
    assert.equal((await admin('POST', '/api/admin/login', { email: 'admin@test.local', password: PW }, { Origin: 'https://evil.example' })).status, 403);
    const login = await admin('POST', '/api/admin/login', { email: 'admin@test.local', password: PW });
    assert.equal(login.status, 200);
    assert.match(login.headers.get('set-cookie'), /HttpOnly; SameSite=Strict/);
    ok('dashboard sign-in: wrong password and cross-site sign-in refused, session cookie is HttpOnly and SameSite');

    assert.equal((await admin('POST', '/api/admin/apps', { name: 'x' }, { 'X-Berthpass': '' })).status, 403);
    assert.equal((await admin('POST', '/api/admin/apps', { name: 'x' }, { Origin: 'https://evil.example' })).status, 403);
    ok('dashboard writes need same origin plus the custom header (CSRF)');

    // ---- Apps and keys ----
    const unauthorized = await admin('POST', '/api/admin/apps', { name: 'Customer portal' });
    assert.equal(unauthorized.status, 400, 'friendly name must be authorized');
    const created = await admin('POST', '/api/admin/apps', { name: 'Customer portal', authorizeName: true, notes: 'Main sign-up flow' });
    assert.equal(created.status, 200);
    assert.equal(created.json.app.notes, 'Main sign-up flow');
    const app = created.json.app;
    let SK = created.json.secretKey;
    assert.match(SK, /^sk_[A-Za-z0-9]{40}$/);
    const listed = await admin('GET', '/api/admin/apps');
    assert.ok(!listed.text.includes(SK), 'secret key must never be listed');
    assert.ok(!listed.text.includes('whsec_'), 'signing secret must never be listed');
    assert.equal(listed.json.apps.find((a) => a.id === app.id).secret_hint, 'sk_…' + SK.slice(-4));
    ok('new app returns its secret key once; listings only show a hint');

    assert.equal((await admin('POST', `/api/admin/apps/${app.id}/signing-secret`, { password: 'wrong' })).status, 403);
    const sign = await admin('POST', `/api/admin/apps/${app.id}/signing-secret`, { password: PW });
    const WHSEC = sign.json.signingSecret;
    assert.match(WHSEC, /^whsec_/);
    ok('revealing the signing secret requires the password');

    const patched = await admin('PATCH', `/api/admin/apps/${app.id}`, {
      webhook_url: hookUrl, origins: 'https://shop.example',
      appearance: { accent: '#0f7b4f', radius: 'round', theme: 'dark', logo: 'javascript:alert(1)', title: 'Verify your account' },
      templates: { sms: 'Your {app} code: {code}', inbound: 'no placeholder here' },
    });
    assert.equal(patched.status, 200);
    assert.equal(patched.json.appearance.radius, 'round');
    assert.equal(patched.json.appearance.logo, '', 'non-https logo dropped');
    assert.equal(patched.json.templates.sms, 'Your {app} code: {code}');
    assert.match(patched.json.templates.inbound, /\{code\}/, 'template without {code} falls back to default');
    ok('appearance and message templates save with validation (unsafe logo URL and code-less template rejected)');

    // ---- Server API: auth guards ----
    const zt = new Berthpass({ baseUrl: A.base, secretKey: SK, signingSecret: WHSEC });
    assert.equal((await raw(A.base, 'POST', '/api/v1/verifications', { body: { channel: 'email', to: 'a@b.co' } })).status, 401);
    assert.equal((await raw(A.base, 'POST', '/api/v1/verifications', { body: { channel: 'email', to: 'a@b.co' }, headers: { Authorization: 'Bearer sk_' + 'x'.repeat(40) } })).status, 401);
    const fromBrowser = await raw(A.base, 'POST', '/api/v1/verifications', { body: { channel: 'email', to: 'a@b.co' }, headers: { Authorization: 'Bearer ' + SK, Origin: 'https://shop.example' } });
    assert.equal(fromBrowser.status, 403);
    assert.equal(fromBrowser.json.reason, 'browser_blocked');
    ok('API refuses missing or wrong keys, and refuses secret keys sent from a browser');

    // ---- Server API: email send, wrong code, check by id ----
    const v1 = await zt.send({ channel: 'email', to: 'Dev@Example.com', ref: 'user_42', metadata: { plan: 'pro' }, ip: '203.0.113.9' });
    assert.match(v1.id, /^vf_[A-Za-z0-9]{24}$/);
    assert.equal(v1.status, 'pending');
    assert.equal(v1.to, 'dev@example.com');
    const code1 = await lastCode(admin, 'email');
    const wrong = await zt.check({ id: v1.id, code: code1 === '000000' ? '111111' : '000000' });
    assert.equal(wrong.valid, false);
    assert.equal(wrong.reason, 'wrong_code');
    assert.equal(wrong.attemptsLeft, 4);
    const good = await zt.check({ id: v1.id, code: code1 });
    assert.equal(good.valid, true);
    assert.equal(good.status, 'verified');
    assert.equal(good.ref, 'user_42');
    assert.deepEqual(good.metadata, { plan: 'pro' });
    ok('API send and check: wrong code returns valid:false with attempts left, right code returns ref and metadata');

    // ---- A finished verification must not pass anyone else ----
    const other = code1 === '000000' ? '111111' : '000000';
    for (const attempt of [{ to: v1.to, code: other }, { to: v1.to, code: '' }, { to: v1.to, code: code1 }, { id: v1.id, code: other }, { id: v1.id, code: '' }]) {
      const again = await zt.check(attempt);
      assert.equal(again.valid, false, `check ${JSON.stringify(attempt)} after a verification`);
      assert.equal(again.reason, 'already_used');
      assert.equal(again.token, undefined);
    }
    assert.equal((await zt.check({ id: v1.id, code: code1 })).valid, true); // a client retry
    ok('A used code is spent: wrong, empty or replayed codes for a verified address are refused');
    assert.equal((await raw(A.base, 'GET', '/api/admin/me', { headers: { Cookie: 'bp_session=%E0%A4%A' } })).status, 401);
    ok('A malformed cookie is a normal 401, not a server error');

    // ---- Webhook with timestamped signature, verified by the SDK ----
    await new Promise((r) => setTimeout(r, 300));
    assert.equal(hooks.length, 1);
    const evt = Berthpass.verifyWebhook(hooks[0].body, hooks[0].headers['x-berthpass-signature'], WHSEC);
    assert.ok(evt);
    assert.equal(evt.type, 'verification.verified');
    assert.equal(evt.data.verification.ref, 'user_42');
    assert.equal(Berthpass.verifyWebhook(hooks[0].body.replace('user_42', 'user_43'), hooks[0].headers['x-berthpass-signature'], WHSEC), null);
    const old = `t=${Math.floor(Date.now() / 1000) - 600},v1=${crypto.createHmac('sha256', WHSEC).update(`${Math.floor(Date.now() / 1000) - 600}.${hooks[0].body}`).digest('hex')}`;
    assert.equal(Berthpass.verifyWebhook(hooks[0].body, old, WHSEC), null);
    ok('webhook is signed with a timestamp; SDK accepts it and rejects tampered or replayed (old) events');

    // ---- Tokens: local verification with signing secret, single use via API ----
    assert.equal(zt.verifyTokenLocally(good.token).sub, 'dev@example.com');
    assert.equal(Berthpass.verifyTokenLocally(good.token, 'whsec_wrong'), null);
    assert.equal((await zt.verifyToken(good.token)).valid, true);
    const again = await zt.verifyToken(good.token);
    assert.equal(again.valid, false);
    assert.equal(again.reason, 'already_used');
    ok('tokens verify locally with the signing secret and are single use through the API');

    // ---- Check by destination, resend, get, cancel ----
    const v2 = await zt.send({ channel: 'sms', to: '050 123 4567' });
    assert.equal(v2.to, '+971501234567');
    await assert.rejects(zt.resend(v2.id), (e) => e.status === 429 && e.reason === 'resend_cooldown');
    await new Promise((r) => setTimeout(r, 2100));
    await zt.resend(v2.id);
    const code2 = await lastCode(admin, 'sms');
    assert.equal((await zt.get(v2.id)).status, 'pending');
    const byTo = await zt.check({ to: '+971501234567', code: code2 });
    assert.equal(byTo.valid, true);
    const v3 = await zt.send({ channel: 'email', to: 'cancel@example.com' });
    assert.equal((await zt.cancel(v3.id)).status, 'canceled');
    assert.equal((await zt.check({ id: v3.id, code: '123456' })).status, 'canceled');
    ok('API resend honours cooldown; check by destination; get status; cancel stops a request');

    // ---- Brute-force controls ----
    const v4 = await zt.send({ channel: 'email', to: 'lock@example.com' });
    let last;
    for (let i = 0; i < 5; i++) last = await zt.check({ id: v4.id, code: '999999' });
    assert.equal(last.status, 'blocked');
    await assert.rejects(zt.send({ channel: 'email', to: 'lock@example.com' }), (e) => e.status === 429 && e.reason === 'locked');
    const locks = (await admin('GET', `/api/admin/lockouts?site=${app.id}`)).json.rows;
    assert.equal(locks.length, 1);
    assert.equal(locks[0].to, 'lock@example.com');
    assert.equal((await admin('POST', '/api/admin/lockouts/clear', { site: app.id, destination: locks[0].destination })).status, 200);
    assert.equal((await zt.send({ channel: 'email', to: 'lock@example.com' })).status, 'pending');
    await assert.rejects(zt.send({ channel: 'sms', to: '+447700900123' }), (e) => e.reason === 'country_blocked');
    await assert.rejects(zt.send({ channel: 'email', to: 'x@mailinator.com' }), (e) => e.reason === 'disposable_email');
    await assert.rejects(zt.send({ channel: 'email', to: 'a@b.co', metadata: { big: 'x'.repeat(3000) } }), (e) => e.reason === 'invalid_metadata');
    ok('5 wrong codes block a request and lock the recipient until unlocked; country allowlist, disposable email and oversize metadata refused');

    // ---- WhatsApp inbound through the API ----
    const w = await zt.send({ channel: 'whatsapp', ref: 'user_7' });
    assert.equal(w.mode, 'inbound');
    assert.match(w.code, /^[A-Z2-9]{6}$/);
    assert.ok(w.link.startsWith('https://wa.me/971500000001?text='));
    assert.equal((await raw(A.base, 'POST', '/webhooks/whatsapp', { body: JSON.stringify(metaPayload('971559998877', w.message)) })).status, 401);
    const wp = JSON.stringify(metaPayload('971559998877', w.message.toLowerCase()));
    const wh = await raw(A.base, 'POST', '/webhooks/whatsapp', { body: wp, headers: { 'X-Hub-Signature-256': metaSign(wp) } });
    assert.equal(wh.json.results[0].matched, true);
    const wstat = await zt.get(w.id);
    assert.equal(wstat.status, 'verified');
    assert.equal(wstat.to, '+971559998877');
    assert.equal(wstat.ref, 'user_7');
    assert.equal((await raw(A.base, 'GET', '/webhooks/whatsapp?hub.mode=subscribe&hub.verify_token=verify-me&hub.challenge=42')).text, '42');
    ok('WhatsApp inbound via API: unsigned webhook refused, signed message verifies the sender number');

    // ---- IP allowlist and key rotation ----
    await admin('PATCH', `/api/admin/apps/${app.id}`, { api_ips: '198.51.100.0/24' });
    await assert.rejects(zt.get(w.id), (e) => e.status === 403 && e.reason === 'ip_not_allowed');
    await admin('PATCH', `/api/admin/apps/${app.id}`, { api_ips: '127.0.0.1' });
    assert.equal((await zt.get(w.id)).status, 'verified');
    await admin('PATCH', `/api/admin/apps/${app.id}`, { api_ips: '' });
    ok('API IP allowlist blocks other servers and allows listed ones');

    assert.equal((await admin('POST', `/api/admin/apps/${app.id}/rotate`, { which: 'secret', password: 'wrong' })).status, 403);
    const rot = await admin('POST', `/api/admin/apps/${app.id}/rotate`, { which: 'secret', password: PW });
    assert.notEqual(rot.json.secretKey, SK);
    await assert.rejects(zt.get(w.id), (e) => e.status === 401);
    SK = rot.json.secretKey;
    assert.equal((await new Berthpass({ baseUrl: A.base, secretKey: SK }).get(w.id)).status, 'verified');
    ok('rolling the secret key needs the password and kills the old key at once');

    // ---- Widget API with public key ----
    const cfg = await raw(A.base, 'GET', `/api/v1/config?siteKey=${app.public_key}`, { headers: { Origin: 'https://shop.example' } });
    assert.equal(cfg.status, 200);
    assert.equal(cfg.headers.get('access-control-allow-origin'), 'https://shop.example');
    assert.equal(cfg.json.appearance.accent, '#0f7b4f');
    assert.equal((await raw(A.base, 'GET', `/api/v1/config?siteKey=${app.public_key}`, { headers: { Origin: 'https://evil.example' } })).status, 403);
    const ws = await raw(A.base, 'POST', '/api/v1/otp/start', { body: { siteKey: app.public_key, channel: 'email', to: 'widget@example.com', name: 'Aisha', consent: true, utm: { source: 'instagram', campaign: 'winter' } } });
    assert.equal(ws.status, 200);
    assert.equal(ws.json.to, undefined, 'widget responses do not echo the full address');
    const wcode = await lastCode(admin, 'email');
    const wv = await raw(A.base, 'POST', '/api/v1/otp/verify', { body: { siteKey: app.public_key, requestId: ws.json.requestId, code: wcode } });
    assert.equal(wv.json.verified, true);
    assert.equal((await raw(A.base, 'POST', '/api/v1/otp/start', { body: { siteKey: app.public_key, channel: 'email', to: 'a@b.co', website: 'spam' } })).status, 400);
    ok('widget: public key with origin allowlist, appearance served, honeypot blocks bots, flow verifies');

    // ---- Per-app OTP rules, email designer and branding ----
    const second = (await admin('POST', '/api/admin/apps', { name: 'Shop', authorizeName: true, channels: ['email'], kind: 'mobile', url: 'http://insecure.example' })).json;
    assert.equal(second.app.channels, 'email');
    assert.equal(second.app.kind, 'mobile');
    assert.equal(second.app.url, '', 'non-https app URL dropped');
    assert.equal((await admin('PATCH', `/api/admin/apps/${second.app.id}`, { kind: 'spaceship', url: 'https://shop.example' })).json.kind, 'website', 'unknown kind falls back');
    assert.equal((await admin('GET', '/api/admin/apps')).json.apps.length, 3, 'one dashboard holds many apps');
    const rules = await admin('PATCH', `/api/admin/apps/${second.app.id}`, { settings: { codeLength: 4, expiryMinutes: 2, maxAttempts: 2, lockoutMinutes: 0, maxResends: 1, resendCooldown: 1 } });
    assert.deepEqual([rules.json.settings.codeLength, rules.json.settings.maxAttempts, rules.json.settings.lockoutMinutes], [4, 2, 0]);
    assert.equal((await admin('PATCH', `/api/admin/apps/${second.app.id}`, { settings: { codeLength: 5, maxAttempts: 99 } })).json.settings.codeLength, 6, 'invalid length falls back');
    await admin('PATCH', `/api/admin/apps/${second.app.id}`, { settings: { codeLength: 4, maxAttempts: 2 } });
    const z2 = new Berthpass({ baseUrl: A.base, secretKey: second.secretKey });
    await assert.rejects(z2.send({ channel: 'sms', to: '+971501112233' }), (e) => e.reason === 'channel_disabled' || e.status === 400);
    const s1 = await z2.send({ channel: 'email', to: 'rules@example.com' });
    const c4 = await lastCode(admin, 'email', 4);
    assert.match(c4, /^\d{4}$/);
    const mail = (await admin('GET', '/api/admin/channels')).json.outbox.find((o) => o.channel === 'email');
    assert.match(mail.text, /expires in 2 minutes/);
    await new Promise((r) => setTimeout(r, 1100));
    await z2.resend(s1.id);
    await new Promise((r) => setTimeout(r, 1100));
    await assert.rejects(z2.resend(s1.id), (e) => e.status === 429);
    assert.equal((await z2.check({ id: s1.id, code: '0000' })).attemptsLeft, 1);
    assert.equal((await z2.check({ id: s1.id, code: '0001' })).status, 'blocked');
    assert.equal((await z2.send({ channel: 'email', to: 'rules@example.com' })).status, 'pending', 'lockout 0 means no lock');
    ok('many apps per dashboard with platform type; per-app rules: 4-digit codes, expiry, resend cap, attempt limit and lockout off; disabled channel refused');

    const prev = await admin('POST', `/api/admin/apps/${second.app.id}/email-preview`, { templates: { emailHeading: 'Confirm it is you', emailColor: '#e11d48', emailHeader: 'band' } });
    assert.equal(prev.status, 200);
    assert.ok(prev.json.html.includes('Confirm it is you') && prev.json.html.includes('#e11d48'));
    assert.match(prev.json.subject, /^\d{4} is your Shop verification code$/);
    assert.ok(!prev.json.html.includes('<script'));
    const xss = await admin('POST', `/api/admin/apps/${second.app.id}/email-preview`, { templates: { emailHeading: '<img src=x onerror=alert(1)>' } });
    assert.ok(!xss.json.html.includes('<img src=x'), 'email fields are escaped');
    assert.equal((await admin('POST', `/api/admin/apps/${second.app.id}/email-test`, { to: 'designer@example.com', templates: { emailHeading: 'Test heading' } })).json.sent, 'designer@example.com');
    const tmail = (await admin('GET', '/api/admin/channels')).json.outbox.find((o) => o.channel === 'email');
    assert.equal(tmail.to, 'designer@example.com');
    ok('email designer: live preview escapes input, test email goes out with the draft');

    assert.equal((await raw(A.base, 'GET', '/api/admin/brand')).json.name, 'berthpass');
    assert.equal((await admin('PATCH', '/api/admin/brand', { name: 'Old Port Verify', accent: '#0d9488', logo: 'http://insecure.example/x.png' })).json.logo, '');
    assert.equal((await raw(A.base, 'GET', '/api/admin/brand')).json.name, 'Old Port Verify');
    assert.equal((await raw(A.base, 'PATCH', '/api/admin/brand', { body: { name: 'pwned' } })).status, 401);
    const page = await raw(A.base, 'GET', '/admin');
    assert.ok(!page.text.includes('fonts.googleapis') && page.text.includes('/assets/fonts/plus-jakarta-sans.woff2'));
    assert.match(page.headers.get('content-security-policy'), /font-src 'self'/);
    const font = await raw(A.base, 'GET', '/assets/fonts/plus-jakarta-sans.woff2');
    assert.equal(font.status, 200);
    assert.equal((await raw(A.base, 'GET', '/assets/fonts/../../src/config.js')).status, 404);
    ok('branding is public to read, admin-only to change; fonts self-hosted and asset paths locked down');

    // ---- MCP server for AI agents ----
    const mcp = async (body, headers = {}) => raw(A.base, 'POST', '/mcp', { body, headers: { Authorization: 'Bearer ' + second.secretKey, ...headers } });
    const init = await mcp({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'test', version: '1' } } });
    assert.equal(init.json.result.protocolVersion, '2025-06-18');
    assert.equal(init.json.result.serverInfo.name, 'berthpass');
    assert.equal((await mcp({ jsonrpc: '2.0', method: 'notifications/initialized' })).status, 202);
    const tools = (await mcp({ jsonrpc: '2.0', id: 2, method: 'tools/list' })).json.result.tools.map((t) => t.name);
    assert.deepEqual(tools.sort(), ['cancel_verification', 'check_verification', 'get_app', 'get_verification', 'list_verifications', 'resend_verification', 'send_verification', 'update_otp_rules']);
    const sent = (await mcp({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'send_verification', arguments: { channel: 'email', to: 'mcp@example.com', ref: 'agent' } } })).json.result;
    assert.equal(sent.isError, false);
    const mcpCode = await lastCode(admin, 'email', 4);
    const bad = (await mcp({ jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'check_verification', arguments: { id: sent.structuredContent.id, code: mcpCode === '0000' ? '1111' : '0000' } } })).json.result.structuredContent;
    assert.equal(bad.valid, false); assert.equal(bad.reason, 'wrong_code');
    const goodMcp = (await mcp({ jsonrpc: '2.0', id: 5, method: 'tools/call', params: { name: 'check_verification', arguments: { id: sent.structuredContent.id, code: mcpCode } } })).json.result.structuredContent;
    assert.equal(goodMcp.valid, true);
    const listed2 = (await mcp({ jsonrpc: '2.0', id: 6, method: 'tools/call', params: { name: 'list_verifications', arguments: { status: 'verified' } } })).json.result.structuredContent;
    assert.ok(listed2.verifications.some((v) => v.to === 'mcp@example.com'));
    assert.ok(!listed2.verifications.some((v) => v.to === 'dev@example.com'), 'MCP only sees its own app');
    assert.equal((await mcp({ jsonrpc: '2.0', id: 7, method: 'tools/call', params: { name: 'update_otp_rules', arguments: { lockoutMinutes: 5 } } })).json.result.structuredContent.lockoutMinutes, 5);
    assert.equal((await mcp({ jsonrpc: '2.0', id: 8, method: 'tools/list' }, { Origin: 'https://evil.example' })).status, 403, 'browsers cannot reach MCP');
    assert.equal((await raw(A.base, 'POST', '/mcp', { body: { jsonrpc: '2.0', id: 9, method: 'tools/list' } })).status, 401);
    assert.equal((await mcp({ jsonrpc: '2.0', id: 10, method: 'nope' })).json.error.code, -32601);
    ok('MCP: initialize, tools list, send and check over tools, scoped to one app, refused from browsers and without a key');

    // ---- Shopify connector ----
    const shopPath = `/api/admin/apps/${second.app.id}/integrations/shopify`;
    assert.equal((await admin('PATCH', shopPath, { enabled: true })).status, 400, 'cannot enable without credentials');
    assert.equal((await admin('PATCH', shopPath, { shop: 'evil.example.com' })).status, 400);
    const conn = await admin('PATCH', shopPath, { shop: 'https://Test-Store.myshopify.com/admin', token: 'shpat_' + 'a'.repeat(32), secret: 'shopify-hook-secret', enabled: true });
    assert.equal(conn.status, 200);
    assert.equal(conn.json.shop, 'test-store.myshopify.com');
    assert.equal(conn.json.tokenHint, '…aaaa');
    assert.ok(!JSON.stringify((await admin('GET', `/api/admin/apps/${second.app.id}/integrations`)).json).includes('shopify-hook-secret'), 'secrets never returned');
    const shopHook = async (payload, id) => {
      const body = JSON.stringify(payload);
      const sig = crypto.createHmac('sha256', 'shopify-hook-secret').update(body).digest('base64');
      return raw(A.base, 'POST', `/integrations/shopify/${second.app.id}`, { body, headers: { 'X-Shopify-Hmac-Sha256': sig, 'X-Shopify-Topic': 'customers/create', 'X-Shopify-Webhook-Id': id } });
    };
    assert.equal((await raw(A.base, 'POST', `/integrations/shopify/${second.app.id}`, { body: '{"email":"x@y.co"}', headers: { 'X-Shopify-Hmac-Sha256': 'bad', 'X-Shopify-Topic': 'customers/create' } })).status, 401);
    assert.equal((await shopHook({ id: 701, email: 'MCP@example.com', admin_graphql_api_id: 'gid://shopify/Customer/701' }, 'w1')).json.tag, 'berthpass-verified');
    assert.equal((await shopHook({ id: 702, email: 'stranger@example.com' }, 'w2')).json.tag, 'berthpass-unverified');
    assert.equal((await shopHook({ id: 702, email: 'stranger@example.com' }, 'w2')).json.duplicate, true);
    await new Promise((r) => setTimeout(r, 300));
    assert.equal(shopCalls.length, 2);
    assert.equal(shopCalls[0].headers['x-shopify-access-token'], 'shpat_' + 'a'.repeat(32));
    assert.deepEqual(shopCalls.map((c) => c.body.variables.tags[0]), ['berthpass-verified', 'berthpass-unverified']);
    assert.equal(shopCalls[1].body.variables.id, 'gid://shopify/Customer/702');
    ok('Shopify: signed customers/create webhook tags verified and unverified customers, rejects bad signatures and retries');

    // ---- Team alerts, wildcard origins, OpenAPI ----
    const notifyPath = `/api/admin/apps/${second.app.id}/integrations/notify`;
    assert.equal((await admin('PATCH', notifyPath, { slack: 'https://evil.example/hook' })).status, 400);
    assert.equal((await admin('PATCH', notifyPath, { telegramToken: '123456789:' + 'A'.repeat(35), telegramChat: 'not a chat' })).status, 400);
    assert.equal((await admin('PATCH', notifyPath, { discord: 'https://discord.com/api/webhooks/123456/abcDEF_-1' })).json.discord, '…F_-1');
    assert.equal((await admin('PATCH', `/api/admin/apps/${second.app.id}`, { origins: 'https://*.filesusr.com' })).status, 400, 'bare wildcard on a shared host refused');
    await admin('PATCH', `/api/admin/apps/${second.app.id}`, { origins: 'https://user-*.filesusr.com' });
    assert.equal((await raw(A.base, 'GET', `/api/v1/config?siteKey=${second.app.public_key}`, { headers: { Origin: 'https://other-123.filesusr.com' } })).status, 403);
    const cfgWix = await raw(A.base, 'GET', `/api/v1/config?siteKey=${second.app.public_key}`, { headers: { Origin: 'https://user-123.filesusr.com' } });
    assert.equal(cfgWix.status, 200);
    assert.equal((await raw(A.base, 'GET', `/api/v1/config?siteKey=${second.app.public_key}`, { headers: { Origin: 'https://filesusr.com.evil.example' } })).status, 403);
    assert.ok((await admin('GET', `/api/admin/apps/${second.app.id}/integrations`)).json.blockedOrigins.some((o) => o.origin === 'https://filesusr.com.evil.example'), 'refused origins are offered for allowing');
    const spec = await raw(A.base, 'GET', '/openapi.json');
    assert.equal(spec.json.openapi, '3.1.0');
    assert.ok(spec.json.paths['/api/v1/verifications/check']);
    const { clientIp } = await import('../src/util.js');
    const fake = (peer, h = {}) => ({ socket: { remoteAddress: peer }, headers: h });
    assert.equal(clientIp(fake('203.0.113.7', { 'x-forwarded-for': '1.1.1.1' }), 'auto'), '203.0.113.7', 'forged header from a public peer ignored');
    assert.equal(clientIp(fake('127.0.0.1', { 'x-forwarded-for': '6.6.6.6, 198.51.100.4' }), 'auto'), '198.51.100.4', 'right-most hop wins behind a local proxy');
    assert.equal(clientIp(fake('203.0.113.7', { 'cf-connecting-ip': '198.51.100.9' }), 'cloudflare'), '198.51.100.9');
    assert.equal(clientIp(fake('10.0.0.2', { 'x-forwarded-for': '1.1.1.1' }), 'false'), '10.0.0.2');
    assert.throws(() => new Berthpass({ baseUrl: 'http://otp.example.com', secretKey: 'sk_' + 'x'.repeat(40) }), /https/);
    ok('team alerts validated, scoped wildcard origins, refused origins listed, OpenAPI served, client IP resists forged headers, SDK refuses plain http');

    // ---- Dashboard data ----
    const stats = (await admin('GET', `/api/admin/stats?days=7&tz=240&site=${app.id}`)).json;
    assert.equal(stats.totals.verified, 4);
    assert.equal(stats.totals.api, 6);
    const vlog = (await admin('GET', `/api/admin/verifications?site=${app.id}&status=blocked`)).json;
    assert.equal(vlog.total, 1);
    const users = (await admin('GET', `/api/admin/users?q=aisha`)).json;
    assert.equal(users.rows[0].utm_source, 'instagram');
    const csv = await admin('GET', '/api/admin/users.csv');
    assert.ok(csv.text.includes('user_42'));
    const auditLog = (await admin('GET', '/api/admin/audit')).json.rows.map((r) => r.action);
    for (const a of ['login', 'login.failed', 'app.created', 'lockout.cleared', 'email.test', 'brand.updated', 'signing_secret.revealed', 'key.rotated', 'users.exported', 'confirm.failed']) assert.ok(auditLog.includes(a), 'audit has ' + a);
    ok('stats, verification log, users, CSV and audit trail reflect everything above');

    // ---- Two-factor sign-in ----
    const setup = await admin('POST', '/api/admin/security/totp/setup', { password: PW });
    assert.equal((await admin('POST', '/api/admin/security/totp/enable', { code: '000000' })).status, 400);
    assert.equal((await admin('POST', '/api/admin/security/totp/enable', { code: totp(setup.json.secret) })).status, 200);
    const fresh = adminClient(A.base);
    const noCode = await fresh('POST', '/api/admin/login', { email: 'admin@test.local', password: PW });
    assert.equal(noCode.status, 401);
    assert.equal(noCode.json.reason, 'totp_required');
    assert.equal((await fresh('POST', '/api/admin/login', { email: 'admin@test.local', password: PW, code: totp(setup.json.secret) })).status, 200);
    ok('two-factor: setup needs a valid code, then sign-in needs the authenticator code');

    // ---- Sessions ----
    assert.equal((await admin('POST', '/api/admin/security/sessions/revoke')).json.revoked, 1);
    assert.equal((await fresh('GET', '/api/admin/apps')).status, 401);
    await admin('POST', '/api/admin/logout');
    assert.equal((await admin('GET', '/api/admin/apps')).status, 401);
    ok('sign out others ends their sessions; logout ends the current one server side');

    // ---- Deployment audit (the GitHub Action) against this server ----
    const auditOut = JSON.parse(execFileSync(process.execPath, [path.join(root, 'scripts/audit.mjs'), A.base, '--json', '--secret-key', SK, '--public-key', app.public_key, '--fail-on', 'never']).toString());
    assert.equal(auditOut.failed, 0, 'audit failures: ' + JSON.stringify(auditOut.results.filter((r) => r.level === 'fail')));
    assert.ok(auditOut.results.length >= 20);
    ok(`deployment audit: ${auditOut.results.length} checks, 0 failures`);

    // ---- PHP and Python SDKs against the live server ----
    const sk = SK;
    const php = `require '${root}/sdk/php/Berthpass.php'; $z = new Berthpass('${A.base}', '${sk}'); $v = $z->send(['channel'=>'email','to'=>'php@example.com','ref'=>'p1']); echo $v['status'], ' '; $r = $z->check(['id'=>$v['id'],'code'=>'000000']); echo $r['reason'], ' '; try { (new Berthpass('${A.base}', 'sk_${'y'.repeat(40)}'))->get($v['id']); } catch (BerthpassException $e) { echo $e->status; }`;
    assert.equal(execFileSync('php', ['-r', php]).toString(), 'pending wrong_code 401');
    const py = `import sys; sys.path.insert(0, '${root}/sdk/python'); from berthpass import Berthpass, BerthpassError\nz = Berthpass('${A.base}', '${sk}')\nv = z.send('email', to='py@example.com', ref='p2')\nr = z.check('000000', id=v['id'])\nprint(v['status'], r['reason'], end=' ')\ntry:\n    Berthpass('${A.base}', 'sk_' + 'y'*40).get(v['id'])\nexcept BerthpassError as e:\n    print(e.status, end='')`;
    assert.equal(execFileSync('python3', ['-c', py]).toString(), 'pending wrong_code 401');
    ok('PHP and Python SDKs send, check and surface errors against the live server');
  } finally {
    A.child.kill();
  }

  // ---- SMS inbound mode with signed Android gateway webhook ----
  const B = await boot(18788, { SMS_MODE: 'inbound', SMS_INBOUND_NUMBER: '+971500000002', SMS_WEBHOOK_SECRET: 'sms-signing-key', WA_MODE: 'off' });
  try {
    const sk = B.log().match(/secret key (sk_[A-Za-z0-9]+)/)[1];
    const z = new Berthpass({ baseUrl: B.base, secretKey: sk });
    const s = await z.send({ channel: 'sms' });
    assert.equal(s.mode, 'inbound');
    assert.ok(s.link.startsWith('sms:+971500000002?&body='));
    await assert.rejects(z.send({ channel: 'whatsapp' }), (e) => e.reason === 'channel_unavailable');
    const body = JSON.stringify({ event: 'sms:received', payload: { messageId: 'm1', message: s.message, phoneNumber: '+971507776655', simNumber: 1, receivedAt: new Date().toISOString() } });
    const ts = String(Math.floor(Date.now() / 1000));
    assert.equal((await raw(B.base, 'POST', '/webhooks/sms', { body, headers: { 'X-Signature': 'deadbeef', 'X-Timestamp': ts } })).status, 401);
    const sig = crypto.createHmac('sha256', 'sms-signing-key').update(body + ts).digest('hex');
    assert.equal((await raw(B.base, 'POST', '/webhooks/sms', { body, headers: { 'X-Signature': sig, 'X-Timestamp': ts } })).json.results[0].matched, true);
    assert.equal((await z.get(s.id)).to, '+971507776655');
    ok('SMS inbound: signed gateway webhook verifies the texting number; disabled channels refused');
  } finally {
    B.child.kill();
    hookServer.close();
    shopServer.close();
  }

  console.log(`\n  ${passed} checks passed\n`);
}

main().catch((e) => { console.error('\n  FAILED:', e.message, '\n', e.stack); process.exit(1); });
