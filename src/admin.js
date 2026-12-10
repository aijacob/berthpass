// Dashboard API: sessions with optional TOTP 2FA, audit log, apps and keys,
// verification log, verified users, stats and channel checks.
import { config, channelStatus } from './config.js';
import {
  db, now, audit, getSetting, setSetting, listSites, getSite, createSite, updateSite, deleteSite,
  rotateSecretKey, rotateSigningSecret, rotatePublicKey, signingSecret, cleanTemplates, cleanAppearance, clearLockout,
} from './db.js';
import { httpError, parseCookies, safeEqual, rateHit, csvCell, randomKey, normalizePhone, normalizeEmail, displayPhone } from './util.js';
import { hashPassword, verifyPassword, encrypt, decrypt, newTotpSecret, totpVerify, otpauthUri, randomToken, sha256 } from './security.js';
import { sendEmailTest, renderEmail, sendEmailCode } from './channels/email.js';
import { sendWhatsAppText } from './channels/whatsapp.js';
import { sendSms } from './channels/sms.js';
import { outbox } from './channels/outbox.js';
import { shopifyPublic, saveShopify } from './integrations/shopify.js';
import { blockedOrigins, clearBlockedOrigin } from './origins.js';
import { notifyPublic, saveNotify } from './integrations/notify.js';

const secure = config.publicUrl.startsWith('https://');
const COOKIE = secure ? '__Host-bp_session' : 'bp_session';

// ---- Password source of truth -------------------------------------------------
// Dashboard-set password > ADMIN_PASSWORD_HASH > ADMIN_PASSWORD > generated once.
let envHash = null;
export const adminBoot = { generated: false, password: null };
function passwordHash() {
  const stored = getSetting('admin_password_hash');
  if (stored) return stored;
  if (config.admin.passwordHash) return config.admin.passwordHash;
  if (config.admin.password) return (envHash ||= hashPassword(config.admin.password));
  return null;
}
export function bootAdmin() {
  if (passwordHash()) return;
  const pw = randomKey(20);
  setSetting('admin_password_hash', hashPassword(pw));
  adminBoot.generated = true;
  adminBoot.password = pw; // printed once in the log, never stored in plain text
}
const totpEnabled = () => getSetting('totp_enabled') === '1';

function checkPassword(pw) {
  const h = passwordHash();
  return Boolean(h && pw && verifyPassword(pw, h));
}
function confirm(body, ip, who) {
  const hit = rateHit(`confirm:${ip}`, 10, 900000);
  if (!hit.ok) throw httpError(429, 'Too many attempts. Wait a few minutes.');
  if (!checkPassword(body.password)) {
    audit(who, 'confirm.failed', null, ip);
    throw httpError(403, 'Password is not right.', { reason: 'password_required' });
  }
}

// ---- Sessions ---------------------------------------------------------------------
function cookie(value, maxAge) {
  return `${COOKIE}=${value}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAge}${secure ? '; Secure' : ''}`;
}

export function login(body, ip, ua) {
  const hit = rateHit(`login:${ip}`, 8, 900000);
  if (!hit.ok) throw httpError(429, 'Too many sign-in attempts. Wait 15 minutes.');
  const email = String(body.email || '').trim().toLowerCase();
  const ok = safeEqual(email, config.admin.email) && checkPassword(String(body.password || ''));
  if (!ok) {
    audit(email || 'unknown', 'login.failed', null, ip);
    throw httpError(401, 'Wrong email or password.');
  }
  if (totpEnabled()) {
    if (!body.code) throw httpError(401, 'Enter the code from your authenticator app.', { reason: 'totp_required' });
    const secret = decrypt(getSetting('totp_secret'));
    if (!totpVerify(secret, body.code)) {
      audit(email, 'login.failed_2fa', null, ip);
      throw httpError(401, 'That authenticator code is not right.', { reason: 'totp_required' });
    }
  }
  const token = randomToken(32);
  const t = now();
  db.prepare('INSERT INTO sessions (id_hash, email, ip, user_agent, created_at, last_seen, expires_at) VALUES (?,?,?,?,?,?,?)')
    .run(sha256(token), email, ip, String(ua || '').slice(0, 200), t, t, t + config.admin.sessionHours * 3600000);
  audit(email, 'login', null, ip);
  return cookie(token, config.admin.sessionHours * 3600);
}

export function logout(req) {
  const token = parseCookies(req)[COOKIE];
  if (token) db.prepare('DELETE FROM sessions WHERE id_hash = ?').run(sha256(token));
  return cookie('', 0);
}

export function requireAdmin(req) {
  const token = parseCookies(req)[COOKIE];
  if (!token) throw httpError(401, 'Sign in required.');
  const s = db.prepare('SELECT * FROM sessions WHERE id_hash = ?').get(sha256(token));
  const t = now();
  if (!s || s.expires_at < t || s.last_seen < t - config.admin.idleMinutes * 60000) {
    if (s) db.prepare('DELETE FROM sessions WHERE id_hash = ?').run(s.id_hash);
    throw httpError(401, 'Session expired. Sign in again.');
  }
  // CSRF: writes must come from our own origin with our custom header,
  // which a cross-site form or simple request cannot send.
  if (req.method !== 'GET') {
    if (req.headers.origin !== config.publicOrigin || req.headers['x-berthpass'] !== '1') {
      throw httpError(403, 'Cross-origin admin request blocked.');
    }
  }
  if (t - s.last_seen > 60000) db.prepare('UPDATE sessions SET last_seen = ? WHERE id_hash = ?').run(t, s.id_hash);
  return { email: s.email, session: s.id_hash };
}

// ---- Security settings -----------------------------------------------------------
export function securityState(who) {
  const sessions = db.prepare('SELECT id_hash, ip, user_agent, created_at, last_seen FROM sessions ORDER BY last_seen DESC').all()
    .map((s) => ({ id: s.id_hash.slice(0, 12), current: s.id_hash === who.session, ip: s.ip, userAgent: s.user_agent, createdAt: s.created_at, lastSeen: s.last_seen }));
  return {
    email: config.admin.email,
    totpEnabled: totpEnabled(),
    passwordSource: getSetting('admin_password_hash') ? 'dashboard' : config.admin.passwordHash ? 'env_hash' : 'env',
    sessions,
    idleMinutes: config.admin.idleMinutes,
    sessionHours: config.admin.sessionHours,
  };
}

export function changePassword(body, ip, who) {
  if (!checkPassword(body.current)) { audit(who.email, 'password.change_failed', null, ip); throw httpError(403, 'Current password is not right.'); }
  const next = String(body.next || '');
  if (next.length < 12) throw httpError(400, 'Use at least 12 characters.');
  if (next.length > 200) throw httpError(400, 'That password is too long.');
  setSetting('admin_password_hash', hashPassword(next));
  db.prepare('DELETE FROM sessions WHERE id_hash != ?').run(who.session);
  audit(who.email, 'password.changed', null, ip);
  return { ok: true };
}

export function totpSetup(body, ip, who) {
  confirm(body, ip, who.email);
  const secret = newTotpSecret();
  setSetting('totp_pending', encrypt(secret));
  return { secret, uri: otpauthUri(secret, config.admin.email) };
}
export function totpEnable(body, ip, who) {
  const pending = decrypt(getSetting('totp_pending'));
  if (!pending) throw httpError(400, 'Start setup again.');
  if (!totpVerify(pending, body.code)) throw httpError(400, 'That code is not right. Check the time on your phone.');
  setSetting('totp_secret', encrypt(pending));
  setSetting('totp_enabled', '1');
  setSetting('totp_pending', null);
  audit(who.email, '2fa.enabled', null, ip);
  return { ok: true };
}
export function totpDisable(body, ip, who) {
  confirm(body, ip, who.email);
  if (!totpVerify(decrypt(getSetting('totp_secret')), body.code)) throw httpError(400, 'That authenticator code is not right.');
  setSetting('totp_enabled', null);
  setSetting('totp_secret', null);
  audit(who.email, '2fa.disabled', null, ip);
  return { ok: true };
}
export function revokeOtherSessions(ip, who) {
  const n = db.prepare('DELETE FROM sessions WHERE id_hash != ?').run(who.session).changes;
  audit(who.email, 'sessions.revoked', String(n), ip);
  return { revoked: n };
}

export function auditLog(q) {
  const page = Math.max(parseInt(q.get('page') || '1', 10) || 1, 1);
  const rows = db.prepare(`SELECT * FROM audit ORDER BY at DESC LIMIT 50 OFFSET ${(page - 1) * 50}`).all();
  const total = db.prepare('SELECT COUNT(*) AS n FROM audit').get().n;
  return { rows, total, page, pages: Math.max(Math.ceil(total / 50), 1) };
}

// ---- Stats --------------------------------------------------------------------------
function rangeFilter(q) {
  const days = Math.min(Math.max(parseInt(q.get('days') || '30', 10) || 30, 1), 365);
  const tz = Math.max(Math.min(parseInt(q.get('tz') || '0', 10) || 0, 840), -840);
  return { days, since: now() - days * 86400000, siteId: q.get('site') || '', tz };
}

export function stats(q) {
  const { days, since, siteId, tz } = rangeFilter(q);
  const sc = siteId ? ' AND site_id = :site' : '';
  const b = (o) => (siteId ? { ...o, site: siteId } : o);
  const totals = db.prepare(`SELECT COUNT(*) AS requests, SUM(status='verified') AS verified, SUM(status='failed') AS failed,
      SUM(status IN ('expired','blocked','canceled')) AS dropped, SUM(source='api') AS api
    FROM otp_requests WHERE created_at >= :since${sc}`).get(b({ since }));
  const users = db.prepare(`SELECT COUNT(*) AS n, SUM(consent) AS consented FROM leads WHERE first_verified_at >= :since${sc}`).get(b({ since }));
  const allUsers = db.prepare(`SELECT COUNT(*) AS n FROM leads WHERE 1=1${sc}`).get(b({}));
  const byChannel = db.prepare(`SELECT channel, mode, COUNT(*) AS requests, SUM(status='verified') AS verified, SUM(status='failed') AS failed
    FROM otp_requests WHERE created_at >= :since${sc} GROUP BY channel, mode ORDER BY requests DESC`).all(b({ since }));
  const daily = db.prepare(`SELECT date((created_at/1000) + (:tz*60), 'unixepoch') AS day, COUNT(*) AS requests, SUM(status='verified') AS verified
    FROM otp_requests WHERE created_at >= :since${sc} GROUP BY day ORDER BY day`).all(b({ since, tz }));
  const sources = db.prepare(`SELECT COALESCE(NULLIF(utm_source,''),'(direct)') AS source, COUNT(*) AS n
    FROM leads WHERE first_verified_at >= :since${sc} GROUP BY source ORDER BY n DESC LIMIT 6`).all(b({ since }));

  const map = new Map(daily.map((d) => [d.day, d]));
  const series = [];
  for (let i = days - 1; i >= 0; i--) {
    const d = new Date(now() + tz * 60000 - i * 86400000).toISOString().slice(0, 10);
    const row = map.get(d);
    series.push({ day: d, requests: row?.requests || 0, verified: row?.verified || 0 });
  }
  const requests = totals.requests || 0;
  const verified = totals.verified || 0;
  return {
    days,
    totals: {
      requests, verified, failed: totals.failed || 0, dropped: totals.dropped || 0, api: totals.api || 0,
      rate: requests ? verified / requests : 0,
      newUsers: users.n || 0, consentRate: users.n ? (users.consented || 0) / users.n : 0, allUsers: allUsers.n || 0,
    },
    byChannel: byChannel.map((c) => ({ ...c, verified: c.verified || 0, failed: c.failed || 0, rate: c.requests ? (c.verified || 0) / c.requests : 0 })),
    series,
    sources,
  };
}

// ---- Verification log --------------------------------------------------------------------
export function verifications(q) {
  const where = [];
  const p = {};
  if (q.get('site')) { where.push('r.site_id = :site'); p.site = q.get('site'); }
  if (q.get('channel')) { where.push('r.channel = :channel'); p.channel = q.get('channel'); }
  if (q.get('status')) { where.push('r.status = :status'); p.status = q.get('status'); }
  if (q.get('source')) { where.push('r.source = :source'); p.source = q.get('source'); }
  if (q.get('q')) { where.push('(r.destination LIKE :q OR r.identity LIKE :q OR r.ref LIKE :q OR r.id = :exact)'); p.q = '%' + q.get('q').replace(/[%_]/g, '') + '%'; p.exact = q.get('q'); }
  const sql = where.length ? 'WHERE ' + where.join(' AND ') : '';
  const page = Math.max(parseInt(q.get('page') || '1', 10) || 1, 1);
  const total = db.prepare(`SELECT COUNT(*) AS n FROM otp_requests r ${sql}`).get(p).n;
  const rows = db.prepare(`SELECT r.id, r.source, r.channel, r.mode, r.destination, r.identity, r.status, r.attempts, r.send_count, r.ref, r.error,
      r.ip, r.created_at, r.verified_at, r.expires_at, s.name AS app_name
    FROM otp_requests r JOIN sites s ON s.id = r.site_id ${sql} ORDER BY r.created_at DESC LIMIT 50 OFFSET ${(page - 1) * 50}`).all(p);
  const t = now();
  return {
    total, page, pages: Math.max(Math.ceil(total / 50), 1),
    rows: rows.map((r) => {
      const who = r.identity || r.destination;
      return { ...r, status: r.status === 'pending' && r.expires_at < t ? 'expired' : r.status, to: who ? (who.includes('@') ? who : displayPhone(who)) : null };
    }),
  };
}

// ---- Verified users ------------------------------------------------------------------------
function userQuery(q) {
  const where = [];
  const params = {};
  if (q.get('site')) { where.push('l.site_id = :site'); params.site = q.get('site'); }
  if (q.get('channel')) { where.push('l.channel = :channel'); params.channel = q.get('channel'); }
  if (q.get('consent') === '1') where.push('l.consent = 1');
  if (q.get('q')) {
    where.push('(l.identity LIKE :q OR l.name LIKE :q OR l.ref LIKE :q OR l.utm_campaign LIKE :q OR l.utm_source LIKE :q)');
    params.q = '%' + q.get('q').replace(/[%_]/g, '') + '%';
  }
  return { sql: where.length ? 'WHERE ' + where.join(' AND ') : '', params };
}

export function users(q) {
  const { sql, params } = userQuery(q);
  const page = Math.max(parseInt(q.get('page') || '1', 10) || 1, 1);
  const total = db.prepare(`SELECT COUNT(*) AS n FROM leads l ${sql}`).get(params).n;
  const rows = db.prepare(`SELECT l.*, s.name AS app_name FROM leads l JOIN sites s ON s.id = l.site_id ${sql}
    ORDER BY l.last_verified_at DESC LIMIT 50 OFFSET ${(page - 1) * 50}`).all(params);
  return {
    total, page, pages: Math.max(Math.ceil(total / 50), 1),
    rows: rows.map((l) => ({ ...l, display: l.identity.includes('@') ? l.identity : displayPhone(l.identity), consent: Boolean(l.consent) })),
  };
}

export function usersCsv(q, who, ip) {
  const { sql, params } = userQuery(q);
  const rows = db.prepare(`SELECT l.*, s.name AS app_name FROM leads l JOIN sites s ON s.id = l.site_id ${sql} ORDER BY l.last_verified_at DESC`).all(params);
  audit(who.email, 'users.exported', String(rows.length), ip);
  const head = ['app', 'channel', 'email', 'phone', 'ref', 'name', 'marketing_consent', 'utm_source', 'utm_medium', 'utm_campaign', 'utm_term', 'utm_content', 'page_url', 'referrer', 'verify_count', 'first_verified_at', 'last_verified_at'];
  const lines = [head.join(',')];
  for (const l of rows) {
    const isPhone = !l.identity.includes('@');
    lines.push([
      l.app_name, l.channel, isPhone ? '' : l.identity, isPhone ? displayPhone(l.identity) : '', l.ref, l.name, l.consent ? 'yes' : 'no',
      l.utm_source, l.utm_medium, l.utm_campaign, l.utm_term, l.utm_content, l.page_url, l.referrer, l.verify_count,
      new Date(l.first_verified_at).toISOString(), new Date(l.last_verified_at).toISOString(),
    ].map(csvCell).join(','));
  }
  return '﻿' + lines.join('\r\n');
}

export function deleteUser(id, who, ip) {
  const ok = db.prepare('DELETE FROM leads WHERE id = ?').run(parseInt(id, 10)).changes > 0;
  if (!ok) throw httpError(404, 'User not found.');
  audit(who.email, 'user.deleted', String(id), ip);
  return { ok: true };
}

// ---- Apps and keys ------------------------------------------------------------------------
export function publicApp(s) {
  return {
    id: s.id, name: s.name, public_key: s.public_key, secret_hint: s.secret_hint, origins: s.origins, api_ips: s.api_ips,
    channels: s.channels, appearance: s.appearance, templates: s.templates, settings: s.settings, notes: s.notes, webhook_url: s.webhook_url, kind: s.kind, url: s.url,
    active: Boolean(s.active), created_at: s.created_at, key_rotated_at: s.key_rotated_at,
  };
}
export const appsList = () => listSites().map(publicApp);

export function appCreate(body, who, ip) {
  const name = String(body.name || '').trim();
  if (!name) throw httpError(400, 'Give the app a name.');
  if (body.authorizeName !== true) throw httpError(400, 'Confirm that this name may appear in messages to your users.');
  const { site, secretKey } = createSite({ name, origins: body.origins || '', channels: body.channels || 'whatsapp,email,sms', notes: body.notes || '', kind: body.kind, url: body.url });
  audit(who.email, 'app.created', site.name, ip);
  return { app: publicApp(site), secretKey };
}
export function appUpdate(id, body, who, ip) {
  const allowed = ['name', 'origins', 'api_ips', 'channels', 'appearance', 'templates', 'settings', 'notes', 'webhook_url', 'active', 'kind', 'url'];
  const patch = Object.fromEntries(Object.entries(body).filter(([k]) => allowed.includes(k)));
  const s = updateSite(id, patch);
  if (s && patch.origins !== undefined) s.origins.split(',').forEach((o) => clearBlockedOrigin(id, o));
  if (!s) throw httpError(404, 'App not found.');
  audit(who.email, 'app.updated', s.name, ip, Object.keys(patch).join(','));
  return publicApp(s);
}
export function appRotate(id, body, who, ip) {
  confirm(body, ip, who.email);
  const s = getSite(id);
  if (!s) throw httpError(404, 'App not found.');
  const which = String(body.which || '');
  if (which === 'secret') {
    const secretKey = rotateSecretKey(id);
    audit(who.email, 'key.rotated', s.name, ip, 'secret');
    return { app: publicApp(getSite(id)), secretKey };
  }
  if (which === 'signing') { rotateSigningSecret(id); audit(who.email, 'key.rotated', s.name, ip, 'signing'); return { app: publicApp(getSite(id)), signingSecret: signingSecret(getSite(id)) }; }
  if (which === 'public') { rotatePublicKey(id); audit(who.email, 'key.rotated', s.name, ip, 'public'); return { app: publicApp(getSite(id)) }; }
  throw httpError(400, 'Choose which key to rotate.');
}
export function appRevealSigning(id, body, who, ip) {
  confirm(body, ip, who.email);
  const s = getSite(id);
  if (!s) throw httpError(404, 'App not found.');
  audit(who.email, 'signing_secret.revealed', s.name, ip);
  return { signingSecret: signingSecret(s) };
}
export function appDelete(id, body, who, ip) {
  confirm(body, ip, who.email);
  if (listSites().length <= 1) throw httpError(400, 'Keep at least one app.');
  const s = getSite(id);
  if (!s || !deleteSite(id)) throw httpError(404, 'App not found.');
  audit(who.email, 'app.deleted', s.name, ip);
  return { ok: true };
}

// ---- Email preview and test --------------------------------------------------------------
function draftSite(id, body) {
  const s = getSite(id);
  if (!s) throw httpError(404, 'App not found.');
  return {
    site: s,
    templates: body.templates ? cleanTemplates(body.templates, s.templates) : s.templates,
    appearance: body.appearance ? cleanAppearance(body.appearance, s.appearance) : s.appearance,
  };
}
const sampleCode = (len) => '482916738'.slice(0, len);
// Sender shown in the inbox-style preview: the real From address when SMTP is set up, otherwise a dummy.
function previewSender(site) {
  const raw = String(config.email.from || '');
  const addr = (raw.match(/<([^>]+)>/) || [null, raw])[1].trim();
  return { name: site.name, email: /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(addr) && !config.dryRun ? addr : 'no-reply@example.com' };
}
export function emailPreview(id, body) {
  const { site, templates, appearance } = draftSite(id, body);
  return { ...renderEmail(site, { code: sampleCode(site.settings.codeLength), minutes: site.settings.expiryMinutes, templates, appearance }), from: previewSender(site) };
}
export async function emailTest(id, body, who, ip) {
  const hit = rateHit(`test:${who.email}`, 10, 3600000);
  if (!hit.ok) throw httpError(429, 'Test limit reached. Try again later.');
  const email = normalizeEmail(body.to);
  if (!email) throw httpError(400, 'Enter a valid email.');
  const { site, templates, appearance } = draftSite(id, body);
  await sendEmailCode({ to: email, code: sampleCode(site.settings.codeLength), minutes: site.settings.expiryMinutes, site, templates, appearance });
  audit(who.email, 'email.test', site.name, ip, email);
  return { ok: true, sent: email };
}

// ---- App self-service over the secret key (used by the WordPress plugin) --------------------
const EMAIL_FIELDS = ['emailSubject', 'emailHeader', 'emailColor', 'emailHeading', 'emailGreeting', 'emailIntro', 'emailCodeLabel', 'emailFooter', 'emailCopyright'];
export function apiAppInfo(s) {
  return {
    id: s.id, name: s.name, kind: s.kind, active: Boolean(s.active), channels: s.channels.split(',').filter(Boolean), settings: s.settings,
    email: Object.fromEntries(EMAIL_FIELDS.map((k) => [k, s.templates[k]])), accent: s.appearance.accent,
  };
}
export function apiAppUpdate(s, body, ip) {
  const patch = {};
  if (body.settings && typeof body.settings === 'object') patch.settings = body.settings;
  if (body.email && typeof body.email === 'object') patch.templates = Object.fromEntries(Object.entries(body.email).filter(([k]) => EMAIL_FIELDS.includes(k)));
  if (!Object.keys(patch).length) throw httpError(400, 'Send settings or email to update.');
  const next = updateSite(s.id, patch);
  audit('api:' + s.secret_hint, 'app.updated_api', next.name, ip, Object.keys(patch).join(','));
  return apiAppInfo(next);
}
export function apiEmailPreview(s, body) {
  const email = body.email && typeof body.email === 'object' ? Object.fromEntries(Object.entries(body.email).filter(([k]) => EMAIL_FIELDS.includes(k))) : undefined;
  return emailPreview(s.id, { templates: email });
}

// ---- Platform integrations ---------------------------------------------------------------
export function integrations(id) {
  const s = getSite(id);
  if (!s) throw httpError(404, 'App not found.');
  return { shopify: shopifyPublic(s, config.publicUrl), notify: notifyPublic(s), blockedOrigins: blockedOrigins(s.id), origins: s.origins, mcpUrl: `${config.publicUrl}/mcp`, openapiUrl: `${config.publicUrl}/openapi.json` };
}
export function saveNotifyIntegration(id, body, who, ip) {
  const s = getSite(id);
  if (!s) throw httpError(404, 'App not found.');
  return saveNotify(s, body, who, ip);
}
export function saveShopifyIntegration(id, body, who, ip) {
  const s = getSite(id);
  if (!s) throw httpError(404, 'App not found.');
  return saveShopify(s, body, who, ip, config.publicUrl);
}

// ---- Lockouts ---------------------------------------------------------------------------
export function lockouts(q) {
  const p = {};
  let where = 'WHERE l.until > :now';
  p.now = now();
  if (q.get('site')) { where += ' AND l.site_id = :site'; p.site = q.get('site'); }
  return {
    rows: db.prepare(`SELECT l.site_id, l.destination, l.until, s.name AS app_name FROM lockouts l JOIN sites s ON s.id = l.site_id ${where} ORDER BY l.until DESC LIMIT 100`).all(p)
      .map((r) => ({ ...r, to: r.destination.includes('@') ? r.destination : displayPhone(r.destination) })),
  };
}
export function unlock(body, who, ip) {
  const ok = clearLockout(String(body.site || ''), String(body.destination || ''));
  if (!ok) throw httpError(404, 'That lockout has already ended.');
  audit(who.email, 'lockout.cleared', body.destination, ip);
  return { ok: true };
}

// ---- Dashboard branding ---------------------------------------------------------------------
export function brand() {
  return {
    name: getSetting('brand_name') || 'berthpass',
    accent: getSetting('brand_accent') || '#4f46e5',
    logo: getSetting('brand_logo') || '',
  };
}
export function setBrand(body, who, ip) {
  const name = String(body.name ?? '').trim().slice(0, 40);
  const accent = /^#[0-9a-f]{6}$/i.test(body.accent || '') ? body.accent : null;
  const logo = /^https:\/\/[^\s"'<>]+$/i.test(body.logo || '') ? body.logo : '';
  setSetting('brand_name', name || null);
  setSetting('brand_accent', accent);
  setSetting('brand_logo', logo || null);
  audit(who.email, 'brand.updated', name || 'berthpass', ip);
  return brand();
}

// ---- Channels -------------------------------------------------------------------------------
export function channels() {
  return {
    dryRun: config.dryRun,
    publicUrl: config.publicUrl,
    status: channelStatus(),
    webhooks: {
      whatsapp: `${config.publicUrl}/webhooks/whatsapp`,
      sms: `${config.publicUrl}/webhooks/sms${config.sms.webhookToken ? '?token=YOUR_SMS_WEBHOOK_TOKEN' : ''}`,
    },
    smsAllowedCountries: config.phone.allowedCountries,
    outbox: config.dryRun ? outbox.slice(-20).reverse() : [],
  };
}

export async function testSend(body, who, ip) {
  const hit = rateHit(`test:${who.email}`, 10, 3600000);
  if (!hit.ok) throw httpError(429, 'Test limit reached. Try again later.');
  const channel = String(body.channel || '');
  const to = String(body.to || '');
  audit(who.email, 'channel.test', channel, ip);
  if (channel === 'email') {
    const email = normalizeEmail(to);
    if (!email) throw httpError(400, 'Enter a valid email.');
    await sendEmailTest(email);
    return { ok: true, sent: email };
  }
  const phone = normalizePhone(to, config.phone.defaultCountry);
  if (!phone) throw httpError(400, 'Enter a valid number.');
  if (channel === 'sms') {
    if (config.sms.mode === 'inbound') throw httpError(400, 'SMS is in inbound mode. Text your inbound number to test it.');
    await sendSms({ to: phone, text: 'berthpass test message. Your SMS channel works.' });
    return { ok: true, sent: '+' + phone };
  }
  if (channel === 'whatsapp') {
    if (!config.dryRun && (!config.whatsapp.phoneNumberId || !config.whatsapp.accessToken)) {
      throw httpError(400, 'Sending needs WA_PHONE_NUMBER_ID and WA_ACCESS_TOKEN. Inbound verification works without them.');
    }
    await sendWhatsAppText({ to: phone, text: 'berthpass test message. Your WhatsApp channel works.' });
    return { ok: true, sent: '+' + phone };
  }
  throw httpError(400, 'Unknown channel.');
}
