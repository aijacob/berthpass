// SQLite storage using Node's built-in node:sqlite (Node 22.13+). No native build step.
import { DatabaseSync } from 'node:sqlite';
import { config } from './config.js';
import { randomId, randomKey, httpError } from './util.js';
import { encrypt, decrypt, hashKey, keyHint, normalizeIpList } from './security.js';

export const db = new DatabaseSync(config.dbFile);

db.exec(`
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS sites (
  id              TEXT PRIMARY KEY,
  name            TEXT NOT NULL,
  public_key      TEXT NOT NULL UNIQUE,
  secret_hash     TEXT NOT NULL UNIQUE,
  secret_hint     TEXT NOT NULL,
  signing_secret  TEXT NOT NULL,
  origins         TEXT NOT NULL DEFAULT '',
  api_ips         TEXT NOT NULL DEFAULT '',
  channels        TEXT NOT NULL DEFAULT 'whatsapp,email,sms',
  appearance      TEXT NOT NULL DEFAULT '{}',
  templates       TEXT NOT NULL DEFAULT '{}',
  webhook_url     TEXT NOT NULL DEFAULT '',
  active          INTEGER NOT NULL DEFAULT 1,
  key_rotated_at  INTEGER,
  created_at      INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS otp_requests (
  id              TEXT PRIMARY KEY,
  site_id         TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
  source          TEXT NOT NULL DEFAULT 'widget',
  channel         TEXT NOT NULL,
  mode            TEXT NOT NULL,
  destination     TEXT,
  code_hash       TEXT NOT NULL,
  status          TEXT NOT NULL DEFAULT 'pending',
  attempts        INTEGER NOT NULL DEFAULT 0,
  send_count      INTEGER NOT NULL DEFAULT 0,
  last_sent_at    INTEGER,
  verified_at     INTEGER,
  identity        TEXT,
  token_used_at   INTEGER,
  ref             TEXT,
  metadata        TEXT,
  name            TEXT,
  consent         INTEGER NOT NULL DEFAULT 0,
  utm_source      TEXT,
  utm_medium      TEXT,
  utm_campaign    TEXT,
  utm_term        TEXT,
  utm_content     TEXT,
  page_url        TEXT,
  referrer        TEXT,
  ip              TEXT,
  user_agent      TEXT,
  error           TEXT,
  created_at      INTEGER NOT NULL,
  expires_at      INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_req_site_time ON otp_requests(site_id, created_at);
CREATE INDEX IF NOT EXISTS idx_req_inbound ON otp_requests(code_hash, status);
CREATE INDEX IF NOT EXISTS idx_req_site_dest ON otp_requests(site_id, destination, created_at);

CREATE TABLE IF NOT EXISTS leads (
  id                INTEGER PRIMARY KEY AUTOINCREMENT,
  site_id           TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
  channel           TEXT NOT NULL,
  identity          TEXT NOT NULL,
  ref               TEXT,
  name              TEXT,
  consent           INTEGER NOT NULL DEFAULT 0,
  utm_source        TEXT,
  utm_medium        TEXT,
  utm_campaign      TEXT,
  utm_term          TEXT,
  utm_content       TEXT,
  page_url          TEXT,
  referrer          TEXT,
  verify_count      INTEGER NOT NULL DEFAULT 1,
  first_verified_at INTEGER NOT NULL,
  last_verified_at  INTEGER NOT NULL,
  UNIQUE(site_id, identity)
);
CREATE INDEX IF NOT EXISTS idx_leads_site_time ON leads(site_id, last_verified_at);

CREATE TABLE IF NOT EXISTS sessions (
  id_hash     TEXT PRIMARY KEY,
  email       TEXT NOT NULL,
  ip          TEXT,
  user_agent  TEXT,
  created_at  INTEGER NOT NULL,
  last_seen   INTEGER NOT NULL,
  expires_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS audit (
  id      INTEGER PRIMARY KEY AUTOINCREMENT,
  at      INTEGER NOT NULL,
  actor   TEXT NOT NULL,
  action  TEXT NOT NULL,
  target  TEXT,
  ip      TEXT,
  detail  TEXT
);
CREATE INDEX IF NOT EXISTS idx_audit_at ON audit(at);

CREATE TABLE IF NOT EXISTS settings (
  key    TEXT PRIMARY KEY,
  value  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS lockouts (
  site_id     TEXT NOT NULL,
  destination TEXT NOT NULL,
  until       INTEGER NOT NULL,
  PRIMARY KEY (site_id, destination)
);
`);

// Columns added after 1.1.
function addColumn(table, col, def) {
  if (!db.prepare(`PRAGMA table_info(${table})`).all().some((c) => c.name === col)) db.exec(`ALTER TABLE ${table} ADD COLUMN ${col} ${def}`);
}
addColumn('sites', 'notes', "TEXT NOT NULL DEFAULT ''");
addColumn('sites', 'settings', "TEXT NOT NULL DEFAULT '{}'");
addColumn('sites', 'kind', "TEXT NOT NULL DEFAULT 'website'");
addColumn('sites', 'url', "TEXT NOT NULL DEFAULT ''");
addColumn('sites', 'integrations', "TEXT NOT NULL DEFAULT '{}'");

// What the app is. It only changes guidance in the dashboard; every kind uses the same API.
export const APP_KINDS = ['website', 'webapp', 'mobile', 'server'];
export const cleanKind = (k) => (APP_KINDS.includes(k) ? k : 'website');
export const cleanAppUrl = (u) => { const v = String(u || '').trim().slice(0, 300); return /^https:\/\/[^\s"'<>]+$/i.test(v) ? v : ''; };

export const now = () => Date.now();

// ---- Settings ---------------------------------------------------------------
export function getSetting(key) {
  return db.prepare('SELECT value FROM settings WHERE key = ?').get(key)?.value ?? null;
}
export function setSetting(key, value) {
  if (value === null) return db.prepare('DELETE FROM settings WHERE key = ?').run(key);
  db.prepare('INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value').run(key, String(value));
}

export function audit(actor, action, target = null, ip = null, detail = null) {
  db.prepare('INSERT INTO audit (at, actor, action, target, ip, detail) VALUES (?,?,?,?,?,?)')
    .run(now(), actor, action, target, ip, detail ? String(detail).slice(0, 500) : null);
}

// ---- Appearance and templates ----------------------------------------------
export const APPEARANCE_DEFAULTS = {
  theme: 'auto',            // auto | light | dark
  accent: '#4f46e5',
  radius: 'soft',           // sharp | soft | round
  font: 'inherit',          // inherit | system | serif
  surface: 'card',          // card | flat | elevated
  align: 'left',            // left | center
  density: 'comfortable',   // comfortable | compact
  title: 'Confirm your contact',
  subtitle: 'Choose where we can reach you',
  button: '',
  logo: '',
  consentText: 'Keep me posted with offers and updates',
};
export const TEMPLATE_DEFAULTS = {
  emailSubject: '{code} is your {app} verification code',
  emailHeader: 'band',        // band | plain
  emailColor: '',             // header colour, empty = the app's accent
  emailHeading: 'Verify your email address',
  emailGreeting: 'Hello,',
  emailIntro: 'Use the code below to confirm your email address with {app}.',
  emailCodeLabel: 'Your verification code',
  emailFooter: 'If you did not request this code, you can ignore this email. {app} will never ask you to share it.',
  emailCopyright: '© {year} {app}. All rights reserved.',
  sms: '{code} is your {app} code. It expires in {minutes} min. Do not share it.',
  inbound: 'Verify my number for {app}: {code}',
};

// Per-app verification rules (the "OTP configuration" and "Security & lockout" cards).
// New apps start from the server environment (OTP_LENGTH, OTP_TTL_SECONDS, ...); each app can then override in the dashboard.
const roundLen = (n) => ([4, 6, 8].includes(n) ? n : n < 5 ? 4 : n < 7 ? 6 : 8);
export const SETTINGS_DEFAULTS = {
  codeLength: roundLen(config.otp.length),                                   // 4, 6 or 8 digits
  expiryMinutes: Math.min(Math.max(Math.round(config.otp.ttl / 60), 1), 60),  // code lifetime
  inboundMinutes: Math.min(Math.max(Math.round(config.otp.inboundTtl / 60), 2), 60), // inbound WhatsApp / SMS code lifetime
  resendCooldown: Math.min(Math.max(config.otp.resendCooldown, 1), 600),      // seconds between sends
  maxResends: Math.min(Math.max(config.otp.maxSends, 0), 20),                 // resends allowed per request, 0 = no limit (hourly caps still apply)
  maxAttempts: Math.min(Math.max(config.otp.maxAttempts, 1), 10),             // wrong codes before the request is blocked
  lockoutMinutes: Math.min(Math.max(config.otp.lockoutMinutes, 0), 1440),    // recipient locked out after a block, 0 = no lockout
};
export function cleanSettings(input = {}, base = SETTINGS_DEFAULTS) {
  const v = { ...base, ...input };
  const num = (x, min, max, d) => { const n = Math.round(Number(x)); return Number.isFinite(n) ? Math.min(Math.max(n, min), max) : d; };
  return {
    codeLength: [4, 6, 8].includes(Number(v.codeLength)) ? Number(v.codeLength) : SETTINGS_DEFAULTS.codeLength,
    expiryMinutes: num(v.expiryMinutes, 1, 60, SETTINGS_DEFAULTS.expiryMinutes),
    inboundMinutes: num(v.inboundMinutes, 2, 60, SETTINGS_DEFAULTS.inboundMinutes),
    resendCooldown: num(v.resendCooldown, 1, 600, SETTINGS_DEFAULTS.resendCooldown),
    maxResends: num(v.maxResends, 0, 20, SETTINGS_DEFAULTS.maxResends),
    maxAttempts: num(v.maxAttempts, 1, 10, SETTINGS_DEFAULTS.maxAttempts),
    lockoutMinutes: num(v.lockoutMinutes, 0, 1440, SETTINGS_DEFAULTS.lockoutMinutes),
  };
}

const pick = (v, list, d) => (list.includes(v) ? v : d);
export function cleanAppearance(input = {}, base = APPEARANCE_DEFAULTS) {
  const a = { ...base, ...input };
  const text = (v, n, d) => (typeof v === 'string' ? v.trim().slice(0, n) : d);
  const logo = text(a.logo, 500, '');
  return {
    theme: pick(a.theme, ['auto', 'light', 'dark'], 'auto'),
    accent: /^#[0-9a-f]{6}$/i.test(a.accent) ? a.accent : APPEARANCE_DEFAULTS.accent,
    radius: pick(a.radius, ['sharp', 'soft', 'round'], 'soft'),
    font: pick(a.font, ['inherit', 'system', 'serif'], 'inherit'),
    surface: pick(a.surface, ['card', 'flat', 'elevated'], 'card'),
    align: pick(a.align, ['left', 'center'], 'left'),
    density: pick(a.density, ['comfortable', 'compact'], 'comfortable'),
    title: text(a.title, 80, APPEARANCE_DEFAULTS.title),
    subtitle: text(a.subtitle, 160, APPEARANCE_DEFAULTS.subtitle),
    button: text(a.button, 40, ''),
    logo: /^https:\/\/[^\s"'<>]+$/i.test(logo) ? logo : '',
    consentText: text(a.consentText, 240, APPEARANCE_DEFAULTS.consentText),
  };
}
export function cleanTemplates(input = {}, base = TEMPLATE_DEFAULTS) {
  const t = { ...base, ...input };
  const text = (v, n, d) => (typeof v === 'string' && v.trim() ? v.trim().slice(0, n) : d);
  const withCode = (v, d) => (String(v).includes('{code}') ? v : d);
  const optional = (v, n) => (typeof v === 'string' ? v.trim().slice(0, n) : '');
  return {
    emailSubject: text(t.emailSubject, 120, TEMPLATE_DEFAULTS.emailSubject),
    emailHeader: pick(t.emailHeader, ['band', 'plain'], 'band'),
    emailColor: /^#[0-9a-f]{6}$/i.test(t.emailColor || '') ? t.emailColor : '',
    emailHeading: text(t.emailHeading, 100, TEMPLATE_DEFAULTS.emailHeading),
    emailGreeting: optional(t.emailGreeting, 80),
    emailIntro: text(t.emailIntro, 600, TEMPLATE_DEFAULTS.emailIntro),
    emailCodeLabel: text(t.emailCodeLabel, 60, TEMPLATE_DEFAULTS.emailCodeLabel),
    emailFooter: optional(t.emailFooter, 400),
    emailCopyright: optional(t.emailCopyright, 160),
    sms: withCode(text(t.sms, 300, TEMPLATE_DEFAULTS.sms), TEMPLATE_DEFAULTS.sms),
    inbound: withCode(text(t.inbound, 200, TEMPLATE_DEFAULTS.inbound), TEMPLATE_DEFAULTS.inbound),
  };
}
export function fillTemplate(tpl, vars) {
  const all = { year: new Date().getFullYear(), ...vars };
  return String(tpl).replace(/\{(code|app|minutes|year)\}/g, (_, k) => String(all[k] ?? ''));
}

function hydrate(row) {
  if (!row) return row;
  let appearance = {};
  let templates = {};
  let settings = {};
  try { appearance = JSON.parse(row.appearance || '{}'); } catch { /* default */ }
  try { templates = JSON.parse(row.templates || '{}'); } catch { /* default */ }
  try { settings = JSON.parse(row.settings || '{}'); } catch { /* default */ }
  return { ...row, appearance: cleanAppearance(appearance), templates: cleanTemplates(templates), settings: cleanSettings(settings) };
}

// ---- Sites (shown as "apps" in the dashboard) -------------------------------------
export const signingSecret = (site) => decrypt(site.signing_secret);

export function getSiteByPublicKey(pk) {
  return hydrate(db.prepare('SELECT * FROM sites WHERE public_key = ? AND active = 1').get(pk || ''));
}
export function getSiteBySecretKey(sk) {
  if (!sk || !/^sk_[A-Za-z0-9]{20,80}$/.test(sk)) return undefined;
  return hydrate(db.prepare('SELECT * FROM sites WHERE secret_hash = ? AND active = 1').get(hashKey(sk)));
}
export function getSite(id) {
  return hydrate(db.prepare('SELECT * FROM sites WHERE id = ?').get(id));
}
export function listSites() {
  return db.prepare('SELECT * FROM sites ORDER BY created_at ASC').all().map(hydrate);
}

// Returns the site plus the one-time plaintext secret key.
export function createSite({ name, origins = '', channels = 'whatsapp,email,sms', webhook_url = '', appearance, templates, settings, notes = '', kind = 'website', url = '' }) {
  const secret = 'sk_' + randomKey(40);
  const id = randomId(10);
  db.prepare(`INSERT INTO sites (id,name,public_key,secret_hash,secret_hint,signing_secret,origins,channels,appearance,templates,webhook_url,created_at,key_rotated_at,settings,notes,kind,url)
              VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(
    id, String(name || 'Untitled app').trim().slice(0, 80) || 'Untitled app', 'pk_' + randomKey(24), hashKey(secret), keyHint(secret),
    encrypt('whsec_' + randomKey(40)), normalizeOrigins(origins), normalizeChannels(channels),
    JSON.stringify(cleanAppearance(appearance)), JSON.stringify(cleanTemplates(templates)), validWebhook(webhook_url), now(), now(),
    JSON.stringify(cleanSettings(settings)), String(notes || '').slice(0, 500), cleanKind(kind), cleanAppUrl(url),
  );
  return { site: getSite(id), secretKey: secret };
}

export function updateSite(id, patch) {
  const site = getSite(id);
  if (!site) return null;
  const next = {
    name: patch.name !== undefined ? String(patch.name).trim().slice(0, 80) || site.name : site.name,
    origins: patch.origins !== undefined ? normalizeOrigins(patch.origins) : site.origins,
    api_ips: patch.api_ips !== undefined ? normalizeIpList(patch.api_ips) : site.api_ips,
    channels: patch.channels !== undefined ? normalizeChannels(patch.channels) : site.channels,
    appearance: JSON.stringify(patch.appearance !== undefined ? cleanAppearance(patch.appearance, site.appearance) : site.appearance),
    templates: JSON.stringify(patch.templates !== undefined ? cleanTemplates(patch.templates, site.templates) : site.templates),
    webhook_url: patch.webhook_url !== undefined ? validWebhook(patch.webhook_url) : site.webhook_url,
    active: patch.active !== undefined ? (patch.active ? 1 : 0) : site.active,
    settings: JSON.stringify(patch.settings !== undefined ? cleanSettings(patch.settings, site.settings) : site.settings),
    notes: patch.notes !== undefined ? String(patch.notes).slice(0, 500) : site.notes,
    kind: patch.kind !== undefined ? cleanKind(patch.kind) : site.kind,
    url: patch.url !== undefined ? cleanAppUrl(patch.url) : site.url,
  };
  db.prepare(`UPDATE sites SET name=?, origins=?, api_ips=?, channels=?, appearance=?, templates=?, webhook_url=?, active=?, settings=?, notes=?, kind=?, url=? WHERE id=?`)
    .run(next.name, next.origins, next.api_ips, next.channels, next.appearance, next.templates, next.webhook_url, next.active, next.settings, next.notes, next.kind, next.url, id);
  return getSite(id);
}

export function rotateSecretKey(id) {
  const secret = 'sk_' + randomKey(40);
  db.prepare('UPDATE sites SET secret_hash=?, secret_hint=?, key_rotated_at=? WHERE id=?').run(hashKey(secret), keyHint(secret), now(), id);
  return secret;
}
export function rotateSigningSecret(id) {
  db.prepare('UPDATE sites SET signing_secret=? WHERE id=?').run(encrypt('whsec_' + randomKey(40)), id);
}
export function rotatePublicKey(id) {
  db.prepare('UPDATE sites SET public_key=? WHERE id=?').run('pk_' + randomKey(24), id);
}

// ---- Lockouts --------------------------------------------------------------------
export function lockedUntil(siteId, destination) {
  if (!destination) return 0;
  const row = db.prepare('SELECT until FROM lockouts WHERE site_id = ? AND destination = ?').get(siteId, destination);
  return row && row.until > now() ? row.until : 0;
}
export function lockOut(siteId, destination, minutes) {
  if (!destination || !minutes) return;
  db.prepare('INSERT INTO lockouts (site_id, destination, until) VALUES (?,?,?) ON CONFLICT(site_id, destination) DO UPDATE SET until = excluded.until')
    .run(siteId, destination, now() + minutes * 60000);
}
export function clearLockout(siteId, destination) {
  return db.prepare('DELETE FROM lockouts WHERE site_id = ? AND destination = ?').run(siteId, destination).changes > 0;
}

export function deleteSite(id) {
  return db.prepare('DELETE FROM sites WHERE id = ?').run(id).changes > 0;
}

const SHARED_HOSTS = ['filesusr.com', 'wixsite.com', 'myshopify.com', 'webflow.io', 'framer.website', 'framer.app', 'squarespace.com', 'github.io',
  'vercel.app', 'netlify.app', 'pages.dev', 'workers.dev', 'herokuapp.com', 'web.app', 'firebaseapp.com', 'onrender.com', 'fly.dev', 'azurewebsites.net',
  'blogspot.com', 'wordpress.com', 'hostingersite.com', 'co.uk', 'org.uk', 'com.au', 'co.in', 'co.nz', 'co.za', 'com.br', 'com.sg', 'co.jp', 'com.tr', 'com.sa', 'co.ae'];
export function originAllowed(origin, allowed) {
  return allowed.some((a) => {
    if (a === '*' || a === origin) return true;
    if (!a.includes('*') || !origin.startsWith('https://')) return false;
    const [label, ...rest] = a.slice(8).split('.');
    const re = new RegExp('^https://' + label.replace('*', '[a-z0-9-]+') + '\\.' + rest.join('\\.').replace(/-/g, '\\-') + '$');
    return re.test(origin);
  });
}
function normalizeOrigins(v) {
  const arr = Array.isArray(v) ? v : String(v || '').split(/[\s,]+/);
  const out = new Set();
  for (const o of arr) {
    if (!o) continue;
    if (o === '*') { out.add('*'); continue; }
    // One wildcard inside the first label, HTTPS only: https://*.example.com or https://shop-*.filesusr.com.
    // A bare * on a shared host would let every other tenant there use this app's widget, so it is refused.
    const wild = String(o).trim().toLowerCase().match(/^https:\/\/([a-z0-9-]*\*[a-z0-9-]*)\.([a-z0-9-]+(\.[a-z0-9-]+)+)$/);
    if (wild) {
      if ((wild[1].match(/\*/g) || []).length !== 1) throw httpError(400, `Use one * in ${o}.`);
      if (wild[1] === '*' && SHARED_HOSTS.includes(wild[2])) throw httpError(400, `${o} would allow every site on ${wild[2]}. Allow the exact origin instead, or add a prefix such as https://yourname-*.${wild[2]}.`);
      out.add(`https://${wild[1]}.${wild[2]}`);
      continue;
    }
    try { out.add(new URL(o.includes('://') ? o : 'https://' + o).origin); } catch { /* skip */ }
  }
  return [...out].join(',');
}
function normalizeChannels(v) {
  const arr = Array.isArray(v) ? v : String(v || '').split(/[\s,]+/);
  const ok = arr.map((c) => c.toLowerCase()).filter((c) => ['email', 'whatsapp', 'sms'].includes(c));
  return [...new Set(ok)].join(',') || 'email';
}
function validWebhook(u) {
  if (!u) return '';
  try {
    const url = new URL(u);
    const local = url.hostname === 'localhost' || url.hostname === '127.0.0.1';
    return url.protocol === 'https:' || (local && process.env.ALLOW_LOCAL_WEBHOOKS === 'true') ? url.toString() : '';
  } catch { return ''; }
}

export function ensureDefaultSite() {
  const count = db.prepare('SELECT COUNT(*) AS n FROM sites').get().n;
  if (count > 0) return null;
  return createSite({ name: 'My app', origins: config.publicOrigin });
}

// Housekeeping: expire stale requests, drop old raw records, sessions and audit rows.
export function sweep() {
  const t = now();
  db.prepare(`UPDATE otp_requests SET status='expired' WHERE status='pending' AND expires_at < ?`).run(t);
  const keepDays = parseInt(process.env.REQUEST_RETENTION_DAYS || '180', 10);
  db.prepare('DELETE FROM otp_requests WHERE created_at < ?').run(t - keepDays * 86400000);
  db.prepare('DELETE FROM sessions WHERE expires_at < ? OR last_seen < ?').run(t, t - config.admin.idleMinutes * 60000);
  db.prepare('DELETE FROM audit WHERE at < ?').run(t - 365 * 86400000);
  db.prepare('DELETE FROM lockouts WHERE until < ?').run(t);
}
