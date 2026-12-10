// Loads configuration from environment variables and an optional .env file.
// No dotenv dependency: a small parser covers KEY=value, quotes and comments.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

function loadDotEnv(file) {
  if (!fs.existsSync(file)) return;
  const text = fs.readFileSync(file, 'utf8');
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const eq = line.indexOf('=');
    if (eq === -1) continue;
    const key = line.slice(0, eq).trim();
    let val = line.slice(eq + 1).trim();
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
      val = val.slice(1, -1);
    } else {
      const hash = val.indexOf(' #');
      if (hash !== -1) val = val.slice(0, hash).trim();
    }
    if (process.env[key] === undefined) process.env[key] = val;
  }
}

loadDotEnv(path.resolve(process.env.BERTHPASS_ENV_FILE || '.env'));

const env = (k, d = '') => (process.env[k] ?? d).toString().trim();
const int = (k, d) => {
  const n = parseInt(env(k, String(d)), 10);
  return Number.isFinite(n) ? n : d;
};
const bool = (k, d = false) => {
  const v = env(k, d ? 'true' : 'false').toLowerCase();
  return v === 'true' || v === '1' || v === 'yes';
};
const list = (k, d = '') => env(k, d).split(',').map((s) => s.trim()).filter(Boolean);

const dataDir = path.resolve(env('DATA_DIR', './data'));
fs.mkdirSync(dataDir, { recursive: true });

// APP_SECRET hashes OTPs and signs admin sessions. If unset we generate one and
// persist it in the data folder so restarts do not invalidate pending codes.
function resolveSecret() {
  const given = env('APP_SECRET');
  if (given && given.length >= 32) return given;
  const file = path.join(dataDir, '.app_secret');
  if (fs.existsSync(file)) return fs.readFileSync(file, 'utf8').trim();
  const s = crypto.randomBytes(48).toString('base64url');
  fs.writeFileSync(file, s, { mode: 0o600 });
  return s;
}

const publicUrl = env('PUBLIC_URL', `http://localhost:${int('PORT', 8787)}`).replace(/\/+$/, '');

export const config = {
  port: int('PORT', 8787),
  host: env('HOST', '0.0.0.0'),
  publicUrl,
  publicOrigin: new URL(publicUrl).origin,
  dataDir,
  dbFile: path.join(dataDir, 'berthpass.db'),
  appSecret: resolveSecret(),
  trustProxy: (() => { const v = String(env('TRUST_PROXY') || 'auto').toLowerCase(); return ['auto', 'cloudflare', 'true', 'false'].includes(v) ? v : 'auto'; })(),
  dryRun: bool('DRY_RUN', false),

  admin: {
    email: env('ADMIN_EMAIL', 'admin@example.com').toLowerCase(),
    password: env('ADMIN_PASSWORD'),
    passwordHash: env('ADMIN_PASSWORD_HASH'),
    sessionHours: int('ADMIN_SESSION_HOURS', 12),
    idleMinutes: int('ADMIN_IDLE_MINUTES', 120),
  },

  otp: {
    length: Math.min(Math.max(int('OTP_LENGTH', 6), 4), 8),
    ttl: int('OTP_TTL_SECONDS', 300),
    inboundTtl: int('INBOUND_TTL_SECONDS', 600),
    maxAttempts: int('OTP_MAX_ATTEMPTS', 5),
    resendCooldown: int('RESEND_COOLDOWN_SECONDS', 30),
    maxSends: int('OTP_MAX_SENDS', 3),
    lockoutMinutes: int('LOCKOUT_MINUTES', 15),
    tokenTtl: int('TOKEN_TTL_SECONDS', 900),
  },

  limits: {
    apiPerMinute: int('RATE_LIMIT_API_PER_MINUTE', 120),
    failedChecksPerDestHour: int('RATE_LIMIT_FAILED_CHECKS_PER_DEST_HOUR', 10),
    perIpHour: int('RATE_LIMIT_PER_IP_HOUR', 20),
    perDestHour: int('RATE_LIMIT_PER_DEST_HOUR', 5),
    perSiteDay: int('RATE_LIMIT_PER_SITE_DAY', 1000),
  },

  phone: {
    defaultCountry: env('DEFAULT_COUNTRY', '971').replace(/\D/g, ''),
    // Calling codes allowed for messages that cost money or use your SIM.
    // Inbound modes (user messages you) are not restricted.
    allowedCountries: list('SMS_ALLOWED_COUNTRIES', '971').map((c) => c.replace(/\D/g, '')),
  },

  email: {
    host: env('SMTP_HOST'),
    port: int('SMTP_PORT', 465),
    secure: bool('SMTP_SECURE', int('SMTP_PORT', 465) === 465),
    user: env('SMTP_USER'),
    pass: env('SMTP_PASS'),
    from: env('EMAIL_FROM') || env('SMTP_USER'),
    blockDisposable: bool('BLOCK_DISPOSABLE_EMAIL', true),
  },

  whatsapp: {
    mode: env('WA_MODE', 'inbound').toLowerCase(), // inbound | template | off
    businessNumber: env('WA_BUSINESS_NUMBER').replace(/\D/g, ''),
    phoneNumberId: env('WA_PHONE_NUMBER_ID'),
    accessToken: env('WA_ACCESS_TOKEN'),
    appSecret: env('WA_APP_SECRET'),
    verifyToken: env('WA_VERIFY_TOKEN'),
    templateName: env('WA_TEMPLATE_NAME', 'otp_code'),
    templateLang: env('WA_TEMPLATE_LANG', 'en_US'),
    graphVersion: env('WA_GRAPH_VERSION', 'v23.0'),
    replyOnVerify: bool('WA_REPLY_ON_VERIFY', false),
  },

  sms: {
    mode: env('SMS_MODE', 'gateway').toLowerCase(), // gateway | inbound | http | off
    gatewayUrl: env('SMS_GATEWAY_URL').replace(/\/+$/, ''),
    gatewayUser: env('SMS_GATEWAY_USER'),
    gatewayPass: env('SMS_GATEWAY_PASS'),
    inboundNumber: env('SMS_INBOUND_NUMBER').replace(/[^\d+]/g, ''),
    webhookSecret: env('SMS_WEBHOOK_SECRET'),
    webhookToken: env('SMS_WEBHOOK_TOKEN'),
    httpUrl: env('SMS_HTTP_URL'),
    httpAuth: env('SMS_HTTP_AUTH'),
  },

  turnstile: {
    siteKey: env('TURNSTILE_SITE_KEY'),
    secret: env('TURNSTILE_SECRET'),
  },
};

export function channelStatus() {
  const e = config.email;
  const w = config.whatsapp;
  const s = config.sms;
  const emailReady = Boolean(e.host && e.user && e.pass && e.from);
  let waReady = false;
  if (w.mode === 'inbound') waReady = Boolean(w.businessNumber && w.verifyToken && w.appSecret);
  if (w.mode === 'template') waReady = Boolean(w.phoneNumberId && w.accessToken && w.templateName);
  let smsReady = false;
  if (s.mode === 'gateway') smsReady = Boolean(s.gatewayUrl && s.gatewayUser && s.gatewayPass);
  if (s.mode === 'inbound') smsReady = Boolean(s.inboundNumber && (s.webhookSecret || s.webhookToken));
  if (s.mode === 'http') smsReady = Boolean(s.httpUrl);
  return {
    email: {
      mode: 'smtp',
      ready: emailReady || config.dryRun,
      configured: emailReady,
      cost: 'Free with your SMTP mailbox (Zoho, Gmail, Brevo free tier and similar).',
    },
    whatsapp: {
      mode: w.mode,
      ready: w.mode !== 'off' && (waReady || config.dryRun),
      configured: waReady,
      cost:
        w.mode === 'inbound'
          ? 'Free. The user sends the code to your WhatsApp number and Meta does not charge for inbound messages.'
          : w.mode === 'template'
            ? 'Paid per message by Meta (authentication template). Rates vary by country.'
            : 'Disabled.',
    },
    sms: {
      mode: s.mode,
      ready: s.mode !== 'off' && (smsReady || config.dryRun),
      configured: smsReady,
      cost:
        s.mode === 'gateway'
          ? 'Free software. Sends from your own Android phone and SIM, so your mobile plan applies.'
          : s.mode === 'inbound'
            ? 'Free for you. The user texts the code to your number at their normal SMS rate.'
            : s.mode === 'http'
              ? 'Depends on the provider behind SMS_HTTP_URL.'
              : 'Disabled.',
    },
  };
}
