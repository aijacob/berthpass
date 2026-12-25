#!/usr/bin/env node
// berthpass: free-first OTP verification API for apps and websites.
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { config, channelStatus } from './config.js';
import { originAllowed, ensureDefaultSite, getSite, getSiteByPublicKey, getSiteBySecretKey, sweep, db, now } from './db.js';
import { readBody, parseJson, send, clientIp, httpError, escapeHtml, rateHit, safeEqual } from './util.js';
import { ipAllowed } from './security.js';
import { startVerification, resendCode, checkCode, requestStatus, cancelRequest, handleInbound, siteChannels, modeFor } from './otp.js';
import { verifyToken } from './tokens.js';
import { verifyMetaSignature, parseWhatsAppInbound } from './channels/whatsapp.js';
import { verifySmsWebhook, parseSmsInbound } from './channels/sms.js';
import * as admin from './admin.js';
import { handleShopifyWebhook } from './integrations/shopify.js';
import { noteBlockedOrigin } from './origins.js';
import { handleMcp } from './mcp.js';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const publicDir = path.join(root, 'public');
const VERSION = '1.2.1';

const baseHeaders = {
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=()',
  ...(config.publicUrl.startsWith('https://') ? { 'Strict-Transport-Security': 'max-age=31536000; includeSubDomains' } : {}),
};

// ---- CORS for the browser widget ------------------------------------------------
function corsFor(req, site) {
  const origin = req.headers.origin;
  if (!origin) return {};
  const allowed = (site?.origins || '').split(',').filter(Boolean);
  const ok = origin === config.publicOrigin || originAllowed(origin, allowed);
  if (!ok) {
    if (site?.id && /^https?:\/\/[^\s/]+$/.test(origin)) noteBlockedOrigin(site.id, origin);
    return null;
  }
  return {
    'Access-Control-Allow-Origin': origin,
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
    'Access-Control-Max-Age': '600',
    Vary: 'Origin',
  };
}

function widgetSite(req, key) {
  const site = getSiteByPublicKey(key);
  if (!site) throw httpError(401, 'Unknown public key.', { reason: 'invalid_key' });
  const cors = corsFor(req, site);
  if (cors === null) throw httpError(403, `${req.headers.origin} is not an allowed origin for this app.`, { reason: 'origin_not_allowed' });
  return { site, cors };
}

// Server API: secret key, never from a browser, optional IP allowlist.
function apiSite(req, ip) {
  if (req.headers.origin) throw httpError(403, 'Secret keys are for servers only. Use the public key and widget in browsers.', { reason: 'browser_blocked' });
  const auth = String(req.headers.authorization || '');
  const key = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
  const site = getSiteBySecretKey(key);
  if (!site) {
    const hit = rateHit(`authfail:${ip}`, 20, 600000);
    if (!hit.ok) throw httpError(429, 'Too many failed authentications.', { reason: 'rate_limited', retryAfter: hit.retryAfter });
    throw httpError(401, 'Send your secret key as: Authorization: Bearer sk_...', { reason: 'invalid_key' });
  }
  if (!ipAllowed(ip, site.api_ips)) throw httpError(403, `IP ${ip} is not on this app's allowlist.`, { reason: 'ip_not_allowed' });
  const hit = rateHit(`api:${site.id}`, config.limits.apiPerMinute, 60000);
  if (!hit.ok) throw httpError(429, 'API rate limit reached.', { reason: 'rate_limited', retryAfter: hit.retryAfter });
  return site;
}

// ---- Static files -----------------------------------------------------------------
const MIME = { '.js': 'application/javascript; charset=utf-8', '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml', '.png': 'image/png', '.jpg': 'image/jpeg', '.woff2': 'font/woff2', '.ico': 'image/x-icon' };
function serveFile(res, file, extraHeaders = {}) {
  const full = path.join(publicDir, file);
  if (!full.startsWith(publicDir) || !fs.existsSync(full)) return send(res, 404, { error: 'Not found' });
  res.writeHead(200, { 'Content-Type': MIME[path.extname(full)] || 'application/octet-stream', 'X-Content-Type-Options': 'nosniff', ...baseHeaders, ...extraHeaders });
  fs.createReadStream(full).pipe(res);
}

const adminCsp = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data: https:; connect-src 'self'; frame-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";
const adminHeaders = { 'Content-Security-Policy': adminCsp, 'X-Frame-Options': 'DENY', 'Cross-Origin-Opener-Policy': 'same-origin', 'Cache-Control': 'no-store' };

const API_REASON_TO_STATUS = { wrong_code: 'pending', blocked: 'blocked', locked: 'locked', expired: 'expired', canceled: 'canceled', failed: 'failed', inbound_mode: 'pending', already_used: 'expired' };

// ---- Router -----------------------------------------------------------------------
async function route(req, res) {
  const url = new URL(req.url, config.publicUrl);
  const p = url.pathname.replace(/\/+$/, '') || '/';
  const m = req.method;
  const ip = clientIp(req, config.trustProxy);
  const ctx = { ip, ua: req.headers['user-agent'] || '' };
  const q = url.searchParams;

  if (p === '/healthz') return send(res, 200, { ok: true, version: VERSION });

  if (m === 'GET' && p === '/widget.js') return serveFile(res, 'widget.js', { 'Access-Control-Allow-Origin': '*', 'Cache-Control': 'public, max-age=300' });
  if (m === 'GET' && (p === '/admin' || p === '/')) return serveFile(res, 'admin.html', adminHeaders);
  if (m === 'GET' && p === '/demo') return demoPage(res, q);
  if (m === 'GET' && /^\/assets\/(fonts|img)\/[a-z0-9-]+\.(woff2|jpg|png|svg)$/.test(p)) {
    return serveFile(res, p.slice(1), { 'Cache-Control': 'public, max-age=604800', 'Access-Control-Allow-Origin': '*' });
  }

  // ---- Server API (secret key) ------------------------------------------------------
  if (p === '/api/v1/verifications' || p.startsWith('/api/v1/verifications/') || p === '/api/v1/token/verify' || p === '/api/v1/app' || p === '/api/v1/app/email-preview') {
    const json = (status, body) => send(res, status, body, { ...baseHeaders, 'Cache-Control': 'no-store' });
    const site = apiSite(req, ip);
    if (m === 'POST' && p === '/api/v1/verifications') {
      return json(201, await startVerification(site, parseJson(await readBody(req, 16384)), ctx, 'api'));
    }
    if (m === 'POST' && p === '/api/v1/verifications/check') {
      const body = parseJson(await readBody(req, 8192));
      try {
        return json(200, await checkCode(site, body));
      } catch (e) {
        const status = API_REASON_TO_STATUS[e.extra?.reason];
        if (status) return json(200, { id: body.id || null, valid: false, status, reason: e.extra.reason, message: e.message, attemptsLeft: e.extra.attemptsLeft });
        throw e;
      }
    }
    const one = p.match(/^\/api\/v1\/verifications\/(vf_[A-Za-z0-9]{24})(\/(resend|cancel))?$/);
    if (one) {
      const id = one[1];
      if (m === 'GET' && !one[2]) return json(200, requestStatus(site, { id }));
      if (m === 'POST' && one[3] === 'resend') return json(200, await resendCode(site, { id }));
      if (m === 'POST' && one[3] === 'cancel') return json(200, cancelRequest(site, { id }));
    }
    if (p === '/api/v1/app') {
      if (m === 'GET') return json(200, admin.apiAppInfo(site));
      if (m === 'PATCH') return json(200, admin.apiAppUpdate(site, parseJson(await readBody(req, 16384)), ip));
    }
    if (m === 'POST' && p === '/api/v1/app/email-preview') return json(200, admin.apiEmailPreview(site, parseJson(await readBody(req, 16384))));
    if (m === 'POST' && p === '/api/v1/token/verify') {
      const body = parseJson(await readBody(req, 8192));
      const result = verifyToken(site, body.token);
      if (result.valid && body.consume) {
        const r = db.prepare('UPDATE otp_requests SET token_used_at=? WHERE id=? AND token_used_at IS NULL').run(now(), result.claims.rid);
        if (r.changes === 0) return json(200, { valid: false, reason: 'already_used' });
      }
      return json(200, result);
    }
    throw httpError(404, 'Not found');
  }

  // ---- Widget API (public key, browser) ----------------------------------------------
  if (p.startsWith('/api/v1/')) {
    if (m === 'OPTIONS') {
      const site = getSiteByPublicKey(q.get('siteKey') || q.get('publicKey'));
      const cors = site ? corsFor(req, site) : null;
      if (!cors) return send(res, 403, { error: 'Origin not allowed' });
      res.writeHead(204, cors);
      return res.end();
    }
    if (m === 'GET' && p === '/api/v1/config') {
      const { site, cors } = widgetSite(req, q.get('siteKey') || q.get('publicKey'));
      const st = channelStatus();
      const channels = siteChannels(site).map((c) => ({ id: c, mode: modeFor(c), free: c === 'email' || st[c].mode === 'inbound' || st[c].mode === 'gateway' }));
      return send(res, 200, {
        name: site.name, appearance: site.appearance, channels,
        codeLength: site.settings.codeLength, defaultCountry: config.phone.defaultCountry, turnstileSiteKey: config.turnstile.siteKey || null,
      }, { ...cors, 'Cache-Control': 'no-store' });
    }
    if (m === 'GET' && p === '/api/v1/otp/status') {
      const { site, cors } = widgetSite(req, q.get('siteKey') || q.get('publicKey'));
      const r = requestStatus(site, { id: q.get('requestId') });
      return send(res, 200, r, { ...cors, 'Cache-Control': 'no-store' });
    }
    if (m === 'POST') {
      const body = parseJson(await readBody(req, 16384));
      const { site, cors } = widgetSite(req, body.siteKey || body.publicKey);
      try {
        if (p === '/api/v1/otp/start') return send(res, 200, await startVerification(site, body, ctx, 'widget'), cors);
        if (p === '/api/v1/otp/resend') return send(res, 200, await resendCode(site, { id: body.requestId }), cors);
        if (p === '/api/v1/otp/verify') return send(res, 200, await checkCode(site, { id: body.requestId, code: body.code }), cors);
      } catch (e) { e.cors = cors; throw e; }
    }
    throw httpError(404, 'Not found');
  }

  // ---- MCP (Streamable HTTP) for AI agents, secret key per app ------------------------
  if (p === '/mcp') {
    if (m !== 'POST') return send(res, 405, { error: 'Use POST with JSON-RPC. This server does not open SSE streams.' }, { Allow: 'POST', ...baseHeaders });
    const site = apiSite(req, ip);
    let msg;
    try { msg = JSON.parse((await readBody(req, 65536)).toString('utf8')); } catch { return send(res, 400, { jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }, baseHeaders); }
    const out = await handleMcp(site, msg, ctx);
    if (!out.body) { res.writeHead(202, baseHeaders); return res.end(); }
    return send(res, out.status, out.body, { ...baseHeaders, 'Cache-Control': 'no-store' });
  }
  if (m === 'GET' && p === '/openapi.json') return serveFile(res, 'openapi.json', { 'Access-Control-Allow-Origin': '*', 'Cache-Control': 'public, max-age=3600' });

  // ---- Platform connectors ------------------------------------------------------------
  const shop = p.match(/^\/integrations\/shopify\/([A-Za-z0-9]{10})$/);
  if (shop && m === 'POST') {
    const raw = await readBody(req, 1048576);
    return send(res, 200, handleShopifyWebhook(shop[1], raw, req.headers), baseHeaders);
  }
  if (m === 'GET' && /^\/downloads\/(berthpass-woocommerce\.zip|berthpass-register\.liquid)$/.test(p)) {
    return serveFile(res, p.slice(1), { 'Cache-Control': 'no-cache', 'Content-Disposition': `attachment; filename="${p.split('/').pop()}"` });
  }

  // ---- Inbound webhooks ---------------------------------------------------------------
  if (p === '/webhooks/whatsapp') {
    if (m === 'GET') {
      if (q.get('hub.mode') === 'subscribe' && config.whatsapp.verifyToken && safeEqual(q.get('hub.verify_token') || '', config.whatsapp.verifyToken)) {
        return send(res, 200, q.get('hub.challenge') || '');
      }
      return send(res, 403, 'Verification failed');
    }
    if (m === 'POST') {
      const raw = await readBody(req, 1048576);
      if (!verifyMetaSignature(raw, req.headers['x-hub-signature-256'])) return send(res, 401, { error: 'Bad signature' });
      const results = [];
      for (const msg of parseWhatsAppInbound(parseJson(raw))) results.push(await handleInbound('whatsapp', msg.from, msg.text, getSite));
      return send(res, 200, { ok: true, results });
    }
  }
  if (m === 'POST' && p === '/webhooks/sms') {
    const raw = await readBody(req, 262144);
    if (!verifySmsWebhook(raw, req.headers, q)) return send(res, 401, { error: 'Bad signature' });
    const results = [];
    for (const msg of parseSmsInbound(parseJson(raw))) results.push(await handleInbound('sms', msg.from, msg.text, getSite));
    return send(res, 200, { ok: true, results });
  }

  // ---- Dashboard API -------------------------------------------------------------------
  if (p.startsWith('/api/admin/')) {
    const ok = (body, extra = {}) => send(res, 200, body, { ...baseHeaders, 'Cache-Control': 'no-store', ...extra });
    const readJson = async (limit = 32768) => parseJson(await readBody(req, limit));

    if (m === 'POST' && p === '/api/admin/login') {
      if (req.headers.origin && req.headers.origin !== config.publicOrigin) throw httpError(403, 'Cross-origin sign-in blocked.');
      return ok({ ok: true }, { 'Set-Cookie': admin.login(await readJson(4096), ip, ctx.ua) });
    }
    if (m === 'POST' && p === '/api/admin/logout') return ok({ ok: true }, { 'Set-Cookie': admin.logout(req) });
    if (m === 'GET' && p === '/api/admin/brand') return ok(admin.brand());

    const who = admin.requireAdmin(req);
    if (m === 'GET' && p === '/api/admin/me') return ok({ email: who.email, version: VERSION, publicUrl: config.publicUrl, dryRun: config.dryRun });
    if (m === 'GET' && p === '/api/admin/stats') return ok(admin.stats(q));
    if (m === 'GET' && p === '/api/admin/verifications') return ok(admin.verifications(q));
    if (m === 'GET' && p === '/api/admin/users') return ok(admin.users(q));
    if (m === 'GET' && p === '/api/admin/users.csv') {
      const name = `berthpass-users-${new Date().toISOString().slice(0, 10)}.csv`;
      return send(res, 200, admin.usersCsv(q, who, ip), { 'Content-Type': 'text/csv; charset=utf-8', 'Content-Disposition': `attachment; filename="${name}"`, 'Cache-Control': 'no-store' });
    }
    const userDel = p.match(/^\/api\/admin\/users\/(\d+)$/);
    if (m === 'DELETE' && userDel) return ok(admin.deleteUser(userDel[1], who, ip));

    if (m === 'GET' && p === '/api/admin/apps') return ok({ apps: admin.appsList() });
    if (m === 'POST' && p === '/api/admin/apps') return ok(admin.appCreate(await readJson(), who, ip));
    const appM = p.match(/^\/api\/admin\/apps\/([A-Za-z0-9]{10})(\/(rotate|signing-secret|delete|email-preview|email-test))?$/);
    const intM = p.match(/^\/api\/admin\/apps\/([A-Za-z0-9]{10})\/integrations(\/shopify|\/notify)?$/);
    if (intM && m === 'GET' && !intM[2]) return ok(admin.integrations(intM[1]));
    if (intM && m === 'PATCH' && intM[2] === '/shopify') return ok(admin.saveShopifyIntegration(intM[1], await readJson(8192), who, ip));
    if (intM && m === 'PATCH' && intM[2] === '/notify') return ok(admin.saveNotifyIntegration(intM[1], await readJson(8192), who, ip));
    if (appM && m === 'POST' && appM[3] === 'email-preview') return ok(admin.emailPreview(appM[1], await readJson(65536)));
    if (appM && m === 'POST' && appM[3] === 'email-test') return ok(await admin.emailTest(appM[1], await readJson(65536), who, ip));
    if (appM && m === 'PATCH' && !appM[2]) return ok(admin.appUpdate(appM[1], await readJson(), who, ip));
    if (appM && m === 'POST' && appM[3] === 'rotate') return ok(admin.appRotate(appM[1], await readJson(), who, ip));
    if (appM && m === 'POST' && appM[3] === 'signing-secret') return ok(admin.appRevealSigning(appM[1], await readJson(), who, ip));
    if (appM && m === 'POST' && appM[3] === 'delete') return ok(admin.appDelete(appM[1], await readJson(), who, ip));

    if (m === 'GET' && p === '/api/admin/channels') return ok(admin.channels());
    if (m === 'POST' && p === '/api/admin/test') return ok(await admin.testSend(await readJson(4096), who, ip));

    if (m === 'GET' && p === '/api/admin/lockouts') return ok(admin.lockouts(q));
    if (m === 'POST' && p === '/api/admin/lockouts/clear') return ok(admin.unlock(await readJson(4096), who, ip));
    if (m === 'PATCH' && p === '/api/admin/brand') return ok(admin.setBrand(await readJson(4096), who, ip));
    if (m === 'GET' && p === '/api/admin/security') return ok(admin.securityState(who));
    if (m === 'GET' && p === '/api/admin/audit') return ok(admin.auditLog(q));
    if (m === 'POST' && p === '/api/admin/security/password') return ok(admin.changePassword(await readJson(4096), ip, who));
    if (m === 'POST' && p === '/api/admin/security/totp/setup') return ok(admin.totpSetup(await readJson(4096), ip, who));
    if (m === 'POST' && p === '/api/admin/security/totp/enable') return ok(admin.totpEnable(await readJson(4096), ip, who));
    if (m === 'POST' && p === '/api/admin/security/totp/disable') return ok(admin.totpDisable(await readJson(4096), ip, who));
    if (m === 'POST' && p === '/api/admin/security/sessions/revoke') return ok(admin.revokeOtherSessions(ip, who));
  }

  throw httpError(404, 'Not found');
}

function demoPage(res, q) {
  const key = q.get('app') || db.prepare('SELECT public_key FROM sites WHERE active=1 ORDER BY created_at LIMIT 1').get()?.public_key || '';
  const html = fs.readFileSync(path.join(publicDir, 'demo.html'), 'utf8').replaceAll('{{PUBLIC_KEY}}', () => escapeHtml(key)).replaceAll('{{BASE}}', () => escapeHtml(config.publicUrl));
  send(res, 200, html, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', ...baseHeaders,
    'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline' https://challenges.cloudflare.com; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data: https:; connect-src 'self'; frame-src https://challenges.cloudflare.com; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    'X-Frame-Options': 'DENY' });
}

const server = http.createServer(async (req, res) => {
  try {
    await route(req, res);
  } catch (err) {
    const status = err.status || 500;
    if (status >= 500 && !err.status) console.error('[error]', err);
    const headers = { ...baseHeaders, ...(err.cors || {}) };
    if (err.extra?.retryAfter) headers['Retry-After'] = String(err.extra.retryAfter);
    if (err.close) headers.Connection = 'close';
    send(res, status, { error: err.status ? err.message : 'Something went wrong.', ...(err.extra || {}) }, headers);
  }
});
server.headersTimeout = 15000;
server.requestTimeout = 30000;

admin.bootAdmin();
const created = ensureDefaultSite();
sweep();
setInterval(sweep, 300000).unref();

server.listen(config.port, config.host, () => {
  const st = channelStatus();
  const flag = (c) => (st[c].ready ? `on (${st[c].mode}${st[c].configured ? '' : ', dry run'})` : `off (${st[c].mode}, not configured)`);
  console.log(`\n  berthpass ${VERSION} at ${config.publicUrl}`);
  console.log(`  dashboard  ${config.publicUrl}/admin   (${config.admin.email})`);
  if (admin.adminBoot.generated) console.log(`  password   ${admin.adminBoot.password}   (shown once, stored only as a hash; change it under Security)`);
  console.log(`  email      ${flag('email')}`);
  console.log(`  whatsapp   ${flag('whatsapp')}`);
  console.log(`  sms        ${flag('sms')}`);
  if (config.dryRun) console.log('  DRY_RUN is on: nothing is sent, codes print here.');
  if (!config.publicUrl.startsWith('https://') && !/^http:\/\/(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$/.test(config.publicUrl)) {
    console.log('  WARNING: PUBLIC_URL is not https. Secret keys and dashboard sessions would travel in clear text. Put berthpass behind HTTPS.');
  }
  if (created) {
    console.log(`\n  Created "${created.site.name}"`);
    console.log(`  public key ${created.site.public_key}`);
    console.log(`  secret key ${created.secretKey}   (shown once, store it in your app's server env)`);
  }
  console.log('');
});

export { server };
