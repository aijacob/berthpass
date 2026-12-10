// Shopify connector.
// The storefront shows the berthpass widget on the register form (see integrations/shopify/berthpass-register.liquid).
// Shopify then sends a signed customers/create webhook here; berthpass checks that this exact email was
// verified for the app in the last 24 hours and tags the customer through the Admin API:
//   berthpass-verified   or   berthpass-unverified
// Store owners filter, segment or clean up on those tags. Nothing is sent to Shopify except the tag.
import crypto from 'node:crypto';
import { db, now, audit, getSite } from '../db.js';
import { encrypt, decrypt } from '../security.js';
import { httpError, normalizeEmail } from '../util.js';

const API_VERSION = '2025-10';
const SHOP_RE = /^[a-z0-9][a-z0-9-]*\.myshopify\.com$/;
const seen = new Map(); // webhook id -> time, drops Shopify retries of the same delivery

export const shopifyDefaults = { enabled: false, shop: '', token: '', secret: '', tagVerified: 'berthpass-verified', tagUnverified: 'berthpass-unverified', windowHours: 24, last: null };

export function readShopify(site) {
  let all = {};
  try { all = JSON.parse(site.integrations || '{}'); } catch { /* default */ }
  return { ...shopifyDefaults, ...(all.shopify || {}) };
}
function writeShopify(site, cfg) {
  let all = {};
  try { all = JSON.parse(site.integrations || '{}'); } catch { /* default */ }
  all.shopify = cfg;
  db.prepare('UPDATE sites SET integrations=? WHERE id=?').run(JSON.stringify(all), site.id);
}

// Safe view for the dashboard: no token or secret, only hints.
export function shopifyPublic(site, publicUrl) {
  const c = readShopify(site);
  const hint = (enc) => { const v = enc ? decrypt(enc) : ''; return v ? '…' + v.slice(-4) : ''; };
  return {
    enabled: c.enabled, shop: c.shop, tokenHint: hint(c.token), secretHint: hint(c.secret),
    tagVerified: c.tagVerified, tagUnverified: c.tagUnverified, windowHours: c.windowHours, last: c.last,
    webhookUrl: `${publicUrl}/integrations/shopify/${site.id}`,
  };
}

const cleanTag = (t, d) => { const v = String(t ?? '').trim().replace(/[^A-Za-z0-9 _:-]/g, '').slice(0, 40); return v || d; };

export function saveShopify(site, body, who, ip, publicUrl) {
  const c = readShopify(site);
  if (body.shop !== undefined) {
    const shop = String(body.shop).trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, '');
    if (shop && !SHOP_RE.test(shop)) throw httpError(400, 'Use the store\'s myshopify.com address, for example your-store.myshopify.com.');
    c.shop = shop;
  }
  if (body.token) {
    if (!/^shpat_[A-Za-z0-9]{20,}$/.test(String(body.token))) throw httpError(400, 'The Admin API access token starts with shpat_.');
    c.token = encrypt(String(body.token));
  }
  if (body.secret) c.secret = encrypt(String(body.secret).trim());
  if (body.tagVerified !== undefined) c.tagVerified = cleanTag(body.tagVerified, shopifyDefaults.tagVerified);
  if (body.tagUnverified !== undefined) c.tagUnverified = cleanTag(body.tagUnverified, shopifyDefaults.tagUnverified);
  if (body.windowHours !== undefined) c.windowHours = Math.min(Math.max(parseInt(body.windowHours, 10) || 24, 1), 168);
  if (body.enabled !== undefined) c.enabled = Boolean(body.enabled);
  if (c.enabled && (!c.shop || !c.token || !c.secret)) throw httpError(400, 'Add the store address, Admin API token and webhook signing secret before turning this on.');
  writeShopify(site, c);
  audit(who.email, 'integration.shopify', site.name, ip, c.enabled ? 'on' : 'off');
  return shopifyPublic(getSite(site.id), publicUrl);
}

function apiBase(shop) {
  // Tests point this at a local mock. Real stores always use https://{shop}.
  if (process.env.ALLOW_LOCAL_WEBHOOKS === 'true' && process.env.SHOPIFY_API_BASE) return process.env.SHOPIFY_API_BASE;
  return `https://${shop}`;
}

async function tagCustomer(c, customerGid, tag) {
  const r = await fetch(`${apiBase(c.shop)}/admin/api/${API_VERSION}/graphql.json`, {
    method: 'POST',
    redirect: 'error',
    headers: { 'Content-Type': 'application/json', 'X-Shopify-Access-Token': decrypt(c.token) },
    body: JSON.stringify({ query: 'mutation tag($id: ID!, $tags: [String!]!) { tagsAdd(id: $id, tags: $tags) { userErrors { field message } } }', variables: { id: customerGid, tags: [tag] } }),
    signal: AbortSignal.timeout(8000),
  });
  const j = await r.json().catch(() => ({}));
  const errs = j?.errors || j?.data?.tagsAdd?.userErrors;
  if (!r.ok || (Array.isArray(errs) && errs.length)) throw new Error(`Shopify answered ${r.status}${Array.isArray(errs) && errs[0] ? ': ' + (errs[0].message || errs[0]) : ''}`);
}

// Handles POST /integrations/shopify/:appId. Returns quickly; tagging finishes in the background.
export function handleShopifyWebhook(appId, raw, headers) {
  const site = getSite(appId);
  if (!site) throw httpError(404, 'Not found');
  const c = readShopify(site);
  if (!c.enabled || !c.secret) throw httpError(404, 'Not found');
  const expected = crypto.createHmac('sha256', decrypt(c.secret)).update(raw).digest('base64');
  const given = String(headers['x-shopify-hmac-sha256'] || '');
  const a = Buffer.from(expected), b = Buffer.from(given);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) throw httpError(401, 'Bad signature');
  const id = String(headers['x-shopify-webhook-id'] || '');
  if (id) {
    if (seen.has(id)) return { ok: true, duplicate: true };
    seen.set(id, Date.now());
    if (seen.size > 5000) for (const [k, t] of seen) if (Date.now() - t > 86400000) seen.delete(k);
  }
  const topic = String(headers['x-shopify-topic'] || '');
  if (topic !== 'customers/create') return { ok: true, ignored: topic };

  let body = {};
  try { body = JSON.parse(raw.toString('utf8')); } catch { throw httpError(400, 'Invalid JSON'); }
  const email = normalizeEmail(body.email || '');
  const gid = body.admin_graphql_api_id || (body.id ? `gid://shopify/Customer/${body.id}` : '');
  if (!gid) return { ok: true, ignored: 'no customer id' };

  const since = now() - c.windowHours * 3600000;
  const verified = email && db.prepare("SELECT id FROM otp_requests WHERE site_id=? AND status='verified' AND identity=? AND verified_at>=? LIMIT 1").get(site.id, email, since);
  const tag = verified ? c.tagVerified : c.tagUnverified;
  tagCustomer(c, gid, tag)
    .then(() => record(site.id, { at: now(), email, tag, ok: true }))
    .catch((e) => { record(site.id, { at: now(), email, tag, ok: false, error: e.message }); console.error(`[shopify] ${site.name}: ${e.message}`); });
  return { ok: true, tag };
}

function record(siteId, last) {
  const site = getSite(siteId);
  if (!site) return;
  const c = readShopify(site);
  c.last = last;
  writeShopify(site, c);
}
