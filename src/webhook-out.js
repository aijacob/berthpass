// Posts a signed event to the app's webhook for each successful verification.
//
//   X-Berthpass-Signature: t=<unix seconds>,v1=<hex hmac-sha256 of "<t>.<raw body>">
//
// signed with the app's signing secret (whsec_...). Receivers should reject
// signatures older than 5 minutes. The SDKs do both checks.
import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import net from 'node:net';
import { displayPhone } from './util.js';
import { signingSecret } from './db.js';

function parseMeta(m) {
  if (!m) return null;
  try { return JSON.parse(m); } catch { return null; }
}

export function eventPayload(site, req, lead) {
  const isPhone = !String(req.identity).includes('@');
  return {
    id: 'evt_' + crypto.randomBytes(12).toString('hex'),
    type: 'verification.verified',
    created: Math.floor(Date.now() / 1000),
    app: { id: site.id, name: site.name },
    data: {
      verification: {
        id: req.id,
        channel: req.channel,
        mode: req.mode,
        source: req.source,
        to: isPhone ? displayPhone(req.identity) : req.identity,
        email: isPhone ? null : req.identity,
        phone: isPhone ? displayPhone(req.identity) : null,
        ref: req.ref || null,
        metadata: parseMeta(req.metadata),
        verified_at: new Date(req.verified_at).toISOString(),
      },
      contact: lead ? {
        name: lead.name,
        marketing_consent: Boolean(lead.consent),
        utm: { source: lead.utm_source, medium: lead.utm_medium, campaign: lead.utm_campaign, term: lead.utm_term, content: lead.utm_content },
        page_url: lead.page_url,
        referrer: lead.referrer,
        verify_count: lead.verify_count,
        first_verified_at: new Date(lead.first_verified_at).toISOString(),
      } : null,
    },
  };
}

export function signPayload(secret, body, t = Math.floor(Date.now() / 1000)) {
  const v1 = crypto.createHmac('sha256', secret).update(`${t}.${body}`).digest('hex');
  return `t=${t},v1=${v1}`;
}

// Refuse to call private, loopback or link-local addresses (SSRF guard).
function privateAddress(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split('.').map(Number);
    return a === 10 || a === 127 || a === 0 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127);
  }
  const v = ip.toLowerCase();
  return v === '::1' || v === '::' || v.startsWith('fc') || v.startsWith('fd') || v.startsWith('fe80') || v.startsWith('::ffff:');
}
async function safeTarget(url) {
  if (process.env.ALLOW_LOCAL_WEBHOOKS === 'true') return true;
  const { hostname } = new URL(url);
  const addrs = net.isIP(hostname) ? [{ address: hostname }] : await dns.lookup(hostname, { all: true });
  return addrs.length > 0 && !addrs.some((a) => privateAddress(a.address));
}

export function emitWebhook(site, req, lead) {
  if (!site.webhook_url) return;
  const body = JSON.stringify(eventPayload(site, req, lead));
  const secret = signingSecret(site);
  const attempt = async (n) => {
    try {
      if (!(await safeTarget(site.webhook_url))) throw new Error('webhook host resolves to a private address');
      const r = await fetch(site.webhook_url, {
        method: 'POST',
        redirect: 'error',
        headers: { 'Content-Type': 'application/json', 'X-Berthpass-Signature': signPayload(secret, body), 'User-Agent': 'berthpass-webhooks/1.1' },
        body,
        signal: AbortSignal.timeout(10000),
      });
      if (!r.ok) throw new Error('HTTP ' + r.status);
    } catch (e) {
      if (n < 3 && !/private address/.test(e.message)) setTimeout(() => attempt(n + 1), n * 5000);
      else console.error(`[webhook] ${site.name}: ${e.message}`);
    }
  };
  attempt(1);
}
