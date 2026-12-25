// Core verification flows: start, resend, check, status, cancel, inbound matching.
// Used by both the server API (secret key) and the browser widget (public key).
import { config, channelStatus } from './config.js';
import { db, now, fillTemplate, lockedUntil, lockOut } from './db.js';
import {
  randomId, numericCode, inboundCode, hmac, safeEqual, normalizePhone, normalizeEmail,
  isDisposable, phoneAllowed, maskIdentity, rateHit, httpError, clip, displayPhone,
} from './util.js';
import { signToken } from './tokens.js';
import { sendEmailCode } from './channels/email.js';
import { sendWhatsAppTemplate, sendWhatsAppText, waDeepLink } from './channels/whatsapp.js';
import { sendSms, smsDeepLink } from './channels/sms.js';
import { emitWebhook } from './webhook-out.js';
import { notifyVerified } from './integrations/notify.js';

const outHash = (id, code) => hmac(config.appSecret, `out:${id}:${code}`);
const inHash = (code) => hmac(config.appSecret, `in:${code.toUpperCase()}`);
const err = (status, message, reason, extra = {}) => httpError(status, message, { reason, ...extra });

export function siteChannels(site) {
  const status = channelStatus();
  return site.channels.split(',').filter((c) => status[c]?.ready);
}

export function modeFor(channel) {
  if (channel === 'email') return 'send';
  if (channel === 'whatsapp') return config.whatsapp.mode === 'template' ? 'send' : 'inbound';
  if (channel === 'sms') return config.sms.mode === 'inbound' ? 'inbound' : 'send';
  return null;
}

async function checkTurnstile(token, ip) {
  if (!config.turnstile.secret) return true;
  if (!token) return false;
  try {
    const res = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ secret: config.turnstile.secret, response: token, remoteip: ip }),
      signal: AbortSignal.timeout(8000),
    });
    return Boolean((await res.json()).success);
  } catch {
    return false;
  }
}

function normalizeDestination(channel, raw, { forSending }) {
  if (channel === 'email') {
    const email = normalizeEmail(raw);
    if (!email) throw err(400, 'Enter a valid email address.', 'invalid_to', { field: 'to' });
    if (config.email.blockDisposable && isDisposable(email)) throw err(400, 'Please use a permanent email address.', 'disposable_email', { field: 'to' });
    return email;
  }
  const phone = normalizePhone(raw, config.phone.defaultCountry);
  if (!phone) throw err(400, 'Enter a valid mobile number with country code.', 'invalid_to', { field: 'to' });
  if (forSending && !phoneAllowed(phone, config.phone.allowedCountries)) {
    throw err(400, 'We cannot send codes to this country yet.', 'country_blocked', { field: 'to' });
  }
  return phone;
}

async function deliver(channel, destination, code, site, pageUrl) {
  const minutes = site.settings.expiryMinutes;
  if (channel === 'email') return sendEmailCode({ to: destination, code, site, minutes });
  if (channel === 'whatsapp') return sendWhatsAppTemplate({ to: destination, code });
  if (channel === 'sms') {
    let text = fillTemplate(site.templates.sms, { code, app: site.name, minutes });
    // Web OTP format lets Android Chrome offer one-tap autofill on the page.
    try { if (pageUrl) text += `\n\n@${new URL(pageUrl).hostname} #${code}`; } catch { /* ignore */ }
    return sendSms({ to: destination, text });
  }
  throw new Error('Unknown channel');
}

function parseMetadata(m) {
  if (m === undefined || m === null) return null;
  if (typeof m !== 'object' || Array.isArray(m)) throw err(400, 'metadata must be a JSON object.', 'invalid_metadata');
  const s = JSON.stringify(m);
  if (s.length > 2048) throw err(400, 'metadata must be under 2 KB.', 'invalid_metadata');
  return s;
}

// source: 'api' (server, secret key) or 'widget' (browser, public key)
export async function startVerification(site, body, ctx, source = 'widget') {
  const channel = String(body.channel || '').toLowerCase();
  if (!['email', 'whatsapp', 'sms'].includes(channel)) throw err(400, 'channel must be email, whatsapp or sms.', 'invalid_channel');
  if (!siteChannels(site).includes(channel)) throw err(400, `${channel} is not enabled for this app.`, 'channel_unavailable');

  if (source === 'widget') {
    if (body.website) throw err(400, 'Request blocked.', 'blocked'); // honeypot
    if (!(await checkTurnstile(body.turnstileToken, ctx.ip))) throw err(400, 'Please complete the human check.', 'captcha_failed');
  }

  // For API calls, pass the end user's IP as `ip` so limits apply per person, not per server.
  const userIp = source === 'api' ? clip(body.ip, 64) : ctx.ip;
  if (userIp) {
    const ipHit = rateHit(`ip:${userIp}`, config.limits.perIpHour, 3600000);
    if (!ipHit.ok) throw err(429, 'Too many attempts. Try again later.', 'rate_limited', { retryAfter: ipHit.retryAfter });
  }
  const siteHit = rateHit(`site:${site.id}`, config.limits.perSiteDay, 86400000);
  if (!siteHit.ok) throw err(429, 'Daily verification limit reached for this app.', 'rate_limited', { retryAfter: siteHit.retryAfter });

  const S = site.settings;
  const mode = modeFor(channel);
  const id = 'vf_' + randomId(24);
  const t = now();
  const meta = {
    ref: clip(body.ref, 120),
    metadata: parseMetadata(body.metadata),
    name: clip(body.name, 120),
    consent: body.consent ? 1 : 0,
    utm_source: clip(body.utm?.source, 120),
    utm_medium: clip(body.utm?.medium, 120),
    utm_campaign: clip(body.utm?.campaign, 160),
    utm_term: clip(body.utm?.term, 160),
    utm_content: clip(body.utm?.content, 160),
    page_url: clip(body.page, 500),
    referrer: clip(body.referrer, 500),
  };
  const ua = source === 'api' ? clip(body.userAgent, 300) : ctx.ua;

  if (mode === 'send') {
    const destination = normalizeDestination(channel, body.to, { forSending: true });
    const destHit = rateHit(`dest:${destination}`, config.limits.perDestHour, 3600000);
    if (!destHit.ok) throw err(429, 'Too many codes sent to this address. Try again later.', 'rate_limited', { retryAfter: destHit.retryAfter });
    assertNotLocked(site, destination);

    const code = numericCode(S.codeLength);
    const expires = t + S.expiryMinutes * 60000;
    insertRequest({ id, site, source, channel, mode, destination, codeHash: outHash(id, code), t, expires, meta, ip: userIp, ua });
    try {
      await deliver(channel, destination, code, site, meta.page_url);
      db.prepare('UPDATE otp_requests SET send_count = 1, last_sent_at = ? WHERE id = ?').run(now(), id);
    } catch (e) {
      db.prepare("UPDATE otp_requests SET status='failed', error=? WHERE id=?").run(String(e.message).slice(0, 300), id);
      console.error(`[send-failed] ${channel} ${maskIdentity(destination)}: ${e.message}`);
      throw err(502, 'We could not send the code. Try another method.', 'delivery_failed');
    }
    return {
      id,
      requestId: id,
      status: 'pending',
      channel,
      mode,
      to: source === 'api' ? (channel === 'email' ? destination : displayPhone(destination)) : undefined,
      sentTo: maskIdentity(destination),
      codeLength: S.codeLength,
      expiresAt: expires,
      resendIn: S.resendCooldown,
      ref: meta.ref,
    };
  }

  // Inbound: the user proves the number by messaging the code from it.
  const destination = body.to ? normalizeDestination(channel, body.to, { forSending: false }) : null;
  if (destination) assertNotLocked(site, destination);
  let code;
  let codeHash;
  for (let i = 0; i < 5; i++) {
    code = inboundCode(6);
    codeHash = inHash(code);
    if (!db.prepare("SELECT 1 FROM otp_requests WHERE code_hash = ? AND status = 'pending'").get(codeHash)) break;
  }
  const expires = t + S.inboundMinutes * 60000;
  insertRequest({ id, site, source, channel, mode, destination, codeHash, t, expires, meta, ip: userIp, ua });
  const message = fillTemplate(site.templates.inbound, { code, app: site.name, minutes: S.inboundMinutes });
  return {
    id,
    requestId: id,
    status: 'pending',
    channel,
    mode,
    code,
    message,
    link: channel === 'whatsapp' ? waDeepLink(message) : smsDeepLink(message),
    number: channel === 'whatsapp' ? displayPhone(config.whatsapp.businessNumber) : config.sms.inboundNumber,
    expiresAt: expires,
    pollEvery: 2500,
    ref: meta.ref,
  };
}

function assertNotLocked(site, destination) {
  const until = lockedUntil(site.id, destination);
  if (until) {
    const wait = Math.ceil((until - now()) / 1000);
    throw err(429, `Too many wrong codes. Try again in ${Math.ceil(wait / 60)} min.`, 'locked', { retryAfter: wait, lockedUntil: until });
  }
}

function insertRequest({ id, site, source, channel, mode, destination, codeHash, t, expires, meta, ip, ua }) {
  db.prepare(`INSERT INTO otp_requests
    (id, site_id, source, channel, mode, destination, code_hash, ref, metadata, name, consent, utm_source, utm_medium, utm_campaign,
     utm_term, utm_content, page_url, referrer, ip, user_agent, created_at, expires_at)
    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(
    id, site.id, source, channel, mode, destination, codeHash, meta.ref, meta.metadata, meta.name, meta.consent, meta.utm_source,
    meta.utm_medium, meta.utm_campaign, meta.utm_term, meta.utm_content, meta.page_url, meta.referrer, ip || null, clip(ua, 300), t, expires,
  );
}

function expireIfDue(r) {
  if (r && r.status === 'pending' && r.expires_at < now()) {
    db.prepare("UPDATE otp_requests SET status='expired' WHERE id=?").run(r.id);
    r.status = 'expired';
  }
  return r;
}

function loadRequest(site, body) {
  let r;
  if (body.requestId || body.id) {
    r = db.prepare('SELECT * FROM otp_requests WHERE id = ? AND site_id = ?').get(String(body.requestId || body.id), site.id);
  } else if (body.to) {
    // Server API convenience: check by destination, newest request first.
    const to = String(body.to);
    const dest = to.includes('@') ? normalizeEmail(to) : normalizePhone(to, config.phone.defaultCountry);
    if (dest) r = db.prepare("SELECT * FROM otp_requests WHERE site_id = ? AND destination = ? AND mode = 'send' ORDER BY created_at DESC LIMIT 1").get(site.id, dest);
  }
  if (!r) throw err(404, 'Verification not found. Start again.', 'not_found');
  return expireIfDue(r);
}

export async function resendCode(site, body) {
  const r = loadRequest(site, body);
  if (r.mode !== 'send') throw err(400, 'This method does not use resends.', 'not_resendable');
  if (r.status !== 'pending') throw err(410, 'This code is no longer active. Start again.', r.status);
  const S = site.settings;
  assertNotLocked(site, r.destination);
  const wait = Math.ceil(((r.last_sent_at || 0) + S.resendCooldown * 1000 - now()) / 1000);
  if (wait > 0) throw err(429, `Wait ${wait}s before asking for a new code.`, 'resend_cooldown', { retryAfter: wait });
  if (S.maxResends > 0 && r.send_count - 1 >= S.maxResends) throw err(429, 'Too many resends. Start again or try another method.', 'max_sends');
  const destHit = rateHit(`dest:${r.destination}`, config.limits.perDestHour, 3600000);
  if (!destHit.ok) throw err(429, 'Too many codes sent to this address. Try again later.', 'rate_limited', { retryAfter: destHit.retryAfter });

  const code = numericCode(S.codeLength);
  const expires = now() + S.expiryMinutes * 60000;
  db.prepare('UPDATE otp_requests SET code_hash=?, expires_at=? WHERE id=?').run(outHash(r.id, code), expires, r.id);
  try {
    await deliver(r.channel, r.destination, code, site, r.page_url);
  } catch (e) {
    console.error(`[resend-failed] ${r.channel}: ${e.message}`);
    throw err(502, 'We could not send the code. Try another method.', 'delivery_failed');
  }
  db.prepare('UPDATE otp_requests SET send_count = send_count + 1, last_sent_at = ? WHERE id = ?').run(now(), r.id);
  return { id: r.id, requestId: r.id, status: 'pending', sentTo: maskIdentity(r.destination), codeLength: S.codeLength, expiresAt: expires, resendIn: S.resendCooldown };
}

export async function checkCode(site, body) {
  const r = loadRequest(site, body);
  const code = String(body.code || '').replace(/\D/g, '');
  if (r.status === 'verified') {
    // A code works once. The one exception is a client retry: the same verification id with the same
    // correct code, before it expires. Looking a verification up by address, or sending a wrong or
    // empty code, must never pass because the person verified earlier.
    const retry = Boolean(body.requestId || body.id) && r.expires_at >= now() && safeEqual(outHash(r.id, code), r.code_hash);
    if (r.mode === 'send' && !retry) throw err(410, 'This code was already used. Ask for a new one.', 'already_used');
    return finishPayload(site, r);
  }
  if (r.mode !== 'send') throw err(400, 'The user finishes this by sending the code from their phone.', 'inbound_mode');
  if (r.status !== 'pending') throw err(410, r.status === 'blocked' ? 'Too many wrong codes. Ask for a new one.' : 'This code has expired. Ask for a new one.', r.status);
  if (code.length < 4 || code.length > 8) throw err(400, 'Enter the code from your message.', 'invalid_code_format');
  const S = site.settings;
  assertNotLocked(site, r.destination);

  // Caps guessing across requests too, so restarting does not reset the odds.
  const failKey = `fail:${site.id}:${r.destination}`;
  const attempts = r.attempts + 1;
  db.prepare('UPDATE otp_requests SET attempts = ? WHERE id = ?').run(attempts, r.id);
  if (!safeEqual(outHash(r.id, code), r.code_hash)) {
    const hit = rateHit(failKey, config.limits.failedChecksPerDestHour, 3600000);
    if (attempts >= S.maxAttempts || !hit.ok) {
      db.prepare("UPDATE otp_requests SET status='blocked' WHERE id=?").run(r.id);
      lockOut(site.id, r.destination, S.lockoutMinutes);
      throw err(410, S.lockoutMinutes ? `Too many wrong codes. Try again in ${S.lockoutMinutes} min.` : 'Too many wrong codes. Ask for a new one.', 'blocked', S.lockoutMinutes ? { retryAfter: S.lockoutMinutes * 60 } : {});
    }
    throw err(400, 'That code is not right. Check it and try again.', 'wrong_code', { attemptsLeft: S.maxAttempts - attempts });
  }
  return finishPayload(site, await complete(site, r, r.destination));
}

export function requestStatus(site, body) {
  const r = loadRequest(site, body);
  if (r.status === 'verified') return finishPayload(site, r);
  return { id: r.id, status: r.status, channel: r.channel, mode: r.mode, expiresAt: r.expires_at, ref: r.ref || null };
}

export function cancelRequest(site, body) {
  const r = loadRequest(site, body);
  if (r.status === 'pending') db.prepare("UPDATE otp_requests SET status='canceled' WHERE id=?").run(r.id);
  return { id: r.id, status: r.status === 'pending' ? 'canceled' : r.status };
}

function finishPayload(site, r) {
  const token = signToken(site, { rid: r.id, ch: r.channel, sub: r.identity, ref: r.ref || undefined, name: r.name || undefined, consent: Boolean(r.consent) });
  const isPhone = !String(r.identity).includes('@');
  let metadata = null;
  try { metadata = r.metadata ? JSON.parse(r.metadata) : null; } catch { /* ignore */ }
  return {
    id: r.id,
    status: 'verified',
    valid: true,
    verified: true,
    channel: r.channel,
    identity: r.identity,
    to: isPhone ? displayPhone(r.identity) : r.identity,
    ref: r.ref || null,
    metadata,
    verifiedAt: r.verified_at,
    token,
  };
}

async function complete(site, r, identity) {
  const t = now();
  const res = db.prepare("UPDATE otp_requests SET status='verified', verified_at=?, identity=? WHERE id=? AND status='pending'").run(t, identity, r.id);
  if (res.changes === 0) return db.prepare('SELECT * FROM otp_requests WHERE id=?').get(r.id);
  db.prepare(`INSERT INTO leads (site_id, channel, identity, ref, name, consent, utm_source, utm_medium, utm_campaign, utm_term, utm_content,
      page_url, referrer, first_verified_at, last_verified_at)
    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
    ON CONFLICT(site_id, identity) DO UPDATE SET
      last_verified_at = excluded.last_verified_at,
      verify_count = verify_count + 1,
      channel = excluded.channel,
      ref = COALESCE(excluded.ref, leads.ref),
      name = COALESCE(excluded.name, leads.name),
      consent = MAX(leads.consent, excluded.consent),
      utm_source = COALESCE(leads.utm_source, excluded.utm_source),
      utm_medium = COALESCE(leads.utm_medium, excluded.utm_medium),
      utm_campaign = COALESCE(leads.utm_campaign, excluded.utm_campaign),
      utm_term = COALESCE(leads.utm_term, excluded.utm_term),
      utm_content = COALESCE(leads.utm_content, excluded.utm_content),
      page_url = COALESCE(leads.page_url, excluded.page_url),
      referrer = COALESCE(leads.referrer, excluded.referrer)`).run(
    site.id, r.channel, identity, r.ref, r.name, r.consent, r.utm_source, r.utm_medium, r.utm_campaign, r.utm_term, r.utm_content,
    r.page_url, r.referrer, t, t,
  );
  const done = db.prepare('SELECT * FROM otp_requests WHERE id=?').get(r.id);
  const lead = db.prepare('SELECT * FROM leads WHERE site_id=? AND identity=?').get(site.id, identity);
  emitWebhook(site, done, lead);
  notifyVerified(site, done);
  return done;
}

// Called by the WhatsApp and SMS webhooks with each inbound message.
export async function handleInbound(channel, fromRaw, text, getSite) {
  const from = normalizePhone(fromRaw, config.phone.defaultCountry);
  if (!from) return { matched: false, reason: 'bad_sender' };
  const candidates = [...new Set(String(text).toUpperCase().match(/\b[A-Z0-9]{6}\b/g) || [])].slice(0, 5);
  for (const c of candidates) {
    const r = db.prepare(`SELECT * FROM otp_requests WHERE code_hash = ? AND channel = ? AND mode = 'inbound' AND status = 'pending'`)
      .get(inHash(c), channel);
    if (!r) continue;
    if (expireIfDue(r).status === 'expired') return { matched: false, reason: 'expired' };
    if (r.destination && r.destination !== from) {
      db.prepare("UPDATE otp_requests SET error='sender_mismatch' WHERE id=?").run(r.id);
      return { matched: false, reason: 'sender_mismatch' };
    }
    const site = getSite(r.site_id);
    if (!site) return { matched: false, reason: 'no_app' };
    await complete(site, r, from);
    if (channel === 'whatsapp' && config.whatsapp.replyOnVerify) {
      sendWhatsAppText({ to: from, text: `Thanks, your number is verified for ${site.name}. You can head back now.` })
        .catch((e) => console.error('[wa-reply]', e.message));
    }
    return { matched: true, requestId: r.id };
  }
  return { matched: false, reason: 'no_code' };
}
