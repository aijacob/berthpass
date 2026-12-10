// SMS without a paid SMS provider.
//
// gateway mode: sends through "SMS Gateway for Android" (open source, Apache-2.0,
// github.com/capcom6/android-sms-gateway) running on your own Android phone.
//   Local server mode:  SMS_GATEWAY_URL=http://<phone-lan-ip>:8080
//   Cloud server mode:  SMS_GATEWAY_URL=https://api.sms-gate.app/3rdparty/v1
//
// inbound mode: the user texts the code to your number. The same Android app
// forwards the incoming SMS to /webhooks/sms, where we match the code.
//
// http mode: POST {to, text} as JSON to any provider or relay you already have.
import crypto from 'node:crypto';
import { config } from '../config.js';
import { dryRunSend } from './outbox.js';

export async function sendSms({ to, text }) {
  const s = config.sms;
  if (config.dryRun) return dryRunSend('sms', '+' + to, text);

  if (s.mode === 'gateway') {
    const auth = Buffer.from(`${s.gatewayUser}:${s.gatewayPass}`).toString('base64');
    const res = await fetch(`${s.gatewayUrl}/message`, {
      method: 'POST',
      headers: { Authorization: `Basic ${auth}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ textMessage: { text }, phoneNumbers: ['+' + to], withDeliveryReport: true }),
      signal: AbortSignal.timeout(15000),
    });
    const json = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(`SMS gateway: ${json?.message || 'HTTP ' + res.status}`);
    return { id: json?.id };
  }

  if (s.mode === 'http') {
    const headers = { 'Content-Type': 'application/json' };
    if (s.httpAuth) headers.Authorization = s.httpAuth;
    const res = await fetch(s.httpUrl, { method: 'POST', headers, body: JSON.stringify({ to: '+' + to, text }), signal: AbortSignal.timeout(15000) });
    if (!res.ok) throw new Error(`SMS relay: HTTP ${res.status}`);
    return { id: res.headers.get('x-message-id') || null };
  }

  throw new Error(`SMS mode "${s.mode}" cannot send messages`);
}

export function smsDeepLink(text) {
  // "?&body=" is read correctly by both iOS and Android messaging apps.
  return `sms:${config.sms.inboundNumber}?&body=${encodeURIComponent(text)}`;
}

// Accepts either the Android app's signed webhook (X-Signature / X-Timestamp,
// HMAC-SHA256 of body + timestamp with your signing key) or a shared token in
// the webhook URL (?token=...).
export function verifySmsWebhook(rawBody, headers, query) {
  const s = config.sms;
  if (s.webhookSecret && headers['x-signature']) {
    const ts = String(headers['x-timestamp'] || '');
    const age = Math.abs(Date.now() / 1000 - Number(ts));
    if (!Number.isFinite(age) || age > 300) return false;
    const expected = crypto.createHmac('sha256', s.webhookSecret).update(rawBody.toString('utf8') + ts).digest('hex');
    const got = String(headers['x-signature']).toLowerCase();
    return got.length === expected.length && crypto.timingSafeEqual(Buffer.from(got), Buffer.from(expected));
  }
  if (s.webhookToken && query.get('token')) {
    const a = Buffer.from(String(query.get('token')));
    const b = Buffer.from(s.webhookToken);
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  }
  return config.dryRun && !s.webhookSecret && !s.webhookToken;
}

export function parseSmsInbound(body) {
  // Android SMS Gateway: { event: "sms:received", payload: { message, phoneNumber, ... } }
  if (body?.event === 'sms:received' && body.payload) {
    return [{ from: String(body.payload.phoneNumber || ''), text: String(body.payload.message || '') }];
  }
  // Generic relays: { from, text } or { from, body }
  if (body?.from && (body.text || body.body)) return [{ from: String(body.from), text: String(body.text || body.body) }];
  return [];
}
