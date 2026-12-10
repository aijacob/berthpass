// WhatsApp over Meta's official Cloud API.
//
// inbound mode (free): the widget shows a code and a wa.me link. The user sends
// the prefilled message to your business number. Meta posts it to our webhook,
// we match the code and record the sender's number as verified. Messages that
// users send to you are not charged.
//
// template mode (paid): we send an approved authentication template with a
// copy-code button. Meta charges per delivered message.
import crypto from 'node:crypto';
import { config } from '../config.js';
import { dryRunSend } from './outbox.js';

const graph = (path) => `https://graph.facebook.com/${config.whatsapp.graphVersion}/${path}`;

async function callGraph(body) {
  const w = config.whatsapp;
  const res = await fetch(graph(`${w.phoneNumberId}/messages`), {
    method: 'POST',
    headers: { Authorization: `Bearer ${w.accessToken}`, 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(15000),
  });
  const json = await res.json().catch(() => ({}));
  if (!res.ok) {
    const msg = json?.error?.message || `HTTP ${res.status}`;
    throw new Error(`WhatsApp API: ${msg}`);
  }
  return { id: json?.messages?.[0]?.id };
}

export function waDeepLink(text) {
  return `https://wa.me/${config.whatsapp.businessNumber}?text=${encodeURIComponent(text)}`;
}

export async function sendWhatsAppTemplate({ to, code }) {
  const w = config.whatsapp;
  if (config.dryRun) return dryRunSend('whatsapp', to, `[template ${w.templateName}] code ${code}`);
  return callGraph({
    messaging_product: 'whatsapp',
    recipient_type: 'individual',
    to,
    type: 'template',
    template: {
      name: w.templateName,
      language: { code: w.templateLang },
      components: [
        { type: 'body', parameters: [{ type: 'text', text: code }] },
        { type: 'button', sub_type: 'url', index: '0', parameters: [{ type: 'text', text: code }] },
      ],
    },
  });
}

// Free-form text. Only valid inside the 24h window after the user messaged you.
// Meta bills these as service messages beyond the monthly free allowance.
export async function sendWhatsAppText({ to, text }) {
  if (config.dryRun) return dryRunSend('whatsapp', to, text);
  if (!config.whatsapp.phoneNumberId || !config.whatsapp.accessToken) return { skipped: true };
  return callGraph({ messaging_product: 'whatsapp', recipient_type: 'individual', to, type: 'text', text: { body: text, preview_url: false } });
}

export function verifyMetaSignature(rawBody, header) {
  const secret = config.whatsapp.appSecret;
  if (!secret) return config.dryRun; // allow unsigned webhooks only in dry-run
  const expected = 'sha256=' + crypto.createHmac('sha256', secret).update(rawBody).digest('hex');
  const got = String(header || '');
  return got.length === expected.length && crypto.timingSafeEqual(Buffer.from(got), Buffer.from(expected));
}

// Pull text messages out of a Cloud API webhook payload.
export function parseWhatsAppInbound(body) {
  const out = [];
  for (const entry of body?.entry || []) {
    for (const change of entry?.changes || []) {
      const value = change?.value || {};
      const names = Object.fromEntries((value.contacts || []).map((c) => [c.wa_id, c?.profile?.name || '']));
      for (const m of value.messages || []) {
        let text = '';
        if (m.type === 'text') text = m.text?.body || '';
        else if (m.type === 'button') text = m.button?.text || '';
        else if (m.type === 'interactive') text = m.interactive?.button_reply?.title || m.interactive?.list_reply?.title || '';
        if (text) out.push({ from: String(m.from || '').replace(/\D/g, ''), text, id: m.id, profileName: names[m.from] || '' });
      }
    }
  }
  return out;
}
