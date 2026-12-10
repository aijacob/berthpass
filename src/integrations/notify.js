// Team notifications: post each verified user to Slack, Discord or Telegram.
// Targets are fixed vendor hosts, so there is no SSRF surface. URLs and tokens are encrypted at rest.
import { db, audit, getSite } from '../db.js';
import { encrypt, decrypt } from '../security.js';
import { httpError, displayPhone } from '../util.js';

const SLACK = /^https:\/\/hooks\.slack\.com\/services\/[A-Za-z0-9/_-]+$/;
const DISCORD = /^https:\/\/(discord\.com|discordapp\.com)\/api\/webhooks\/\d+\/[A-Za-z0-9_-]+$/;
const TG_TOKEN = /^\d{5,}:[A-Za-z0-9_-]{30,}$/;
const TG_CHAT = /^(-?\d{3,}|@[A-Za-z0-9_]{5,})$/;

function readAll(site) { try { return JSON.parse(site.integrations || '{}'); } catch { return {}; } }
export function readNotify(site) { return { slack: '', discord: '', telegramToken: '', telegramChat: '', last: null, ...(readAll(site).notify || {}) }; }
function writeNotify(site, n) { const all = readAll(site); all.notify = n; db.prepare('UPDATE sites SET integrations=? WHERE id=?').run(JSON.stringify(all), site.id); }

export function notifyPublic(site) {
  const n = readNotify(site);
  const tail = (enc) => { const v = enc ? decrypt(enc) : ''; return v ? '…' + v.slice(-4) : ''; };
  return { slack: tail(n.slack), discord: tail(n.discord), telegram: n.telegramToken ? { token: tail(n.telegramToken), chat: n.telegramChat } : null, last: n.last };
}

export function saveNotify(site, body, who, ip) {
  const n = readNotify(site);
  for (const [key, re, label] of [['slack', SLACK, 'Slack incoming webhook URLs start with https://hooks.slack.com/services/'], ['discord', DISCORD, 'Discord webhook URLs look like https://discord.com/api/webhooks/123/abc']]) {
    if (body[key] === undefined) continue;
    const v = String(body[key]).trim();
    if (v && !re.test(v)) throw httpError(400, label);
    n[key] = v ? encrypt(v) : '';
  }
  if (body.telegramToken !== undefined || body.telegramChat !== undefined) {
    const token = String(body.telegramToken ?? '').trim();
    const chat = String(body.telegramChat ?? n.telegramChat).trim();
    if (token === '' && body.telegramToken !== undefined) { n.telegramToken = ''; n.telegramChat = ''; }
    else {
      if (token && !TG_TOKEN.test(token)) throw httpError(400, 'Telegram bot tokens look like 123456789:AA...');
      if (!TG_CHAT.test(chat)) throw httpError(400, 'Telegram chat id is a number like -1001234567890 or a @channelname.');
      if (token) n.telegramToken = encrypt(token);
      if (!n.telegramToken) throw httpError(400, 'Add the bot token as well.');
      n.telegramChat = chat;
    }
  }
  writeNotify(site, n);
  audit(who.email, 'integration.notify', site.name, ip);
  return notifyPublic(getSite(site.id));
}

function line(site, r) {
  const who = r.identity.includes('@') ? r.identity : displayPhone(r.identity);
  const via = { email: 'email', whatsapp: 'WhatsApp', sms: 'SMS' }[r.channel] || r.channel;
  return `New verified user on ${site.name}: ${who} via ${via}${r.ref ? ` (ref ${r.ref})` : ''}`;
}

async function post(url, body) {
  const res = await fetch(url, { method: 'POST', redirect: 'error', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body), signal: AbortSignal.timeout(8000) });
  if (!res.ok) throw new Error('HTTP ' + res.status);
}

// Fire and forget from otp.complete().
export function notifyVerified(site, r) {
  const n = readNotify(site);
  if (!n.slack && !n.discord && !n.telegramToken) return;
  const text = line(site, r);
  const jobs = [];
  if (n.slack) jobs.push(post(decrypt(n.slack), { text }));
  if (n.discord) jobs.push(post(decrypt(n.discord), { content: text, allowed_mentions: { parse: [] } }));
  if (n.telegramToken) jobs.push(post(`https://api.telegram.org/bot${decrypt(n.telegramToken)}/sendMessage`, { chat_id: n.telegramChat, text, disable_web_page_preview: true }));
  Promise.allSettled(jobs).then((out) => {
    const failed = out.filter((o) => o.status === 'rejected').map((o) => o.reason?.message);
    const fresh = getSite(site.id);
    if (!fresh) return;
    const cur = readNotify(fresh);
    cur.last = { at: Date.now(), ok: failed.length === 0, error: failed[0] || null };
    writeNotify(fresh, cur);
  });
}
