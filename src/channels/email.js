import nodemailer from 'nodemailer';
import { config } from '../config.js';
import { dryRunSend } from './outbox.js';
import { escapeHtml } from '../util.js';
import { fillTemplate } from '../db.js';

let transport = null;
function getTransport() {
  if (transport) return transport;
  const e = config.email;
  transport = nodemailer.createTransport({
    host: e.host,
    port: e.port,
    secure: e.secure,
    auth: { user: e.user, pass: e.pass },
    pool: true,
    maxConnections: 3,
  });
  return transport;
}

function rgb(hex) { const h = hex.replace('#', ''); return [0, 2, 4].map((i) => parseInt(h.substr(i, 2), 16)); }
function readableOn(hex) { const [r, g, b] = rgb(hex); return (r * 299 + g * 587 + b * 114) / 1000 > 150 ? '#111827' : '#ffffff'; }
// Mix the brand colour into white for tinted panels (email clients ignore rgba on some surfaces).
function tint(hex, amount) { return '#' + rgb(hex).map((c) => Math.round(c * amount + 255 * (1 - amount)).toString(16).padStart(2, '0')).join(''); }
// Darken very light brand colours so digits stay readable on the tinted panel.
function ink(hex) { const [r, g, b] = rgb(hex); const l = (r * 299 + g * 587 + b * 114) / 1000; return l > 150 ? '#111827' : hex; }
// Blend two colours: amount of a, rest of b.
function mixHex(a, b, amount) { const x = rgb(a), y = rgb(b); return '#' + x.map((c, i) => Math.round(c * amount + y[i] * (1 - amount)).toString(16).padStart(2, '0')).join(''); }
const para = (text) => escapeHtml(text).replace(/\r?\n/g, '<br>');

// Renders the verification email. Shared by real sends, test sends and the dashboard preview.
export function renderEmail(site, { code, minutes, templates = site.templates, appearance = site.appearance }) {
  const t = templates;
  const vars = { code, app: site.name, minutes };
  const brand = t.emailColor || appearance.accent || '#4f46e5';
  const onBrand = readableOn(brand);
  const band = t.emailHeader !== 'plain';
  const name = escapeHtml(site.name);
  const font = "-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif";
  const subject = fillTemplate(t.emailSubject, vars).replace(/[\r\n]+/g, ' ');
  const greeting = fillTemplate(t.emailGreeting || '', vars);
  const intro = fillTemplate(t.emailIntro, vars);
  const label = fillTemplate(t.emailCodeLabel, vars);
  const footer = fillTemplate(t.emailFooter || '', vars);
  const copyright = fillTemplate(t.emailCopyright || '', vars);
  const digits = escapeHtml(String(code));

  // Header: a logo when set, otherwise an envelope mark plus the app name (as in most transactional mail).
  const markBg = band ? tint(onBrand === '#ffffff' ? '#ffffff' : '#000000', 0.2) : brand;
  const markInk = band ? onBrand : readableOn(brand);
  const icon = `${config.publicUrl}/assets/img/mail-${markInk === '#ffffff' ? 'light' : 'dark'}.png`;
  const mark = `<table role="presentation" cellpadding="0" cellspacing="0" style="display:inline-table;"><tr>
    <td width="44" height="44" align="center" valign="middle" style="width:44px;height:44px;border-radius:12px;background:${band ? mixHex(brand, markBg, 0.82) : brand};"><img src="${escapeHtml(icon)}" width="24" height="24" alt="" style="display:block;width:24px;height:24px;border:0;"></td>
    <td style="padding-left:12px;font-family:${font};font-size:20px;line-height:28px;font-weight:700;color:${band ? onBrand : '#111827'};">${name}</td>
  </tr></table>`;
  const logo = appearance.logo
    ? `<img src="${escapeHtml(appearance.logo)}" alt="${name}" height="32" style="display:inline-block;height:32px;width:auto;border:0;outline:none;">`
    : mark;
  const header = band
    ? `<tr><td align="center" style="background:${brand};border-radius:16px 16px 0 0;padding:32px;">${logo}</td></tr>`
    : `<tr><td style="padding:32px 40px 0 40px;">${logo}</td></tr>`;

  const html = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light"><title>${escapeHtml(subject)}</title><style>@media (max-width:480px){.zt-pad{padding-left:24px!important;padding-right:24px!important}.zt-code{font-size:28px!important;letter-spacing:8px!important;padding-left:8px!important}}</style></head>
<body style="margin:0;padding:0;background:#f3f4f6;-webkit-text-size-adjust:100%;">
<div style="display:none;max-height:0;overflow:hidden;opacity:0;">${escapeHtml(label)}: ${escapeHtml(code)}</div>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#f3f4f6;padding:40px 16px;">
<tr><td align="center">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:560px;background:#ffffff;border:1px solid #e5e7eb;border-radius:16px;">
${header}
<tr><td class="zt-pad" style="padding:${band ? 36 : 28}px 40px 0 40px;font-family:${font};">
  <h1 style="margin:0 0 20px 0;font-size:24px;line-height:32px;font-weight:700;color:#111827;">${para(fillTemplate(t.emailHeading, vars))}</h1>
  ${greeting ? `<p style="margin:0 0 16px 0;font-size:16px;line-height:26px;color:#374151;">${para(greeting)}</p>` : ''}
  <p style="margin:0 0 28px 0;font-size:16px;line-height:26px;color:#374151;">${para(intro)}</p>
</td></tr>
<tr><td class="zt-pad" style="padding:0 40px;">
  <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:${tint(brand, 0.07)};border:1px solid ${tint(brand, 0.22)};border-radius:12px;">
    <tr><td align="center" style="padding:28px 16px;font-family:${font};">
      <div style="font-size:12px;line-height:16px;font-weight:700;letter-spacing:1.5px;text-transform:uppercase;color:${ink(brand)};">${escapeHtml(label)}</div>
      <div class="zt-code" style="margin:14px 0 12px 0;font-family:'SFMono-Regular',Menlo,Consolas,'Courier New',monospace;font-size:34px;line-height:44px;font-weight:700;letter-spacing:12px;padding-left:12px;white-space:nowrap;color:${ink(brand)};">${digits}</div>
      <div style="font-size:14px;line-height:20px;color:#6b7280;">This code expires in ${escapeHtml(minutes)} minute${Number(minutes) === 1 ? '' : 's'}</div>
    </td></tr>
  </table>
</td></tr>
<tr><td class="zt-pad" style="padding:28px 40px 32px 40px;font-family:${font};">
  ${footer ? `<p style="margin:0;font-size:14px;line-height:22px;color:#6b7280;">${para(footer)}</p>` : ''}
</td></tr>
${copyright ? `<tr><td align="center" style="border-top:1px solid #f0f1f3;padding:20px 40px;font-family:${font};font-size:13px;line-height:20px;color:#9ca3af;">${para(copyright)}</td></tr>` : ''}
</table>
</td></tr></table></body></html>`;

  const text = [
    fillTemplate(t.emailHeading, vars), '', greeting, intro, '', `${label}: ${code}`, `This code expires in ${minutes} minutes.`, '', footer, '', copyright,
  ].filter((line, i, arr) => !(line === '' && arr[i - 1] === '')).join('\n').trim();
  return { subject, html, text };
}

export async function sendEmailCode({ to, code, site, minutes, templates, appearance }) {
  const msg = renderEmail(site, { code, minutes, templates, appearance });
  if (config.dryRun) return dryRunSend('email', to, `${msg.subject} | ${msg.text.replace(/\n+/g, ' ')}`);
  const info = await getTransport().sendMail({
    from: config.email.from.includes('<') ? config.email.from : `"${site.name.replace(/["\r\n]/g, '')}" <${config.email.from}>`,
    to,
    subject: msg.subject,
    text: msg.text,
    html: msg.html,
  });
  return { id: info.messageId };
}

export async function sendEmailTest(to) {
  const text = 'berthpass test message. Your email channel works.';
  if (config.dryRun) return dryRunSend('email', to, text);
  const info = await getTransport().sendMail({ from: config.email.from, to, subject: 'berthpass email test', text });
  return { id: info.messageId };
}
