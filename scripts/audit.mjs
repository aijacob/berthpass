#!/usr/bin/env node
// berthpass deployment audit. Checks a running berthpass server from the outside, the way an attacker
// or a browser would see it. No dependencies; runs as a CLI and as the berthpass GitHub Action.
//
//   node scripts/audit.mjs https://otp.yourdomain.com [--public-key pk_...] [--secret-key sk_...] [--json] [--fail-on error|warning|never]
//
// The secret key is optional and only used for read-only calls (GET /api/v1/app). Nothing is sent to users.
import fs from 'node:fs';

const isAction = process.env.GITHUB_ACTIONS === 'true' && process.env.INPUT_URL !== undefined;
const input = (name) => (process.env[`INPUT_${name.replace(/ /g, '_').toUpperCase()}`] || '').trim();

function args() {
  if (isAction) {
    return { url: input('url'), publicKey: input('public-key'), secretKey: input('secret-key'), failOn: input('fail-on') || 'error', json: false };
  }
  const a = process.argv.slice(2);
  const o = { url: '', publicKey: process.env.BERTHPASS_PUBLIC_KEY || '', secretKey: process.env.BERTHPASS_SECRET_KEY || '', failOn: 'error', json: false };
  for (let i = 0; i < a.length; i++) {
    if (a[i] === '--public-key') o.publicKey = a[++i] || '';
    else if (a[i] === '--secret-key') o.secretKey = a[++i] || '';
    else if (a[i] === '--fail-on') o.failOn = a[++i] || 'error';
    else if (a[i] === '--json') o.json = true;
    else if (a[i] === '--help' || a[i] === '-h') { usage(); process.exit(0); }
    else if (!o.url) o.url = a[i];
  }
  return o;
}
function usage() {
  console.log('usage: berthpass-audit <url> [--public-key pk_...] [--secret-key sk_...] [--json] [--fail-on error|warning|never]');
}

const opt = args();
if (!/^https?:\/\/[^\s/]+/i.test(opt.url)) { usage(); process.exit(2); }
const base = opt.url.replace(/\/+$/, '');
const local = /^http:\/\/(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$/i.test(base);
const EVIL = 'https://berthpass-audit.invalid';
const results = [];
const add = (level, id, title, detail = '') => results.push({ level, id, title, detail });

async function hit(method, path, { headers = {}, body } = {}) {
  try {
    const r = await fetch(base + path, { method, headers, body, redirect: 'manual', signal: AbortSignal.timeout(15000) });
    const text = await r.text();
    let json = null; try { json = JSON.parse(text); } catch { /* not json */ }
    return { status: r.status, headers: r.headers, text, json };
  } catch (e) {
    return { status: 0, headers: new Headers(), text: String(e.cause?.code || e.message), json: null };
  }
}

async function run() {
  // 1. Reachable and identifies as berthpass
  const h = await hit('GET', '/healthz');
  if (h.status !== 200 || !h.json?.ok) { add('fail', 'BP01', 'Server reachable', `GET /healthz answered ${h.status || h.text}`); return; }
  add('pass', 'BP01', 'Server reachable', `berthpass ${h.json.version || ''}`.trim());

  // 2. Transport
  if (base.startsWith('https://')) add('pass', 'BP02', 'Served over HTTPS');
  else add(local ? 'warn' : 'fail', 'BP02', 'Served over HTTPS', local ? 'Plain http is fine for a local test, not for production' : 'Secret keys and dashboard sessions travel in clear text');
  if (base.startsWith('https://')) {
    const hsts = h.headers.get('strict-transport-security') || '';
    const age = Number((hsts.match(/max-age=(\d+)/) || [])[1] || 0);
    if (age >= 15552000) add('pass', 'BP03', 'HSTS enabled', hsts);
    else add('warn', 'BP03', 'HSTS enabled', hsts ? `max-age is ${age}s; use at least 180 days` : 'No Strict-Transport-Security header');
  }

  // 3. Dashboard headers
  const adm = await hit('GET', '/admin');
  if (adm.status === 200) {
    const csp = adm.headers.get('content-security-policy') || '';
    const need = [["frame-ancestors 'none'", 'clickjacking'], ["base-uri 'none'", 'base tag injection'], ["default-src 'self'", 'default source']];
    const missing = need.filter(([d]) => !csp.includes(d)).map(([d, why]) => `${d} (${why})`);
    add(missing.length ? 'fail' : 'pass', 'BP04', 'Dashboard Content-Security-Policy', missing.length ? 'Missing ' + missing.join(', ') : csp.slice(0, 80) + '…');
    add(adm.headers.get('x-frame-options') === 'DENY' ? 'pass' : 'warn', 'BP05', 'Dashboard cannot be framed', adm.headers.get('x-frame-options') || 'No X-Frame-Options');
    add(/no-store/.test(adm.headers.get('cache-control') || '') ? 'pass' : 'warn', 'BP06', 'Dashboard not cached', adm.headers.get('cache-control') || 'No Cache-Control');
    add(adm.headers.get('x-content-type-options') === 'nosniff' ? 'pass' : 'warn', 'BP07', 'MIME sniffing off');
    const leak = ['x-powered-by', 'server'].map((k) => adm.headers.get(k)).filter(Boolean);
    add(leak.length ? 'warn' : 'pass', 'BP08', 'No server banner', leak.length ? leak.join(', ') + ' (set by your proxy)' : '');
  } else add('warn', 'BP04', 'Dashboard Content-Security-Policy', `GET /admin answered ${adm.status}; checks skipped`);

  // 4. Authentication boundaries
  const noKey = await hit('POST', '/api/v1/verifications', { headers: { 'Content-Type': 'application/json' }, body: '{"channel":"email","to":"audit@example.com"}' });
  add(noKey.status === 401 ? 'pass' : 'fail', 'BP09', 'API refuses calls without a key', `answered ${noKey.status}`);
  const badKey = await hit('GET', '/api/v1/app', { headers: { Authorization: 'Bearer sk_' + 'A'.repeat(40) } });
  add(badKey.status === 401 ? 'pass' : 'fail', 'BP10', 'API refuses unknown keys', `answered ${badKey.status}`);
  const browser = await hit('GET', '/api/v1/app', { headers: { Authorization: 'Bearer sk_' + 'A'.repeat(40), Origin: EVIL } });
  add(browser.status === 403 ? 'pass' : 'fail', 'BP11', 'Secret-key API refuses browsers', `answered ${browser.status}${browser.json?.reason ? ' ' + browser.json.reason : ''}`);
  const mcp = await hit('POST', '/mcp', { headers: { 'Content-Type': 'application/json' }, body: '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' });
  add(mcp.status === 401 || mcp.status === 404 ? 'pass' : 'fail', 'BP12', 'MCP refuses calls without a key', `answered ${mcp.status}`);
  const login = await hit('POST', '/api/admin/login', { headers: { 'Content-Type': 'application/json', Origin: EVIL }, body: '{"email":"a@b.co","password":"x"}' });
  add(login.status === 403 ? 'pass' : 'fail', 'BP13', 'Dashboard sign-in refuses other sites', `answered ${login.status}`);
  const write = await hit('POST', '/api/admin/apps', { headers: { 'Content-Type': 'application/json' }, body: '{}' });
  add(write.status === 401 || write.status === 403 ? 'pass' : 'fail', 'BP14', 'Dashboard API needs a session', `answered ${write.status}`);

  // 5. Input handling
  const big = await hit('POST', '/api/v1/verifications', { headers: { 'Content-Type': 'application/json', Authorization: 'Bearer sk_' + 'A'.repeat(40) }, body: '{"x":"' + 'a'.repeat(70000) + '"}' });
  add([401, 413].includes(big.status) ? 'pass' : 'warn', 'BP15', 'Oversized bodies rejected', `answered ${big.status || big.text}`);
  const trav = await hit('GET', '/assets/fonts/..%2f..%2fpackage.json');
  add(trav.status === 404 ? 'pass' : 'fail', 'BP16', 'No path traversal on static files', `answered ${trav.status}`);
  const env = await hit('GET', '/.env');
  add(env.status !== 200 || !/APP_SECRET|SMTP_PASS/.test(env.text) ? 'pass' : 'fail', 'BP17', '.env not served', `answered ${env.status}`);

  // 6. Widget origin control (needs a public key)
  if (opt.publicKey) {
    const w = await hit('GET', `/api/v1/config?siteKey=${encodeURIComponent(opt.publicKey)}`, { headers: { Origin: EVIL } });
    if (w.status === 401) add('warn', 'BP18', 'Widget refuses unknown sites', 'Public key not found');
    else add(w.status === 403 ? 'pass' : 'fail', 'BP18', 'Widget refuses unknown sites', w.status === 200 ? 'Origins allow * or any site. Restrict them under App and access' : `answered ${w.status}`);
  } else add('warn', 'BP18', 'Widget refuses unknown sites', 'Pass public-key to check widget origins');

  // 7. App rules (needs the secret key, read only)
  if (opt.secretKey) {
    const app = await hit('GET', '/api/v1/app', { headers: { Authorization: 'Bearer ' + opt.secretKey } });
    if (app.status !== 200) { add('fail', 'BP19', 'Secret key works', `answered ${app.status}${app.json?.error ? ': ' + app.json.error : ''}`); }
    else {
      const s = app.json.settings || {};
      add('pass', 'BP19', 'Secret key works', `app "${app.json.name}"`);
      add(s.codeLength >= 6 ? 'pass' : 'warn', 'BP20', 'Code length', `${s.codeLength} digits${s.codeLength < 6 ? '; 4-digit codes are easier to guess' : ''}`);
      add(s.maxAttempts <= 5 ? 'pass' : 'warn', 'BP21', 'Wrong attempts limit', `${s.maxAttempts} per code`);
      add(s.lockoutMinutes > 0 ? 'pass' : 'warn', 'BP22', 'Recipient lockout', s.lockoutMinutes > 0 ? `${s.lockoutMinutes} min` : 'Off; turn it on to slow guessing across new codes');
      add(s.expiryMinutes <= 10 ? 'pass' : 'warn', 'BP23', 'Code expiry', `${s.expiryMinutes} min`);
      add(s.resendCooldown >= 30 ? 'pass' : 'warn', 'BP24', 'Resend cooldown', `${s.resendCooldown} s`);
      add(app.json.active ? 'pass' : 'warn', 'BP25', 'App accepts verifications', app.json.active ? 'on' : 'paused');
    }
  }
}

const icon = { pass: 'PASS', warn: 'WARN', fail: 'FAIL' };
function report() {
  const failed = results.filter((r) => r.level === 'fail').length;
  const warned = results.filter((r) => r.level === 'warn').length;
  if (opt.json) console.log(JSON.stringify({ url: base, failed, warned, results }, null, 2));
  else {
    console.log(`\nberthpass audit  ${base}\n`);
    for (const r of results) console.log(`  ${icon[r.level]}  ${r.id}  ${r.title}${r.detail ? `  (${r.detail})` : ''}`);
    console.log(`\n  ${results.length - failed - warned} passed, ${warned} warnings, ${failed} failed\n`);
  }
  if (isAction) {
    for (const r of results) if (r.level !== 'pass') console.log(`::${r.level === 'fail' ? 'error' : 'warning'} title=${r.id} ${r.title}::${(r.detail || r.title).replace(/\r?\n/g, ' ')}`);
    if (process.env.GITHUB_OUTPUT) fs.appendFileSync(process.env.GITHUB_OUTPUT, `failed=${failed}\nwarnings=${warned}\npassed=${results.length - failed - warned}\n`);
    if (process.env.GITHUB_STEP_SUMMARY) {
      const rows = results.map((r) => `| ${{ pass: '✅', warn: '⚠️', fail: '❌' }[r.level]} | ${r.id} | ${r.title} | ${(r.detail || '').replace(/\|/g, '\\|')} |`).join('\n');
      fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, `### berthpass audit: ${base}\n\n${results.length - failed - warned} passed, ${warned} warnings, ${failed} failed\n\n| | Check | | Detail |\n|---|---|---|---|\n${rows}\n`);
    }
  }
  const fail = opt.failOn === 'never' ? false : opt.failOn === 'warning' ? failed + warned > 0 : failed > 0;
  process.exit(fail ? 1 : 0);
}

run().then(report, (e) => { console.error('berthpass audit crashed:', e.message); process.exit(2); });
