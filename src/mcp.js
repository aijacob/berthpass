// Remote MCP server (Streamable HTTP, JSON responses) at POST /mcp.
// Auth: the app's secret key as a Bearer token, so an agent only ever sees one app.
// Tools mirror the REST API: send, check, get, resend, cancel, list recent, read and change OTP rules.
import { startVerification, checkCode, requestStatus, resendCode, cancelRequest } from './otp.js';
import * as admin from './admin.js';

const PROTOCOLS = ['2025-06-18', '2025-03-26', '2024-11-05'];
const INFO = { name: 'berthpass', title: 'berthpass OTP verification', version: '1.2.1' };

const str = (description, extra = {}) => ({ type: 'string', description, ...extra });
const TOOLS = [
  {
    name: 'send_verification',
    title: 'Send a verification code',
    description: 'Send a one-time code to an email address or phone number. For WhatsApp or SMS in inbound mode, returns a code and link the user sends from their phone instead.',
    inputSchema: { type: 'object', properties: { channel: str('email, whatsapp or sms', { enum: ['email', 'whatsapp', 'sms'] }), to: str('Email address or phone number in international format. Optional for inbound WhatsApp/SMS.'), ref: str('Your own user id, returned on check and in webhooks') }, required: ['channel'] },
    annotations: { readOnlyHint: false, destructiveHint: false, openWorldHint: true },
  },
  {
    name: 'check_verification',
    title: 'Check a code',
    description: 'Check the code a user typed. Pass the verification id (or the same "to"). Returns valid true or false with a reason and attempts left.',
    inputSchema: { type: 'object', properties: { id: str('Verification id, vf_...'), to: str('Instead of id: the email or phone the code went to'), code: str('The code the user typed') }, required: ['code'] },
    annotations: { readOnlyHint: false, destructiveHint: false },
  },
  {
    name: 'get_verification',
    title: 'Get a verification',
    description: 'Status of one verification: pending, verified, expired, blocked or canceled.',
    inputSchema: { type: 'object', properties: { id: str('Verification id, vf_...') }, required: ['id'] },
    annotations: { readOnlyHint: true },
  },
  {
    name: 'resend_verification',
    title: 'Resend a code',
    description: 'Send a new code for a pending verification. Respects the app\'s resend cooldown and limit.',
    inputSchema: { type: 'object', properties: { id: str('Verification id, vf_...') }, required: ['id'] },
    annotations: { readOnlyHint: false, destructiveHint: false, openWorldHint: true },
  },
  {
    name: 'cancel_verification',
    title: 'Cancel a verification',
    description: 'Stop a pending verification so its code no longer works.',
    inputSchema: { type: 'object', properties: { id: str('Verification id, vf_...') }, required: ['id'] },
    annotations: { readOnlyHint: false, destructiveHint: true },
  },
  {
    name: 'list_verifications',
    title: 'List recent verifications',
    description: 'Most recent verifications for this app, newest first. Filter by status or channel.',
    inputSchema: { type: 'object', properties: { status: str('verified, pending, expired, blocked, failed or canceled'), channel: str('email, whatsapp or sms'), search: str('Part of an email, number or ref') } },
    annotations: { readOnlyHint: true },
  },
  {
    name: 'get_app',
    title: 'Get app settings',
    description: 'This app\'s name, channels, OTP rules (length, expiry, cooldown, attempts, lockout) and email design fields.',
    inputSchema: { type: 'object', properties: {} },
    annotations: { readOnlyHint: true },
  },
  {
    name: 'update_otp_rules',
    title: 'Change OTP rules',
    description: 'Change code length (4, 6 or 8), expiry minutes, resend cooldown seconds, max wrong attempts, lockout minutes or resend limit.',
    inputSchema: { type: 'object', properties: { codeLength: { type: 'integer', enum: [4, 6, 8] }, expiryMinutes: { type: 'integer', minimum: 1, maximum: 60 }, resendCooldown: { type: 'integer', minimum: 10, maximum: 600 }, maxAttempts: { type: 'integer', minimum: 1, maximum: 10 }, lockoutMinutes: { type: 'integer', minimum: 0, maximum: 1440 }, maxResends: { type: 'integer', minimum: 0, maximum: 20 } } },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true },
  },
];

async function callTool(site, name, args, ctx) {
  const a = args && typeof args === 'object' ? args : {};
  switch (name) {
    case 'send_verification': return startVerification(site, { channel: a.channel, to: a.to, ref: a.ref }, ctx, 'api');
    case 'check_verification':
      try { return await checkCode(site, { id: a.id, to: a.to, code: String(a.code ?? '') }); } catch (e) {
        const status = { wrong_code: 'pending', blocked: 'blocked', locked: 'locked', expired: 'expired', canceled: 'canceled', failed: 'failed', already_used: 'expired' }[e.extra?.reason];
        if (status) return { id: a.id || null, valid: false, status, reason: e.extra.reason, message: e.message, attemptsLeft: e.extra.attemptsLeft };
        throw e;
      }
    case 'get_verification': return requestStatus(site, { id: a.id });
    case 'resend_verification': return resendCode(site, { id: a.id });
    case 'cancel_verification': return cancelRequest(site, { id: a.id });
    case 'list_verifications': {
      const q = new URLSearchParams({ site: site.id });
      if (a.status) q.set('status', String(a.status));
      if (a.channel) q.set('channel', String(a.channel));
      if (a.search) q.set('q', String(a.search));
      const r = admin.verifications(q);
      return { total: r.total, verifications: r.rows.slice(0, 25).map((v) => ({ id: v.id, status: v.status, channel: v.channel, to: v.to, ref: v.ref, source: v.source, createdAt: new Date(v.created_at).toISOString(), verifiedAt: v.verified_at ? new Date(v.verified_at).toISOString() : null })) };
    }
    case 'get_app': return admin.apiAppInfo(site);
    case 'update_otp_rules': return admin.apiAppUpdate(site, { settings: a }, ctx.ip).settings;
    default: throw Object.assign(new Error(`Unknown tool: ${name}`), { rpc: -32602 });
  }
}

const reply = (id, result) => ({ jsonrpc: '2.0', id, result });
const fail = (id, code, message) => ({ jsonrpc: '2.0', id: id ?? null, error: { code, message } });

// Returns { status, body } where body is a JSON-RPC message, or null for notifications (202).
export async function handleMcp(site, msg, ctx) {
  if (!msg || msg.jsonrpc !== '2.0' || typeof msg.method !== 'string') return { status: 400, body: fail(msg?.id, -32600, 'Invalid request') };
  const { id, method, params = {} } = msg;
  if (id === undefined) return { status: 202, body: null }; // notifications/initialized and friends
  switch (method) {
    case 'initialize': {
      const v = PROTOCOLS.includes(params.protocolVersion) ? params.protocolVersion : PROTOCOLS[0];
      return { status: 200, body: reply(id, { protocolVersion: v, capabilities: { tools: { listChanged: false } }, serverInfo: INFO, instructions: `Tools for the berthpass app "${site.name}". Send a code with send_verification, then confirm what the user typed with check_verification.` }) };
    }
    case 'ping': return { status: 200, body: reply(id, {}) };
    case 'tools/list': return { status: 200, body: reply(id, { tools: TOOLS }) };
    case 'tools/call': {
      try {
        const out = await callTool(site, params.name, params.arguments, ctx);
        return { status: 200, body: reply(id, { content: [{ type: 'text', text: JSON.stringify(out, null, 2) }], structuredContent: out, isError: false }) };
      } catch (e) {
        if (e.rpc) return { status: 200, body: fail(id, e.rpc, e.message) };
        // Tool errors go back as results so the model can read them and recover.
        return { status: 200, body: reply(id, { content: [{ type: 'text', text: e.message || 'Request failed' }], isError: true }) };
      }
    }
    default: return { status: 200, body: fail(id, -32601, `Method not found: ${method}`) };
  }
}
