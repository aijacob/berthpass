<p align="center">
  <img src="assets/banner.png" alt="berthpass: self-hosted OTP verification for every app you run. Email, WhatsApp and SMS codes through your own server." width="100%">
</p>

<p align="center">
  <a href="https://github.com/aijacob/berthpass/actions/workflows/ci.yml"><img src="https://github.com/aijacob/berthpass/actions/workflows/ci.yml/badge.svg" alt="ci"></a>
  <a href="https://github.com/marketplace/actions/berthpass-deployment-audit"><img src="https://img.shields.io/badge/marketplace-berthpass%20audit-4F46E5?logo=github" alt="GitHub Marketplace"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-4F46E5.svg" alt="license: MIT"></a>
  <img src="https://img.shields.io/badge/dependencies-1-4F46E5.svg" alt="dependencies: 1">
  <img src="https://img.shields.io/badge/node-%3E%3D22.13-101828.svg" alt="node >= 22.13">
  <img src="https://img.shields.io/badge/tests-27%20end--to--end-101828.svg" alt="27 end-to-end checks">
</p>

# berthpass

**Self-hosted one-time code verification for your websites, web apps and mobile apps.** Your backend calls the berthpass API to send a code by email, WhatsApp or SMS, then checks the code your user types. Think of it as a Twilio Verify you run yourself, built so that most verifications cost nothing per message.

The name comes from the port: a berth is the place a ship is cleared to dock. berthpass clears each user before they come aboard. Built by [Old Port](https://oldport.ae).

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/screens/overview-dark.png">
    <img src="assets/screens/overview.png" alt="berthpass dashboard overview: setup checklist, verified and requested counts, daily chart and verifications by channel" width="100%">
  </picture>
</p>

## Why berthpass

- **WhatsApp verification without per-message fees.** In inbound mode the user sends a prefilled code to your number. Meta does not bill messages users send you, and the verified number is the real sender, so it cannot be typed in wrong or spoofed.
- **Email from the mailbox you already have.** Any SMTP account, with a verification email you design in the dashboard.
- **SMS without a provider bill.** Send from an Android phone's SIM, let users text you a code, or plug in the SMS provider you already pay for.
- **Yours.** One Node process and one SQLite file. No per-verification pricing, no user data leaving your server.

## Features

| | |
|---|---|
| **Many apps per server** | Websites, web apps, mobile apps and backend services, each with its own keys, OTP rules, email design, widget look and webhook |
| **Per-app OTP rules** | Code length 4, 6 or 8, expiry, resend cooldown and limit, wrong-attempt limit, recipient lockout |
| **REST API and SDKs** | Secret-key API with Node, PHP and Python SDKs, OpenAPI 3.1 spec, signed webhooks with replay protection |
| **Drop-in widget** | For sites without a backend, styled per app with a live editor, survives theme and Elementor styles |
| **Integrations** | WordPress and WooCommerce plugin, Shopify connector, Wix, Webflow, Squarespace, Framer, Elementor and BigCommerce embeds, Slack, Discord and Telegram alerts, Zapier, Make and n8n |
| **MCP server** | Claude, Cursor and other MCP clients can send and check codes, list verifications and tune rules, scoped to one app |
| **Deployment audit** | A GitHub Action and CLI that checks a live server's HTTPS, headers, key and origin boundaries and OTP rules |
| **Dashboard** | Verification log, locked recipients, verified users with CSV export, branding, two-factor sign-in, sessions and an audit log |
| **Hardened** | Hashed keys, encrypted secrets, constant-time code checks, per-IP and per-recipient limits, SSRF guards, strict CSP |

## Quick start

```bash
git clone https://github.com/aijacob/berthpass && cd berthpass
npm install
cp .env.example .env        # Windows PowerShell: Copy-Item .env.example .env
npm start
```

The first start prints three things once: a dashboard password (unless you set `ADMIN_PASSWORD`), and the public and secret keys for a starter app. Copy the secret key into your app's server environment. It is never shown again; berthpass keeps only a hash.

With the default `DRY_RUN=true` nothing is sent. Codes print in the terminal and on the dashboard's Channels page, so you can build your integration before setting up any channel.

- Dashboard: `http://localhost:8787/admin`
- Widget demo: `http://localhost:8787/demo`
- Tests: `npm test` boots real servers and runs 27 end-to-end checks
- Audit a deployment: `npm run audit -- https://otp.yourdomain.com`

## Use it from your app

### Node

```js
import { Berthpass } from './sdk/node/berthpass.mjs';

const berthpass = new Berthpass({ baseUrl: 'https://otp.yourdomain.com', secretKey: process.env.BERTHPASS_SECRET_KEY });

// 1. Send a code. Pass the end user's IP so rate limits apply per person.
const v = await berthpass.send({ channel: 'email', to: 'user@example.com', ref: 'user_42', ip: req.ip });

// 2. Check what the user typed
const r = await berthpass.check({ id: v.id, code: req.body.code });
if (r.valid) {
  // mark the user verified
} else if (r.reason === 'wrong_code') {
  // r.attemptsLeft tells you how many tries remain
}
```

### PHP

```php
require 'sdk/php/Berthpass.php';
$berthpass = new Berthpass('https://otp.yourdomain.com', getenv('BERTHPASS_SECRET_KEY'));

$v = $berthpass->send(['channel' => 'sms', 'to' => '+971501234567', 'ref' => 'user_42', 'ip' => $_SERVER['REMOTE_ADDR']]);
$r = $berthpass->check(['id' => $v['id'], 'code' => $_POST['code']]);
if ($r['valid']) { /* mark the user verified */ }
```

### Python

```python
from berthpass import Berthpass  # sdk/python/berthpass.py
berthpass = Berthpass("https://otp.yourdomain.com", os.environ["BERTHPASS_SECRET_KEY"])

v = berthpass.send("email", to="user@example.com", ref="user_42")
r = berthpass.check(user_input, id=v["id"])
```

### cURL

```bash
curl -X POST https://otp.yourdomain.com/api/v1/verifications \
  -H "Authorization: Bearer $BERTHPASS_SECRET_KEY" -H "Content-Type: application/json" \
  -d '{"channel":"email","to":"user@example.com","ref":"user_42"}'

curl -X POST https://otp.yourdomain.com/api/v1/verifications/check \
  -H "Authorization: Bearer $BERTHPASS_SECRET_KEY" -H "Content-Type: application/json" \
  -d '{"id":"vf_...","code":"123456"}'
```

### Inbound channels (free WhatsApp)

When WhatsApp or SMS runs in inbound mode, `send` returns a short `code`, the prefilled `message` and a deep `link`. Show the code and a button with the link in your app. The user taps it, presses send in WhatsApp, and berthpass receives the message from Meta's webhook. You learn about it from a `verification.verified` webhook, or by polling `GET /api/v1/verifications/:id`. The verified phone number is the sender's real WhatsApp number, so it cannot be spoofed by typing.

```json
{ "id": "vf_...", "status": "pending", "mode": "inbound", "code": "K7Q3PX",
  "message": "Verify my number for Acme: K7Q3PX",
  "link": "https://wa.me/971500000000?text=Verify%20my%20number%20for%20Acme%3A%20K7Q3PX",
  "number": "+971500000000", "expiresAt": 1765372800000 }
```

## API reference

All server endpoints take `Authorization: Bearer sk_...` and JSON bodies.

| Method | Path | Body | Notes |
|---|---|---|---|
| POST | `/api/v1/verifications` | `channel`, `to`, `ref`, `metadata`, `ip`, `userAgent` | `to` is optional for inbound modes. `ref` is your own user id. `metadata` is any JSON object under 2 KB. Returns `201`. |
| POST | `/api/v1/verifications/check` | `id` or `to`, plus `code` | Always `200` for a known verification. Read `valid`. |
| GET | `/api/v1/verifications/:id` | | Status. Includes the verified recipient once done. |
| POST | `/api/v1/verifications/:id/resend` | | New code, same request. Honours the resend cooldown. |
| POST | `/api/v1/verifications/:id/cancel` | | Stops a pending request. |
| POST | `/api/v1/token/verify` | `token`, `consume` | Checks a widget token. `consume: true` makes it single use. |
| GET | `/api/v1/app` | | The app this key belongs to: name, platform, channels, OTP rules and email design. |
| PATCH | `/api/v1/app` | `settings`, `email` | Change OTP rules and the email design (used by the WordPress plugin). |
| POST | `/api/v1/app/email-preview` | `email` | Render the verification email with a sample code. |
| POST | `/mcp` | JSON-RPC 2.0 | Model Context Protocol over HTTP. See [MCP](#mcp). |
| GET | `/openapi.json` | | OpenAPI 3.1 description of everything above. No key needed. |

Check responses:

```json
{ "valid": true,  "status": "verified", "to": "user@example.com", "ref": "user_42", "metadata": {}, "token": "bp1..." }
{ "valid": false, "status": "pending",  "reason": "wrong_code", "attemptsLeft": 3 }
{ "valid": false, "status": "blocked",  "reason": "blocked" }
{ "valid": false, "status": "expired",  "reason": "expired" }
```

The full schema is in [`public/openapi.json`](public/openapi.json), served at `/openapi.json` for Postman, Insomnia and code generators.

Errors use HTTP status codes with `{ "error": "...", "reason": "..." }`. Reasons you can branch on: `invalid_key`, `browser_blocked`, `ip_not_allowed`, `invalid_channel`, `channel_unavailable`, `invalid_to`, `disposable_email`, `country_blocked`, `invalid_metadata`, `rate_limited` (with `Retry-After`), `resend_cooldown`, `max_sends`, `delivery_failed`, `not_found`.

## Apps and OTP rules

One berthpass server holds as many apps as you need. Each app has a platform (website, web app, mobile app or backend service), an optional URL, its own channels, keys, webhook, widget look, email design and rules. Create one per product so logs, users and limits stay apart.

**Apps > General** follows the layout most OTP plugins use:

| Setting | Range | What it does |
|---|---|---|
| OTP length | 4, 6, 8 digits | Digits in emailed and texted codes |
| OTP expiry | 1 to 60 min | Codes stop working after this |
| Resend cooldown | 10 to 600 s | Wait before a new code can be sent |
| Inbound code expiry | 2 to 60 min | Time to send the WhatsApp or SMS code |
| Max wrong attempts | 1 to 10 | Wrong codes before the request is blocked |
| Lockout duration | 0 to 1440 min | The recipient cannot get or check codes for this long after a block. 0 turns it off |
| Block resend after | 0 to 20 | Resends per request, 0 means no limit (hourly caps still apply) |

Locked recipients show on **Verifications**, where you can lift a lock. The same rules can be changed by the WordPress plugin, `PATCH /api/v1/app`, or the `update_otp_rules` MCP tool. New apps start from the `OTP_*` and `LOCKOUT_MINUTES` environment values.

<p align="center"><img src="assets/screens/verifications.png" alt="Verifications page: searchable log of every code request with channel, status and attempts, and the locked recipients list" width="100%"></p>

<p align="center"><img src="assets/screens/apps.png" alt="Apps page: every app as a card with its platform, URL, channels and key hint, filterable by platform" width="100%"></p>

<p align="center"><img src="assets/screens/app-general.png" alt="App General tab: status switch, channel cards, OTP configuration, security and lockout, how it works and security notes" width="100%"></p>

**Apps > Email customize** edits the verification email: colour band or plain header, brand colour, logo, subject, heading, greeting, message, code label, footer and copyright, with `{app}`, `{code}`, `{minutes}` and `{year}`. The preview shows it the way an inbox does, on desktop or mobile width, and you can send a test.

<p align="center"><img src="assets/screens/email-designer.png" alt="Email customize tab with an inbox-style live preview of the verification email" width="100%"></p>

## Integrations

Open **Integrations** in the dashboard, pick the app, then a platform. Every setup screen fills in that app's keys.

| Platform | How it connects |
|---|---|
| WordPress and WooCommerce | Plugin in `wordpress/berthpass-woocommerce` (also downloadable from the dashboard). Adds the code step to My Account registration and wp-login.php, refuses registration on the server unless that browser confirmed that exact email, and edits OTP rules and the email design from WordPress. |
| Shopify | A Custom Liquid block on the register page (`integrations/shopify/berthpass-register.liquid`) gates the form and locks the confirmed email into it. A custom app plus a signed `customers/create` webhook to `/integrations/shopify/<app id>` lets berthpass tag every new customer `berthpass-verified` or `berthpass-unverified` through the Admin API. |
| Wix, Webflow, Squarespace, Framer, Elementor, BigCommerce | Embed snippets with platform steps. Origins the widget was refused on are listed with an Allow button. Wildcards take one `*` in the first label, such as `https://*.yourdomain.com` or `https://yourname-*.filesusr.com`; a bare `*` on shared hosts like filesusr.com, myshopify.com or vercel.app is refused because it would let every other site there use your widget. |
| MCP | `POST /mcp` speaks the Model Context Protocol over HTTP with the app's secret key. Tools: send, check, get, resend, cancel, list verifications, get the app and change OTP rules. `claude mcp add --transport http berthpass https://otp.yourdomain.com/mcp --header "Authorization: Bearer $BERTHPASS_SECRET_KEY"` |
| REST API | OpenAPI 3.1 spec at `/openapi.json` for Postman, Insomnia and code generators. |
| Slack, Discord, Telegram | Each verified user posts one line to your channel. Codes are never included. |
| Zapier, Make, n8n | Point the app webhook at a catch hook. |
| Next.js, Laravel, Django, mobile apps | SDK snippets. Mobile apps call your backend, which holds the secret key. |

<p align="center"><img src="assets/screens/integrations.png" alt="Integrations page: online stores, website builders, AI and API, team alerts, automation and code" width="100%"></p>

### WordPress and WooCommerce

Upload `wordpress/berthpass-woocommerce` as a zip (the dashboard also serves it at `/downloads/berthpass-woocommerce.zip`), activate it, paste your berthpass URL and an app's secret key under **WooCommerce > OTP Verification**, and turn it on. The plugin keeps the secret key on the server, adds the code step under the email field, re-checks on submit so skipping the script does not work, and only lets the exact verified address register. OTP rules and the email design are edited right in WordPress.

<p align="center"><img src="assets/screens/wordpress-plugin.png" alt="WordPress plugin settings: plugin status, connection, OTP configuration, security and lockout, forms, how it works and security notes" width="100%"></p>

<p align="center"><img src="assets/screens/wordpress-email.png" alt="WordPress plugin Email customize tab with a live preview of the verification email" width="100%"></p>

### Shopify

<img align="right" src="assets/screens/shopify-register.png" alt="Shopify-style register form with the email confirmed and locked" width="380">

Paste [`integrations/shopify/berthpass-register.liquid`](integrations/shopify/berthpass-register.liquid) into a Custom Liquid block on the customer register template. The form will not submit until the email is confirmed, and the confirmed address is written into the email field and locked. For a server-side check, create a custom app with `read_customers` and `write_customers`, add a Customer creation webhook pointing at `/integrations/shopify/<app id>`, and paste the token and signing secret into the dashboard. Each new customer is tagged `berthpass-verified` or `berthpass-unverified`.

Classic customer accounts only; Shopify's new customer accounts already confirm email with their own code.

<br clear="right">

### MCP

```bash
claude mcp add --transport http berthpass https://otp.yourdomain.com/mcp \
  --header "Authorization: Bearer $BERTHPASS_SECRET_KEY"
```

Cursor, VS Code and other clients take the same URL and header in `mcp.json`. Tools: `send_verification`, `check_verification`, `get_verification`, `resend_verification`, `cancel_verification`, `list_verifications`, `get_app` and `update_otp_rules`. The key scopes the agent to one app, and requests carrying a browser `Origin` header are refused.

<p align="center"><img src="assets/screens/mcp.png" alt="MCP setup screen in Integrations with the server URL and ready-made configs for Claude Code, Claude Desktop and Cursor" width="100%"></p>

## Deployment audit (GitHub Action)

berthpass ships with an audit that looks at a running server from the outside: HTTPS and HSTS, dashboard CSP and framing, keys refused from browsers and without auth, MCP and sign-in boundaries, oversized bodies, path traversal, a served `.env`, widget origin control and, with a secret key, the app's OTP rules. 25 checks, no dependencies.

```yaml
# .github/workflows/berthpass-audit.yml
name: berthpass audit
on:
  schedule: [{ cron: '0 6 * * 1' }]
  workflow_dispatch:
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: aijacob/berthpass@v1.2.0
        with:
          url: https://otp.yourdomain.com
          public-key: ${{ vars.BERTHPASS_PUBLIC_KEY }}
          secret-key: ${{ secrets.BERTHPASS_SECRET_KEY }}   # optional, read only
          fail-on: error                                     # or warning, never
```

Results land in the job summary and as annotations. Outputs: `passed`, `warnings`, `failed`. The same script runs locally:

```bash
npm run audit -- https://otp.yourdomain.com --public-key pk_... --secret-key sk_...
```

## Webhooks

Set an endpoint per app under **Apps > Webhook**. berthpass posts `verification.verified` each time a user confirms:

```json
{
  "id": "evt_...", "type": "verification.verified", "created": 1765372800,
  "app": { "id": "...", "name": "Acme" },
  "data": {
    "verification": { "id": "vf_...", "channel": "whatsapp", "mode": "inbound", "source": "api",
      "to": "+971501234567", "phone": "+971501234567", "email": null, "ref": "user_42", "metadata": null, "verified_at": "..." },
    "contact": { "name": null, "marketing_consent": false, "utm": { "source": null }, "verify_count": 1 }
  }
}
```

Every delivery carries `X-Berthpass-Signature: t=<unix time>,v1=<hex>`, an HMAC-SHA256 of `"<t>.<raw body>"` with the app's signing secret (`whsec_...`). Reject anything that fails or is older than five minutes. The SDKs do both:

```js
const event = Berthpass.verifyWebhook(rawBody, req.headers['x-berthpass-signature'], process.env.BERTHPASS_SIGNING_SECRET);
if (!event) return res.status(400).end();
```

```php
$event = Berthpass::verifyWebhook(file_get_contents('php://input'), $_SERVER['HTTP_X_BERTHPASS_SIGNATURE'] ?? '', getenv('BERTHPASS_SIGNING_SECRET'));
```

Webhooks to private, loopback or link-local addresses are refused, redirects are not followed, and failed deliveries retry twice.

## The drop-in widget

<img align="right" src="assets/screens/demo-mobile.png" alt="The widget on a phone, asking for an email address" width="220">

For sites without a backend, such as a WordPress landing page, paste the embed code from **Apps > Keys**:

```html
<div data-berthpass data-public-key="pk_..."></div>
<script src="https://otp.yourdomain.com/widget.js" async></script>
```

Add the site under **Apps > App and access > Widget origins**. The public key only works from those origins and only for the browser flow. When someone verifies, the page gets a `berthpass:verified` event with a signed token; check it on your server with `verifyToken` (single use) or `verifyTokenLocally` with the signing secret.

<br clear="right">

<p align="center"><img src="assets/screens/demo.jpg" alt="Widget demo page with the embed code, verified event log and the verification widget" width="100%"></p>

### Make it yours

Under **Apps > Widget** you style the widget with a live preview of every state (start, code entry, WhatsApp code, verified) on a light or dark page:

- Theme: match the visitor's device, light or dark
- Accent colour from presets or any hex value
- Corners: sharp, soft or round
- Surface: card, raised or flat (blends into your section)
- Font: your site's font, the system font, or serif titles
- Alignment and density
- Your logo, title, subtitle, button label and opt-in text

<p align="center"><img src="assets/screens/widget-editor.png" alt="Widget tab: appearance controls next to a live preview of each widget state" width="100%"></p>

**Apps > SMS and WhatsApp** sets the SMS text and the inbound message with live previews and an SMS part counter.

Any appearance setting can be overridden on one page with data attributes: `data-theme`, `data-accent`, `data-radius`, `data-surface`, `data-align`, `data-density`, `data-font`, `data-title`, `data-subtitle`, `data-button`. The widget also supports `data-channels`, `data-collect-name`, `data-consent`, `data-target-form`, `data-gate-form`, `data-fill-field` and `data-redirect`. `data-fill-field="#email"` writes the confirmed email or number into that field after verification and makes it read only, which is how the Shopify and BigCommerce setups keep the verified address and the account address the same. It uses no CSS variables, scopes every class under `bpass-`, and holds its layout against theme and Elementor kit styles.

## Security model

| Layer | What berthpass does |
|---|---|
| API keys | Secret keys are shown once, stored only as a peppered HMAC-SHA256 hash, and refused when sent from a browser. Roll a key and the old one dies at once. |
| Signing secrets | Encrypted at rest with AES-256-GCM. Revealing or rolling one asks for your password. |
| Network | Optional per-app IP allowlist for the API (single IPs or IPv4 CIDR). Widget origins enforced with CORS. |
| Codes | Never stored, only HMAC hashes compared in constant time. Wrong tries block a request (5 by default), lock the recipient for a set time, and are also capped per recipient per hour, so asking for a new code does not reset the odds. |
| Integrations | Shopify webhooks are HMAC checked and de-duplicated; Shopify tokens, webhook secrets and alert URLs are encrypted at rest and never returned. MCP and the API refuse any request carrying a browser Origin header. |
| Abuse | Limits per app per minute and per day, per end-user IP, and per recipient. Country allowlist for paid or SIM sends, disposable email block, widget honeypot, optional Cloudflare Turnstile. |
| Webhooks | Timestamped signatures with replay window, SSRF guard, no redirects. Meta and SMS gateway webhooks are signature checked. |
| Tokens | Signed, short lived (15 min), bound to the app, single use through the API. |
| Dashboard | scrypt password hash, optional TOTP two-factor, server-side sessions with idle and absolute timeouts, sign out other sessions, `__Host-` HttpOnly SameSite=Strict cookie on HTTPS, same-origin plus custom header required for every write, password re-entry for sensitive actions, sign-in rate limits. |
| Client IP | Rate limits use the socket address unless the request comes through a proxy on a private address, and `X-Forwarded-For` is read from the right, so forged headers cannot dodge per-IP limits. |
| Transport | The SDKs and the WordPress plugin refuse to send the secret key over plain http except to localhost, and the server warns at start-up when `PUBLIC_URL` is not https. |
| Audit | Sign-ins (including failures), key reveals and rolls, app changes, exports and deletions, with IP and time. |
| Headers | CSP, frame denial, HSTS on HTTPS, Permissions-Policy, no-store on sensitive responses. |

`APP_SECRET` peppers key hashes and encrypts secrets. If you do not set it, berthpass generates one in `DATA_DIR`. Back it up with the database; losing or changing it invalidates every API key, signing secret and two-factor setup.

Run berthpass behind HTTPS in production (Cloudflare, Caddy, Nginx or your host's proxy). `TRUST_PROXY=auto` (the default) reads `X-Forwarded-For` only when the request comes from a proxy on a private or loopback address, and reads it from the right, so visitors cannot forge their IP to dodge rate limits. Use `cloudflare` when Cloudflare connects to the origin directly and the origin is firewalled to Cloudflare's ranges.

## What "free" means for each channel

| Channel | Mode | Who pays | Notes |
|---|---|---|---|
| Email | `smtp` | Nobody | Your mailbox's sending limits apply. |
| WhatsApp | `inbound` (default) | Nobody | The user sends a prefilled code to your number. Inbound messages are not billed by Meta. |
| WhatsApp | `template` | You, per message | Classic "we send you a code". Meta bills authentication templates per delivered message, by country. |
| SMS | `gateway` | Your mobile plan | Sent from your Android phone's SIM. Good for low volume. |
| SMS | `inbound` | The user's normal SMS rate | The user texts a code to your number. |
| SMS | `http` | Your provider | Plug in any SMS API you already pay for. |

Two honest caveats:

1. Since 1 October 2026 Meta charges for free-form replies (service messages) beyond 1,000 a month per number. berthpass never replies by default, so inbound verification stays free. Turn on `WA_REPLY_ON_VERIFY` only if you want a "you're verified" message and accept that.
2. Sending marketing or bulk SMS from a personal SIM can break your mobile operator's terms and local rules on commercial messaging. Use gateway mode for one-time codes to people who asked for them, keep `SMS_ALLOWED_COUNTRIES` tight, and move to `http` mode with a registered sender ID when volume grows.

## Set up the channels

Each channel shows its status on the dashboard's **Channels** page, with the exact webhook URL to paste and a test button. Restart after editing `.env`.

### Email

```ini
SMTP_HOST=smtp.zoho.com
SMTP_PORT=465
SMTP_SECURE=true
SMTP_USER=hello@yourdomain.com
SMTP_PASS=your-app-password
EMAIL_FROM="Your Brand <hello@yourdomain.com>"
```

Gmail uses `smtp.gmail.com:465` with an app password. Brevo uses `smtp-relay.brevo.com:587` with `SMTP_SECURE=false`. Set SPF and DKIM on your domain so codes land in the inbox.

### WhatsApp, inbound (free)

1. In [Meta for Developers](https://developers.facebook.com/) create an app of type Business, add the **WhatsApp** product and connect your business number.
2. Under WhatsApp > Configuration set the **Callback URL** to `https://otp.yourdomain.com/webhooks/whatsapp` and the **Verify token** to the same random string as `WA_VERIFY_TOKEN`. Subscribe to the `messages` field.
3. Copy the **App secret** from App settings > Basic into `WA_APP_SECRET`. Every webhook is checked against it.

```ini
WA_MODE=inbound
WA_BUSINESS_NUMBER=971500000000
WA_VERIFY_TOKEN=a-long-random-string
WA_APP_SECRET=your-meta-app-secret
```

### WhatsApp, template (paid)

Create an **Authentication** template with a copy-code button in WhatsApp Manager, then:

```ini
WA_MODE=template
WA_PHONE_NUMBER_ID=123456789012345
WA_ACCESS_TOKEN=permanent-system-user-token
WA_TEMPLATE_NAME=otp_code
WA_TEMPLATE_LANG=en_US
```

### SMS from your Android phone

1. Install **SMS Gateway for Android** from its [GitHub releases](https://github.com/capcom6/android-sms-gateway/releases) on a phone with an active SIM. Keep it charging and online.
2. In the app turn on **Cloud server** and copy the username and password it shows. Cloud mode works wherever berthpass is hosted. Local mode (`http://<phone-ip>:8080`) only works when berthpass runs on the same network.

```ini
SMS_MODE=gateway
SMS_GATEWAY_URL=https://api.sms-gate.app/3rdparty/v1
SMS_GATEWAY_USER=from-the-app
SMS_GATEWAY_PASS=from-the-app
SMS_ALLOWED_COUNTRIES=971
```

Codes sent from the widget include the Web OTP line (`@yourdomain.com #123456`), so Android Chrome offers one-tap autofill.

### SMS, inbound

Same app, but the user texts you. Register the webhook once:

```bash
curl -X POST -u USER:PASS -H "Content-Type: application/json" \
  -d '{"url":"https://otp.yourdomain.com/webhooks/sms","event":"sms:received"}' \
  https://api.sms-gate.app/3rdparty/v1/webhooks
```

```ini
SMS_MODE=inbound
SMS_INBOUND_NUMBER=+971500000000
SMS_WEBHOOK_SECRET=the-signing-key-set-in-the-app
```

berthpass checks the app's `X-Signature` and `X-Timestamp` headers. If you cannot set a signing key, use `SMS_WEBHOOK_TOKEN` and add `?token=...` to the webhook URL instead.

## Deploy

**Docker:**

```bash
docker build -t berthpass .
docker run -d --name berthpass -p 8787:8787 --env-file .env -v berthpass-data:/data berthpass
```

**Hostinger (Business or Cloud plans with Node.js apps).** Create a Node.js app from this repo, set the start command to `npm start`, add your `.env` values as environment variables, and point a subdomain like `otp.yourdomain.com` at it.

**Any VPS:** `npm ci --omit=dev`, then run `npm start` under PM2 or systemd behind Nginx or Caddy with HTTPS.

Keep `DATA_DIR` on persistent storage and back it up. It holds the SQLite database and, if you did not set one, the generated `APP_SECRET`.

## Tests

```bash
npm test
```

Boots real servers and runs 27 end-to-end checks: auth and CSRF, keys shown once, webhooks and replay windows, tokens, resend and lockout rules, WhatsApp and SMS inbound, IP allowlists, key rotation, the widget, the email designer, MCP, the Shopify connector, scoped wildcard origins, forged client IPs, two-factor sign-in, sessions, the deployment audit, and the PHP and Python SDKs. The WordPress plugin was tested on WordPress 7.2 with WooCommerce 11.3, and every dashboard screen passes axe WCAG 2 AA checks in light and dark mode.

## Project layout

```
src/                 server, API, dashboard API, channels, integrations, MCP
public/              dashboard, widget.js, demo page, OpenAPI spec, fonts and images
sdk/                 Node, PHP and Python clients
wordpress/           berthpass-woocommerce plugin
integrations/        Shopify Liquid snippet
scripts/audit.mjs    deployment audit (CLI and GitHub Action)
action.yml           GitHub Action definition
test/e2e.mjs         end-to-end tests
```

## Credits

- SMS sending and receiving relies on [SMS Gateway for Android](https://github.com/capcom6/android-sms-gateway) by capcom6 (Apache-2.0). WhatsApp uses Meta's official Cloud API.
- Type: [Plus Jakarta Sans](https://github.com/tokotype/PlusJakartaSans) and [JetBrains Mono](https://github.com/JetBrains/JetBrainsMono), both SIL Open Font License, self hosted in `public/assets/fonts`.
- Photos in `public/assets/img/login.jpg` and `workspace.jpg` are from [Unsplash](https://unsplash.com) under the Unsplash License.

## License

MIT © Old Port Solutions LLC. Built by [Old Port](https://oldport.ae).
