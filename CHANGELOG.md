# Changelog

## Unreleased

- **Security:** `POST /api/v1/verifications/check` no longer returns `valid: true` for an address that was verified earlier when the code is wrong, empty or already used. It now answers `valid: false` with reason `already_used`. Update if you check codes by `to`.
- A malformed cookie gets a 401 instead of a server error.
- The WhatsApp webhook verify token is compared in constant time.
- WooCommerce plugin: the settings page says so when customers can create an account at checkout, where no code is asked for.

## 1.2.1

- Dashboard dialogs open at the top, keep keyboard focus inside and return it to the button that opened them.
- Integration dialogs no longer scroll sideways on phones.
- Channels cards reflow on tablet and laptop widths.
- The MCP setup shows the Claude Code command on three lines.
- Deployment audit BP15 now checks for a real 413 on an oversized body instead of accepting a 401.
- README shows every screenshot in the repo, with a dark-mode overview for GitHub's dark theme.

## 1.2.0

- Renamed to berthpass. Built by Old Port.
- Many apps per server, each with a platform type (website, web app, mobile app, backend service) and URL.
- Per-app OTP rules: code length 4, 6 or 8, expiry, resend cooldown and limit, wrong-attempt limit and recipient lockout, with a locked recipients list.
- Email designer with an inbox-style live preview, header styles, brand colour, every line editable, and test sends.
- Integrations page: WordPress and WooCommerce plugin, Shopify connector with customer tagging, embeds for Wix, Webflow, Squarespace, Framer, Elementor and BigCommerce, Slack, Discord and Telegram alerts, Zapier, Make and n8n.
- MCP server at `/mcp`, OpenAPI 3.1 spec at `/openapi.json`, app self-service endpoints at `/api/v1/app`.
- Deployment audit as a GitHub Action and CLI.
- Dashboard redesign with branding settings, self-hosted fonts, and WCAG 2 AA contrast and labels.
- Security: client IP read safely behind proxies, scoped wildcard origins, refused origins listed for one-click allow, SDKs and the WordPress plugin refuse plain http, 413 on oversized bodies, JSON bodies must be objects, demo page CSP, nodemailer 10.

## 1.1.0

- Hashed API keys, encrypted signing secrets, two-factor dashboard sign-in, sessions, audit log, IP allowlists, signed webhooks with replay protection, widget appearance editor and message templates.

## 1.0.0

- First release: email, WhatsApp and SMS one-time codes, widget, dashboard.
