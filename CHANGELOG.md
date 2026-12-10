# Changelog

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
