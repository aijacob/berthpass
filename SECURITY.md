# Security policy

## Reporting a vulnerability

Please email **aijacob@oldport.ae** with the details and steps to reproduce. Do not open a public issue for security problems. You will get a reply within three working days, and a fix or a plan within fourteen.

## Supported versions

Only the latest release receives security fixes.

## Checking your own deployment

Run the bundled audit against your server, or add the GitHub Action to a scheduled workflow:

```bash
npm run audit -- https://otp.yourdomain.com --public-key pk_... --secret-key sk_...
```

See the "Security model" section of the README for what berthpass protects and how.
