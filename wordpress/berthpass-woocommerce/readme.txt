=== Berthpass OTP Verification for WooCommerce ===
Contributors: oldport
Tags: otp, email verification, woocommerce, registration, two-step
Requires at least: 6.0
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 1.2.2
License: MIT

Confirm a customer's email with a one-time code before the account is created. Uses your own berthpass server.

== Description ==

* Adds a code step to WooCommerce My Account registration and the WordPress sign-up page.
* Registration is refused on the server unless this browser confirmed the exact email being registered.
* Accounts created during checkout are not asked for a code. To ask everyone, turn off account creation at checkout in WooCommerce, Settings, Accounts & Privacy.
* OTP length, expiry, resend cooldown, wrong attempts, lockout and resend limit are edited here and saved to your berthpass app.
* Email customize tab with a live preview of the verification email.
* The secret key never reaches the browser. It can also live in wp-config.php:
  define('BERTHPASS_URL', 'https://otp.yourdomain.com');
  define('BERTHPASS_SECRET_KEY', 'sk_...');

== Installation ==

1. Upload the zip under Plugins, Add New, Upload Plugin, and activate.
2. Open WooCommerce, OTP Verification (Settings, OTP Verification without WooCommerce).
3. Paste your berthpass URL and the app's secret key, turn on Email OTP verification and save.

== Changelog ==

= 1.2.2 =
* The settings page says so when customers can create an account at checkout, where no code is asked for.

= 1.2.1 =
* Version aligned with berthpass 1.2.1. No plugin changes.

= 1.2.0 =
* First release. By Old Port, https://oldport.ae
