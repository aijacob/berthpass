<?php
if (!defined('ABSPATH')) {
    exit;
}

/**
 * Sign-up forms: shows the code step, talks to berthpass through admin-ajax, and blocks
 * registration on the server unless this browser confirmed the exact email being registered.
 */
class Berthpass_WC_Front
{
    const COOKIE = 'berthpass_sid';
    const VERIFIED_TTL = 1800;

    public static function init()
    {
        $o = berthpass_wc_options();
        if (!$o['enabled']) {
            return;
        }
        add_action('wp_ajax_nopriv_berthpass_wc_send', array(__CLASS__, 'ajax_send'));
        add_action('wp_ajax_berthpass_wc_send', array(__CLASS__, 'ajax_send'));
        add_action('wp_ajax_nopriv_berthpass_wc_check', array(__CLASS__, 'ajax_check'));
        add_action('wp_ajax_berthpass_wc_check', array(__CLASS__, 'ajax_check'));

        if (in_array('woocommerce', $o['forms'], true)) {
            add_action('woocommerce_register_form', array(__CLASS__, 'box_woocommerce'));
            add_filter('woocommerce_process_registration_errors', array(__CLASS__, 'enforce_woocommerce'), 10, 4);
            add_action('woocommerce_created_customer', array(__CLASS__, 'done'), 10, 1);
            add_action('wp_enqueue_scripts', array(__CLASS__, 'assets_front'));
        }
        if (in_array('wordpress', $o['forms'], true)) {
            add_action('register_form', array(__CLASS__, 'box_wordpress'));
            add_filter('registration_errors', array(__CLASS__, 'enforce_wordpress'), 10, 3);
            add_action('register_new_user', array(__CLASS__, 'done'), 10, 1);
            add_action('login_enqueue_scripts', array(__CLASS__, 'assets'));
        }
    }

    // ---- Assets and markup ------------------------------------------------------------------------

    public static function assets_front()
    {
        if (function_exists('is_account_page') && is_account_page() && !is_user_logged_in()) {
            self::assets();
        }
    }

    public static function assets()
    {
        wp_enqueue_style('berthpass-wc-otp', BERTHPASS_WC_URL . 'assets/otp.css', array(), BERTHPASS_WC_VERSION);
        wp_enqueue_script('berthpass-wc-otp', BERTHPASS_WC_URL . 'assets/otp.js', array(), BERTHPASS_WC_VERSION, true);
        $app = get_transient('berthpass_wc_app');
        $s = is_array($app) && !empty($app['ok']) ? $app['app']['settings'] : array();
        wp_localize_script('berthpass-wc-otp', 'BERTHPASS_OTP', array(
            'ajax'       => admin_url('admin-ajax.php'),
            'nonce'      => wp_create_nonce('berthpass_wc_otp'),
            'codeLength' => (int) ($s['codeLength'] ?? 6),
            'i18n'       => array(
                'send'      => __('Send code', 'berthpass-wc'),
                'sending'   => __('Sending…', 'berthpass-wc'),
                'intro'     => __('We will email you a code to confirm this address.', 'berthpass-wc'),
                'sent'      => __('Enter the code we sent to %s', 'berthpass-wc'),
                'verify'    => __('Verify', 'berthpass-wc'),
                'resend'    => __('Send a new code', 'berthpass-wc'),
                'resendIn'  => __('New code in %ss', 'berthpass-wc'),
                'verified'  => __('Email verified', 'berthpass-wc'),
                'change'    => __('Change', 'berthpass-wc'),
                'needEmail' => __('Enter a valid email address first.', 'berthpass-wc'),
                'needCode'  => __('Confirm your email with the code before you register.', 'berthpass-wc'),
                'codeLabel' => __('Verification code', 'berthpass-wc'),
            ),
        ));
    }

    private static function box($emailSelector)
    {
        printf('<div class="bpass-step" data-bpass-email="%s" aria-live="polite"></div>', esc_attr($emailSelector));
        wp_nonce_field('berthpass_wc_register', 'berthpass_wc_register_nonce', false);
    }

    public static function box_woocommerce()
    {
        self::box('#reg_email');
    }

    public static function box_wordpress()
    {
        self::box('#user_email');
    }

    // ---- Browser session (a random id in an HttpOnly cookie) ---------------------------------------

    private static function sid($create = false)
    {
        $sid = isset($_COOKIE[self::COOKIE]) ? preg_replace('/[^a-f0-9]/', '', (string) $_COOKIE[self::COOKIE]) : '';
        if (strlen($sid) === 32) {
            return $sid;
        }
        if (!$create) {
            return '';
        }
        $sid = bin2hex(random_bytes(16));
        setcookie(self::COOKIE, $sid, array(
            'expires'  => time() + DAY_IN_SECONDS,
            'path'     => COOKIEPATH ?: '/',
            'domain'   => COOKIE_DOMAIN ?: '',
            'secure'   => is_ssl(),
            'httponly' => true,
            'samesite' => 'Lax',
        ));
        $_COOKIE[self::COOKIE] = $sid;
        return $sid;
    }

    private static function key($sid)
    {
        return 'berthpass_wc_' . substr(hash_hmac('sha256', $sid, wp_salt('nonce')), 0, 40);
    }

    private static function state($sid)
    {
        $s = $sid ? get_transient(self::key($sid)) : false;
        return is_array($s) ? $s : array();
    }

    private static function save_state($sid, $state)
    {
        set_transient(self::key($sid), $state, self::VERIFIED_TTL);
    }

    /**
     * Visitor IP for berthpass rate limits. Forwarding headers can be forged by the visitor, so they are only
     * read when the request reached PHP through a proxy on a private or loopback address, and X-Forwarded-For
     * is read from the right. Hosts with an unusual setup can override this with the berthpass_wc_client_ip filter.
     */
    private static function ip()
    {
        $peer = isset($_SERVER['REMOTE_ADDR']) ? (string) $_SERVER['REMOTE_ADDR'] : '';
        $ip = $peer;
        $public = function ($v) {
            return (bool) filter_var($v, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE);
        };
        if ($peer !== '' && !$public($peer) && !empty($_SERVER['HTTP_X_FORWARDED_FOR'])) {
            $hops = array_reverse(array_map('trim', explode(',', (string) $_SERVER['HTTP_X_FORWARDED_FOR'])));
            foreach ($hops as $hop) {
                if ($public($hop)) {
                    $ip = $hop;
                    break;
                }
            }
        }
        $ip = (string) apply_filters('berthpass_wc_client_ip', $ip);
        return filter_var($ip, FILTER_VALIDATE_IP) ? $ip : '';
    }

    private static function fail($message, $status = 400, $extra = array())
    {
        wp_send_json_error(array_merge(array('message' => $message), $extra), $status);
    }

    // ---- AJAX -------------------------------------------------------------------------------------

    public static function ajax_send()
    {
        if (!check_ajax_referer('berthpass_wc_otp', 'nonce', false)) {
            self::fail(__('This page expired. Reload it and try again.', 'berthpass-wc'), 403);
        }
        $email = sanitize_email(wp_unslash($_POST['email'] ?? ''));
        if (!is_email($email)) {
            self::fail(__('Enter a valid email address.', 'berthpass-wc'));
        }
        $email = strtolower($email);
        $sid   = self::sid(true);
        $state = self::state($sid);

        // Light per-browser cap on top of berthpass's own IP and address limits.
        $hour = floor(time() / HOUR_IN_SECONDS);
        $state['sends'] = (isset($state['hour']) && $state['hour'] == $hour) ? (int) $state['sends'] + 1 : 1;
        $state['hour']  = $hour;
        if ($state['sends'] > 8) {
            self::fail(__('Too many codes requested. Try again later.', 'berthpass-wc'), 429);
        }

        $client = berthpass_wc_client();
        $same = !empty($state['id']) && ($state['email'] ?? '') === $email && empty($state['verified']);
        $r = $same ? $client->resend($state['id']) : $client->send_email($email, self::ip(), 'wp-register');
        if ($same && $r['status'] === 410) {
            $r = $client->send_email($email, self::ip(), 'wp-register');
            $same = false;
        }
        if ($r['error']) {
            $state['unreachable'] = $r['status'] === 0;
            self::save_state($sid, $state);
            self::fail($r['error'], $r['status'] ?: 503, array('retryAfter' => (int) ($r['body']['retryAfter'] ?? 0)));
        }
        $state = array_merge($state, array(
            'id'       => $same ? $state['id'] : (string) $r['body']['id'],
            'email'    => $email,
            'verified' => false,
            'unreachable' => false,
        ));
        self::save_state($sid, $state);
        wp_send_json_success(array(
            'sentTo'     => (string) ($r['body']['sentTo'] ?? $email),
            'codeLength' => (int) ($r['body']['codeLength'] ?? 6),
            'resendIn'   => (int) ($r['body']['resendIn'] ?? 30),
        ));
    }

    public static function ajax_check()
    {
        if (!check_ajax_referer('berthpass_wc_otp', 'nonce', false)) {
            self::fail(__('This page expired. Reload it and try again.', 'berthpass-wc'), 403);
        }
        $sid   = self::sid();
        $state = self::state($sid);
        $code  = preg_replace('/\D/', '', (string) wp_unslash($_POST['code'] ?? ''));
        if (empty($state['id'])) {
            self::fail(__('Ask for a code first.', 'berthpass-wc'));
        }
        if (strlen($code) < 4 || strlen($code) > 8) {
            self::fail(__('Enter the code from the email.', 'berthpass-wc'));
        }
        $r = berthpass_wc_client()->check($state['id'], $code);
        if ($r['error']) {
            self::fail($r['error'], $r['status'] ?: 503);
        }
        $b = $r['body'];
        if (empty($b['valid'])) {
            $reason = (string) ($b['reason'] ?? '');
            $msg = $reason === 'wrong_code'
                ? (isset($b['attemptsLeft']) ? sprintf(_n('That code is not right. %d try left.', 'That code is not right. %d tries left.', (int) $b['attemptsLeft'], 'berthpass-wc'), (int) $b['attemptsLeft']) : __('That code is not right.', 'berthpass-wc'))
                : (string) ($b['message'] ?? __('That code can no longer be used. Ask for a new one.', 'berthpass-wc'));
            if (in_array($reason, array('blocked', 'locked', 'expired', 'canceled'), true)) {
                unset($state['id']);
                self::save_state($sid, $state);
            }
            self::fail($msg, 400, array('reason' => $reason));
        }
        // Trust only what berthpass says was verified.
        $state['verified'] = true;
        $state['email'] = strtolower((string) ($b['to'] ?? $state['email']));
        self::save_state($sid, $state);
        wp_send_json_success(array('email' => $state['email']));
    }

    // ---- Server-side enforcement -----------------------------------------------------------------

    private static function confirmed($email)
    {
        $state = self::state(self::sid());
        if (!empty($state['verified']) && ($state['email'] ?? '') === strtolower(trim((string) $email))) {
            return true;
        }
        $o = berthpass_wc_options();
        return $o['fail_open'] && !empty($state['unreachable']);
    }

    private static function message()
    {
        return __('Please confirm your email address with the code we send you before creating an account.', 'berthpass-wc');
    }

    public static function enforce_woocommerce($error, $username, $password, $email)
    {
        if (!self::confirmed($email)) {
            if (!is_wp_error($error)) {
                $error = new WP_Error();
            }
            $error->add('berthpass_unverified', self::message());
        }
        return $error;
    }

    public static function enforce_wordpress($errors, $login, $email)
    {
        if (!self::confirmed($email)) {
            $errors->add('berthpass_unverified', '<strong>' . esc_html__('Error:', 'berthpass-wc') . '</strong> ' . esc_html(self::message()));
        }
        return $errors;
    }

    public static function done($user_id)
    {
        update_user_meta($user_id, 'berthpass_email_verified_at', time());
        $sid = self::sid();
        if ($sid) {
            delete_transient(self::key($sid));
        }
    }
}
