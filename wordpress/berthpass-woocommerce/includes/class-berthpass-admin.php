<?php
if (!defined('ABSPATH')) {
    exit;
}

/**
 * Settings screen: General (status, connection, OTP rules, lockout, forms) and Email customize.
 * OTP rules and the email design live on the berthpass server, so they are read from and saved to it over the API.
 */
class Berthpass_WC_Admin
{
    const SLUG = 'berthpass-otp';

    public static function init()
    {
        add_action('admin_menu', array(__CLASS__, 'menu'));
        add_action('admin_enqueue_scripts', array(__CLASS__, 'assets'));
        add_action('admin_post_berthpass_wc_save', array(__CLASS__, 'save_general'));
        add_action('admin_post_berthpass_wc_save_email', array(__CLASS__, 'save_email'));
        add_action('wp_ajax_berthpass_wc_preview', array(__CLASS__, 'ajax_preview'));
    }

    public static function cap()
    {
        return class_exists('WooCommerce') ? 'manage_woocommerce' : 'manage_options';
    }

    public static function page_url($tab = 'general')
    {
        $base = class_exists('WooCommerce') ? 'admin.php' : 'options-general.php';
        return add_query_arg(array('page' => self::SLUG, 'tab' => $tab), admin_url($base));
    }

    public static function menu()
    {
        $title = __('OTP Verification', 'berthpass-wc');
        if (class_exists('WooCommerce')) {
            add_submenu_page('woocommerce', $title, $title, self::cap(), self::SLUG, array(__CLASS__, 'render'));
        } else {
            add_options_page($title, $title, self::cap(), self::SLUG, array(__CLASS__, 'render'));
        }
    }

    public static function assets($hook)
    {
        if (strpos((string) $hook, self::SLUG) === false) {
            return;
        }
        wp_enqueue_style('berthpass-wc-admin', BERTHPASS_WC_URL . 'assets/admin.css', array(), BERTHPASS_WC_VERSION);
        wp_enqueue_script('berthpass-wc-admin', BERTHPASS_WC_URL . 'assets/admin.js', array(), BERTHPASS_WC_VERSION, true);
        wp_localize_script('berthpass-wc-admin', 'BERTHPASS_ADMIN', array(
            'ajax'  => admin_url('admin-ajax.php'),
            'nonce' => wp_create_nonce('berthpass_wc_preview'),
        ));
    }

    // ---- Saving -------------------------------------------------------------------------------

    private static function guard($action)
    {
        if (!current_user_can(self::cap())) {
            wp_die(esc_html__('You are not allowed to change these settings.', 'berthpass-wc'), 403);
        }
        check_admin_referer($action);
    }

    private static function back($tab, $msg, $type = 'success')
    {
        set_transient('berthpass_wc_notice_' . get_current_user_id(), array('msg' => $msg, 'type' => $type), 60);
        wp_safe_redirect(self::page_url($tab));
        exit;
    }

    public static function save_general()
    {
        self::guard('berthpass_wc_save');
        $p   = wp_unslash($_POST);
        $old = get_option('berthpass_wc', array());
        $old = is_array($old) ? $old : array();

        $url = esc_url_raw(trim((string) ($p['base_url'] ?? '')), array('http', 'https'));
        // The secret key goes with every request, so only local test servers may use plain http.
        $host = strtolower((string) wp_parse_url($url, PHP_URL_HOST));
        if ($url !== '' && strpos($url, 'https://') !== 0 && !in_array($host, array('localhost', '127.0.0.1', '::1', '[::1]'), true)) {
            self::back('general', __('Use an https:// address for berthpass so the secret key is never sent in clear text.', 'berthpass-wc'), 'error');
        }
        $secret = trim((string) ($p['secret'] ?? ''));
        if ($secret !== '' && !preg_match('/^sk_[A-Za-z0-9]{40}$/', $secret)) {
            self::back('general', __('That secret key does not look right. It starts with sk_ and has 40 more characters.', 'berthpass-wc'), 'error');
        }
        $forms = array_values(array_intersect(array('woocommerce', 'wordpress'), (array) ($p['forms'] ?? array())));
        $opts = array(
            'enabled'   => !empty($p['enabled']),
            'base_url'  => untrailingslashit($url),
            'secret'    => $secret !== '' ? $secret : (string) ($old['secret'] ?? ''),
            'forms'     => $forms,
            'fail_open' => !empty($p['fail_open']),
        );
        update_option('berthpass_wc', $opts, false);
        delete_transient('berthpass_wc_app');

        $client = berthpass_wc_client();
        if (!$client->ready()) {
            self::back('general', __('Settings saved. Add your berthpass URL and secret key to connect.', 'berthpass-wc'), 'warning');
        }
        if (isset($p['codeLength'])) {
            $settings = array();
            foreach (array('codeLength', 'expiryMinutes', 'resendCooldown', 'maxAttempts', 'lockoutMinutes', 'maxResends') as $k) {
                if (isset($p[$k]) && $p[$k] !== '') {
                    $settings[$k] = (int) $p[$k];
                }
            }
            $r = $client->update_app(array('settings' => $settings));
            if ($r['error']) {
                self::back('general', sprintf(__('Saved here, but berthpass refused the OTP rules: %s', 'berthpass-wc'), $r['error']), 'error');
            }
        } else {
            $r = $client->app();
            if ($r['error']) {
                self::back('general', sprintf(__('Settings saved, but the connection failed: %s', 'berthpass-wc'), $r['error']), 'error');
            }
        }
        self::back('general', __('Settings saved.', 'berthpass-wc'));
    }

    private static function email_fields()
    {
        return array('emailSubject', 'emailHeader', 'emailColor', 'emailHeading', 'emailGreeting', 'emailIntro', 'emailCodeLabel', 'emailFooter', 'emailCopyright');
    }

    private static function email_from_post($p)
    {
        $email = array();
        foreach (self::email_fields() as $k) {
            if (isset($p[$k])) {
                $email[$k] = sanitize_textarea_field((string) $p[$k]);
            }
        }
        if (isset($email['emailColor']) && !preg_match('/^#[0-9a-fA-F]{6}$/', $email['emailColor'])) {
            $email['emailColor'] = '';
        }
        return $email;
    }

    public static function save_email()
    {
        self::guard('berthpass_wc_save_email');
        $r = berthpass_wc_client()->update_app(array('email' => self::email_from_post(wp_unslash($_POST))));
        if ($r['error']) {
            self::back('email', $r['error'], 'error');
        }
        delete_transient('berthpass_wc_app');
        self::back('email', __('Email saved. New codes use this design right away.', 'berthpass-wc'));
    }

    public static function ajax_preview()
    {
        if (!current_user_can(self::cap()) || !check_ajax_referer('berthpass_wc_preview', 'nonce', false)) {
            wp_send_json_error(array('message' => __('Not allowed.', 'berthpass-wc')), 403);
        }
        $r = berthpass_wc_client()->email_preview(self::email_from_post(wp_unslash($_POST)));
        if ($r['error']) {
            wp_send_json_error(array('message' => $r['error']), 400);
        }
        wp_send_json_success(array('html' => (string) ($r['body']['html'] ?? ''), 'subject' => (string) ($r['body']['subject'] ?? ''), 'from' => isset($r['body']['from']) && is_array($r['body']['from']) ? array('name' => (string) $r['body']['from']['name'], 'email' => (string) $r['body']['from']['email']) : null));
    }

    // ---- Rendering ----------------------------------------------------------------------------

    private static function icon($name)
    {
        $paths = array(
            'mailcheck' => '<path d="M22 13V6a2 2 0 0 0-2-2H4a2 2 0 0 0-2 2v12c0 1.1.9 2 2 2h8"/><path d="m22 7-8.97 5.7a1.94 1.94 0 0 1-2.06 0L2 7"/><path d="m16 19 2 2 4-4"/>',
            'bolt'      => '<path d="M4 14a1 1 0 0 1-.78-1.63l9.9-10.2a.5.5 0 0 1 .86.46l-1.92 6.02A1 1 0 0 0 13 10h7a1 1 0 0 1 .78 1.63l-9.9 10.2a.5.5 0 0 1-.86-.46l1.92-6.02A1 1 0 0 0 11 14z"/>',
            'plug'      => '<path d="M12 22v-5"/><path d="M9 8V2"/><path d="M15 8V2"/><path d="M18 8v5a4 4 0 0 1-4 4h-4a4 4 0 0 1-4-4V8Z"/>',
            'grid'      => '<rect width="18" height="18" x="3" y="3" rx="2"/><path d="M7 7h.01M12 7h.01M17 7h.01M7 12h.01M12 12h.01M17 12h.01M7 17h.01M12 17h.01M17 17h.01"/>',
            'lock'      => '<rect width="18" height="11" x="3" y="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>',
            'form'      => '<rect width="18" height="18" x="3" y="3" rx="2"/><path d="M7 8h10"/><path d="M7 12h10"/><path d="M7 16h6"/>',
            'help'      => '<circle cx="12" cy="12" r="10"/><path d="M9.09 9a3 3 0 0 1 5.83 1c0 2-3 3-3 3"/><path d="M12 17h.01"/>',
            'shield'    => '<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/><path d="m9 12 2 2 4-4"/>',
            'check'     => '<path d="M20 6 9 17l-5-5"/>',
            'palette'   => '<circle cx="13.5" cy="6.5" r=".5" fill="currentColor"/><circle cx="17.5" cy="10.5" r=".5" fill="currentColor"/><circle cx="8.5" cy="7.5" r=".5" fill="currentColor"/><circle cx="6.5" cy="12.5" r=".5" fill="currentColor"/><path d="M12 2C6.5 2 2 6.5 2 12s4.5 10 10 10c.93 0 1.65-.75 1.65-1.69 0-.44-.18-.84-.44-1.13-.29-.29-.44-.65-.44-1.13a1.64 1.64 0 0 1 1.67-1.67h2c3.05 0 5.55-2.5 5.55-5.55C21.97 6.01 17.46 2 12 2z"/>',
            'note'      => '<path d="M15.5 3H5a2 2 0 0 0-2 2v14c0 1.1.9 2 2 2h14a2 2 0 0 0 2-2V8.5L15.5 3Z"/><path d="M15 3v6h6"/>',
            'save'      => '<path d="M15.2 3a2 2 0 0 1 1.4.6l3.8 3.8a2 2 0 0 1 .6 1.4V19a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2z"/><path d="M17 21v-7a1 1 0 0 0-1-1H8a1 1 0 0 0-1 1v7"/><path d="M7 3v4a1 1 0 0 0 1 1h7"/>',
        );
        return '<svg class="zi" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' . ($paths[$name] ?? '') . '</svg>';
    }

    private static function card_open($icon, $title, $desc = '')
    {
        echo '<section class="zc"><header class="zc-head"><span class="zchip">' . self::icon($icon) . '</span><div><h2>' . esc_html($title) . '</h2>';
        if ($desc) {
            echo '<p>' . wp_kses_post($desc) . '</p>';
        }
        echo '</div></header><div class="zc-body">';
    }

    private static function card_close()
    {
        echo '</div></section>';
    }

    private static function number($name, $label, $value, $min, $max, $suffix, $help, $disabled)
    {
        printf(
            '<div class="zf"><label for="z-%1$s">%2$s</label><div class="zsuffix"><input class="zi-in" type="number" id="z-%1$s" name="%1$s" value="%3$s" min="%4$d" max="%5$d"%8$s><span>%6$s</span></div><p class="zhelp">%7$s</p></div>',
            esc_attr($name), esc_html($label), esc_attr((string) $value), (int) $min, (int) $max, esc_html($suffix), esc_html($help), $disabled ? ' disabled' : ''
        );
    }

    private static function app_info()
    {
        $cached = get_transient('berthpass_wc_app');
        if (is_array($cached)) {
            return $cached;
        }
        $client = berthpass_wc_client();
        if (!$client->ready()) {
            return array('ok' => false, 'error' => '');
        }
        $r = $client->app();
        $info = $r['error'] ? array('ok' => false, 'error' => $r['error']) : array('ok' => true, 'app' => $r['body']);
        if ($info['ok']) {
            set_transient('berthpass_wc_app', $info, 5 * MINUTE_IN_SECONDS);
        }
        return $info;
    }

    public static function render()
    {
        if (!current_user_can(self::cap())) {
            return;
        }
        $o    = berthpass_wc_options();
        $tab  = (isset($_GET['tab']) && $_GET['tab'] === 'email') ? 'email' : 'general';
        $info = self::app_info();
        $app  = $info['ok'] ? $info['app'] : null;
        $live = $o['enabled'] && $app && !empty($app['active']);
        $notice = get_transient('berthpass_wc_notice_' . get_current_user_id());
        delete_transient('berthpass_wc_notice_' . get_current_user_id());

        echo '<div class="wrap bpass-admin"><h1 class="screen-reader-text">' . esc_html__('OTP Verification', 'berthpass-wc') . '</h1>';
        echo '<div class="zhero"><span class="zhero-icon">' . self::icon('mailcheck') . '</span><div><h2>' . esc_html__('OTP Verification for WooCommerce', 'berthpass-wc') . '</h2><p>' . esc_html__('Confirm a customer\'s email with a one-time code before the account is created', 'berthpass-wc') . '</p></div>';
        echo '<span class="zstatus' . ($live ? '' : ' off') . '"><i></i>' . ($live ? esc_html__('Active', 'berthpass-wc') : esc_html__('Inactive', 'berthpass-wc')) . '</span></div>';

        if ($notice) {
            echo '<div class="znotice ' . esc_attr($notice['type']) . '" role="status">' . esc_html($notice['msg']) . '</div>';
        }
        echo '<nav class="ztabs">';
        foreach (array('general' => __('General', 'berthpass-wc'), 'email' => __('Email customize', 'berthpass-wc')) as $k => $label) {
            printf('<a href="%s" class="%s">%s</a>', esc_url(self::page_url($k)), $tab === $k ? 'on' : '', esc_html($label));
        }
        echo '</nav>';

        if ($tab === 'email') {
            self::render_email($app, $info);
        } else {
            self::render_general($o, $app, $info);
        }
        echo '<p class="zby">berthpass by <a href="https://oldport.ae" target="_blank" rel="noopener">Old Port</a></p></div>';
    }

    private static function render_general($o, $app, $info)
    {
        $s = $app ? $app['settings'] : array('codeLength' => 6, 'expiryMinutes' => 5, 'resendCooldown' => 30, 'maxAttempts' => 5, 'lockoutMinutes' => 15, 'maxResends' => 3);
        $off = !$app;
        $hint = $o['secret'] ? 'sk_…' . substr($o['secret'], -4) : '';
        $fromConfig = defined('BERTHPASS_SECRET_KEY') && BERTHPASS_SECRET_KEY;

        echo '<div class="zgrid"><form class="zmain" method="post" action="' . esc_url(admin_url('admin-post.php')) . '">';
        wp_nonce_field('berthpass_wc_save');
        echo '<input type="hidden" name="action" value="berthpass_wc_save">';

        self::card_open('bolt', __('Plugin status', 'berthpass-wc'));
        echo '<div class="zrow"><div><h3>' . esc_html__('Email OTP verification', 'berthpass-wc') . '</h3><p>' . esc_html__('When on, new customers must enter the code we email them before their account is created.', 'berthpass-wc') . '</p></div>';
        echo '<label class="zswitch"><input type="checkbox" name="enabled" value="1" aria-label="' . esc_attr__('Email OTP verification', 'berthpass-wc') . '"' . checked($o['enabled'], true, false) . ' data-zstate><span></span></label><b class="zstate' . ($o['enabled'] ? ' on' : '') . '">' . ($o['enabled'] ? 'ON' : 'OFF') . '</b></div>';
        self::card_close();

        $pill = $app ? '<span class="zpill ok">' . esc_html(sprintf(__('Connected to %s', 'berthpass-wc'), $app['name'])) . '</span>' : ($info['error'] ? '<span class="zpill bad">' . esc_html($info['error']) . '</span>' : '<span class="zpill">' . esc_html__('Not connected', 'berthpass-wc') . '</span>');
        self::card_open('plug', __('Connection', 'berthpass-wc'), __('Your berthpass server and the secret key of the app this shop uses.', 'berthpass-wc'));
        echo '<div class="z2">';
        printf('<div class="zf"><label for="z-url">%s</label><input class="zi-in" id="z-url" name="base_url" type="url" placeholder="https://otp.yourdomain.com" value="%s"%s><p class="zhelp">%s</p></div>', esc_html__('berthpass URL', 'berthpass-wc'), esc_attr($o['base_url']), defined('BERTHPASS_URL') && BERTHPASS_URL ? ' readonly' : '', esc_html__('The address you open the berthpass dashboard on, without /admin.', 'berthpass-wc'));
        printf('<div class="zf"><label for="z-secret">%s</label><input class="zi-in mono" id="z-secret" name="secret" type="password" autocomplete="new-password" placeholder="%s"%s><p class="zhelp">%s</p></div>', esc_html__('Secret key', 'berthpass-wc'), esc_attr($hint ? sprintf(__('Saved, ending %s', 'berthpass-wc'), substr($hint, -4)) : 'sk_...'), $fromConfig ? ' disabled' : '', $fromConfig ? esc_html__('Set in wp-config.php with BERTHPASS_SECRET_KEY.', 'berthpass-wc') : esc_html__('From berthpass, Apps, Keys. Leave empty to keep the saved key.', 'berthpass-wc'));
        echo '</div><div class="zconn">' . $pill . '</div>';
        self::card_close();

        self::card_open('grid', __('OTP configuration', 'berthpass-wc'), $off ? __('Connect to berthpass to edit these. They are stored on your berthpass app.', 'berthpass-wc') : '');
        echo '<div class="z2"><div class="zf"><label for="z-len">' . esc_html__('OTP length', 'berthpass-wc') . '</label><select class="zi-in" id="z-len" name="codeLength"' . ($off ? ' disabled' : '') . '>';
        foreach (array(4, 6, 8) as $n) {
            printf('<option value="%1$d"%2$s>%3$s</option>', $n, selected((int) $s['codeLength'], $n, false), esc_html(sprintf(__('%d digits', 'berthpass-wc'), $n)));
        }
        echo '</select><p class="zhelp">' . esc_html__('Number of digits in the emailed code.', 'berthpass-wc') . '</p></div>';
        self::number('expiryMinutes', __('OTP expiry', 'berthpass-wc'), $s['expiryMinutes'], 1, 60, __('minutes', 'berthpass-wc'), __('Codes stop working after this long.', 'berthpass-wc'), $off);
        self::number('resendCooldown', __('Resend cooldown', 'berthpass-wc'), $s['resendCooldown'], 10, 600, __('seconds', 'berthpass-wc'), __('Wait before the customer can ask for a new code.', 'berthpass-wc'), $off);
        echo '</div>';
        self::card_close();

        self::card_open('lock', __('Security & lockout', 'berthpass-wc'));
        echo '<div class="z2">';
        self::number('maxAttempts', __('Max wrong attempts', 'berthpass-wc'), $s['maxAttempts'], 1, 10, __('attempts', 'berthpass-wc'), __('Wrong codes allowed before the code is blocked.', 'berthpass-wc'), $off);
        self::number('lockoutMinutes', __('Lockout duration', 'berthpass-wc'), $s['lockoutMinutes'], 0, 1440, __('minutes', 'berthpass-wc'), __('How long the email address is locked after a block. 0 turns it off.', 'berthpass-wc'), $off);
        self::number('maxResends', __('Block resend after', 'berthpass-wc'), $s['maxResends'], 0, 20, __('resends', 'berthpass-wc'), __('Resends allowed per code. 0 means no limit.', 'berthpass-wc'), $off);
        echo '<div class="zf"><label for="z-fail">' . esc_html__('If berthpass cannot be reached', 'berthpass-wc') . '</label><select class="zi-in" id="z-fail" name="fail_open"><option value="0"' . selected($o['fail_open'], false, false) . '>' . esc_html__('Block sign-up until it is back', 'berthpass-wc') . '</option><option value="1"' . selected($o['fail_open'], true, false) . '>' . esc_html__('Let customers sign up without a code', 'berthpass-wc') . '</option></select><p class="zhelp">' . esc_html__('Blocking is safer; allowing keeps sales moving during an outage.', 'berthpass-wc') . '</p></div>';
        echo '</div>';
        self::card_close();

        self::card_open('form', __('Where to ask for a code', 'berthpass-wc'));
        $forms = array('woocommerce' => array(__('WooCommerce My Account registration', 'berthpass-wc'), class_exists('WooCommerce')), 'wordpress' => array(__('WordPress registration (wp-login.php)', 'berthpass-wc'), (bool) get_option('users_can_register')));
        echo '<div class="zchecks">';
        foreach ($forms as $k => $f) {
            printf('<label class="zcheck"><input type="checkbox" name="forms[]" value="%1$s"%2$s><span><b>%3$s</b><em>%4$s</em></span></label>', esc_attr($k), checked(in_array($k, $o['forms'], true), true, false), esc_html($f[0]), $f[1] ? esc_html__('Available on this site', 'berthpass-wc') : esc_html__('Not active on this site', 'berthpass-wc'));
        }
        echo '</div>';
        if (class_exists('WooCommerce') && get_option('woocommerce_enable_signup_and_login_from_checkout') === 'yes') {
            echo '<div class="znotice warning">' . esc_html__('Customers can also create an account at checkout, and those accounts are not asked for a code. To ask everyone, turn that off in WooCommerce, Settings, Accounts & Privacy.', 'berthpass-wc') . '</div>';
        }
        self::card_close();

        echo '<div class="zactions"><button type="submit" class="zbtn">' . self::icon('save') . esc_html__('Save settings', 'berthpass-wc') . '</button></div></form>';

        echo '<aside class="zside">';
        self::card_open('help', __('How it works', 'berthpass-wc'));
        echo '<ol class="zlist"><li><span>1</span>' . esc_html__('The customer types their email on the sign-up form and taps Send code.', 'berthpass-wc') . '</li><li><span>2</span>' . esc_html(sprintf(__('berthpass emails a %d-digit code from your own mailbox.', 'berthpass-wc'), (int) $s['codeLength'])) . '</li><li><span>3</span>' . esc_html__('They enter it on the same page. The form unlocks once it matches.', 'berthpass-wc') . '</li><li><span>4</span>' . esc_html__('The account is created only for the address that was confirmed.', 'berthpass-wc') . '</li></ol>';
        self::card_close();
        self::card_open('shield', __('Security notes', 'berthpass-wc'));
        echo '<ul class="zlist ok">';
        foreach (array(
            __('The secret key stays on this server and is never sent to browsers.', 'berthpass-wc'),
            __('Checks run again on the server when the form is submitted, so skipping the script does not work.', 'berthpass-wc'),
            sprintf(__('%1$d wrong codes block the code%2$s.', 'berthpass-wc'), (int) $s['maxAttempts'], $s['lockoutMinutes'] ? sprintf(__(' and lock the address for %d min', 'berthpass-wc'), (int) $s['lockoutMinutes']) : ''),
            __('Each confirmation is tied to this browser and the exact address that was verified.', 'berthpass-wc'),
            __('Requests are rate limited per visitor IP and per email address.', 'berthpass-wc'),
        ) as $line) {
            echo '<li><span>' . self::icon('check') . '</span>' . esc_html($line) . '</li>';
        }
        echo '</ul>';
        self::card_close();
        echo '</aside></div>';
    }

    private static function render_email($app, $info)
    {
        if (!$app) {
            echo '<div class="znotice warning">' . esc_html($info['error'] ?: __('Connect to berthpass on the General tab first. The email design is stored on your berthpass app.', 'berthpass-wc')) . '</div>';
            return;
        }
        $e = $app['email'];
        $color = $e['emailColor'] ?: ($app['accent'] ?? '#4f46e5');
        echo '<div class="zgrid email"><form class="zmain" id="zemail" method="post" action="' . esc_url(admin_url('admin-post.php')) . '">';
        wp_nonce_field('berthpass_wc_save_email');
        echo '<input type="hidden" name="action" value="berthpass_wc_save_email">';

        self::card_open('palette', __('Header', 'berthpass-wc'));
        echo '<div class="z2"><div class="zf"><label for="z-hdr">' . esc_html__('Style', 'berthpass-wc') . '</label><select class="zi-in" id="z-hdr" name="emailHeader"><option value="band"' . selected($e['emailHeader'], 'band', false) . '>' . esc_html__('Colour band', 'berthpass-wc') . '</option><option value="plain"' . selected($e['emailHeader'], 'plain', false) . '>' . esc_html__('Plain', 'berthpass-wc') . '</option></select></div>';
        echo '<div class="zf"><label for="z-color">' . esc_html__('Brand colour', 'berthpass-wc') . '</label><div class="zcolor"><input type="color" id="z-color-pick" value="' . esc_attr($color) . '" aria-label="' . esc_attr__('Pick colour', 'berthpass-wc') . '"><input class="zi-in mono" id="z-color" name="emailColor" value="' . esc_attr($color) . '" maxlength="7"></div></div></div>';
        self::card_close();

        self::card_open('note', __('Content', 'berthpass-wc'), __('Placeholders: <code>{app}</code> <code>{code}</code> <code>{minutes}</code> <code>{year}</code>', 'berthpass-wc'));
        $fields = array(
            'emailSubject'   => array(__('Subject', 'berthpass-wc'), 'input'),
            'emailHeading'   => array(__('Heading', 'berthpass-wc'), 'input'),
            'emailGreeting'  => array(__('Greeting', 'berthpass-wc'), 'input'),
            'emailCodeLabel' => array(__('Code label', 'berthpass-wc'), 'input'),
            'emailIntro'     => array(__('Message', 'berthpass-wc'), 'textarea'),
            'emailFooter'    => array(__('Footer note', 'berthpass-wc'), 'textarea'),
            'emailCopyright' => array(__('Copyright line', 'berthpass-wc'), 'input'),
        );
        echo '<div class="z2">';
        foreach ($fields as $k => $f) {
            $wide = in_array($k, array('emailSubject', 'emailHeading', 'emailIntro', 'emailFooter', 'emailCopyright'), true);
            echo '<div class="zf' . ($wide ? ' wide' : '') . '"><label for="z-' . esc_attr($k) . '">' . esc_html($f[0]) . '</label>';
            if ($f[1] === 'textarea') {
                echo '<textarea class="zi-in" rows="3" id="z-' . esc_attr($k) . '" name="' . esc_attr($k) . '">' . esc_textarea((string) $e[$k]) . '</textarea>';
            } else {
                echo '<input class="zi-in" id="z-' . esc_attr($k) . '" name="' . esc_attr($k) . '" value="' . esc_attr((string) $e[$k]) . '">';
            }
            echo '</div>';
        }
        echo '</div>';
        self::card_close();
        echo '<div class="zactions"><button type="submit" class="zbtn">' . self::icon('save') . esc_html__('Save email', 'berthpass-wc') . '</button></div></form>';

        echo '<aside class="zside"><section class="zc zpreview"><div class="zinbox"><div class="zinbox-subj"><span id="zsubj"></span><span class="zchip-in">' . esc_html__('Inbox', 'berthpass-wc') . '</span></div><div class="zinbox-from"><img src="' . esc_url(BERTHPASS_WC_URL . 'assets/sender-avatar.jpg') . '" alt="" width="40" height="40"><div class="zwho"><div><b id="zfrom-name">' . esc_html($app['name']) . '</b> <span id="zfrom-mail">&lt;no-reply@example.com&gt;</span></div><div class="zto">' . esc_html__('to me', 'berthpass-wc') . '</div></div><span class="zwhen" id="zwhen"></span></div></div><div class="zframe"><iframe id="zmail" sandbox="allow-same-origin" title="' . esc_attr__('Email preview', 'berthpass-wc') . '"></iframe></div></section></aside></div>';
    }
}
