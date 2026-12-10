<?php
/**
 * Plugin Name:       Berthpass OTP Verification for WooCommerce
 * Plugin URI:        https://github.com/aijacob/berthpass
 * Description:       Confirms a customer's email with a one-time code before the account is created. Works with WooCommerce and the standard WordPress sign-up form, using your own berthpass server.
 * Version:           1.2.0
 * Requires at least: 6.0
 * Requires PHP:      7.4
 * Author:            Old Port
 * Author URI:        https://oldport.ae
 * License:           MIT
 * Text Domain:       berthpass-wc
 * WC requires at least: 7.0
 * WC tested up to:   9.9
 */

if (!defined('ABSPATH')) {
    exit;
}

define('BERTHPASS_WC_VERSION', '1.2.0');
define('BERTHPASS_WC_FILE', __FILE__);
define('BERTHPASS_WC_DIR', plugin_dir_path(__FILE__));
define('BERTHPASS_WC_URL', plugin_dir_url(__FILE__));

require_once BERTHPASS_WC_DIR . 'includes/class-berthpass-client.php';
require_once BERTHPASS_WC_DIR . 'includes/class-berthpass-admin.php';
require_once BERTHPASS_WC_DIR . 'includes/class-berthpass-front.php';

/**
 * Plugin options. The secret key can also come from wp-config.php:
 *   define('BERTHPASS_SECRET_KEY', 'sk_...');
 *   define('BERTHPASS_URL', 'https://otp.example.com');
 */
function berthpass_wc_options()
{
    $defaults = array(
        'enabled'   => false,
        'base_url'  => '',
        'secret'    => '',
        'forms'     => array('woocommerce', 'wordpress'),
        'fail_open' => false,
    );
    $o = get_option('berthpass_wc', array());
    $o = is_array($o) ? array_merge($defaults, $o) : $defaults;
    if (defined('BERTHPASS_URL') && BERTHPASS_URL) {
        $o['base_url'] = BERTHPASS_URL;
    }
    if (defined('BERTHPASS_SECRET_KEY') && BERTHPASS_SECRET_KEY) {
        $o['secret'] = BERTHPASS_SECRET_KEY;
    }
    $o['base_url'] = untrailingslashit((string) $o['base_url']);
    return $o;
}

function berthpass_wc_client()
{
    $o = berthpass_wc_options();
    return new Berthpass_WC_Client($o['base_url'], $o['secret']);
}

// Declare compatibility with WooCommerce order storage (the plugin never touches orders).
add_action('before_woocommerce_init', function () {
    if (class_exists('\Automattic\WooCommerce\Utilities\FeaturesUtil')) {
        \Automattic\WooCommerce\Utilities\FeaturesUtil::declare_compatibility('custom_order_tables', BERTHPASS_WC_FILE, true);
    }
});

add_filter('plugin_action_links_' . plugin_basename(__FILE__), function ($links) {
    array_unshift($links, '<a href="' . esc_url(Berthpass_WC_Admin::page_url()) . '">' . esc_html__('Settings', 'berthpass-wc') . '</a>');
    return $links;
});

Berthpass_WC_Admin::init();
Berthpass_WC_Front::init();
