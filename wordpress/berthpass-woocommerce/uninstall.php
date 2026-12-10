<?php
if (!defined('WP_UNINSTALL_PLUGIN')) {
    exit;
}
delete_option('berthpass_wc');
delete_transient('berthpass_wc_app');
