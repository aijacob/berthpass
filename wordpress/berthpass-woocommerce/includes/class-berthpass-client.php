<?php
if (!defined('ABSPATH')) {
    exit;
}

/**
 * Minimal berthpass REST client over the WordPress HTTP API.
 * Every call is server to server with the secret key; nothing here runs in the browser.
 */
class Berthpass_WC_Client
{
    private $base;
    private $key;

    public function __construct($base, $key)
    {
        $this->base = untrailingslashit((string) $base);
        $this->key  = (string) $key;
    }

    public function ready()
    {
        return $this->base !== '' && preg_match('#^https?://#i', $this->base) && preg_match('/^sk_[A-Za-z0-9]{40}$/', $this->key);
    }

    /**
     * @return array{status:int, body:array, error:string}
     */
    public function request($method, $path, $body = null)
    {
        if (!$this->ready()) {
            return array('status' => 0, 'body' => array(), 'error' => __('berthpass is not connected yet.', 'berthpass-wc'));
        }
        $args = array(
            'method'      => $method,
            'timeout'     => 12,
            'redirection' => 0,
            'headers'     => array(
                'Authorization' => 'Bearer ' . $this->key,
                'Accept'        => 'application/json',
                'User-Agent'    => 'berthpass-woocommerce/' . BERTHPASS_WC_VERSION . '; ' . home_url('/'),
            ),
        );
        if ($body !== null) {
            $args['headers']['Content-Type'] = 'application/json';
            $args['body'] = wp_json_encode($body);
        }
        $res = wp_remote_request($this->base . $path, $args);
        if (is_wp_error($res)) {
            return array('status' => 0, 'body' => array(), 'error' => __('Could not reach the verification server. Try again in a moment.', 'berthpass-wc'));
        }
        $status = (int) wp_remote_retrieve_response_code($res);
        $json   = json_decode(wp_remote_retrieve_body($res), true);
        $json   = is_array($json) ? $json : array();
        $error  = $status >= 400 ? (string) ($json['error'] ?? __('Verification request failed.', 'berthpass-wc')) : '';
        return array('status' => $status, 'body' => $json, 'error' => $error);
    }

    public function send_email($email, $ip, $ref)
    {
        return $this->request('POST', '/api/v1/verifications', array('channel' => 'email', 'to' => $email, 'ip' => $ip, 'ref' => $ref, 'metadata' => array('site' => home_url('/'))));
    }

    public function resend($id)
    {
        return $this->request('POST', '/api/v1/verifications/' . rawurlencode($id) . '/resend', array());
    }

    public function check($id, $code)
    {
        return $this->request('POST', '/api/v1/verifications/check', array('id' => $id, 'code' => $code));
    }

    public function app()
    {
        return $this->request('GET', '/api/v1/app');
    }

    public function update_app($patch)
    {
        return $this->request('PATCH', '/api/v1/app', $patch);
    }

    public function email_preview($email)
    {
        return $this->request('POST', '/api/v1/app/email-preview', array('email' => $email));
    }
}
