<?php
/**
 * berthpass PHP SDK. No dependencies beyond ext-curl and ext-json. PHP 7.4+.
 *
 *   require 'Berthpass.php';
 *   $berthpass = new Berthpass(getenv('BERTHPASS_URL'), getenv('BERTHPASS_SECRET_KEY'));
 *   $v = $berthpass->send(['channel' => 'email', 'to' => 'user@example.com', 'ref' => 'user_42']);
 *   $r = $berthpass->check(['id' => $v['id'], 'code' => $_POST['code']]);
 *   if ($r['valid']) { // mark the user verified }
 */
class BerthpassException extends Exception
{
    public $status;
    public $reason;
    public $body;

    public function __construct(string $message, int $status, ?array $body)
    {
        parent::__construct($message, $status);
        $this->status = $status;
        $this->reason = $body['reason'] ?? null;
        $this->body = $body;
    }
}

class Berthpass
{
    private $baseUrl;
    private $secretKey;
    private $timeout;

    public function __construct(string $baseUrl, string $secretKey, int $timeout = 15, bool $allowInsecure = false)
    {
        if (strpos($secretKey, 'sk_') !== 0) {
            throw new InvalidArgumentException('berthpass: secret key (sk_...) is required');
        }
        // The secret key travels in every request, so plain http is only accepted for local development.
        $scheme = strtolower((string) parse_url($baseUrl, PHP_URL_SCHEME));
        $host = strtolower((string) parse_url($baseUrl, PHP_URL_HOST));
        if ($scheme !== 'https' && !$allowInsecure && !in_array($host, ['localhost', '127.0.0.1', '[::1]', '::1'], true)) {
            throw new InvalidArgumentException('berthpass: use an https:// base URL (or pass allowInsecure: true for a trusted private network)');
        }
        $this->baseUrl = rtrim($baseUrl, '/');
        $this->secretKey = $secretKey;
        $this->timeout = $timeout;
    }

    public function request(string $method, string $path, ?array $body = null): array
    {
        $ch = curl_init($this->baseUrl . $path);
        curl_setopt_array($ch, [
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT => $this->timeout,
            CURLOPT_HTTPHEADER => [
                'Authorization: Bearer ' . $this->secretKey,
                'Content-Type: application/json',
                'User-Agent: berthpass-php/1.1',
            ],
        ]);
        if ($body !== null) {
            curl_setopt($ch, CURLOPT_POSTFIELDS, json_encode($body));
        }
        $raw = curl_exec($ch);
        if ($raw === false) {
            $err = curl_error($ch);
            curl_close($ch);
            throw new BerthpassException('berthpass: ' . $err, 0, null);
        }
        $status = curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        curl_close($ch);
        $json = json_decode($raw, true) ?: [];
        if ($status >= 400) {
            throw new BerthpassException($json['error'] ?? ('HTTP ' . $status), $status, $json);
        }
        return $json;
    }

    /** Start a verification. Keys: channel, to, ref, metadata, ip, userAgent. */
    public function send(array $params): array
    {
        return $this->request('POST', '/api/v1/verifications', $params);
    }

    /** Check a code. Keys: id (or to), code. Returns ['valid' => bool, 'status' => ...]. */
    public function check(array $params): array
    {
        return $this->request('POST', '/api/v1/verifications/check', $params);
    }

    public function get(string $id): array
    {
        return $this->request('GET', '/api/v1/verifications/' . rawurlencode($id));
    }

    public function resend(string $id): array
    {
        return $this->request('POST', '/api/v1/verifications/' . rawurlencode($id) . '/resend');
    }

    public function cancel(string $id): array
    {
        return $this->request('POST', '/api/v1/verifications/' . rawurlencode($id) . '/cancel');
    }

    /** Ask the server to check a widget token. Single use by default. */
    public function verifyToken(string $token, bool $consume = true): array
    {
        return $this->request('POST', '/api/v1/token/verify', ['token' => $token, 'consume' => $consume]);
    }

    /** Verify a widget token locally with the app's signing secret (whsec_...). Returns claims or null. */
    public static function verifyTokenLocally(string $token, string $signingSecret): ?array
    {
        $p = explode('.', $token);
        if (count($p) !== 3 || $p[0] !== 'bp1') {
            return null;
        }
        $sig = rtrim(strtr(base64_encode(hash_hmac('sha256', 'bp1.' . $p[1], $signingSecret, true)), '+/', '-_'), '=');
        if (!hash_equals($sig, $p[2])) {
            return null;
        }
        $claims = json_decode(base64_decode(strtr($p[1], '-_', '+/')), true);
        return ($claims && $claims['exp'] >= time()) ? $claims : null;
    }

    /** Verify a webhook. Pass the raw body and the X-Berthpass-Signature header. Returns the event array or null. */
    public static function verifyWebhook(string $rawBody, string $signatureHeader, string $signingSecret, int $tolerance = 300): ?array
    {
        $parts = [];
        foreach (explode(',', $signatureHeader) as $kv) {
            $pair = explode('=', trim($kv), 2);
            if (count($pair) === 2) {
                $parts[$pair[0]] = $pair[1];
            }
        }
        $t = isset($parts['t']) ? (int) $parts['t'] : 0;
        if (!$t || empty($parts['v1']) || abs(time() - $t) > $tolerance) {
            return null;
        }
        $expected = hash_hmac('sha256', $t . '.' . $rawBody, $signingSecret);
        if (!hash_equals($expected, $parts['v1'])) {
            return null;
        }
        return json_decode($rawBody, true);
    }
}
