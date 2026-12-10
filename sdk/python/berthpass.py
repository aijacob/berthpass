"""berthpass Python SDK. Standard library only, Python 3.8+.

    from berthpass import Berthpass
    berthpass = Berthpass(os.environ["BERTHPASS_URL"], os.environ["BERTHPASS_SECRET_KEY"])
    v = berthpass.send(channel="email", to="user@example.com", ref="user_42")
    r = berthpass.check(id=v["id"], code="123456")
    if r["valid"]:
        ...  # mark the user verified
"""
import base64
import hashlib
import hmac
import json
import time
import urllib.error
import urllib.parse
import urllib.request


class BerthpassError(Exception):
    def __init__(self, message, status, body=None):
        super().__init__(message)
        self.status = status
        self.body = body or {}
        self.reason = self.body.get("reason")


class Berthpass:
    def __init__(self, base_url, secret_key, timeout=15, allow_insecure=False):
        if not secret_key or not secret_key.startswith("sk_"):
            raise ValueError("berthpass: secret key (sk_...) is required")
        # The secret key travels in every request, so plain http is only accepted for local development.
        parts = urllib.parse.urlparse(base_url)
        if parts.scheme != "https" and not allow_insecure and parts.hostname not in ("localhost", "127.0.0.1", "::1"):
            raise ValueError("berthpass: use an https:// base URL (or pass allow_insecure=True for a trusted private network)")
        self.base_url = base_url.rstrip("/")
        self.secret_key = secret_key
        self.timeout = timeout

    def request(self, method, path, body=None):
        data = None if body is None else json.dumps({k: v for k, v in body.items() if v is not None}).encode()
        req = urllib.request.Request(self.base_url + path, data=data, method=method, headers={
            "Authorization": "Bearer " + self.secret_key,
            "Content-Type": "application/json",
            "User-Agent": "berthpass-python/1.1",
        })
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as res:
                return json.loads(res.read() or b"{}")
        except urllib.error.HTTPError as e:
            try:
                payload = json.loads(e.read() or b"{}")
            except ValueError:
                payload = {}
            raise BerthpassError(payload.get("error", "HTTP %s" % e.code), e.code, payload) from None

    def send(self, channel, to=None, ref=None, metadata=None, ip=None, user_agent=None):
        """Start a verification. channel: 'email', 'whatsapp' or 'sms'."""
        return self.request("POST", "/api/v1/verifications", {
            "channel": channel, "to": to, "ref": ref, "metadata": metadata, "ip": ip, "userAgent": user_agent,
        })

    def check(self, code, id=None, to=None):
        """Check a code by verification id or destination. Returns {'valid': bool, 'status': ...}."""
        return self.request("POST", "/api/v1/verifications/check", {"id": id, "to": to, "code": code})

    def get(self, id):
        return self.request("GET", "/api/v1/verifications/" + urllib.parse.quote(id))

    def resend(self, id):
        return self.request("POST", "/api/v1/verifications/" + urllib.parse.quote(id) + "/resend")

    def cancel(self, id):
        return self.request("POST", "/api/v1/verifications/" + urllib.parse.quote(id) + "/cancel")

    def verify_token(self, token, consume=True):
        return self.request("POST", "/api/v1/token/verify", {"token": token, "consume": consume})

    @staticmethod
    def verify_token_locally(token, signing_secret):
        """Check a widget token with the app's signing secret (whsec_...). Returns claims or None."""
        parts = str(token or "").split(".")
        if len(parts) != 3 or parts[0] != "bp1":
            return None
        expected = base64.urlsafe_b64encode(
            hmac.new(signing_secret.encode(), ("bp1." + parts[1]).encode(), hashlib.sha256).digest()
        ).rstrip(b"=").decode()
        if not hmac.compare_digest(expected, parts[2]):
            return None
        claims = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
        return claims if claims.get("exp", 0) >= time.time() else None

    @staticmethod
    def verify_webhook(raw_body, signature_header, signing_secret, tolerance=300):
        """Verify the X-Berthpass-Signature header. raw_body is the exact request body string."""
        parts = dict(p.strip().split("=", 1) for p in str(signature_header or "").split(",") if "=" in p)
        try:
            t = int(parts.get("t", "0"))
        except ValueError:
            return None
        if not t or "v1" not in parts or abs(time.time() - t) > tolerance:
            return None
        expected = hmac.new(signing_secret.encode(), ("%d.%s" % (t, raw_body)).encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, parts["v1"]):
            return None
        return json.loads(raw_body)
