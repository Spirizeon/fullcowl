from __future__ import annotations

import hashlib
import hmac

from fullcowl.github import verify_webhook


def test_webhook_signature():
    secret = "s3cret"
    body = b'{"action":"opened"}'
    digest = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    assert verify_webhook(secret, body, f"sha256={digest}")
    assert not verify_webhook(secret, body, f"sha256={digest[:-1]}0")
    assert not verify_webhook(secret, body, None)
