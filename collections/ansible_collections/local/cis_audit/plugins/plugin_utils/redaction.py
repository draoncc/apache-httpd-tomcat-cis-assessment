"""Masking of secrets in result records, before anything is written."""

import re

MASK = "***"
# password, keystorePass, certificateKeystorePassword, keyPassphrase, AJP
# secret / requiredSecret, and Tomcat's shutdown command.
_SECRET_NAME = re.compile(r"(pass|password|passphrase|secret)$|^shutdown$", re.I)


def is_secret_name(name):
    """Whether an attribute or evidence key of this name holds a secret."""
    return bool(_SECRET_NAME.search(name))


class Redactor:
    """Masks secret-named evidence keys and scrubs known secret values from
    every string, so a secret quoted in a message or error is masked too.

    `public` values (well-known defaults such as SHUTDOWN) are not secret.
    """

    def __init__(self, secrets=(), public=()):
        self._public = frozenset(public)
        values = {s for s in secrets if s and s not in self._public}
        # Longest first: a secret containing another is masked whole.
        self._secrets = sorted(values, key=len, reverse=True)

    def redact_record(self, rec):
        """`rec` with its evidence and message redacted."""
        return rec | {
            "evidence": self(rec["evidence"]),
            "message": self(rec["message"]),
        }

    def __call__(self, value):
        if isinstance(value, dict):
            return {
                key: self._mask(item) if is_secret_name(str(key)) else self(item)
                for key, item in value.items()
            }
        if isinstance(value, list | tuple):
            return [self(item) for item in value]
        if isinstance(value, str):
            for secret in self._secrets:
                value = value.replace(secret, MASK)
        return value

    def _mask(self, value):
        if value is None or (isinstance(value, str) and value in self._public):
            return value
        return MASK
