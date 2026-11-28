"""PII helpers: keyed HMAC for matching, Fernet for at-rest encryption (stand-in for KMS envelope encryption)."""
import hashlib
import hmac

from cryptography.fernet import Fernet

from openresolve.config import settings

_fernet = Fernet(settings.fernet_key.encode())


def normalize_email(email: str) -> str:
    return email.strip().lower()


def email_hmac(email: str) -> bytes:
    return hmac.new(settings.hmac_key, normalize_email(email).encode(), hashlib.sha256).digest()


def encrypt(value: str | None) -> bytes | None:
    return None if value is None else _fernet.encrypt(value.encode())


def decrypt(token: bytes | None) -> str | None:
    return None if token is None else _fernet.decrypt(token).decode()
