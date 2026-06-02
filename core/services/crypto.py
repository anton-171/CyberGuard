import base64
import hashlib
import hmac
import os
from django.conf import settings
from cryptography.fernet import Fernet, InvalidToken


def get_server_secret() -> bytes:
    secret = getattr(settings, "SERVER_SECRET", None)
    if not secret:
        raise ValueError("SERVER_SECRET must be set in settings for keyed hashes")
    return secret.encode("utf-8")


def make_fingerprint(email: str) -> str:
    # fingerprint = keyed_hash(email, SERVER_SECRET)
    return hmac.new(get_server_secret(), email.encode("utf-8"), hashlib.sha256).hexdigest()


def slow_hash(value: str, salt: bytes = b"", iterations: int = None) -> str:
    if iterations is None:
        iterations = getattr(settings, "SLOW_HASH_ITERATIONS", 300000)
    if isinstance(value, str):
        value = value.encode("utf-8")
    if isinstance(salt, str):
        salt = salt.encode("utf-8")

    derived = hashlib.pbkdf2_hmac("sha256", value, salt, iterations, dklen=64)
    return derived.hex()


def derive_fernet_key(password: str, seed: str) -> bytes:
    if isinstance(seed, str):
        seed = seed.encode("utf-8")
    raw = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        seed,
        getattr(settings, "SLOW_HASH_ITERATIONS", 300000),
        dklen=32,
    )
    return base64.urlsafe_b64encode(raw)


def lock_email(email: str, key: bytes) -> str:
    token = Fernet(key).encrypt(email.encode("utf-8"))
    return token.decode("utf-8")


def unlock_email(token: str, key: bytes) -> str | None:
    try:
        return Fernet(key).decrypt(token.encode("utf-8")).decode("utf-8")
    except (InvalidToken, TypeError):
        return None


def encrypt_text(plaintext: str, key: bytes) -> str:
    return Fernet(key).encrypt(plaintext.encode("utf-8")).decode("utf-8")


def decrypt_text(token: str, key: bytes) -> str | None:
    try:
        return Fernet(key).decrypt(token.encode("utf-8")).decode("utf-8")
    except (InvalidToken, TypeError):
        return None


def generate_random_key() -> bytes:
    return Fernet.generate_key() # 32-byte URL-safe base64
