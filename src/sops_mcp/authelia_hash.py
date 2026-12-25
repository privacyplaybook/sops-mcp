"""Authelia PBKDF2-SHA512 password hashing with adapted base64 encoding."""

import base64
import hashlib
import hmac
import os


def _adapted_b64encode(data: bytes) -> str:
    """Encode bytes using passlib's adapted base64 (no padding, + replaced with .)."""
    return base64.b64encode(data).decode().rstrip("=").replace("+", ".")


def generate_authelia_pbkdf2_hash(password: str) -> str:
    """Generate a PBKDF2-SHA512 hash in Authelia's expected format.

    Args:
        password: The plaintext password to hash.

    Returns:
        Hash string in format: $pbkdf2-sha512$310000$<salt_ab64>$<hash_ab64>
    """
    salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha512", password.encode(), salt, 310000, dklen=64)
    return f"$pbkdf2-sha512$310000${_adapted_b64encode(salt)}${_adapted_b64encode(dk)}"


# The most iterations verify_authelia_pbkdf2_hash will run. The count comes
# from the hash being checked, which may not be ours, so it is bounded:
# Authelia's own default is 310000.
MAX_VERIFY_ITERATIONS = 1_000_000

# The hash and salt sizes verify_authelia_pbkdf2_hash accepts. PBKDF2's cost
# grows with the derived length as well as the iterations, so the length
# is fixed at the 64 bytes Authelia and this module write, not taken from
# the hash being checked. The salt is different: PBKDF2 reads it once per
# 64-byte output block, not once per iteration, so its length barely
# changes the work. Its cap only bounds what is parsed, and sits well above
# any salt Authelia is configured with (its default is 16 bytes; its
# `crypto hash generate pbkdf2 --salt-size` writes larger ones on request).
HASH_BYTES = 64
MAX_SALT_BYTES = 1024


def _adapted_b64decode(text: str) -> bytes:
    """Invert :func:`_adapted_b64encode`."""
    padded = text.replace(".", "+") + "=" * (-len(text) % 4)
    return base64.b64decode(padded, validate=True)


def verify_authelia_pbkdf2_hash(password: str, encoded: str) -> bool | None:
    """Whether `encoded` is an Authelia PBKDF2-SHA512 hash of `password`.

    Returns None when it can't tell: the hash is not in the
    ``$pbkdf2-sha512$<iterations>$<salt>$<hash>`` form this module writes
    (a 64-byte hash, a salt of at most MAX_SALT_BYTES), or asks for more than
    MAX_VERIFY_ITERATIONS. The bounds keep a crafted value from making the
    check arbitrarily expensive.
    """
    try:
        lead, scheme, rounds, salt_text, hash_text = encoded.split("$")
    except ValueError:
        return None
    if lead or scheme != "pbkdf2-sha512" or not rounds.isdigit():
        return None
    iterations = int(rounds)
    if not 1 <= iterations <= MAX_VERIFY_ITERATIONS:
        return None
    try:
        salt = _adapted_b64decode(salt_text)
        expected = _adapted_b64decode(hash_text)
    except ValueError:
        return None
    if len(expected) != HASH_BYTES or len(salt) > MAX_SALT_BYTES:
        return None
    actual = hashlib.pbkdf2_hmac(
        "sha512", password.encode(), salt, iterations, dklen=HASH_BYTES
    )
    return hmac.compare_digest(actual, expected)
