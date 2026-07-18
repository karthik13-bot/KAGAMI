"""
========================================================
KAGAMI (鏡) - Japanese Cyberpunk Password Intelligence Platform
========================================================

modules/kagi.py

鍵 KAGI - "Key"

The Cryptography Engine. This is the ONLY module in the project that
performs hashing operations. It enforces a strict separation of
purpose between the two hash types KAGAMI uses:

    SHA-256 (keyed with HMAC) -> used ONLY to build a fast, deterministic
                                  "fingerprint" for password-reuse
                                  detection. It is NEVER used to store
                                  a password securely.

    bcrypt                    -> used ONLY for secure, salted password
                                  storage and verification. It is
                                  intentionally slow to resist brute
                                  force / offline cracking attempts.

Public API:
    generate_sha256(password)              -> plain SHA-256 hex digest
    create_password_fingerprint(password)  -> HMAC-SHA256 fingerprint
                                               (reuse-detection key)
    generate_bcrypt(password)              -> salted bcrypt hash
    verify_bcrypt(password, bcrypt_hash)   -> bool
    hash_password(password)                -> dict bundling both hashes
    verify_password(password, hash)        -> dict verification result

Compatibility shims (for app.py, generated earlier):
    generate_fingerprint(password)   -> alias of create_password_fingerprint
    generate_bcrypt_hash(password)   -> alias of generate_bcrypt
"""

import hashlib
import hmac
import secrets
import bcrypt

# ------------------------------------------------------------------
# HMAC pepper (server-side secret) for fingerprint generation
# ------------------------------------------------------------------
# The fingerprint is used purely for reuse-detection, so it MUST be
# deterministic (the same password always produces the same
# fingerprint). To avoid it being a "naked" SHA-256 digest (which
# would be directly rainbow-table-able), it is combined with a
# server-side pepper using HMAC. In production this pepper should be
# supplied via an environment variable (e.g. KAGAMI_PEPPER) and kept
# secret; a fixed fallback is provided here so the application runs
# out-of-the-box without additional configuration.
import os

_DEFAULT_PEPPER = "kagami-mirror-static-pepper-do-not-use-in-real-production"
PEPPER = os.environ.get("KAGAMI_PEPPER", _DEFAULT_PEPPER)


# ------------------------------------------------------------------
# generate_sha256()
# ------------------------------------------------------------------
def generate_sha256(password):
    """
    Generates a plain SHA-256 hex digest of the given password.

    This is a low-level helper. For actual reuse-detection lookups,
    use create_password_fingerprint() instead, which adds an HMAC
    pepper on top of this.

    Args:
        password (str): The plaintext password to hash. Encoded as
                         UTF-8 before hashing.

    Returns:
        str: 64-character lowercase hex SHA-256 digest.

    Raises:
        ValueError: If password is not a non-empty string.
        RuntimeError: If hashing fails unexpectedly.
    """
    _validate_password_input(password)

    try:
        return hashlib.sha256(password.encode("utf-8")).hexdigest()
    except Exception as exc:
        raise RuntimeError(f"Failed to generate SHA-256 hash: {exc}")


# ------------------------------------------------------------------
# create_password_fingerprint()
# ------------------------------------------------------------------
def create_password_fingerprint(password):
    """
    Creates the reuse-detection "fingerprint" for a password using
    HMAC-SHA256, keyed with a server-side pepper (PEPPER).

    This is deterministic (same password + same pepper = same
    fingerprint every time), which is required so that the database
    can perform a fast, direct lookup to detect password reuse -
    WITHOUT ever comparing bcrypt hashes.

    Args:
        password (str): The plaintext password to fingerprint. Encoded
                         as UTF-8 before hashing.

    Returns:
        str: 64-character lowercase hex HMAC-SHA256 digest.

    Raises:
        ValueError: If password is not a non-empty string.
        RuntimeError: If fingerprint generation fails unexpectedly.
    """
    _validate_password_input(password)

    try:
        fingerprint = hmac.new(
            key=PEPPER.encode("utf-8"),
            msg=password.encode("utf-8"),
            digestmod=hashlib.sha256
        ).hexdigest()
        return fingerprint
    except Exception as exc:
        raise RuntimeError(f"Failed to create password fingerprint: {exc}")


# ------------------------------------------------------------------
# generate_bcrypt()
# ------------------------------------------------------------------
def generate_bcrypt(password):
    """
    Generates a secure, salted bcrypt hash of the given password, for
    long-term secure storage.

    A fresh random salt is generated for every call (via
    bcrypt.gensalt()), so hashing the same password twice will
    produce two different bcrypt hashes. This is expected and correct
    - it is exactly why bcrypt hashes must NEVER be used for reuse
    detection (use create_password_fingerprint() for that instead).

    Args:
        password (str): The plaintext password to hash. Encoded as
                         UTF-8 before hashing.

    Returns:
        str: The bcrypt hash, decoded to a UTF-8 string for easy
             storage in SQLite as TEXT.

    Raises:
        ValueError: If password is not a non-empty string.
        RuntimeError: If bcrypt hashing fails unexpectedly.
    """
    _validate_password_input(password)

    try:
        salt = bcrypt.gensalt()
        hashed = bcrypt.hashpw(password.encode("utf-8"), salt)
        return hashed.decode("utf-8")
    except Exception as exc:
        raise RuntimeError(f"Failed to generate bcrypt hash: {exc}")


# ------------------------------------------------------------------
# verify_bcrypt()
# ------------------------------------------------------------------
def verify_bcrypt(password, bcrypt_hash):
    """
    Verifies a plaintext password against a previously generated
    bcrypt hash.

    Args:
        password (str): The plaintext password to verify.
        bcrypt_hash (str): The stored bcrypt hash to check against.

    Returns:
        bool: True if the password matches the hash, False otherwise.

    Raises:
        ValueError: If password or bcrypt_hash is missing/invalid.
        RuntimeError: If verification fails unexpectedly (e.g. the
                      stored hash is malformed).
    """
    _validate_password_input(password)

    if not bcrypt_hash or not isinstance(bcrypt_hash, str):
        raise ValueError("A valid bcrypt_hash string is required.")

    try:
        return bcrypt.checkpw(password.encode("utf-8"), bcrypt_hash.encode("utf-8"))
    except ValueError as exc:
        # bcrypt raises ValueError for malformed hash strings/salts.
        raise RuntimeError(f"Invalid bcrypt hash format: {exc}")
    except Exception as exc:
        raise RuntimeError(f"Failed to verify bcrypt hash: {exc}")


# ------------------------------------------------------------------
# hash_password()
# ------------------------------------------------------------------
def hash_password(password):
    """
    Convenience function that produces BOTH representations KAGAMI
    needs for a single password in one call: the HMAC-SHA256
    fingerprint (for reuse detection) and the bcrypt hash (for secure
    storage).

    Args:
        password (str): The plaintext password to process.

    Returns:
        dict: {
            "sha256_fingerprint": str,  # HMAC-SHA256 fingerprint
            "bcrypt_hash": str          # salted bcrypt hash
        }

    Raises:
        ValueError: If password is not a non-empty string.
        RuntimeError: If either hashing step fails unexpectedly.
    """
    _validate_password_input(password)

    fingerprint = create_password_fingerprint(password)
    bcrypt_hash = generate_bcrypt(password)

    return {
        "sha256_fingerprint": fingerprint,
        "bcrypt_hash": bcrypt_hash
    }


# ------------------------------------------------------------------
# verify_password()
# ------------------------------------------------------------------
def verify_password(password, hash):
    """
    General-purpose password verification against a stored bcrypt
    hash. Wraps verify_bcrypt() with a friendlier, dictionary-based
    result that is easier to consume from Flask routes.

    Args:
        password (str): The plaintext password to verify.
        hash (str): The stored bcrypt hash to verify against.

    Returns:
        dict: {
            "valid": bool,
            "message": str
        }

    Raises:
        ValueError: If password or hash is missing/invalid.
    """
    try:
        is_valid = verify_bcrypt(password, hash)
        return {
            "valid": is_valid,
            "message": (
                "Password matches the stored hash." if is_valid
                else "Password does not match the stored hash."
            )
        }
    except RuntimeError as exc:
        return {
            "valid": False,
            "message": f"Verification error: {exc}"
        }


# ------------------------------------------------------------------
# Internal validation helper
# ------------------------------------------------------------------
def _validate_password_input(password):
    """
    Validates that a password argument is a non-empty string before
    it is passed into any hashing function.

    Args:
        password (str): The value to validate.

    Raises:
        ValueError: If password is None, empty, or not a string.
    """
    if password is None or not isinstance(password, str) or len(password) == 0:
        raise ValueError("Password must be a non-empty string.")


# ------------------------------------------------------------------
# secure_compare()
# ------------------------------------------------------------------
def secure_compare(value_a, value_b):
    """
    Performs a constant-time string comparison to prevent timing
    attacks, useful when comparing two fingerprint strings directly
    (e.g. outside of a database query, such as in unit tests or
    in-memory checks).

    Args:
        value_a (str): First string to compare.
        value_b (str): Second string to compare.

    Returns:
        bool: True if the strings are identical, False otherwise.
    """
    if not isinstance(value_a, str) or not isinstance(value_b, str):
        return False

    return secrets.compare_digest(value_a, value_b)


# ------------------------------------------------------------------
# Compatibility shims for app.py (generated earlier in this project)
# ------------------------------------------------------------------
def generate_fingerprint(password):
    """
    Compatibility shim for app.py, which calls
    `kagi.generate_fingerprint(password)`.

    Args:
        password (str): The plaintext password to fingerprint.

    Returns:
        str: HMAC-SHA256 fingerprint, identical to
             create_password_fingerprint().
    """
    return create_password_fingerprint(password)


def generate_bcrypt_hash(password):
    """
    Compatibility shim for app.py, which calls
    `kagi.generate_bcrypt_hash(password)`.

    Args:
        password (str): The plaintext password to hash.

    Returns:
        str: Salted bcrypt hash, identical to generate_bcrypt().
    """
    return generate_bcrypt(password)
