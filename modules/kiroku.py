"""
========================================================
KAGAMI (鏡) - Japanese Cyberpunk Password Intelligence Platform
========================================================

modules/kiroku.py

記録 KIROKU - "Record"

The Password History Manager. KIROKU sits between the rest of the
application and database/kanri.py (the raw SQLite layer). It is
responsible for the business logic around saving, retrieving,
deleting, and reporting on password history - while guaranteeing that
a plaintext password NEVER reaches the database.

Security guarantee:
    Every password that passes through this module is immediately
    converted into two irreversible/one-way representations before
    anything is stored or compared:
        - A SHA-256 (HMAC-keyed) fingerprint (modules/kagi.py),
          used ONLY for fast, deterministic reuse detection.
        - A bcrypt hash (modules/kagi.py), used ONLY for secure,
          salted long-term storage.
    The plaintext password itself is discarded the moment this
    module finishes processing it and is never written to disk.

Public API (exact function names requested for this module):
    save_password(password, score, strength, entropy, crack_time) -> dict
    load_history()                                                -> list[dict]
    delete_history(record_id)                                     -> bool
    clear_history()                                                -> int
    reuse_detection(password)                                     -> bool
    statistics()                                                   -> dict

Compatibility shims (for app.py, generated earlier in this project):
    check_reuse(fingerprint)                                       -> bool
    save_entry(sha256_fingerprint, bcrypt_hash, score, strength,
               entropy, crack_time)                                -> int
    get_all_entries()                                              -> list[dict]
    delete_entry(record_id)                                        -> bool
    clear_all_entries()                                            -> int
    get_statistics()                                               -> dict

    app.py's routes call the lower-level, already-computed-hash
    versions of these operations (it computes the fingerprint and
    bcrypt hash itself via modules/kagi.py before calling into
    KIROKU). The shims above map those exact calls onto this
    module's spec-named functions so both integration styles work
    side by side without needing to modify app.py.
"""

from database import kanri
from modules import kagi


# ------------------------------------------------------------------
# save_password()
# ------------------------------------------------------------------
def save_password(password, score, strength, entropy, crack_time):
    """
    Saves a password's analysis metadata into the history database,
    after first checking for reuse.

    This is the fully self-contained entry point: given a raw
    plaintext password, it internally computes the SHA-256 fingerprint
    and bcrypt hash (via modules/kagi.py) and never persists the
    plaintext itself.

    Args:
        password (str): The plaintext password to save. Used only in
                         memory to derive the fingerprint and bcrypt
                         hash below - never stored directly.
        score (int): Overall security score (0-100).
        strength (str): Strength label (e.g. "Strong").
        entropy (float): Entropy in bits.
        crack_time (str): Human-readable estimated crack time.

    Returns:
        dict: {
            "success": bool,
            "reused": bool,
            "id": int | None,     # id of the new record, if saved
            "message": str
        }

    Raises:
        ValueError: If password is not a non-empty string.
        RuntimeError: If a database or hashing operation fails
                      unexpectedly.
    """
    if not password or not isinstance(password, str):
        raise ValueError("A non-empty 'password' string is required.")

    try:
        # Step 1: Derive the SHA-256 fingerprint for reuse detection.
        fingerprint = kagi.create_password_fingerprint(password)

        # Step 2: Reject immediately if this password has been saved before.
        if kanri.password_exists_sha256(fingerprint):
            _log_reuse_attempt_safely()
            return {
                "success": False,
                "reused": True,
                "id": None,
                "message": "This password has already been used. Reuse is not allowed."
            }

        # Step 3: Derive the secure bcrypt hash for long-term storage.
        bcrypt_hash = kagi.generate_bcrypt(password)

        # Step 4: Persist fingerprint + bcrypt hash + metadata only.
        new_id = kanri.insert_password(
            sha256_fingerprint=fingerprint,
            bcrypt_hash=bcrypt_hash,
            score=score,
            strength=strength,
            entropy=entropy,
            crack_time=crack_time
        )

        return {
            "success": True,
            "reused": False,
            "id": new_id,
            "message": "Password saved securely."
        }

    except ValueError:
        raise
    except Exception as exc:
        raise RuntimeError(f"Failed to save password: {exc}")


# ------------------------------------------------------------------
# load_history()
# ------------------------------------------------------------------
def load_history():
    """
    Retrieves the full password history, most recent first.

    Note: bcrypt hashes are never included in the returned records
    (database/kanri.py already excludes them at the query level) -
    only the SHA-256 fingerprint and non-sensitive metadata are
    returned.

    Returns:
        list[dict]: Each record shaped as:
            {
                "id": int,
                "sha256_fingerprint": str,
                "score": int,
                "strength": str,
                "entropy": float,
                "crack_time": str,
                "created_at": str
            }

    Raises:
        RuntimeError: If the database query fails.
    """
    try:
        return kanri.get_history()
    except Exception as exc:
        raise RuntimeError(f"Failed to load password history: {exc}")


# ------------------------------------------------------------------
# delete_history()
# ------------------------------------------------------------------
def delete_history(record_id):
    """
    Deletes a single password history record by its database id.

    Args:
        record_id (int): The id of the record to delete.

    Returns:
        bool: True if a record was deleted, False if no matching id
              was found.

    Raises:
        RuntimeError: If the delete operation fails.
    """
    try:
        return kanri.delete_single_record(record_id)
    except Exception as exc:
        raise RuntimeError(f"Failed to delete record {record_id}: {exc}")


# ------------------------------------------------------------------
# clear_history()
# ------------------------------------------------------------------
def clear_history():
    """
    Deletes ALL password history records. Use with caution - this
    cannot be undone.

    Returns:
        int: The number of records deleted.

    Raises:
        RuntimeError: If the clear operation fails.
    """
    try:
        return kanri.delete_history()
    except Exception as exc:
        raise RuntimeError(f"Failed to clear password history: {exc}")


# ------------------------------------------------------------------
# reuse_detection()
# ------------------------------------------------------------------
def reuse_detection(password):
    """
    Checks whether a given plaintext password has already been saved
    to the history database, WITHOUT saving it or logging a reuse
    attempt. Used for read-only reuse previews (e.g. as part of live
    /analyze results, before the user decides to save).

    Internally derives the SHA-256 fingerprint (never the bcrypt
    hash) to perform this check, since fingerprint comparison is fast
    and bcrypt is deliberately slow and unsuited for lookups.

    Args:
        password (str): The plaintext password to check.

    Returns:
        bool: True if this password has already been saved before,
              False otherwise.

    Raises:
        ValueError: If password is not a non-empty string.
        RuntimeError: If the database lookup fails.
    """
    if not password or not isinstance(password, str):
        raise ValueError("A non-empty 'password' string is required.")

    try:
        fingerprint = kagi.create_password_fingerprint(password)
        return kanri.password_exists_sha256(fingerprint)
    except ValueError:
        raise
    except Exception as exc:
        raise RuntimeError(f"Failed to check password reuse: {exc}")


# ------------------------------------------------------------------
# statistics()
# ------------------------------------------------------------------
def statistics():
    """
    Retrieves aggregate statistics across all saved password history
    records, for the dashboard's statistics panel.

    Returns:
        dict: {
            "total_passwords": int,
            "average_score": float,
            "strong_percentage": float,
            "weak_percentage": float,
            "reuse_attempts": int
        }

    Raises:
        RuntimeError: If the statistics query fails.
    """
    try:
        return kanri.get_statistics()
    except Exception as exc:
        raise RuntimeError(f"Failed to compute statistics: {exc}")


# ------------------------------------------------------------------
# Internal helper: safe reuse-attempt logging
# ------------------------------------------------------------------
def _log_reuse_attempt_safely():
    """
    Logs a blocked reuse attempt via database/kanri.py, swallowing any
    logging failure so that a statistics-logging problem never blocks
    the more important job of telling the user their password was
    rejected as a duplicate.

    Returns:
        None
    """
    try:
        kanri.log_reuse_attempt()
    except Exception:
        # Statistics logging is best-effort; a failure here must not
        # prevent the reuse rejection from being reported to the user.
        pass


# ------------------------------------------------------------------
# Compatibility shims for app.py (generated earlier in this project)
# ------------------------------------------------------------------
def check_reuse(fingerprint):
    """
    Compatibility shim for app.py, which calls
    `kiroku.check_reuse(fingerprint)` with an ALREADY-COMPUTED
    SHA-256 fingerprint (app.py calls modules/kagi.py itself before
    reaching this function), rather than a raw password.

    Note: app.py calls this same function both from the read-only
    /analyze route (to preview reuse status) and from the
    /save-password route (as a pre-check before saving). Since a
    reuse attempt is only truly "logged" here rather than in
    save_password(), every detected reuse via this shim increments
    the reuse-attempt counter, including /analyze previews. This is a
    reasonable approximation for the current implementation; a future
    revision might separate "preview" from "attempted save" more
    strictly.

    Args:
        fingerprint (str): A pre-computed SHA-256 fingerprint.

    Returns:
        bool: True if the fingerprint already exists in history.

    Raises:
        RuntimeError: If the database lookup fails.
    """
    try:
        exists = kanri.password_exists_sha256(fingerprint)
        if exists:
            _log_reuse_attempt_safely()
        return exists
    except Exception as exc:
        raise RuntimeError(f"Failed to check password reuse: {exc}")


def save_entry(sha256_fingerprint, bcrypt_hash, score, strength, entropy, crack_time):
    """
    Compatibility shim for app.py, which calls
    `kiroku.save_entry(sha256_fingerprint=..., bcrypt_hash=..., ...)`
    with an ALREADY-COMPUTED fingerprint and bcrypt hash (app.py
    calls modules/kagi.py itself before reaching this function, and
    has already confirmed via check_reuse() that the password is not
    a duplicate).

    Args:
        sha256_fingerprint (str): Pre-computed SHA-256 fingerprint.
        bcrypt_hash (str): Pre-computed bcrypt hash.
        score (int): Overall security score (0-100).
        strength (str): Strength label.
        entropy (float): Entropy in bits.
        crack_time (str): Human-readable estimated crack time.

    Returns:
        int: The id of the newly inserted record.

    Raises:
        RuntimeError: If the insert operation fails.
    """
    try:
        return kanri.insert_password(
            sha256_fingerprint=sha256_fingerprint,
            bcrypt_hash=bcrypt_hash,
            score=score,
            strength=strength,
            entropy=entropy,
            crack_time=crack_time
        )
    except Exception as exc:
        raise RuntimeError(f"Failed to save password entry: {exc}")


def get_all_entries():
    """
    Compatibility shim for app.py, which calls
    `kiroku.get_all_entries()`.

    Returns:
        list[dict]: Identical to load_history().
    """
    return load_history()


def delete_entry(record_id):
    """
    Compatibility shim for app.py, which calls
    `kiroku.delete_entry(entry_id)`.

    Args:
        record_id (int): The id of the record to delete.

    Returns:
        bool: Identical to delete_history(record_id).
    """
    return delete_history(record_id)


def clear_all_entries():
    """
    Compatibility shim for app.py, which calls
    `kiroku.clear_all_entries()`.

    Returns:
        int: Identical to clear_history().
    """
    return clear_history()


def get_statistics():
    """
    Compatibility shim for app.py, which calls
    `kiroku.get_statistics()`.

    Returns:
        dict: Identical to statistics().
    """
    return statistics()
