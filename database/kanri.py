"""
========================================================
KAGAMI (鏡) - Japanese Cyberpunk Password Intelligence Platform
========================================================

database/kanri.py

管理 KANRI - "Management"

This module is the ONLY place in the project that talks directly to
SQLite. Every other module (especially modules/kiroku.py, the Password
History Manager) calls into these functions rather than opening its
own database connections.

Responsibilities:
    - Creating the database file and the password_history table.
    - Opening/closing SQLite connections safely.
    - Inserting new password history records.
    - Checking for password reuse via SHA-256 fingerprint lookup.
    - Reading history records back as clean Python dictionaries.
    - Deleting single records or the entire history.
    - Computing aggregate statistics for the dashboard.

Security note:
    This module NEVER stores or even receives a plaintext password.
    It only ever stores a SHA-256 fingerprint (for fast reuse checks)
    and a bcrypt hash (for secure, salted storage), plus metadata.
"""

import sqlite3
import os
from datetime import datetime

# ------------------------------------------------------------------
# Database location
# ------------------------------------------------------------------
# The database file lives at the project root, matching the folder
# structure: KAGAMI/database.db
DB_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "database.db"
)


# ------------------------------------------------------------------
# get_connection()
# ------------------------------------------------------------------
def get_connection():
    """
    Opens and returns a new SQLite connection to the KAGAMI database.

    The connection uses sqlite3.Row as its row_factory so that query
    results can be easily converted into dictionaries elsewhere in
    this module.

    Returns:
        sqlite3.Connection: An open connection to database.db.

    Raises:
        sqlite3.Error: If the connection cannot be established.
    """
    try:
        connection = sqlite3.connect(DB_PATH)
        connection.row_factory = sqlite3.Row
        # Enforce foreign key constraints if any are added later.
        connection.execute("PRAGMA foreign_keys = ON;")
        return connection
    except sqlite3.Error as exc:
        raise sqlite3.Error(f"Failed to connect to database: {exc}")


# ------------------------------------------------------------------
# init_db()
# ------------------------------------------------------------------
def init_db():
    """
    Initializes the KAGAMI database. Creates the password_history
    table if it does not already exist. Safe to call multiple times
    (idempotent) — this is called once on every app.py startup.

    Table schema:
        id                  INTEGER PRIMARY KEY AUTOINCREMENT
        sha256_fingerprint  TEXT NOT NULL, UNIQUE   (for reuse detection)
        bcrypt_hash         TEXT NOT NULL            (secure storage)
        score               INTEGER NOT NULL         (0-100)
        strength            TEXT NOT NULL            (Weak/Medium/Strong/etc.)
        entropy             REAL NOT NULL
        crack_time          TEXT NOT NULL
        created_at          TEXT NOT NULL             (ISO 8601 timestamp)

    Raises:
        sqlite3.Error: If table creation fails.
    """
    connection = None
    try:
        connection = get_connection()
        cursor = connection.cursor()

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS password_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                sha256_fingerprint TEXT NOT NULL UNIQUE,
                bcrypt_hash TEXT NOT NULL,
                score INTEGER NOT NULL,
                strength TEXT NOT NULL,
                entropy REAL NOT NULL,
                crack_time TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
        """)

        # Index on the fingerprint speeds up reuse-detection lookups,
        # which happen on every /analyze and /save-password request.
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_sha256_fingerprint
            ON password_history (sha256_fingerprint);
        """)

        connection.commit()

    except sqlite3.Error as exc:
        raise sqlite3.Error(f"Database initialization failed: {exc}")

    finally:
        if connection:
            connection.close()


# ------------------------------------------------------------------
# insert_password()
# ------------------------------------------------------------------
def insert_password(sha256_fingerprint, bcrypt_hash, score, strength, entropy, crack_time):
    """
    Inserts a new password history record into the database.

    Args:
        sha256_fingerprint (str): SHA-256 hex digest used for reuse detection.
        bcrypt_hash (str): Salted bcrypt hash used for secure storage.
        score (int): Overall risk score (0-100).
        strength (str): Strength label (e.g. "Strong").
        entropy (float): Calculated entropy in bits.
        crack_time (str): Human-readable estimated crack time.

    Returns:
        int: The auto-generated id of the newly inserted record.

    Raises:
        sqlite3.IntegrityError: If the fingerprint already exists (reuse).
        sqlite3.Error: For any other database failure.
    """
    connection = None
    try:
        connection = get_connection()
        cursor = connection.cursor()

        created_at = datetime.utcnow().isoformat()

        cursor.execute("""
            INSERT INTO password_history (
                sha256_fingerprint, bcrypt_hash, score,
                strength, entropy, crack_time, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?);
        """, (
            sha256_fingerprint, bcrypt_hash, score,
            strength, entropy, crack_time, created_at
        ))

        connection.commit()
        return cursor.lastrowid

    except sqlite3.IntegrityError as exc:
        # Raised specifically when sha256_fingerprint UNIQUE constraint
        # is violated, i.e. the password was already saved before.
        raise sqlite3.IntegrityError(f"Password fingerprint already exists: {exc}")

    except sqlite3.Error as exc:
        raise sqlite3.Error(f"Failed to insert password record: {exc}")

    finally:
        if connection:
            connection.close()


# ------------------------------------------------------------------
# password_exists_sha256()
# ------------------------------------------------------------------
def password_exists_sha256(sha256_fingerprint):
    """
    Checks whether a given SHA-256 fingerprint already exists in the
    password_history table. Used to detect password reuse WITHOUT
    ever touching the slower bcrypt hashes.

    Args:
        sha256_fingerprint (str): SHA-256 hex digest to look up.

    Returns:
        bool: True if the fingerprint already exists, False otherwise.

    Raises:
        sqlite3.Error: If the lookup query fails.
    """
    connection = None
    try:
        connection = get_connection()
        cursor = connection.cursor()

        cursor.execute("""
            SELECT 1 FROM password_history
            WHERE sha256_fingerprint = ?
            LIMIT 1;
        """, (sha256_fingerprint,))

        result = cursor.fetchone()
        return result is not None

    except sqlite3.Error as exc:
        raise sqlite3.Error(f"Failed to check password reuse: {exc}")

    finally:
        if connection:
            connection.close()


# ------------------------------------------------------------------
# get_history()
# ------------------------------------------------------------------
def get_history():
    """
    Retrieves all password history records, most recent first.

    Note: The bcrypt_hash is intentionally excluded from the returned
    dictionaries. It is stored for secure record-keeping purposes only
    and should never be sent back to the frontend.

    Returns:
        list[dict]: A list of records, each shaped as:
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
        sqlite3.Error: If the query fails.
    """
    connection = None
    try:
        connection = get_connection()
        cursor = connection.cursor()

        cursor.execute("""
            SELECT id, sha256_fingerprint, score, strength,
                   entropy, crack_time, created_at
            FROM password_history
            ORDER BY created_at DESC;
        """)

        rows = cursor.fetchall()
        return [dict(row) for row in rows]

    except sqlite3.Error as exc:
        raise sqlite3.Error(f"Failed to retrieve history: {exc}")

    finally:
        if connection:
            connection.close()


# ------------------------------------------------------------------
# delete_history()
# ------------------------------------------------------------------
def delete_history():
    """
    Deletes ALL records from the password_history table.
    Use with caution — this cannot be undone.

    Returns:
        int: The number of rows deleted.

    Raises:
        sqlite3.Error: If the delete operation fails.
    """
    connection = None
    try:
        connection = get_connection()
        cursor = connection.cursor()

        cursor.execute("DELETE FROM password_history;")
        connection.commit()

        return cursor.rowcount

    except sqlite3.Error as exc:
        raise sqlite3.Error(f"Failed to clear history: {exc}")

    finally:
        if connection:
            connection.close()


# ------------------------------------------------------------------
# delete_single_record()
# ------------------------------------------------------------------
def delete_single_record(record_id):
    """
    Deletes a single password history record by its id.

    Args:
        record_id (int): The id of the record to delete.

    Returns:
        bool: True if a record was deleted, False if no matching id
              was found.

    Raises:
        sqlite3.Error: If the delete operation fails.
    """
    connection = None
    try:
        connection = get_connection()
        cursor = connection.cursor()

        cursor.execute("""
            DELETE FROM password_history WHERE id = ?;
        """, (record_id,))

        connection.commit()
        return cursor.rowcount > 0

    except sqlite3.Error as exc:
        raise sqlite3.Error(f"Failed to delete record {record_id}: {exc}")

    finally:
        if connection:
            connection.close()


# ------------------------------------------------------------------
# get_statistics()
# ------------------------------------------------------------------
def get_statistics():
    """
    Computes aggregate statistics across all saved password history
    records, used to populate the dashboard's statistics panel.

    Returns:
        dict: {
            "total_passwords": int,
            "average_score": float,
            "strong_percentage": float,   (score >= 61, i.e. Strong/Excellent)
            "weak_percentage": float,     (score <= 40, i.e. Very Weak/Weak)
            "reuse_attempts": int
        }

    Notes:
        - "reuse_attempts" counts how many times a duplicate
          sha256_fingerprint insert was rejected. Since duplicates are
          never actually stored (UNIQUE constraint), this counter is
          tracked in a separate lightweight table so it survives
          across requests and app restarts.

    Raises:
        sqlite3.Error: If the statistics query fails.
    """
    connection = None
    try:
        connection = get_connection()
        cursor = connection.cursor()

        # Ensure the reuse-attempt counter table exists. It is created
        # here (rather than in init_db) since it is an implementation
        # detail purely of the statistics feature.
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS reuse_attempts_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                attempted_at TEXT NOT NULL
            );
        """)

        cursor.execute("SELECT COUNT(*) AS total FROM password_history;")
        total_passwords = cursor.fetchone()["total"]

        cursor.execute("SELECT AVG(score) AS avg_score FROM password_history;")
        avg_row = cursor.fetchone()["avg_score"]
        average_score = round(avg_row, 2) if avg_row is not None else 0.0

        cursor.execute("""
            SELECT COUNT(*) AS strong_count FROM password_history
            WHERE score >= 61;
        """)
        strong_count = cursor.fetchone()["strong_count"]

        cursor.execute("""
            SELECT COUNT(*) AS weak_count FROM password_history
            WHERE score <= 40;
        """)
        weak_count = cursor.fetchone()["weak_count"]

        strong_percentage = round((strong_count / total_passwords) * 100, 2) if total_passwords else 0.0
        weak_percentage = round((weak_count / total_passwords) * 100, 2) if total_passwords else 0.0

        cursor.execute("SELECT COUNT(*) AS reuse_count FROM reuse_attempts_log;")
        reuse_attempts = cursor.fetchone()["reuse_count"]

        return {
            "total_passwords": total_passwords,
            "average_score": average_score,
            "strong_percentage": strong_percentage,
            "weak_percentage": weak_percentage,
            "reuse_attempts": reuse_attempts
        }

    except sqlite3.Error as exc:
        raise sqlite3.Error(f"Failed to compute statistics: {exc}")

    finally:
        if connection:
            connection.close()


# ------------------------------------------------------------------
# log_reuse_attempt()
# ------------------------------------------------------------------
def log_reuse_attempt():
    """
    Records that a password reuse attempt was blocked. Called by
    modules/kiroku.py whenever password_exists_sha256() returns True
    for a save attempt, so the dashboard's "Reuse Attempts" statistic
    stays accurate over time.

    Returns:
        None

    Raises:
        sqlite3.Error: If the logging insert fails.
    """
    connection = None
    try:
        connection = get_connection()
        cursor = connection.cursor()

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS reuse_attempts_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                attempted_at TEXT NOT NULL
            );
        """)

        cursor.execute("""
            INSERT INTO reuse_attempts_log (attempted_at) VALUES (?);
        """, (datetime.utcnow().isoformat(),))

        connection.commit()

    except sqlite3.Error as exc:
        raise sqlite3.Error(f"Failed to log reuse attempt: {exc}")

    finally:
        if connection:
            connection.close()
