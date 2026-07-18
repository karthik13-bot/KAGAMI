"""
========================================================
KAGAMI (鏡) - Japanese Cyberpunk Password Intelligence Platform
========================================================

modules/kagami.py

鏡 KAGAMI - "Mirror"

The Password Analysis Engine. This module looks at a password the
way a mirror looks at you: it reflects back exactly what is strong
and what is weak about it.

This module is intentionally self-contained. It performs the full
analysis pipeline (checks, entropy, crack time, score, strength,
suggestions) using only the Python standard library:
    math, re, string, collections

Public API:
    analyze_password(password)  -> full analysis dict (see below)
    analyze(password)           -> checks dict only (compatibility
                                    shim so app.py's existing call
                                    `kagami.analyze(password)` keeps
                                    working unchanged)

analyze_password() returns:
    {
        "score": int,            # 0-100
        "strength": str,         # "Very Weak" / "Weak" / "Medium" /
                                  # "Strong" / "Excellent"
        "entropy": float,        # bits of entropy
        "crack_time": str,       # human-readable estimate
        "checks": dict,          # individual pass/fail checks
        "suggestions": list      # improvement suggestions
    }
"""

import math
import re
import string
from collections import Counter

# ------------------------------------------------------------------
# Static reference data
# ------------------------------------------------------------------

# A compact but representative list of extremely common passwords.
# Real-world breach dumps (e.g. RockYou) contain millions of entries;
# for this application we keep a curated high-frequency subset so
# detection stays fast and dependency-free.
COMMON_PASSWORDS = {
    "123456", "123456789", "qwerty", "password", "12345", "12345678",
    "111111", "1234567", "sunshine", "iloveyou", "admin", "welcome",
    "monkey", "login", "abc123", "starwars", "123123", "dragon",
    "passw0rd", "master", "hello", "freedom", "whatever", "qazwsx",
    "trustno1", "letmein", "football", "baseball", "shadow", "michael",
    "superman", "batman", "jennifer", "jordan", "hunter", "asdfgh",
    "123321", "666666", "1qaz2wsx", "qwertyuiop", "password1",
    "welcome1", "123qwe", "zaq12wsx", "changeme", "root", "toor",
    "administrator", "guest", "default", "letmein123", "password123"
}

# Rows of a standard QWERTY keyboard layout, used to detect patterns
# like "qwerty", "asdfgh", or "zxcvbn" typed in a straight line.
KEYBOARD_ROWS = [
    "`1234567890-=",
    "qwertyuiop[]\\",
    "asdfghjkl;'",
    "zxcvbnm,./"
]

# Minimum run length to flag a keyboard pattern or sequential run.
MIN_PATTERN_LENGTH = 4

# Special character set used for both detection and entropy pool size.
SPECIAL_CHARACTERS = "!@#$%^&*()-_=+[]{}|;:'\",.<>/?`~\\"


# ------------------------------------------------------------------
# calculate_entropy()
# ------------------------------------------------------------------
def calculate_entropy(password):
    """
    Mathematically estimates the entropy (in bits) of a password.

    The entropy formula used is:
        entropy = length * log2(pool_size)

    Where `pool_size` is the sum of the sizes of every character
    class actually present in the password (lowercase=26, uppercase=26,
    digits=10, special=len(SPECIAL_CHARACTERS)=~32). This is the
    standard "brute-force search space" approximation for entropy.

    Args:
        password (str): The password to evaluate.

    Returns:
        float: Estimated entropy in bits, rounded to 2 decimal places.
               Returns 0.0 for an empty password.
    """
    if not password:
        return 0.0

    pool_size = 0
    if any(c in string.ascii_lowercase for c in password):
        pool_size += 26
    if any(c in string.ascii_uppercase for c in password):
        pool_size += 26
    if any(c in string.digits for c in password):
        pool_size += 10
    if any(c in SPECIAL_CHARACTERS for c in password):
        pool_size += len(SPECIAL_CHARACTERS)
    if any(c.isspace() for c in password):
        pool_size += 1

    # Guard against a pool size of 0 (should not happen if password
    # is non-empty, but protects log2 from a math domain error).
    if pool_size == 0:
        pool_size = 1

    entropy = len(password) * math.log2(pool_size)
    return round(entropy, 2)


# ------------------------------------------------------------------
# estimate_crack_time()
# ------------------------------------------------------------------
def estimate_crack_time(entropy):
    """
    Estimates a realistic OFFLINE brute-force crack time based on
    entropy, assuming a determined attacker with modern GPU hardware.

    Assumption:
        10,000,000,000 (10 billion) guesses per second. This is a
        realistic figure for offline attacks against fast, unsalted
        hash functions using consumer-grade GPU clusters. It is a
        conservative "worst case" used for educational purposes; a
        password properly hashed with bcrypt (as KAGAMI stores it)
        would take vastly longer in practice.

    Average-case crack time is used: half of the full keyspace,
    i.e. seconds = (2^entropy) / (2 * guesses_per_second).

    Args:
        entropy (float): Entropy in bits, from calculate_entropy().

    Returns:
        str: Human-readable estimate, e.g. "3 hours", "412 years",
             "Instantly".
    """
    guesses_per_second = 10_000_000_000  # 10 billion guesses/sec

    total_combinations = 2 ** entropy
    seconds = total_combinations / (2 * guesses_per_second)

    return _format_seconds(seconds)


def _format_seconds(seconds):
    """
    Converts a number of seconds into a human-readable duration
    string (e.g. "5 minutes", "2.3 years", "centuries").

    Args:
        seconds (float): Duration in seconds.

    Returns:
        str: Human-readable duration.
    """
    if seconds < 1:
        return "Instantly"
    if seconds < 60:
        return f"{seconds:.1f} seconds"

    minutes = seconds / 60
    if minutes < 60:
        return f"{minutes:.1f} minutes"

    hours = minutes / 60
    if hours < 24:
        return f"{hours:.1f} hours"

    days = hours / 24
    if days < 30:
        return f"{days:.1f} days"

    months = days / 30
    if months < 12:
        return f"{months:.1f} months"

    years = days / 365
    if years < 100:
        return f"{years:.1f} years"
    if years < 1000:
        return f"{years:.0f} years"

    return "Centuries"


# ------------------------------------------------------------------
# detect_sequences()
# ------------------------------------------------------------------
def detect_sequences(password):
    """
    Detects sequential runs of characters, either ascending or
    descending, of length >= MIN_PATTERN_LENGTH.

    Examples flagged: "abcd", "1234", "dcba", "4321", "wxyz".

    Args:
        password (str): The password to check.

    Returns:
        bool: True if a sequential run is found, False otherwise.
    """
    lowered = password.lower()

    ascending_run = 1
    descending_run = 1

    for i in range(1, len(lowered)):
        prev_ord = ord(lowered[i - 1])
        curr_ord = ord(lowered[i])

        # Ascending sequence, e.g. 'a' -> 'b' -> 'c'
        if curr_ord - prev_ord == 1:
            ascending_run += 1
            descending_run = 1
        # Descending sequence, e.g. 'c' -> 'b' -> 'a'
        elif prev_ord - curr_ord == 1:
            descending_run += 1
            ascending_run = 1
        else:
            ascending_run = 1
            descending_run = 1

        if ascending_run >= MIN_PATTERN_LENGTH or descending_run >= MIN_PATTERN_LENGTH:
            return True

    return False


# ------------------------------------------------------------------
# detect_keyboard_patterns()
# ------------------------------------------------------------------
def detect_keyboard_patterns(password):
    """
    Detects substrings that follow a straight line on a QWERTY
    keyboard (e.g. "qwerty", "asdfgh", "zxcvbn"), checked both
    forwards and backwards, of length >= MIN_PATTERN_LENGTH.

    Args:
        password (str): The password to check.

    Returns:
        bool: True if a keyboard-walk pattern is found, False otherwise.
    """
    lowered = password.lower()

    for row in KEYBOARD_ROWS:
        row_reversed = row[::-1]

        for window_size in range(MIN_PATTERN_LENGTH, len(row) + 1):
            for start in range(len(row) - window_size + 1):
                forward_pattern = row[start:start + window_size]
                backward_pattern = row_reversed[start:start + window_size]

                if forward_pattern in lowered or backward_pattern in lowered:
                    return True

    return False


# ------------------------------------------------------------------
# detect_dictionary_password()
# ------------------------------------------------------------------
def detect_dictionary_password(password):
    """
    Checks whether the password (or its lowercase, non-digit-stripped
    form) matches a known common/leaked password.

    Args:
        password (str): The password to check.

    Returns:
        bool: True if the password matches a common password, False
              otherwise.
    """
    lowered = password.lower()

    if lowered in COMMON_PASSWORDS:
        return True

    # Also catch common passwords with trailing digits stripped,
    # e.g. "password123" -> "password", "qwerty1" -> "qwerty".
    stripped = lowered.rstrip(string.digits)
    if stripped in COMMON_PASSWORDS:
        return True

    return False


# ------------------------------------------------------------------
# perform_checks()
# ------------------------------------------------------------------
def perform_checks(password):
    """
    Runs every individual security check against the password and
    returns a dictionary describing the result of each one.

    Each check is represented as:
        { "passed": bool, "message": str }

    Where "passed" means the check is satisfied in a GOOD way (e.g.
    "no_sequential_characters": passed=True means no sequence was found).

    Args:
        password (str): The password to check.

    Returns:
        dict: All individual check results.
    """
    checks = {}

    # 1. Minimum length (8 characters is the accepted modern baseline).
    checks["min_length"] = {
        "passed": len(password) >= 8,
        "message": (
            "Password meets the minimum length of 8 characters."
            if len(password) >= 8
            else "Password is shorter than the recommended minimum of 8 characters."
        )
    }

    # 2. Uppercase letters present.
    has_upper = any(c in string.ascii_uppercase for c in password)
    checks["uppercase"] = {
        "passed": has_upper,
        "message": "Contains uppercase letters." if has_upper else "Missing uppercase letters."
    }

    # 3. Lowercase letters present.
    has_lower = any(c in string.ascii_lowercase for c in password)
    checks["lowercase"] = {
        "passed": has_lower,
        "message": "Contains lowercase letters." if has_lower else "Missing lowercase letters."
    }

    # 4. Numbers present.
    has_digit = any(c in string.digits for c in password)
    checks["numbers"] = {
        "passed": has_digit,
        "message": "Contains numbers." if has_digit else "Missing numbers."
    }

    # 5. Special characters present.
    has_special = any(c in SPECIAL_CHARACTERS for c in password)
    checks["special_characters"] = {
        "passed": has_special,
        "message": "Contains special characters." if has_special else "Missing special characters."
    }

    # 6. Consecutive repeated characters, e.g. "aaaa" or "1111".
    has_repeats = bool(re.search(r"(.)\1{2,}", password))
    checks["no_repeated_characters"] = {
        "passed": not has_repeats,
        "message": (
            "No excessive repeated characters." if not has_repeats
            else "Contains 3 or more repeated characters in a row."
        )
    }

    # 7. Sequential characters, e.g. "abcd" or "4321".
    has_sequence = detect_sequences(password)
    checks["no_sequential_characters"] = {
        "passed": not has_sequence,
        "message": (
            "No sequential character patterns detected." if not has_sequence
            else "Contains a sequential character pattern (e.g. 'abcd', '4321')."
        )
    }

    # 8. Keyboard walk patterns, e.g. "qwerty" or "asdfgh".
    has_keyboard_pattern = detect_keyboard_patterns(password)
    checks["no_keyboard_patterns"] = {
        "passed": not has_keyboard_pattern,
        "message": (
            "No keyboard walk patterns detected." if not has_keyboard_pattern
            else "Contains a keyboard walk pattern (e.g. 'qwerty', 'asdfgh')."
        )
    }

    # 9. Common/dictionary password check.
    is_common = detect_dictionary_password(password)
    checks["not_dictionary_password"] = {
        "passed": not is_common,
        "message": (
            "Not found in common password lists." if not is_common
            else "This is a widely known, commonly used password."
        )
    }

    # 10. Whitespace check.
    has_whitespace = any(c.isspace() for c in password)
    checks["no_whitespace"] = {
        "passed": not has_whitespace,
        "message": (
            "No whitespace characters." if not has_whitespace
            else "Contains whitespace characters, which can cause issues and weaken predictability."
        )
    }

    # 11. Overall uniqueness: ratio of unique characters to total length.
    #     A password like "aaaaaaaa" has very low uniqueness.
    if len(password) > 0:
        unique_ratio = len(Counter(password)) / len(password)
    else:
        unique_ratio = 0.0

    checks["uniqueness"] = {
        "passed": unique_ratio >= 0.6,
        "message": (
            f"Good character variety ({round(unique_ratio * 100)}% unique)."
            if unique_ratio >= 0.6
            else f"Low character variety ({round(unique_ratio * 100)}% unique characters)."
        ),
        "ratio": round(unique_ratio, 2)
    }

    return checks


# ------------------------------------------------------------------
# calculate_score()
# ------------------------------------------------------------------
def calculate_score(checks, entropy):
    """
    Calculates an overall 0-100 risk score from the individual checks
    and the calculated entropy.

    Scoring breakdown (out of 100):
        - Up to 55 points from normalized entropy (100 bits = full marks).
        - Up to 20 points from character-class diversity
          (uppercase, lowercase, numbers, special -> 5 points each).
        - Up to 15 points from length bonuses (12+ and 16+ characters).
        - Up to 10 points from uniqueness ratio.
        - Heavy penalties are then applied for dangerous patterns:
            -25 for sequential characters
            -25 for keyboard walk patterns
            -20 for repeated characters
            -10 for whitespace
            -70 for being a known common/dictionary password
              (a common password is never allowed to score above ~15,
              regardless of its other characteristics, because in
              practice attackers try these first).

    Args:
        checks (dict): Result of perform_checks().
        entropy (float): Result of calculate_entropy().

    Returns:
        int: Final score, clamped between 0 and 100.
    """
    score = 0.0

    # Entropy contribution (normalized against a 100-bit reference).
    score += min(entropy / 100 * 55, 55)

    # Character diversity contribution.
    if checks["uppercase"]["passed"]:
        score += 5
    if checks["lowercase"]["passed"]:
        score += 5
    if checks["numbers"]["passed"]:
        score += 5
    if checks["special_characters"]["passed"]:
        score += 5

    # Length bonus contribution (derived from the ratio baked into entropy,
    # so we approximate using the min_length check plus entropy scale).
    if checks["min_length"]["passed"]:
        score += 5
    if entropy >= 70:   # roughly corresponds to 12+ varied characters
        score += 5
    if entropy >= 100:  # roughly corresponds to 16+ varied characters
        score += 5

    # Uniqueness contribution.
    score += checks["uniqueness"]["ratio"] * 10

    # Penalties for dangerous patterns.
    if not checks["no_sequential_characters"]["passed"]:
        score -= 25
    if not checks["no_keyboard_patterns"]["passed"]:
        score -= 25
    if not checks["no_repeated_characters"]["passed"]:
        score -= 20
    if not checks["no_whitespace"]["passed"]:
        score -= 10

    # A known common/dictionary password is capped hard, since these
    # are the very first guesses in any real attack regardless of
    # theoretical entropy.
    if not checks["not_dictionary_password"]["passed"]:
        score -= 70

    # Clamp into the valid 0-100 range.
    score = max(0, min(100, score))

    return int(round(score))


# ------------------------------------------------------------------
# get_strength_label()
# ------------------------------------------------------------------
def get_strength_label(score):
    """
    Converts a numeric score into a human-readable strength label.

    Bands:
        0-20   -> Very Weak
        21-40  -> Weak
        41-60  -> Medium
        61-80  -> Strong
        81-100 -> Excellent

    Args:
        score (int): Score between 0 and 100.

    Returns:
        str: Strength label.
    """
    if score <= 20:
        return "Very Weak"
    elif score <= 40:
        return "Weak"
    elif score <= 60:
        return "Medium"
    elif score <= 80:
        return "Strong"
    else:
        return "Excellent"


# ------------------------------------------------------------------
# generate_suggestions()
# ------------------------------------------------------------------
def generate_suggestions(checks, score):
    """
    Generates a list of actionable, human-readable suggestions based
    on which checks failed and the overall score.

    Args:
        checks (dict): Result of perform_checks().
        score (int): Result of calculate_score().

    Returns:
        list[str]: Suggestions, ordered roughly by priority. Empty
                    list if the password already passes every check.
    """
    suggestions = []

    if not checks["not_dictionary_password"]["passed"]:
        suggestions.append("Avoid using well-known or commonly leaked passwords entirely.")

    if not checks["min_length"]["passed"]:
        suggestions.append("Increase the password length to at least 12-16 characters.")

    if not checks["uppercase"]["passed"]:
        suggestions.append("Add at least one uppercase letter (A-Z).")

    if not checks["lowercase"]["passed"]:
        suggestions.append("Add at least one lowercase letter (a-z).")

    if not checks["numbers"]["passed"]:
        suggestions.append("Add at least one number (0-9).")

    if not checks["special_characters"]["passed"]:
        suggestions.append("Add at least one special character (e.g. ! @ # $ %).")

    if not checks["no_repeated_characters"]["passed"]:
        suggestions.append("Avoid repeating the same character multiple times in a row.")

    if not checks["no_sequential_characters"]["passed"]:
        suggestions.append("Avoid sequential characters such as '1234' or 'abcd'.")

    if not checks["no_keyboard_patterns"]["passed"]:
        suggestions.append("Avoid keyboard walk patterns such as 'qwerty' or 'asdfgh'.")

    if not checks["no_whitespace"]["passed"]:
        suggestions.append("Remove whitespace characters from the password.")

    if checks["uniqueness"]["ratio"] < 0.6:
        suggestions.append("Use a wider variety of distinct characters instead of repeating a few.")

    if score >= 81 and not suggestions:
        suggestions.append(
            "Excellent password! Consider using a password manager to keep it unique per account."
        )

    return suggestions


# ------------------------------------------------------------------
# analyze_password()  -- MAIN PUBLIC FUNCTION
# ------------------------------------------------------------------
def analyze_password(password):
    """
    Runs the full KAGAMI analysis pipeline on a single password:
    checks, entropy, crack time, score, strength label, and
    suggestions, all bundled into one dictionary.

    Args:
        password (str): The password to analyze.

    Returns:
        dict: {
            "score": int,
            "strength": str,
            "entropy": float,
            "crack_time": str,
            "checks": dict,
            "suggestions": list
        }
    """
    checks = perform_checks(password)
    entropy = calculate_entropy(password)
    crack_time = estimate_crack_time(entropy)
    score = calculate_score(checks, entropy)
    strength = get_strength_label(score)
    suggestions = generate_suggestions(checks, score)

    return {
        "score": score,
        "strength": strength,
        "entropy": entropy,
        "crack_time": crack_time,
        "checks": checks,
        "suggestions": suggestions
    }


# ------------------------------------------------------------------
# analyze()  -- COMPATIBILITY SHIM
# ------------------------------------------------------------------
def analyze(password):
    """
    Compatibility shim for app.py, which calls `kagami.analyze(password)`
    expecting only the individual checks dictionary (since app.py's
    /analyze route separately calls tenmon, shinpan, and kaizen for
    entropy, scoring, and suggestions).

    Args:
        password (str): The password to check.

    Returns:
        dict: Individual check results, identical to perform_checks().
    """
    return perform_checks(password)
