"""
========================================================
KAGAMI (鏡) - Japanese Cyberpunk Password Intelligence Platform
========================================================

modules/tenmon.py

天文 TENMON - "Celestial Mathematics"

The Entropy Engine. TENMON is responsible for the mathematical side
of password strength: how large is the character search space, how
much entropy (in bits) does the password actually contain, and how
long would a realistic brute-force attack take to crack it.

Python 3.12+, standard library only: math, string.

Public API (exact signatures requested for this module):
    calculate_entropy(password)        -> float  (bits of entropy)
    estimate_crack_time(entropy)       -> str     (human-readable estimate)
    format_crack_time(seconds)         -> str     (human-readable duration)
    calculate_charset(password)        -> dict    (character-set breakdown)
    calculate_search_space(password)   -> dict    (search-space breakdown)

Additional convenience function:
    analyze_entropy(password)          -> dict    (bundles everything above
                                                     into one API-friendly
                                                     dictionary)

Design note on return types:
    app.py (generated earlier) calls this module as:
        entropy = tenmon.calculate_entropy(password)      # expects float
        crack_time = tenmon.estimate_crack_time(entropy)  # expects str
    and places both directly into the /analyze JSON response as
    scalar values. To stay compatible with that integration,
    calculate_entropy() and estimate_crack_time() return plain
    float/str values, exactly as they are already being used.
    calculate_charset() and calculate_search_space() are breakdown/
    utility functions that are not fed directly into a single JSON
    field, so they return dictionaries as requested. analyze_entropy()
    is provided as an additional bundled-dictionary convenience
    function for callers (or future frontend features) that want the
    full picture in one call.
"""

import math
import string

# ------------------------------------------------------------------
# Character set pool sizes
# ------------------------------------------------------------------
LOWERCASE_POOL = 26
UPPERCASE_POOL = 26
DIGITS_POOL = 10
SYMBOLS_POOL = len(string.punctuation)  # 32 standard ASCII punctuation marks

# Unicode characters (anything outside the standard printable ASCII
# range) open up an enormous additional search space. A precise count
# of "all valid Unicode code points a user might type" is impractical,
# so a conservative, widely-used approximation is applied: treating
# the presence of any non-ASCII character as adding a large fixed
# pool. This keeps entropy calculations realistic without requiring
# an actual Unicode character database.
UNICODE_APPROXIMATE_POOL = 100_000

# Assumed offline brute-force attack speed for crack-time estimation,
# per this module's specification: 100 billion guesses per second.
GUESSES_PER_SECOND = 100_000_000_000


# ------------------------------------------------------------------
# calculate_charset()
# ------------------------------------------------------------------
def calculate_charset(password):
    """
    Determines which character classes are present in a password and
    the resulting total character-set ("charset") pool size.

    Args:
        password (str): The password to inspect.

    Returns:
        dict: {
            "lowercase": bool,
            "uppercase": bool,
            "numbers": bool,
            "symbols": bool,
            "unicode": bool,
            "charset_size": int
        }
        For an empty password, all flags are False and charset_size is 0.
    """
    if not password:
        return {
            "lowercase": False,
            "uppercase": False,
            "numbers": False,
            "symbols": False,
            "unicode": False,
            "charset_size": 0
        }

    has_lowercase = any(c in string.ascii_lowercase for c in password)
    has_uppercase = any(c in string.ascii_uppercase for c in password)
    has_numbers = any(c in string.digits for c in password)
    has_symbols = any(c in string.punctuation for c in password)
    # Any character outside standard printable ASCII (0-127) is
    # treated as a Unicode character for pool-sizing purposes.
    has_unicode = any(ord(c) > 127 for c in password)

    charset_size = 0
    if has_lowercase:
        charset_size += LOWERCASE_POOL
    if has_uppercase:
        charset_size += UPPERCASE_POOL
    if has_numbers:
        charset_size += DIGITS_POOL
    if has_symbols:
        charset_size += SYMBOLS_POOL
    if has_unicode:
        charset_size += UNICODE_APPROXIMATE_POOL

    # A password made up entirely of whitespace or other characters
    # not covered above would otherwise yield a charset_size of 0.
    # Guarantee a minimum pool of 1 so entropy math never breaks.
    if charset_size == 0:
        charset_size = 1

    return {
        "lowercase": has_lowercase,
        "uppercase": has_uppercase,
        "numbers": has_numbers,
        "symbols": has_symbols,
        "unicode": has_unicode,
        "charset_size": charset_size
    }


# ------------------------------------------------------------------
# calculate_search_space()
# ------------------------------------------------------------------
def calculate_search_space(password):
    """
    Calculates the total brute-force search space for a password:
    charset_size raised to the power of the password's length.

    Args:
        password (str): The password to inspect.

    Returns:
        dict: {
            "charset_size": int,
            "length": int,
            "search_space": int   # charset_size ** length
        }
        For an empty password, length and search_space are both 0.
    """
    charset_info = calculate_charset(password)
    length = len(password)

    if length == 0:
        return {
            "charset_size": 0,
            "length": 0,
            "search_space": 0
        }

    search_space = charset_info["charset_size"] ** length

    return {
        "charset_size": charset_info["charset_size"],
        "length": length,
        "search_space": search_space
    }


# ------------------------------------------------------------------
# calculate_entropy()
# ------------------------------------------------------------------
def calculate_entropy(password):
    """
    Calculates the entropy of a password in bits, using the standard
    formula:

        Entropy = Length x log2(character_set_size)

    Args:
        password (str): The password to evaluate.

    Returns:
        float: Entropy in bits, rounded to 2 decimal places. Returns
               0.0 for an empty password.
    """
    if not password:
        return 0.0

    charset_info = calculate_charset(password)
    charset_size = charset_info["charset_size"]

    # calculate_charset() guarantees charset_size >= 1 for a non-empty
    # password, so log2() is always safe here.
    entropy = len(password) * math.log2(charset_size)

    return round(entropy, 2)


# ------------------------------------------------------------------
# format_crack_time()
# ------------------------------------------------------------------
def format_crack_time(seconds):
    """
    Converts a raw number of seconds into a human-readable, bucketed
    duration string.

    Buckets (in ascending order):
        < 1 second           -> "Instant"
        < 1 minute            -> "X Seconds"
        < 1 hour               -> "X Minutes"
        < 1 day                  -> "X Hours"
        < 30 days                   -> "X Days"
        < 365 days                     -> "X Months"
        < 100 years                       -> "X Years"
        < 1,000,000 years                    -> "Centuries"
        >= 1,000,000 years                       -> "Millions of years"

    Args:
        seconds (float | int): Duration in seconds. Negative or
                                non-numeric input is treated as 0.

    Returns:
        str: Human-readable duration bucket.
    """
    try:
        seconds = float(seconds)
    except (TypeError, ValueError):
        seconds = 0.0

    if seconds < 0:
        seconds = 0.0

    if seconds < 1:
        return "Instant"

    if seconds < 60:
        return f"{round(seconds, 2)} Seconds"

    minutes = seconds / 60
    if minutes < 60:
        return f"{round(minutes, 2)} Minutes"

    hours = minutes / 60
    if hours < 24:
        return f"{round(hours, 2)} Hours"

    days = hours / 24
    if days < 30:
        return f"{round(days, 2)} Days"

    months = days / 30
    if months < 12:
        return f"{round(months, 2)} Months"

    years = days / 365
    if years < 100:
        return f"{round(years, 2)} Years"

    if years < 1_000_000:
        return "Centuries"

    return "Millions of years"


# ------------------------------------------------------------------
# estimate_crack_time()
# ------------------------------------------------------------------
def estimate_crack_time(entropy):
    """
    Estimates a realistic offline brute-force crack time from a given
    entropy value, assuming an attacker capable of 100,000,000,000
    (100 billion) guesses per second.

    Average-case time is used: an attacker is expected to find the
    correct password after searching half of the total keyspace, so:

        seconds = (2 ^ entropy) / (2 x guesses_per_second)

    Args:
        entropy (float): Entropy in bits, from calculate_entropy().

    Returns:
        str: Human-readable crack-time estimate, e.g. "Instant",
             "4.32 Hours", "Millions of years".
    """
    try:
        entropy = float(entropy)
    except (TypeError, ValueError):
        entropy = 0.0

    if entropy <= 0:
        return "Instant"

    total_combinations = 2 ** entropy
    seconds = total_combinations / (2 * GUESSES_PER_SECOND)

    return format_crack_time(seconds)


# ------------------------------------------------------------------
# analyze_entropy()  -- bundled convenience function
# ------------------------------------------------------------------
def analyze_entropy(password):
    """
    Convenience function that bundles the full TENMON entropy
    analysis into a single API-friendly dictionary: charset
    breakdown, search space, entropy, and estimated crack time.

    This does not replace calculate_entropy()/estimate_crack_time()
    (which app.py calls individually) - it is an additional
    all-in-one option for callers that want everything at once.

    Args:
        password (str): The password to analyze.

    Returns:
        dict: {
            "charset": dict,          # from calculate_charset()
            "search_space": dict,     # from calculate_search_space()
            "entropy": float,         # from calculate_entropy()
            "crack_time": str         # from estimate_crack_time()
        }
    """
    charset = calculate_charset(password)
    search_space = calculate_search_space(password)
    entropy = calculate_entropy(password)
    crack_time = estimate_crack_time(entropy)

    return {
        "charset": charset,
        "search_space": search_space,
        "entropy": entropy,
        "crack_time": crack_time
    }
