"""
========================================================
KAGAMI (鏡) - Japanese Cyberpunk Password Intelligence Platform
========================================================

modules/shinpan.py

審判 SHINPAN - "Judgment"

The Risk Scoring Engine. SHINPAN takes the raw analysis produced by
KAGAMI (checks) and TENMON (entropy) and delivers the final verdict:
a 0-100 score, a strength label, a risk level, and a letter grade.

Python 3.12+, standard library only.

Public API (exact signatures requested for this module):
    calculate_score(checks, entropy)   -> int    (0-100)
    calculate_strength(score)          -> str    (Very Weak..Very Strong)
    calculate_risk_level(score)        -> str    (Critical..Low)
    calculate_grade(score)             -> str    (F..S)
    build_summary(checks, entropy)     -> dict   (bundled verdict)

Compatibility shim (for app.py, generated earlier):
    get_strength_label(score) -> alias of calculate_strength(score)

Design note on inputs:
    `checks` is expected to be the dictionary produced by
    modules/kagami.py's perform_checks() / analyze() functions, i.e.
    a dict of { "check_name": {"passed": bool, ...}, ... } with a
    "uniqueness" entry that also carries a numeric "ratio" key.
    All lookups against `checks` use safe defaults so that a missing
    key never raises a KeyError - it simply does not penalize or
    reward that particular factor.

Design note on Unicode:
    This module does not re-inspect the raw password for Unicode
    characters directly (calculate_score only receives `checks` and
    `entropy`, matching app.py's existing call signature). Unicode
    complexity is still fully reflected in scoring because
    modules/tenmon.py's calculate_entropy() already adds a large
    character-pool bonus whenever Unicode characters are present,
    which significantly raises the `entropy` value SHINPAN receives
    and therefore raises the entropy-based portion of the score.
"""


# ------------------------------------------------------------------
# Internal helper: safe check lookup
# ------------------------------------------------------------------
def _check_passed(checks, key, default=True):
    """
    Safely reads whether a named check passed, tolerating a missing
    key or an unexpected shape in the `checks` dictionary.

    Args:
        checks (dict): The checks dictionary (see module docstring).
        key (str): The check name to look up.
        default (bool): Value to use if the key is missing.

    Returns:
        bool: Whether the check passed.
    """
    entry = checks.get(key) if isinstance(checks, dict) else None
    if isinstance(entry, dict) and "passed" in entry:
        return bool(entry["passed"])
    return default


def _uniqueness_ratio(checks, default=1.0):
    """
    Safely reads the uniqueness ratio (unique characters / total
    length) from the checks dictionary.

    Args:
        checks (dict): The checks dictionary (see module docstring).
        default (float): Value to use if the ratio is missing.

    Returns:
        float: Uniqueness ratio between 0.0 and 1.0.
    """
    entry = checks.get("uniqueness") if isinstance(checks, dict) else None
    if isinstance(entry, dict) and "ratio" in entry:
        try:
            return float(entry["ratio"])
        except (TypeError, ValueError):
            return default
    return default


# ------------------------------------------------------------------
# calculate_score()
# ------------------------------------------------------------------
def calculate_score(checks, entropy):
    """
    Calculates the final 0-100 security score for a password, based
    on its entropy and the individual checks performed by KAGAMI.

    Scoring model (out of 100 before penalties):
        - Entropy contribution:      up to 50 points
                                     (normalized against 120 bits,
                                      which also captures the effect
                                      of Unicode characters, since
                                      TENMON's entropy calculation
                                      already accounts for them)
        - Character diversity:      up to 20 points
                                     (5 each for uppercase, lowercase,
                                      numbers, special characters)
        - Length/entropy tiers:     up to 20 points
                                     (+5 minimum length met,
                                      +5 entropy >= 60,
                                      +5 entropy >= 90,
                                      +5 entropy >= 120)
        - Character uniqueness:     up to 10 points
                                     (uniqueness ratio x 10)

    Penalties (subtracted after the base score is built):
        - Known dictionary/common password:  -60
        - Repeated characters (e.g. "aaaa"): -15
        - Sequential characters (e.g. "1234"): -15
        - Keyboard walk pattern (e.g. "qwerty"): -15
        - Contains whitespace:                -5

    Args:
        checks (dict): Result of modules.kagami.perform_checks()
                        (or analyze()), i.e. a dict of named checks.
        entropy (float): Entropy in bits, from
                          modules.tenmon.calculate_entropy().

    Returns:
        int: Final score, clamped between 0 and 100.
    """
    try:
        entropy = float(entropy)
    except (TypeError, ValueError):
        entropy = 0.0

    if not isinstance(checks, dict):
        checks = {}

    score = 0.0

    # --- Entropy contribution (up to 50 points) ---
    score += min(entropy / 120 * 50, 50)

    # --- Character diversity contribution (up to 20 points) ---
    if _check_passed(checks, "uppercase", False):
        score += 5
    if _check_passed(checks, "lowercase", False):
        score += 5
    if _check_passed(checks, "numbers", False):
        score += 5
    if _check_passed(checks, "special_characters", False):
        score += 5

    # --- Length / entropy tier contribution (up to 20 points) ---
    if _check_passed(checks, "min_length", False):
        score += 5
    if entropy >= 60:
        score += 5
    if entropy >= 90:
        score += 5
    if entropy >= 120:
        score += 5

    # --- Uniqueness contribution (up to 10 points) ---
    score += _uniqueness_ratio(checks, default=1.0) * 10

    # --- Penalties for dangerous patterns ---
    if not _check_passed(checks, "not_dictionary_password", True):
        score -= 60
    if not _check_passed(checks, "no_repeated_characters", True):
        score -= 15
    if not _check_passed(checks, "no_sequential_characters", True):
        score -= 15
    if not _check_passed(checks, "no_keyboard_patterns", True):
        score -= 15
    if not _check_passed(checks, "no_whitespace", True):
        score -= 5

    # Clamp into the valid 0-100 range.
    score = max(0, min(100, score))

    return int(round(score))


# ------------------------------------------------------------------
# calculate_strength()
# ------------------------------------------------------------------
def calculate_strength(score):
    """
    Converts a numeric score into a 5-tier strength label.

    Bands:
        0-20    -> Very Weak
        21-40   -> Weak
        41-60   -> Fair
        61-80   -> Strong
        81-100  -> Very Strong

    Args:
        score (int): Score between 0 and 100.

    Returns:
        str: Strength label.
    """
    score = _clamp_score(score)

    if score <= 20:
        return "Very Weak"
    elif score <= 40:
        return "Weak"
    elif score <= 60:
        return "Fair"
    elif score <= 80:
        return "Strong"
    else:
        return "Very Strong"


# ------------------------------------------------------------------
# calculate_risk_level()
# ------------------------------------------------------------------
def calculate_risk_level(score):
    """
    Converts a numeric score into a 4-tier risk level, representing
    how dangerous it would be for this password to be used in
    practice.

    Bands:
        0-25    -> Critical
        26-50   -> High
        51-75   -> Medium
        76-100  -> Low

    Args:
        score (int): Score between 0 and 100.

    Returns:
        str: Risk level label.
    """
    score = _clamp_score(score)

    if score <= 25:
        return "Critical"
    elif score <= 50:
        return "High"
    elif score <= 75:
        return "Medium"
    else:
        return "Low"


# ------------------------------------------------------------------
# calculate_grade()
# ------------------------------------------------------------------
def calculate_grade(score):
    """
    Converts a numeric score into a letter grade, in the style of an
    academic/report-card grading scale, with an added "S" tier for
    exceptional passwords.

    Bands:
        0-20    -> F
        21-40   -> D
        41-60   -> C
        61-75   -> B
        76-90   -> A
        91-100  -> S

    Args:
        score (int): Score between 0 and 100.

    Returns:
        str: Letter grade.
    """
    score = _clamp_score(score)

    if score <= 20:
        return "F"
    elif score <= 40:
        return "D"
    elif score <= 60:
        return "C"
    elif score <= 75:
        return "B"
    elif score <= 90:
        return "A"
    else:
        return "S"


# ------------------------------------------------------------------
# build_summary()
# ------------------------------------------------------------------
def build_summary(checks, entropy):
    """
    Builds the complete SHINPAN verdict for a password in a single
    call: score, strength, risk level, and letter grade, bundled into
    one API-friendly dictionary.

    Args:
        checks (dict): Result of modules.kagami.perform_checks()
                        (or analyze()).
        entropy (float): Entropy in bits, from
                          modules.tenmon.calculate_entropy().

    Returns:
        dict: {
            "score": int,
            "strength": str,
            "risk": str,
            "grade": str
        }
    """
    score = calculate_score(checks, entropy)
    strength = calculate_strength(score)
    risk = calculate_risk_level(score)
    grade = calculate_grade(score)

    return {
        "score": score,
        "strength": strength,
        "risk": risk,
        "grade": grade
    }


# ------------------------------------------------------------------
# Internal helper: score clamping/coercion
# ------------------------------------------------------------------
def _clamp_score(score):
    """
    Safely coerces a score value to an integer clamped between 0 and
    100, tolerating unexpected input types.

    Args:
        score: The raw score value to clamp.

    Returns:
        int: Score clamped to the 0-100 range.
    """
    try:
        score = int(round(float(score)))
    except (TypeError, ValueError):
        score = 0

    return max(0, min(100, score))


# ------------------------------------------------------------------
# Compatibility shim for app.py (generated earlier in this project)
# ------------------------------------------------------------------
def get_strength_label(score):
    """
    Compatibility shim for app.py, which calls
    `shinpan.get_strength_label(score)`.

    Args:
        score (int): Score between 0 and 100.

    Returns:
        str: Strength label, identical to calculate_strength().
    """
    return calculate_strength(score)
