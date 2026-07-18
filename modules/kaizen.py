"""
========================================================
KAGAMI (鏡) - Japanese Cyberpunk Password Intelligence Platform
========================================================

modules/kaizen.py

改善 KAIZEN - "Continuous Improvement"

The Recommendation Engine. KAIZEN turns the raw checks produced by
modules/kagami.py (and the final score from modules/shinpan.py) into
a prioritized, de-duplicated list of actionable improvement
suggestions for the user.

Python 3.12+, standard library only (no external imports needed).

Public API (exact signatures requested for this module):
    generate_suggestions(checks, score)  -> list[dict]
    recommend_length(checks)             -> dict | None
    recommend_symbols(checks)            -> dict | None
    recommend_numbers(checks)            -> dict | None
    recommend_case(checks)               -> dict | None
    recommend_passphrase(checks, score)  -> dict | None
    recommend_random_password(checks, score) -> dict | None

Compatibility shim (for app.py, generated earlier):
    get_suggestions(checks, score) -> alias of generate_suggestions(checks, score)

Suggestion shape:
    Each individual recommend_*() function returns either None (the
    recommendation does not apply) or a dictionary:
        {
            "priority": int,     # 1 = most urgent, higher = less urgent
            "category": str,     # "critical" | "structural" | "diversity" | "strategy"
            "message": str       # human-readable recommendation
        }

generate_suggestions() output:
    A JSON-serializable list of these dictionaries, sorted by
    ascending priority (most urgent first), with duplicate messages
    removed. This is returned directly as the "suggestions" field in
    app.py's /analyze API response.

Design note on inputs:
    `checks` is expected to be the dictionary produced by
    modules/kagami.py's perform_checks() / analyze() functions.
    All lookups use safe defaults so a missing key never raises a
    KeyError - the corresponding recommendation is simply skipped.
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


def _safe_score(score):
    """
    Safely coerces a score value to an int, tolerating unexpected
    input types.

    Args:
        score: The raw score value.

    Returns:
        int: Coerced score, defaulting to 0 on failure.
    """
    try:
        return int(round(float(score)))
    except (TypeError, ValueError):
        return 0


# ------------------------------------------------------------------
# recommend_random_password()
# ------------------------------------------------------------------
def recommend_random_password(checks, score):
    """
    Recommends abandoning the current password entirely in favor of a
    fully random, machine-generated one (see modules/kitsune.py),
    when the password is a known common/dictionary password or the
    overall score is critically low.

    This is the highest-priority recommendation, since no amount of
    minor tweaking fixes a password that attackers will try first.

    Args:
        checks (dict): Result of modules.kagami.perform_checks().
        score (int): Overall score from modules.shinpan.calculate_score().

    Returns:
        dict | None: A priority-1 "critical" suggestion, or None if
                     the password is not a known common password and
                     the score is not critically low.
    """
    score = _safe_score(score)
    is_common = not _check_passed(checks, "not_dictionary_password", True)

    if is_common:
        return {
            "priority": 1,
            "category": "critical",
            "message": "This password is widely known or commonly leaked. "
                        "Replace it entirely with a randomly generated password "
                        "rather than trying to modify it."
        }

    if score < 30:
        return {
            "priority": 1,
            "category": "critical",
            "message": "This password's overall security score is critically low. "
                        "Consider replacing it with a fully random, generated password "
                        "for the strongest possible protection."
        }

    return None


# ------------------------------------------------------------------
# recommend_length()
# ------------------------------------------------------------------
def recommend_length(checks):
    """
    Recommends increasing password length when the minimum length
    check fails.

    Args:
        checks (dict): Result of modules.kagami.perform_checks().

    Returns:
        dict | None: A priority-2 "structural" suggestion, or None if
                     the password already meets the minimum length.
    """
    if not _check_passed(checks, "min_length", True):
        return {
            "priority": 2,
            "category": "structural",
            "message": "Increase the password length to at least 12-16 characters "
                        "for significantly stronger protection."
        }

    return None


# ------------------------------------------------------------------
# recommend_case()
# ------------------------------------------------------------------
def recommend_case(checks):
    """
    Recommends adding missing uppercase and/or lowercase letters.

    Args:
        checks (dict): Result of modules.kagami.perform_checks().

    Returns:
        dict | None: A priority-3 "diversity" suggestion, or None if
                     both uppercase and lowercase letters are present.
    """
    missing_upper = not _check_passed(checks, "uppercase", True)
    missing_lower = not _check_passed(checks, "lowercase", True)

    if missing_upper and missing_lower:
        return {
            "priority": 3,
            "category": "diversity",
            "message": "Mix both uppercase (A-Z) and lowercase (a-z) letters "
                        "instead of using only one case."
        }
    elif missing_upper:
        return {
            "priority": 3,
            "category": "diversity",
            "message": "Add at least one uppercase letter (A-Z)."
        }
    elif missing_lower:
        return {
            "priority": 3,
            "category": "diversity",
            "message": "Add at least one lowercase letter (a-z)."
        }

    return None


# ------------------------------------------------------------------
# recommend_numbers()
# ------------------------------------------------------------------
def recommend_numbers(checks):
    """
    Recommends adding numeric digits when none are present.

    Args:
        checks (dict): Result of modules.kagami.perform_checks().

    Returns:
        dict | None: A priority-4 "diversity" suggestion, or None if
                     numbers are already present.
    """
    if not _check_passed(checks, "numbers", True):
        return {
            "priority": 4,
            "category": "diversity",
            "message": "Add at least one number (0-9) to increase complexity."
        }

    return None


# ------------------------------------------------------------------
# recommend_symbols()
# ------------------------------------------------------------------
def recommend_symbols(checks):
    """
    Recommends adding special/symbol characters when none are present.

    Args:
        checks (dict): Result of modules.kagami.perform_checks().

    Returns:
        dict | None: A priority-5 "diversity" suggestion, or None if
                     special characters are already present.
    """
    if not _check_passed(checks, "special_characters", True):
        return {
            "priority": 5,
            "category": "diversity",
            "message": "Add at least one special character (e.g. ! @ # $ % &) "
                        "to expand the character set an attacker must search."
        }

    return None


# ------------------------------------------------------------------
# recommend_passphrase()
# ------------------------------------------------------------------
def recommend_passphrase(checks, score):
    """
    Recommends switching to a long, memorable passphrase strategy
    (e.g. several unrelated words joined together) as an easier
    alternative to memorizing a complex random string, when the
    password's structure is weak but the user may prefer something
    human-memorable over a fully random password.

    Args:
        checks (dict): Result of modules.kagami.perform_checks().
        score (int): Overall score from modules.shinpan.calculate_score().

    Returns:
        dict | None: A priority-6 "strategy" suggestion, or None if
                     the password already scores reasonably well.
    """
    score = _safe_score(score)

    # Only offered as a strategic alternative when the password is
    # weak-to-fair overall (a already-strong password does not need
    # a whole new strategy suggested).
    if score < 61:
        return {
            "priority": 6,
            "category": "strategy",
            "message": "Consider using a long passphrase made of several unrelated "
                        "words (e.g. 'correct-horse-battery-staple') - it is easier "
                        "to remember than a random string while still providing "
                        "strong entropy at sufficient length."
        }

    return None


# ------------------------------------------------------------------
# generate_suggestions()  -- MAIN PUBLIC FUNCTION
# ------------------------------------------------------------------
def generate_suggestions(checks, score):
    """
    Runs every recommend_*() helper against the given checks/score,
    collects the applicable suggestions, removes any duplicate
    messages, and returns them sorted by ascending priority (most
    urgent first).

    Args:
        checks (dict): Result of modules.kagami.perform_checks()
                        (or analyze()).
        score (int): Overall score from
                     modules.shinpan.calculate_score().

    Returns:
        list[dict]: JSON-serializable, prioritized, de-duplicated
                     list of suggestion dictionaries. Empty list if
                     no recommendations apply (i.e. the password is
                     already excellent).
    """
    if not isinstance(checks, dict):
        checks = {}

    candidate_suggestions = [
        recommend_random_password(checks, score),
        recommend_length(checks),
        recommend_case(checks),
        recommend_numbers(checks),
        recommend_symbols(checks),
        recommend_passphrase(checks, score),
    ]

    # Filter out any None results (recommendation did not apply).
    applicable = [s for s in candidate_suggestions if s is not None]

    # De-duplicate by message text, preserving the first occurrence.
    seen_messages = set()
    deduplicated = []
    for suggestion in applicable:
        message = suggestion["message"]
        if message not in seen_messages:
            seen_messages.add(message)
            deduplicated.append(suggestion)

    # Sort by ascending priority (1 = most urgent).
    deduplicated.sort(key=lambda s: s["priority"])

    # If the password already passes every check and needs no
    # improvements, acknowledge that instead of returning an empty list.
    if not deduplicated:
        deduplicated.append({
            "priority": 99,
            "category": "praise",
            "message": "Excellent password! No further improvements needed. "
                        "Consider using a password manager to keep it unique per account."
        })

    return deduplicated


# ------------------------------------------------------------------
# Compatibility shim for app.py (generated earlier in this project)
# ------------------------------------------------------------------
def get_suggestions(checks, score):
    """
    Compatibility shim for app.py, which calls
    `kaizen.get_suggestions(checks, score)`.

    Args:
        checks (dict): Result of modules.kagami.perform_checks().
        score (int): Overall score from modules.shinpan.calculate_score().

    Returns:
        list[dict]: Identical to generate_suggestions().
    """
    return generate_suggestions(checks, score)
