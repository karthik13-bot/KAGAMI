"""
========================================================
KAGAMI (鏡) - Japanese Cyberpunk Password Intelligence Platform
========================================================

modules/kitsune.py

狐 KITSUNE - "Fox"

The Secure Password Generator. Foxes are known for cunning and
unpredictability - fitting for a module whose entire job is producing
passwords no attacker could reasonably predict.

Python 3.12+, standard library only: secrets, string, math.
All randomness in this module uses the `secrets` module exclusively,
which is backed by the operating system's cryptographically secure
random number generator (CSPRNG). The built-in `random` module is
never used here, since it is NOT safe for security-sensitive
generation.

Public API (exact signatures requested for this module):
    generate_password(...)    -> dict
    generate_passphrase(...)  -> dict
    generate_memorable(...)   -> dict

Compatibility shim (for app.py, generated earlier):
    generate(length, options) -> str
        app.py's /generate route calls `kitsune.generate(length, options)`
        expecting a single plain password string, built from an
        `options` dict of {"uppercase", "lowercase", "numbers",
        "symbols", "exclude_similar"} booleans. This shim adapts that
        call onto generate_password() and returns just the first
        generated password string.
"""

import secrets
import string
import math

# ------------------------------------------------------------------
# Character pools
# ------------------------------------------------------------------
LOWERCASE_CHARS = string.ascii_lowercase
UPPERCASE_CHARS = string.ascii_uppercase
DIGIT_CHARS = string.digits
SYMBOL_CHARS = "!@#$%^&*()-_=+[]{}|;:,.<>?"

# Characters that are commonly confused with one another when read or
# typed (e.g. lowercase L vs digit 1 vs uppercase I). Removed from the
# pool when exclude_similar=True.
AMBIGUOUS_CHARS = "Il1O0o|"

# A compact, dependency-free word list used for passphrase generation.
# All words are short, common, and easy to read/type - no external
# dictionary file or network fetch required.
PASSPHRASE_WORDLIST = [
    "apple", "river", "stone", "cloud", "tiger", "eagle", "flame", "brave",
    "delta", "storm", "ocean", "maple", "quartz", "amber", "coral", "ember",
    "frost", "grove", "haven", "ivory", "jade", "karma", "lunar", "mango",
    "north", "onyx", "pearl", "quiet", "raven", "solar", "trail", "umber",
    "velvet", "willow", "xenon", "yield", "zephyr", "anchor", "breeze",
    "canyon", "dagger", "echo", "falcon", "garden", "harbor", "island",
    "jungle", "kettle", "ladder", "meadow", "nebula", "orbit", "planet",
    "quest", "ridge", "summit", "temple", "unity", "valley", "wander",
    "yonder", "zenith", "beacon", "cipher", "dynamo", "engine", "forest",
    "glacier", "horizon", "impulse", "journey", "kingdom", "lantern",
    "mystic", "nomad", "orchid", "pioneer", "riddle", "shadow", "thunder"
]

# Consonants and vowels used to build pronounceable syllables for
# generate_memorable().
CONSONANTS = "bcdfghjklmnpqrstvwxyz"
VOWELS = "aeiou"


# ------------------------------------------------------------------
# Internal helper: cryptographically secure shuffle
# ------------------------------------------------------------------
def _secure_shuffle(characters):
    """
    Shuffles a list of characters in place using a Fisher-Yates
    shuffle driven entirely by secrets.randbelow(), so the shuffle
    itself is cryptographically secure (unlike random.shuffle()).

    Args:
        characters (list[str]): The list of characters to shuffle.

    Returns:
        list[str]: The same list, shuffled in place.
    """
    for i in range(len(characters) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        characters[i], characters[j] = characters[j], characters[i]
    return characters


# ------------------------------------------------------------------
# Internal helper: entropy calculation (mirrors modules/tenmon.py)
# ------------------------------------------------------------------
def _estimate_entropy(length, pool_size):
    """
    Estimates entropy in bits for a string of the given length drawn
    uniformly from a pool of the given size.

    Args:
        length (int): Number of characters.
        pool_size (int): Size of the character pool.

    Returns:
        float: Entropy in bits, rounded to 2 decimal places.
    """
    if length <= 0 or pool_size <= 1:
        return 0.0
    return round(length * math.log2(pool_size), 2)


# ------------------------------------------------------------------
# generate_password()
# ------------------------------------------------------------------
def generate_password(
    length=16, uppercase=True, lowercase=True,
    numbers=True, symbols=True, exclude_similar=False,
    count=3
):
    """
    Generates one or more cryptographically secure random passwords
    built from the selected character classes.

    At least one character from every selected class is guaranteed to
    appear in each generated password (as long as `length` is at
    least as large as the number of selected classes), after which
    the remaining length is filled from the combined pool and the
    whole string is securely shuffled.

    Args:
        length (int): Desired password length. Should be between 8
                       and 32 per KAGAMI's UI constraints, but any
                       positive integer is accepted here.
        uppercase (bool): Include uppercase letters (A-Z).
        lowercase (bool): Include lowercase letters (a-z).
        numbers (bool): Include digits (0-9).
        symbols (bool): Include symbol characters.
        exclude_similar (bool): Remove commonly confused characters
                                 (e.g. 'l', '1', 'I', 'O', '0') from
                                 the pool.
        count (int): How many independent password suggestions to
                      generate.

    Returns:
        dict: {
            "passwords": list[str],   # `count` generated passwords
            "entropy": float,         # bits of entropy per password
            "charset_size": int,      # size of the character pool used
            "length": int
        }

    Raises:
        ValueError: If no character class is selected, or length/count
                    are not positive integers.
    """
    if not isinstance(length, int) or length <= 0:
        raise ValueError("length must be a positive integer.")
    if not isinstance(count, int) or count <= 0:
        raise ValueError("count must be a positive integer.")

    # Build the active class pools, applying ambiguous-character
    # removal to each pool individually before combining them.
    class_pools = []
    if uppercase:
        class_pools.append(_strip_ambiguous(UPPERCASE_CHARS, exclude_similar))
    if lowercase:
        class_pools.append(_strip_ambiguous(LOWERCASE_CHARS, exclude_similar))
    if numbers:
        class_pools.append(_strip_ambiguous(DIGIT_CHARS, exclude_similar))
    if symbols:
        class_pools.append(_strip_ambiguous(SYMBOL_CHARS, exclude_similar))

    if not class_pools:
        raise ValueError("At least one character class must be selected.")

    combined_pool = "".join(class_pools)
    if not combined_pool:
        raise ValueError("Character pool is empty after removing ambiguous characters.")

    passwords = []
    for _ in range(count):
        passwords.append(_build_single_password(length, class_pools, combined_pool))

    entropy = _estimate_entropy(length, len(combined_pool))

    return {
        "passwords": passwords,
        "entropy": entropy,
        "charset_size": len(combined_pool),
        "length": length
    }


def _strip_ambiguous(pool, exclude_similar):
    """
    Removes ambiguous characters from a character pool if requested.

    Args:
        pool (str): The original character pool.
        exclude_similar (bool): Whether to strip ambiguous characters.

    Returns:
        str: The (possibly filtered) character pool.
    """
    if not exclude_similar:
        return pool
    return "".join(c for c in pool if c not in AMBIGUOUS_CHARS)


def _build_single_password(length, class_pools, combined_pool):
    """
    Builds a single secure password: one guaranteed character from
    each active class pool, then fills the rest randomly from the
    combined pool, then securely shuffles the result.

    Args:
        length (int): Desired password length.
        class_pools (list[str]): Active per-class character pools.
        combined_pool (str): All active pools combined into one string.

    Returns:
        str: The generated password.
    """
    password_chars = []

    # Guarantee representation from each selected class, as long as
    # there is room for it within the requested length.
    for pool in class_pools:
        if len(password_chars) >= length:
            break
        password_chars.append(secrets.choice(pool))

    # Fill any remaining length from the combined pool.
    while len(password_chars) < length:
        password_chars.append(secrets.choice(combined_pool))

    # If more guaranteed characters were added than the requested
    # length allows (length smaller than number of classes), trim
    # down to the exact requested length before shuffling.
    password_chars = password_chars[:length]

    _secure_shuffle(password_chars)

    return "".join(password_chars)


# ------------------------------------------------------------------
# generate_passphrase()
# ------------------------------------------------------------------
def generate_passphrase(
    word_count=4, separator="-", capitalize=True,
    include_number=True, count=3
):
    """
    Generates one or more memorable passphrases built from randomly
    selected words joined by a separator, optionally capitalized and
    reinforced with a trailing random number for extra entropy.

    Args:
        word_count (int): Number of words to include (minimum 3
                           recommended for adequate entropy).
        separator (str): Character(s) used to join the words.
        capitalize (bool): Capitalize the first letter of each word.
        include_number (bool): Append a random 2-digit number to the
                                end of the passphrase for extra entropy.
        count (int): How many independent passphrase suggestions to
                      generate.

    Returns:
        dict: {
            "passphrases": list[str],
            "entropy": float,     # bits of entropy per passphrase
            "word_count": int
        }

    Raises:
        ValueError: If word_count or count are not positive integers.
    """
    if not isinstance(word_count, int) or word_count <= 0:
        raise ValueError("word_count must be a positive integer.")
    if not isinstance(count, int) or count <= 0:
        raise ValueError("count must be a positive integer.")

    passphrases = []
    for _ in range(count):
        words = [secrets.choice(PASSPHRASE_WORDLIST) for _ in range(word_count)]

        if capitalize:
            words = [word.capitalize() for word in words]

        passphrase = separator.join(words)

        if include_number:
            # Two-digit random number (00-99), chosen securely.
            number = secrets.randbelow(100)
            passphrase = f"{passphrase}{separator}{number:02d}"

        passphrases.append(passphrase)

    # Entropy from word choice: word_count * log2(wordlist size).
    entropy = word_count * math.log2(len(PASSPHRASE_WORDLIST))

    # Additional entropy contributed by the trailing 2-digit number
    # (log2(100) possible values), if included.
    if include_number:
        entropy += math.log2(100)

    entropy = round(entropy, 2)

    return {
        "passphrases": passphrases,
        "entropy": entropy,
        "word_count": word_count
    }


# ------------------------------------------------------------------
# generate_memorable()
# ------------------------------------------------------------------
def generate_memorable(length=12, count=3):
    """
    Generates one or more "memorable" passwords: pronounceable
    consonant-vowel syllables (easier for a human to read and type
    than pure random noise) reinforced with a random digit and symbol
    for additional security.

    Note on entropy: because the syllable structure constrains which
    characters can follow one another (a vowel pool of 5 alternating
    with a consonant pool of 21, rather than a free choice across the
    full alphabet at every position), the true entropy of a memorable
    password is lower than a fully random password of the same
    length. The entropy figure returned here is a reasonable estimate
    based on the effective alternating character pools plus the
    injected digit and symbol, and is intentionally conservative.

    Args:
        length (int): Approximate desired length of the syllable
                       portion (before the appended digit and symbol).
                       Must be at least 4.
        count (int): How many independent memorable passwords to
                      generate.

    Returns:
        dict: {
            "passwords": list[str],
            "entropy": float,
            "length": int
        }

    Raises:
        ValueError: If length is less than 4, or count is not a
                    positive integer.
    """
    if not isinstance(length, int) or length < 4:
        raise ValueError("length must be an integer of at least 4.")
    if not isinstance(count, int) or count <= 0:
        raise ValueError("count must be a positive integer.")

    passwords = []
    for _ in range(count):
        passwords.append(_build_single_memorable(length))

    # Effective average pool per syllable character: consonants and
    # vowels alternate, so the average pool size across positions is
    # roughly the mean of the two pool sizes.
    average_pool = (len(CONSONANTS) + len(VOWELS)) / 2
    syllable_entropy = length * math.log2(average_pool)

    # The appended digit (0-9) and symbol contribute additional entropy.
    digit_entropy = math.log2(10)
    symbol_entropy = math.log2(len(SYMBOL_CHARS))

    entropy = round(syllable_entropy + digit_entropy + symbol_entropy, 2)

    return {
        "passwords": passwords,
        "entropy": entropy,
        "length": length
    }


def _build_single_memorable(length):
    """
    Builds a single pronounceable memorable password by alternating
    consonant and vowel characters, capitalizing the first letter,
    and appending a random digit and symbol.

    Args:
        length (int): Desired length of the syllable portion.

    Returns:
        str: The generated memorable password.
    """
    characters = []
    start_with_consonant = secrets.randbelow(2) == 0

    for position in range(length):
        use_consonant = (position % 2 == 0) if start_with_consonant else (position % 2 == 1)
        pool = CONSONANTS if use_consonant else VOWELS
        characters.append(secrets.choice(pool))

    # Capitalize the first letter for readability and to satisfy
    # basic uppercase-presence expectations.
    characters[0] = characters[0].upper()

    syllable_part = "".join(characters)

    # Append one random digit and one random symbol for extra security.
    digit = secrets.choice(DIGIT_CHARS)
    symbol = secrets.choice(SYMBOL_CHARS)

    return f"{syllable_part}{digit}{symbol}"


# ------------------------------------------------------------------
# get_suggestion_bundle()  -- convenience: "multiple suggestions"
# ------------------------------------------------------------------
def get_suggestion_bundle(
    length=16, uppercase=True, lowercase=True,
    numbers=True, symbols=True, exclude_similar=False
):
    """
    Convenience function that returns one suggestion of each
    generation style (fully random, passphrase, and memorable) in a
    single API-friendly dictionary, so a frontend can offer the user
    a choice of password styles at once.

    Args:
        length (int): Desired length for the fully random password
                       and the memorable password's syllable portion.
        uppercase (bool): Include uppercase letters in the random password.
        lowercase (bool): Include lowercase letters in the random password.
        numbers (bool): Include digits in the random password.
        symbols (bool): Include symbols in the random password.
        exclude_similar (bool): Remove ambiguous characters from the
                                 random password.

    Returns:
        dict: {
            "random": dict,      # from generate_password(..., count=1)
            "passphrase": dict,  # from generate_passphrase(count=1)
            "memorable": dict    # from generate_memorable(count=1)
        }
    """
    random_result = generate_password(
        length=length, uppercase=uppercase, lowercase=lowercase,
        numbers=numbers, symbols=symbols, exclude_similar=exclude_similar,
        count=1
    )
    passphrase_result = generate_passphrase(count=1)
    memorable_result = generate_memorable(length=max(length, 8), count=1)

    return {
        "random": random_result,
        "passphrase": passphrase_result,
        "memorable": memorable_result
    }


# ------------------------------------------------------------------
# Compatibility shim for app.py (generated earlier in this project)
# ------------------------------------------------------------------
def generate(length, options):
    """
    Compatibility shim for app.py, which calls
    `kitsune.generate(length, options)` expecting a single plain
    password string, where `options` is a dict of:
        {
            "uppercase": bool,
            "lowercase": bool,
            "numbers": bool,
            "symbols": bool,
            "exclude_similar": bool
        }

    Args:
        length (int): Desired password length.
        options (dict): Character-class selection flags, as described
                         above.

    Returns:
        str: A single generated password.

    Raises:
        ValueError: If no character class is selected, or length is
                    invalid (propagated from generate_password()).
    """
    if not isinstance(options, dict):
        options = {}

    result = generate_password(
        length=length,
        uppercase=bool(options.get("uppercase", True)),
        lowercase=bool(options.get("lowercase", True)),
        numbers=bool(options.get("numbers", True)),
        symbols=bool(options.get("symbols", True)),
        exclude_similar=bool(options.get("exclude_similar", False)),
        count=1
    )

    return result["passwords"][0]
