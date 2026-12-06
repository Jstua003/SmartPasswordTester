"""Smart Password Tester: rates a password against known attacks and suggests improvements.

What it does:
  Asks for a password (the typing is hidden), then looks for the patterns that
  password-cracking tools try first:
    - passwords from lists of nearly a million leaked and default passwords
      (anywhere in the password, also with look-alike swaps such as
      "p@ssw0rd"), and common words (a "dictionary attack" tries words from a
      list, most used first),
    - letters or numbers in order, such as "abc" or "123",
    - rows of neighbouring keys, such as "qwerty" or "asdf",
    - repeated characters or chunks, such as "aaa" or "abcabc",
    - words joined by separators, such as "blue-river-9-lamp" (a "combination
      attack" guesses whole words instead of single letters),
    - years and dates, such as "1990" or "25121990",
    - the "Capital first, numbers and symbols at the end" shape, as in
      "Summer2024!" (a "mask attack" tries this shape before anything else).
  From what it finds it estimates how many guesses an attacker needs, how long
  that takes, gives the password a rating and lists ways to improve it.

  An attacker "cracks" a password by guessing. In an online attack they try
  logins on a website, which slows them down. In an offline attack they have
  stolen the site's password database and test guesses on their own computers,
  which can try billions of guesses a second. Websites store passwords as
  "hashes" (a scrambled form that cannot be turned back), so the attacker hashes
  each guess and checks whether it matches.

  A password that does not match any pattern can only be found by "brute
  force": trying every possible combination of characters. That is why length
  matters so much: every extra character multiplies the number of guesses.

  The estimate is rough. Real cracking tools use word lists with billions of
  entries, so a password that passes here is not guaranteed to be safe, but one
  that fails here is certainly weak. Nothing is saved or sent anywhere.

  The password lists are the .txt files in PASSWORD_LIST_FOLDER, next to this
  script, one password per line. Most come from the SecLists project and are
  ordered from most to least used (README.md lists each file and its source).
  To add a list, put its .txt file in the folder; to drop one, delete it. If
  the folder has no lists, a short built-in list is used instead.

How this file is organized:
  1. Asking the user          - reads the password without showing it
     Loading the password lists - reads the files in the wordlists folder
  2. Finding weak patterns    - one function per kind of attack pattern
  3. Scoring the password     - turns the patterns into guesses, a rating and crack times
  4. Suggesting improvements  - turns the findings into advice
  5. Printing the report      - shows the results
  6. Running the program      - asks for passwords until the user is done

Example:  uv run python smart_password_tester.py
"""

import getpass  # reads a password from the keyboard without showing it on screen
import math  # log2(), to turn a number of guesses into "bits"
import string  # ready-made groups of characters: letters, digits and symbols
import sys  # sys.stderr, for warnings
import textwrap  # splits long lines of advice so they fit the screen
from dataclasses import dataclass  # a short way to write a class that only holds data
from pathlib import Path  # builds file paths that work on every operating system

# The folder of password lists: every .txt file in it, one password per line,
# most used first. __file__ is the path of this script, so the folder is found
# wherever the project is copied.
PASSWORD_LIST_FOLDER = Path(__file__).parent / "wordlists"

# Limits on what the user may type.
MAX_PASSWORD_LENGTH = 256  # longer passwords are refused so the checks stay quick
MIN_LENGTH = 8  # anything shorter is rated "Weak" at best
RECOMMENDED_LENGTH = 15  # the length many current guidelines recommend

# How fast an attacker can guess, in guesses per second.
ONLINE_GUESSES_PER_SECOND = 10  # a website that slows down repeated login attempts
OFFLINE_GUESSES_PER_SECOND = 10_000_000_000  # a stolen database of fast hashes, cracked on GPUs

# How many guesses each kind of pattern costs the attacker (rough figures).
# A password from the leaked list costs as many guesses as its place in the list:
# the 19th most used password is found in about 19 guesses.
COMMON_PASSWORD_GUESSES = 1_000  # built-in passwords missing from the file: near the top
WORDLIST_GUESSES = 100_000  # built-in words missing from the file, and passphrase words
MIN_KNOWN_PART_LENGTH = 4  # shorter parts, such as "abc", are too common to report
VARIATION_GUESSES = 2  # extra guesses for each common change (capitals, look-alike swaps)
SIMPLE_PATTERN_GUESSES = 1_000  # enough to try every short sequence or keyboard row
EARLIEST_YEAR = 1900  # 4-digit numbers from EARLIEST_YEAR to LATEST_YEAR count as years
LATEST_YEAR = 2099
YEAR_GUESSES = LATEST_YEAR - EARLIEST_YEAR + 1  # one guess per year
DATE_GUESSES = 366 * 100  # one guess per day over a 100-year span
MIN_PATTERN_LENGTH = 3  # shorter runs such as "ab" or "11" are not reported
WORD_SEPARATORS = " -_.,+"  # characters people put between the words of a passphrase
MIN_PASSPHRASE_WORDS = 2  # at least this many separated words count as a passphrase

# How many different characters an attacker must try for each position when
# using brute force. The more kinds of characters a password uses, the bigger this is.
SYMBOLS = string.punctuation + " "  # !"#$%&'()*+,-./:;<=>?@[\]^_`{|}~ and the space
OTHER_CHARACTERS_POOL = 100  # rough figure for accented letters, emoji and so on

# Rating names, weakest first, and the "bits" a password needs to reach each next
# one. Bits are the number of guesses written as a power of two: 30 bits means
# about 2 to the power 30 (roughly a billion) guesses. Each extra bit doubles the work.
RATINGS = ("Very weak", "Weak", "Fair", "Strong", "Very strong")
RATING_LIMITS_BITS = (28, 36, 60, 80)  # below 28 is "Very weak", below 36 is "Weak", ...
WEAK = 1  # position of "Weak" in RATINGS
STRONG = 3  # position of "Strong" in RATINGS

# Lengths of time used when printing how long an attack takes, longest first.
SECONDS_PER_MINUTE = 60
SECONDS_PER_HOUR = 60 * SECONDS_PER_MINUTE
SECONDS_PER_DAY = 24 * SECONDS_PER_HOUR
SECONDS_PER_YEAR = 365 * SECONDS_PER_DAY
TIME_UNITS = (
    ("year", SECONDS_PER_YEAR),
    ("day", SECONDS_PER_DAY),
    ("hour", SECONDS_PER_HOUR),
    ("minute", SECONDS_PER_MINUTE),
    ("second", 1),
)
REPORT_WIDTH = 80  # longest line, in characters, when printing advice
MANY_YEARS = 1_000_000_000  # beyond this many years the report just says "longer than ..."

# Passwords that appear near the top of every leaked-password list. They are
# added to the lists from PASSWORD_LIST_FOLDER, and used alone if there are none.
COMMON_PASSWORDS = (
    "123456", "password", "123456789", "12345678", "12345", "1234567", "1234",
    "qwerty", "qwerty123", "qwertyuiop", "abc123", "password1", "password123",
    "111111", "000000", "123123", "654321", "555555", "666666", "7777777",
    "888888", "1q2w3e4r", "1qaz2wsx", "qazwsx", "zaq1zaq1", "123qwe", "aa123456",
    "iloveyou", "welcome", "princess", "dragon", "sunshine", "football",
    "baseball", "monkey", "charlie", "letmein", "admin", "master", "shadow",
    "superman", "trustno1", "starwars", "whatever", "freedom", "hello", "login",
    "michael", "jennifer", "hunter2", "changeme", "secret", "default", "guest",
    "test", "root",
)  # fmt: skip

# Common words and names that show up inside passwords, such as "Summer" in "Summer2024!".
# Like the passwords above, they are added to the list read from the file.
COMMON_WORDS = (
    "password", "pass", "admin", "login", "welcome", "hello", "love", "iloveyou",
    "dragon", "monkey", "master", "shadow", "sunshine", "princess", "football",
    "baseball", "soccer", "hockey", "summer", "winter", "spring", "autumn",
    "secret", "letmein", "freedom", "whatever", "superman", "batman", "starwars",
    "trustno", "charlie", "michael", "jennifer", "jordan", "hunter", "killer",
    "ninja", "angel", "flower", "tiger", "pepper", "cookie", "cheese", "banana",
    "orange", "purple", "apple", "computer", "internet", "google", "facebook",
    "money", "family", "friend", "happy", "lucky", "magic", "music", "school",
    "house", "guest", "test", "user", "root", "default", "changeme", "access",
    "pokemon", "minecraft", "matrix", "london", "america", "england", "qwerty",
)  # fmt: skip

# Look-alike swaps people use to "disguise" a word, and the letter each stands for.
# Cracking tools undo these automatically, so they add almost no strength.
LOOK_ALIKES = {
    "@": "a", "4": "a", "3": "e", "1": "i", "!": "i",
    "0": "o", "$": "s", "5": "s", "7": "t", "+": "t",
}  # fmt: skip

# The rows of a standard US keyboard, used to spot "keyboard walks" such as "asdf".
KEYBOARD_ROWS = ("`1234567890-=", "qwertyuiop[]\\", "asdfghjkl;'", "zxcvbnm,./")

# The kinds of pattern this script reports. Each one has a description for the
# report and a piece of advice for the improvements list.
COMMON_PASSWORD = "common password"
COMMON_WORD = "common word"
SEQUENCE = "sequence"
KEYBOARD_WALK = "keyboard walk"
REPEAT = "repeat"
PASSPHRASE_WORD = "passphrase word"
YEAR = "year"
DATE = "date"

DESCRIPTIONS = {
    COMMON_PASSWORD: "is a well-known leaked password (dictionary attack)",
    COMMON_WORD: "is a common word or leaked password (dictionary attack)",
    SEQUENCE: "is a run of letters or numbers in order",
    KEYBOARD_WALK: "is a row of neighbouring keys on the keyboard",
    REPEAT: "repeats the same characters",
    PASSPHRASE_WORD: "is a separate word, which attackers guess whole (combination attack)",
    YEAR: "looks like a year",
    DATE: "looks like a date",
}

ADVICE = {
    COMMON_PASSWORD: "Do not use a well-known password at all: it is one of the first guesses.",
    COMMON_WORD: (
        "Avoid common words and names, even with look-alike swaps such as p@ssw0rd. "
        "Cracking tools try those swaps automatically."
    ),
    SEQUENCE: "Remove runs of letters or numbers in order, such as abc or 123.",
    KEYBOARD_WALK: "Remove rows of neighbouring keys, such as qwerty or asdf.",
    REPEAT: "Remove repeated characters or chunks, such as aaa or abcabc.",
    PASSPHRASE_WORD: (
        "Separated words are guessed one whole word at a time, so pick them at random "
        "and use at least five."
    ),
    YEAR: f"Remove years: attackers try every year from {EARLIEST_YEAR} to {LATEST_YEAR}.",
    DATE: "Remove dates, especially birthdays, which can often be found online.",
}

EXIT_OK = 0  # the program finished normally
EXIT_CANCELLED = 1  # the user pressed Ctrl+C or Ctrl+D


@dataclass(frozen=True)
class Pattern:
    """One weak pattern found in the password."""

    # "frozen=True" means the values cannot be changed after the Pattern is made.
    kind: str  # one of the kinds above, such as SEQUENCE
    text: str  # the part of the password that matched
    start: int  # position of its first character (0 is the first character)
    guesses: int  # roughly how many guesses an attacker needs to hit this part


@dataclass(frozen=True)
class Analysis:
    """Everything the report shows about one password."""

    length: int  # number of characters
    character_types: list[str]  # such as ["lowercase letters", "digits"]
    patterns: list[Pattern]  # weak patterns found, in the order they appear
    predictable_shape: bool  # True for the "Capital first, numbers at the end" shape
    guesses: int  # estimated guesses an attacker needs
    bits: float  # the same number written as a power of two
    rating: int  # position in RATINGS, 0 is "Very weak"


# =============================================================================
# 1. Asking the user
# =============================================================================
def to_password(text: str) -> str:
    """Return the typed password, or raise ValueError if it cannot be checked."""
    if text == "":
        raise ValueError("the password cannot be empty")
    if len(text) > MAX_PASSWORD_LENGTH:
        raise ValueError(f"the password must be at most {MAX_PASSWORD_LENGTH} characters")
    return text


def ask_password(question: str) -> str:
    """Ask for a password, without showing it, until a usable one is typed."""
    # getpass works like input() but does not show what is typed, so nobody
    # looking at the screen (or at the terminal history later) can read it.
    while True:
        text = getpass.getpass(question)
        try:
            return to_password(text)
        except ValueError as error:
            print(f"  {error}. Please try again.")


def to_yes_no(text: str) -> bool:
    """Return True for "y" or "yes", False for "n" or "no", or raise ValueError."""
    answer = text.strip().lower()
    if answer in ("y", "yes"):
        return True
    if answer in ("n", "no"):
        return False
    raise ValueError('the answer must be "y" or "n"')


def ask_yes_no(question: str) -> bool:
    """Ask a yes/no question until the user answers it."""
    while True:
        text = input(question)
        try:
            return to_yes_no(text)
        except ValueError as error:
            print(f"  {error}. Please try again.")


# =============================================================================
#    Loading the password lists
# =============================================================================
def read_password_file(path: Path, known: dict[str, int]) -> None:
    """Add the passwords in one list file to known, keeping each one's best place."""
    # A dict ("dictionary") pairs each key with a value: here a password with
    # its place in a list, 1 for the most used. Looking a key up in a dict is
    # fast even with a million keys. Passwords are stored in lowercase, so
    # "Monkey" and "MONKEY" share the place of "monkey". When a password is in
    # several lists, the best (lowest) place is kept.
    # "with" closes the file again when the block ends, even after an error.
    with path.open(encoding="utf-8", errors="replace") as file:
        # enumerate() counts the lines as it goes: 1 for the first, 2 for the next.
        for rank, line in enumerate(file, start=1):
            password = line.rstrip("\r\n").lower()  # drop the line ending only
            if password == "":
                continue
            if password not in known or rank < known[password]:
                known[password] = rank


def load_known_passwords(folder: Path) -> dict[str, int]:
    """Return known passwords and words, each with the guesses needed to reach it."""
    known: dict[str, int] = {}
    # glob("*.txt") finds every file in the folder whose name ends in ".txt".
    # sorted() reads them in name order, so every run gives the same result.
    files = sorted(folder.glob("*.txt"))
    for path in files:
        try:
            read_password_file(path, known)
        except OSError as error:
            # stderr is the stream for warnings, kept apart from the normal output.
            print(f"Could not read {path.name} ({error.strerror or error}).", file=sys.stderr)
    if not files:
        print(f"No password lists found in {folder}.", file=sys.stderr)
        print("Using the short built-in password list instead.", file=sys.stderr)

    for password in COMMON_PASSWORDS:
        if password not in known:
            known[password] = COMMON_PASSWORD_GUESSES
    for word in COMMON_WORDS:
        if word not in known:
            known[word] = WORDLIST_GUESSES
    return known


# =============================================================================
# 2. Finding weak patterns
# =============================================================================
def undo_look_alikes(password: str) -> str:
    """Return the password in lowercase with look-alike swaps turned back into letters."""
    # Each character is replaced by exactly one character, so positions in the
    # result line up with positions in the original password.
    result = ""
    for character in password.lower():
        if character in LOOK_ALIKES:
            result += LOOK_ALIKES[character]
        else:
            result += character
    return result


def word_guesses(text: str) -> int:
    """Return the guesses needed to find one passphrase word, counting capitals."""
    if text != text.lower():  # it has capital letters
        return WORDLIST_GUESSES * VARIATION_GUESSES
    return WORDLIST_GUESSES


def known_guesses(text: str, lower: str, plain: str, known: dict[str, int]) -> int:
    """Return the guesses needed to find text using the known list, or 0 if it is not there."""
    # lower is text in lowercase, and plain is text with look-alikes undone.
    # Using capitals or look-alike swaps each costs the attacker a few extra guesses.
    capitals = VARIATION_GUESSES if text != lower else 1
    best = 0
    if lower in known:
        best = known[lower] * capitals
    if plain != lower and plain in known:
        guesses = known[plain] * capitals * VARIATION_GUESSES
        if best == 0 or guesses < best:
            best = guesses
    return best


def find_common_words(password: str, known: dict[str, int]) -> list[Pattern]:
    """Find known passwords and words anywhere in the password, also with look-alikes."""
    lower = password.lower()
    plain = undo_look_alikes(password)
    patterns: list[Pattern] = []

    # Check every part of the password: each start position with each end
    # position after it. The whole password is checked whatever its length;
    # smaller parts only from MIN_KNOWN_PART_LENGTH characters.
    for start in range(len(password)):
        for end in range(start + 1, len(password) + 1):
            whole = start == 0 and end == len(password)
            if end - start < MIN_KNOWN_PART_LENGTH and not whole:
                continue
            text = password[start:end]
            guesses = known_guesses(text, lower[start:end], plain[start:end], known)
            if guesses == 0:
                continue
            kind = COMMON_PASSWORD if whole else COMMON_WORD
            patterns.append(Pattern(kind, text, start, guesses))
    return patterns


def step_between(first: str, second: str, use_keyboard: bool) -> int:
    """Return 1 if second comes right after first, -1 if right before, otherwise 0."""
    # In alphabet mode "b" comes after "a" and "3" after "2". In keyboard mode
    # "s" comes after "a" because it is the next key to the right.
    if use_keyboard:
        for row in KEYBOARD_ROWS:
            if first in row and second in row:
                step = row.index(second) - row.index(first)
                if step in (1, -1):
                    return step
        return 0

    # ord() gives a character's number, and letters and digits are numbered in
    # order, so "b" is one more than "a". isalnum() keeps out symbols that
    # happen to be numbered next to them.
    if not (first.isalnum() and second.isalnum()):
        return 0
    step = ord(second) - ord(first)
    if step in (1, -1):
        return step
    return 0


def find_runs(password: str, use_keyboard: bool) -> list[Pattern]:
    """Find runs such as "abc" and "321", or keyboard walks such as "qwerty"."""
    # A run keeps going while each character is one step from the last in the
    # same direction. Capitals are ignored, so "ABC" counts like "abc".
    lower = password.lower()
    kind = KEYBOARD_WALK if use_keyboard else SEQUENCE
    patterns: list[Pattern] = []
    start = 0
    while start < len(lower) - 1:
        step = step_between(lower[start], lower[start + 1], use_keyboard)
        if step == 0:
            start += 1
            continue
        end = start + 1  # position of the last character in the run so far
        while (
            end + 1 < len(lower) and step_between(lower[end], lower[end + 1], use_keyboard) == step
        ):
            end += 1
        if end - start + 1 >= MIN_PATTERN_LENGTH:
            text = password[start : end + 1]
            patterns.append(Pattern(kind, text, start, SIMPLE_PATTERN_GUESSES))
        start = end
    return patterns


def has_any(text: str, characters: str) -> bool:
    """Return True if text contains at least one of the given characters."""
    for character in text:
        if character in characters:
            return True
    return False


def has_other_characters(text: str) -> bool:
    """Return True if text has characters that are not English letters, digits or symbols."""
    for character in text:
        if character not in string.ascii_letters + string.digits + SYMBOLS:
            return True
    return False


def pool_size(text: str) -> int:
    """Return how many different characters brute force must try for each position."""
    size = 0
    if has_any(text, string.ascii_lowercase):
        size += len(string.ascii_lowercase)
    if has_any(text, string.ascii_uppercase):
        size += len(string.ascii_uppercase)
    if has_any(text, string.digits):
        size += len(string.digits)
    if has_any(text, SYMBOLS):
        size += len(SYMBOLS)
    if has_other_characters(text):
        size += OTHER_CHARACTERS_POOL
    return size


def find_repeats(password: str) -> list[Pattern]:
    """Find repeated characters such as "aaa" and repeated chunks such as "abcabc"."""
    patterns: list[Pattern] = []
    start = 0
    while start < len(password):
        # Try every chunk size starting here and keep the one covering the most characters.
        best_end = start
        best_chunk = ""
        largest_chunk = (len(password) - start) // 2
        for chunk_length in range(1, largest_chunk + 1):
            chunk = password[start : start + chunk_length]
            end = start + chunk_length
            while password[end : end + chunk_length] == chunk:
                end += chunk_length
            repeated = end - start > chunk_length
            if repeated and end - start >= MIN_PATTERN_LENGTH and end > best_end:
                best_end = end
                best_chunk = chunk

        if best_chunk == "":
            start += 1
            continue
        # The attacker has to guess the chunk once, then how often it repeats.
        copies = (best_end - start) // len(best_chunk)
        guesses = pool_size(best_chunk) ** len(best_chunk) * copies
        patterns.append(Pattern(REPEAT, password[start:best_end], start, guesses))
        start = best_end
    return patterns


def is_digits(text: str) -> bool:
    """Return True if text is made only of the digits 0 to 9."""
    # str.isdigit() is not used because it also accepts characters such as "²".
    if text == "":
        return False
    for character in text:
        if character not in string.digits:
            return False
    return True


def is_year(text: str) -> bool:
    """Return True if text is a 4-digit year between EARLIEST_YEAR and LATEST_YEAR."""
    return len(text) == 4 and is_digits(text) and EARLIEST_YEAR <= int(text) <= LATEST_YEAR


def is_day_and_month(first: str, second: str) -> bool:
    """Return True if the two numbers can be a day and a month, in either order."""
    a = int(first)
    b = int(second)
    day_then_month = 1 <= a <= 31 and 1 <= b <= 12
    month_then_day = 1 <= a <= 12 and 1 <= b <= 31
    return day_then_month or month_then_day


def is_date(text: str) -> bool:
    """Return True if text is a date written as 8 digits (25121990) or 6 digits (251290)."""
    if not is_digits(text):
        return False
    if len(text) == 8:
        # Day and month first (25121990), or year first (19901225).
        if is_year(text[4:]) and is_day_and_month(text[0:2], text[2:4]):
            return True
        return is_year(text[:4]) and is_day_and_month(text[4:6], text[6:8])
    if len(text) == 6:
        return is_day_and_month(text[0:2], text[2:4])
    return False


def is_letters(text: str) -> bool:
    """Return True if text is made only of the English letters a to z and A to Z."""
    if text == "":
        return False
    for character in text:
        if character not in string.ascii_letters:
            return False
    return True


def find_passphrase_words(password: str, known: dict[str, int]) -> list[Pattern]:
    """Find the words of a passphrase such as "blue-river-9-lamp", if it is one."""
    # A passphrase is split into parts by separators. Each part must be a word
    # (only letters) or a number (only digits), such as the "9" in
    # "blue-river-9-lamp". A part that mixes them or has other symbols, such
    # as "riv3r" or "lamp!", means this is not a passphrase.
    #
    # Attackers combine whole words from a word list, so each word costs them
    # one word-list guess, not one guess per letter. A word that is also on the
    # known list costs only as many guesses as its place there. Numbers are not
    # reported here: they are guessed by brute force or as years and dates.
    words: list[Pattern] = []
    part_start = 0
    # range(len(password) + 1) goes one step past the last character, so the
    # last part is handled the same way as the parts before separators.
    for position in range(len(password) + 1):
        at_end = position == len(password)
        if not at_end and password[position] not in WORD_SEPARATORS:
            continue  # still inside a part
        part = password[part_start:position]
        if is_letters(part):
            if len(part) >= MIN_PATTERN_LENGTH:
                lower = part.lower()
                guesses = known_guesses(part, lower, lower, known)
                if guesses == 0:
                    guesses = word_guesses(part)
                words.append(Pattern(PASSPHRASE_WORD, part, part_start, guesses))
        elif part != "" and not is_digits(part):
            return []
        part_start = position + 1  # the next part starts after the separator

    if len(words) < MIN_PASSPHRASE_WORDS:
        return []
    return words


def find_dates(password: str) -> list[Pattern]:
    """Find years such as "1990" and dates such as "25121990" or "251290"."""
    patterns: list[Pattern] = []
    for start in range(len(password)):
        for length in (8, 6):
            text = password[start : start + length]
            if len(text) == length and is_date(text):
                patterns.append(Pattern(DATE, text, start, DATE_GUESSES))
        text = password[start : start + 4]
        if is_year(text):
            patterns.append(Pattern(YEAR, text, start, YEAR_GUESSES))
    return patterns


def has_predictable_shape(password: str) -> bool:
    """Return True for letters followed only by digits and symbols, as in "Summer2024!"."""
    # This is the shape people use when a site demands a capital, a number and a
    # symbol, so cracking tools try it first: a word, then numbers and symbols.
    letters_end = 0
    while letters_end < len(password) and password[letters_end] in string.ascii_letters:
        letters_end += 1
    letters = password[:letters_end]
    tail = password[letters_end:]
    if letters == "" or tail == "":
        return False
    for character in tail:
        if character not in string.digits and character not in SYMBOLS:
            return False
    # Only all-lowercase or "Capitalized" words fit the shape.
    return letters == letters.lower() or letters == letters.capitalize()


def find_all_patterns(password: str, known: dict[str, int]) -> list[Pattern]:
    """Run every pattern finder and return everything they found."""
    # When two patterns cover the same characters with the same guesses, the
    # one found first is reported, so passphrase words come before common words.
    patterns: list[Pattern] = []
    patterns += find_passphrase_words(password, known)
    patterns += find_common_words(password, known)
    patterns += find_runs(password, use_keyboard=False)
    patterns += find_runs(password, use_keyboard=True)
    patterns += find_repeats(password)
    patterns += find_dates(password)
    return patterns


# =============================================================================
# 3. Scoring the password
# =============================================================================
def character_types(password: str) -> list[str]:
    """Return the names of the kinds of characters the password uses."""
    names: list[str] = []
    if has_any(password, string.ascii_lowercase):
        names.append("lowercase letters")
    if has_any(password, string.ascii_uppercase):
        names.append("uppercase letters")
    if has_any(password, string.digits):
        names.append("digits")
    if has_any(password, SYMBOLS):
        names.append("symbols")
    if has_other_characters(password):
        names.append("other characters")
    return names


def cheapest_attack(password: str, patterns: list[Pattern]) -> tuple[int, list[Pattern]]:
    """Return the fewest guesses that find the password, and the patterns that attack uses."""
    # An attacker guesses each part of the password in the quickest way: as a
    # pattern (a word from a list, a year, ...) or one character at a time by
    # brute force. Patterns can overlap, as "Summer" and "Summer20" do, so the
    # quickest mix is worked out from left to right:
    #   fewest[end]  the fewest guesses that find the first `end` characters
    #   last[end]    the pattern ending there in that attack, or None if the
    #                character before `end` was brute forced
    # Guesses multiply, because every guess for one part has to be tried with
    # every guess for the parts before it.
    pool = pool_size(password)
    fewest: list[int] = [1]  # finding zero characters takes no work
    last: list[Pattern | None] = [None]  # "Pattern | None" means a Pattern or None
    for end in range(1, len(password) + 1):
        best = fewest[end - 1] * pool  # brute force the character before `end`
        best_pattern = None
        for pattern in patterns:
            if pattern.start + len(pattern.text) == end:
                guesses = fewest[pattern.start] * pattern.guesses
                if guesses < best:
                    best = guesses
                    best_pattern = pattern
        fewest.append(best)
        last.append(best_pattern)

    # Walk back from the end to collect the patterns the quickest attack used.
    chosen: list[Pattern] = []
    position = len(password)
    while position > 0:
        found = last[position]
        if found is None:
            position -= 1
        else:
            chosen.insert(0, found)  # insert at the front to keep left-to-right order
            position = found.start
    return fewest[len(password)], chosen


def rate(bits: float, length: int) -> int:
    """Return the rating for a password, as a position in RATINGS."""
    rating = len(RATING_LIMITS_BITS)  # the best rating, unless a limit below is not reached
    for position in range(len(RATING_LIMITS_BITS)):
        if bits < RATING_LIMITS_BITS[position]:
            rating = position
            break
    # Very short passwords stay weak however random they are, because the
    # estimate above cannot account for every shortcut an attacker has.
    if length < MIN_LENGTH and rating > WEAK:
        rating = WEAK
    return rating


def analyze(password: str, known: dict[str, int]) -> Analysis:
    """Check the password against every pattern and work out how strong it is."""
    guesses, patterns = cheapest_attack(password, find_all_patterns(password, known))
    bits = math.log2(guesses)  # works for very large whole numbers too
    return Analysis(
        length=len(password),
        character_types=character_types(password),
        patterns=patterns,
        predictable_shape=has_predictable_shape(password),
        guesses=guesses,
        bits=bits,
        rating=rate(bits, len(password)),
    )


def format_duration(guesses: int, guesses_per_second: int) -> str:
    """Return how long trying every guess takes, in words, such as "about 3 days"."""
    # Whole-number division (//) is used because the numbers can be far too
    # large for ordinary decimal numbers.
    seconds = guesses // guesses_per_second
    if seconds < 1:
        return "less than a second"
    if seconds >= MANY_YEARS * SECONDS_PER_YEAR:
        return f"longer than {MANY_YEARS:,} years"
    for name, unit_seconds in TIME_UNITS:
        if seconds >= unit_seconds:
            count = seconds // unit_seconds
            if count != 1:
                name += "s"
            return f"about {count:,} {name}"  # ":," adds thousands separators: 1,000
    return "less than a second"  # not reached, since a second is the smallest unit


# =============================================================================
# 4. Suggesting improvements
# =============================================================================
def suggest_improvements(analysis: Analysis) -> list[str]:
    """Return advice on how to make the password stronger, most important first."""
    tips: list[str] = []
    if analysis.length < RECOMMENDED_LENGTH:
        tips.append(
            f"Make it longer: aim for at least {RECOMMENDED_LENGTH} characters. "
            "Each extra character multiplies the guesses a brute-force attack needs."
        )

    # One piece of advice per kind of pattern, even if it was found more than once.
    kinds_done: list[str] = []
    for pattern in analysis.patterns:
        if pattern.kind not in kinds_done:
            kinds_done.append(pattern.kind)
            tips.append(ADVICE[pattern.kind])

    if analysis.predictable_shape:
        tips.append(
            "Avoid the shape 'word, then numbers and symbols at the end'. "
            "Put symbols and digits in the middle, or use several unrelated words."
        )

    # Extra kinds of characters help most in shorter passwords. Long ones are
    # strong through length alone.
    if analysis.length < RECOMMENDED_LENGTH:
        missing: list[str] = []
        for name in ("lowercase letters", "uppercase letters", "digits", "symbols"):
            if name not in analysis.character_types:
                missing.append(name)
        if missing:
            tips.append("Mix in " + ", ".join(missing) + ".")

    if analysis.rating < STRONG:
        tips.append(
            "Consider a passphrase of five or more random, unrelated words "
            "(such as lamp-orbit-cactus-violin-tulip), or let a password manager create one."
        )
    if not tips:
        tips.append(
            "Nothing to improve was found. Use it on one site only, "
            "and turn on two-factor login where you can."
        )
    return tips


# =============================================================================
# 5. Printing the report
# =============================================================================
def print_report(analysis: Analysis) -> None:
    """Print the findings for one password."""
    # The report shows the weak parts it found, so the user can see what to
    # change. It never prints the whole password.
    if analysis.character_types:
        types = ", ".join(analysis.character_types)
    else:
        types = "none"
    # len(str(guesses)) - 1 is the number of zeros: 1,000 has 3, so "about 10^3".
    zeros = len(str(analysis.guesses)) - 1

    print()
    print("Password report")
    print("===============")
    print(f"Length:          {analysis.length} characters")
    print(f"Character types: {types}")
    zeros_word = "zero" if zeros == 1 else "zeros"
    print(f"Guesses needed:  about 10^{zeros} (a 1 followed by {zeros} {zeros_word})")
    print(f"Rating:          {RATINGS[analysis.rating]} ({analysis.bits:.0f} bits)")
    print()
    print("Time to try every guess:")
    online = format_duration(analysis.guesses, ONLINE_GUESSES_PER_SECOND)
    offline = format_duration(analysis.guesses, OFFLINE_GUESSES_PER_SECOND)
    print(f"  Online attack  ({ONLINE_GUESSES_PER_SECOND:,} guesses a second): {online}")
    print(f"  Offline attack ({OFFLINE_GUESSES_PER_SECOND:,} guesses a second): {offline}")
    print()

    print("Weak patterns found:")
    if not analysis.patterns and not analysis.predictable_shape:
        print("  None of the known attack patterns matched.")
    for pattern in analysis.patterns:
        print(f'  - "{pattern.text}" {DESCRIPTIONS[pattern.kind]}')
    if analysis.predictable_shape:
        print("  - The whole password is a word followed by numbers or symbols (mask attack)")
    print()

    print("How to improve it:")
    number = 1
    for tip in suggest_improvements(analysis):
        # fill() breaks the tip into lines of at most REPORT_WIDTH characters,
        # starting the first with the number and lining the rest up under it.
        first = f"  {number}. "
        print(textwrap.fill(tip, REPORT_WIDTH, initial_indent=first, subsequent_indent=" " * 5))
        number += 1
    print()


# =============================================================================
# 6. Running the program
# =============================================================================
def main() -> int:
    """Ask for passwords and print a report for each one until the user is done."""
    print("Smart Password Tester. Your typing is hidden and nothing is saved.")
    known = load_known_passwords(PASSWORD_LIST_FOLDER)
    print(f"Comparing against {len(known):,} known passwords and words.")
    try:
        while True:
            password = ask_password("Password to check: ")
            print_report(analyze(password, known))
            if not ask_yes_no("Check another password? (y/n): "):
                break
    except (KeyboardInterrupt, EOFError):  # Ctrl+C / Ctrl+D
        print("\nCancelled.")
        return EXIT_CANCELLED
    return EXIT_OK


# This runs only when the file is started directly, not when it is imported.
if __name__ == "__main__":
    raise SystemExit(main())
