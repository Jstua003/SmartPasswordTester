"""Tests for smart_password_tester.py."""

import builtins  # holds input(), which the tests replace with fake answers
import getpass  # holds getpass(), which the tests replace with fake answers
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

import smart_password_tester as ps

TypeAnswers = Callable[..., None]

# The real leaked-password list, read once for all tests.
KNOWN = ps.load_known_passwords(ps.PASSWORD_LIST_FOLDER)


@pytest.fixture
def type_answers(monkeypatch: pytest.MonkeyPatch) -> TypeAnswers:
    """Fake what the user types, for both input() and getpass(), in order."""

    def setup(*answers: str) -> None:
        remaining: Iterator[str] = iter(answers)

        def fake(prompt: str = "") -> str:
            return next(remaining)

        monkeypatch.setattr(builtins, "input", fake)
        monkeypatch.setattr(getpass, "getpass", fake)

    return setup


def kinds(password: str) -> list[str]:
    """Return the kinds of pattern chosen for a password."""
    return [pattern.kind for pattern in ps.analyze(password, KNOWN).patterns]


# --- 1. Asking the user ------------------------------------------------------
def test_to_password_rejects_empty_and_too_long() -> None:
    with pytest.raises(ValueError, match="cannot be empty"):
        ps.to_password("")
    with pytest.raises(ValueError, match="at most"):
        ps.to_password("a" * (ps.MAX_PASSWORD_LENGTH + 1))
    assert ps.to_password("hunter2") == "hunter2"


def test_ask_password_asks_again_after_empty(
    type_answers: TypeAnswers, capsys: pytest.CaptureFixture[str]
) -> None:
    type_answers("", "secret-thing")
    assert ps.ask_password("Password: ") == "secret-thing"
    assert "the password cannot be empty. Please try again." in capsys.readouterr().out


def test_ask_yes_no_asks_again_after_bad_answer(
    type_answers: TypeAnswers, capsys: pytest.CaptureFixture[str]
) -> None:
    type_answers("maybe", " YES ")
    assert ps.ask_yes_no("Again? ") is True
    assert 'the answer must be "y" or "n". Please try again.' in capsys.readouterr().out


# --- 2. Finding weak patterns --------------------------------------------------
@pytest.mark.parametrize("password", ["password", "P@ssw0rd", "123456", "QWERTY"])
def test_common_passwords_are_found(password: str) -> None:
    assert kinds(password) == [ps.COMMON_PASSWORD]
    assert ps.analyze(password, KNOWN).rating == 0


def test_leaked_password_inside_password_with_look_alikes() -> None:
    _, chosen = ps.cheapest_attack("xxM0nk3yxx", ps.find_common_words("xxM0nk3yxx", KNOWN))
    assert [(p.kind, p.text, p.start) for p in chosen] == [(ps.COMMON_WORD, "M0nk3y", 2)]
    # "monkey" is number 19 on the list. The capital and the look-alike swaps
    # each double the guesses.
    assert chosen[0].guesses == KNOWN["monkey"] * 4


def test_guesses_follow_the_place_in_the_list() -> None:
    assert ps.analyze("password", KNOWN).guesses == KNOWN["password"]
    assert KNOWN["password"] < KNOWN["horse"] < KNOWN["staple"]


def test_list_files_are_loaded() -> None:
    assert len(KNOWN) > 900_000
    assert KNOWN["123456"] == 1
    assert "pass@123" in KNOWN  # from the 2025 most-used list
    assert "raspberry" in KNOWN  # a default password from the SSH list


def test_missing_lists_fall_back_to_built_in_words(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    known = ps.load_known_passwords(tmp_path / "missing")
    assert "No password lists found" in capsys.readouterr().err
    assert known["summer"] == ps.WORDLIST_GUESSES
    assert known["letmein"] == ps.COMMON_PASSWORD_GUESSES


def test_lists_keep_the_best_place_and_ignore_case(tmp_path: Path) -> None:
    (tmp_path / "a.txt").write_text("Dragon99\nqwerty\nDRAGON99\n\nzebra7\n", encoding="utf-8")
    (tmp_path / "b.txt").write_text("zebra7\n", encoding="utf-8")
    (tmp_path / "notes.md").write_text("ignored\n", encoding="utf-8")
    known = ps.load_known_passwords(tmp_path)
    assert known["dragon99"] == 1
    assert known["qwerty"] == 2
    assert known["zebra7"] == 1  # 5th in a.txt but 1st in b.txt
    assert "ignored" not in known


@pytest.mark.parametrize(
    ("password", "text"), [("xabcd", "abcd"), ("Z987x", "987"), ("CBA", "CBA")]
)
def test_sequences(password: str, text: str) -> None:
    patterns = ps.find_runs(password, use_keyboard=False)
    assert [p.text for p in patterns] == [text]


def test_no_sequence_in_unrelated_characters() -> None:
    assert ps.find_runs("ace9:ab", use_keyboard=False) == []


@pytest.mark.parametrize(("password", "text"), [("xasdfx", "asdf"), ("7poiu", "poiu")])
def test_keyboard_walks(password: str, text: str) -> None:
    patterns = ps.find_runs(password, use_keyboard=True)
    assert [p.text for p in patterns] == [text]


def test_repeats() -> None:
    assert [p.text for p in ps.find_repeats("xaaay")] == ["aaa"]
    assert [p.text for p in ps.find_repeats("abcabcabc!")] == ["abcabcabc"]
    assert ps.find_repeats("aab") == []


def test_passphrase_words() -> None:
    patterns = ps.find_passphrase_words("Blue-river lamp", KNOWN)
    assert [(p.text, p.start) for p in patterns] == [("Blue", 0), ("river", 5), ("lamp", 11)]
    # A number can be one of the parts; it is not reported as a word.
    with_number = ps.find_passphrase_words("blue-river-9-lamp", KNOWN)
    assert [p.text for p in with_number] == ["blue", "river", "lamp"]
    # A part mixing letters with digits or symbols means it is not a passphrase.
    assert ps.find_passphrase_words("blue-riv3r-lamp", KNOWN) == []
    assert ps.find_passphrase_words("blue-river-lamp!", KNOWN) == []
    assert ps.find_passphrase_words("singleword", KNOWN) == []  # one word: not a passphrase


def test_passphrase_is_scored_by_words_not_letters() -> None:
    analysis = ps.analyze("correct-horse-battery-staple", KNOWN)
    assert analysis.guesses < 59**28  # far fewer guesses than brute force
    assert set(kinds("correct-horse-battery-staple")) == {ps.PASSPHRASE_WORD}
    # A word on the leaked list costs its place there, others a whole word list.
    assert analysis.patterns[1].guesses == KNOWN["horse"]
    assert ps.find_passphrase_words("zqx-vbnk", KNOWN)[0].guesses == ps.WORDLIST_GUESSES


def test_years_and_dates() -> None:
    found = [(p.kind, p.text) for p in ps.find_dates("x1990")]
    assert found == [(ps.YEAR, "1990")]
    assert ps.find_dates("2150") == []
    texts = [p.text for p in ps.find_dates("25121990") if p.kind == ps.DATE]
    assert "25121990" in texts
    assert ps.is_date("19901225")
    assert not ps.is_date("99999999")


@pytest.mark.parametrize(
    ("password", "expected"),
    [
        ("Summer2024!", True),
        ("password1", True),
        ("sUmmer1", False),
        ("abc", False),
        ("1abc", False),
    ],
)
def test_predictable_shape(password: str, expected: bool) -> None:
    assert ps.has_predictable_shape(password) is expected


def test_cheapest_attack_picks_the_quickest_mix_of_patterns() -> None:
    # "Summer20" is on the list too, but far down it. "Summer" (near the top)
    # plus the year "2024" is much quicker, so that is the attack chosen.
    guesses, chosen = ps.cheapest_attack("Summer2024", ps.find_all_patterns("Summer2024", KNOWN))
    assert [p.text for p in chosen] == ["Summer", "2024"]
    assert guesses == KNOWN["summer"] * ps.VARIATION_GUESSES * ps.YEAR_GUESSES


def test_cheapest_attack_without_patterns_is_brute_force() -> None:
    guesses, chosen = ps.cheapest_attack("xQ", [])
    assert chosen == []
    assert guesses == 52**2


# --- 3. Scoring ---------------------------------------------------------------
def test_patterned_password_is_weaker_than_random_one_of_same_length() -> None:
    patterned = ps.analyze("Summer2024!", KNOWN)
    random = ps.analyze("k9#Qv!2mZp&", KNOWN)
    assert patterned.guesses < random.guesses
    assert patterned.rating <= ps.WEAK
    assert kinds("Summer2024!") == [ps.COMMON_WORD, ps.YEAR]


def test_long_random_password_is_very_strong() -> None:
    analysis = ps.analyze("tB7#qZ!m2@Lp9$wXr4^", KNOWN)
    assert analysis.patterns == []
    assert ps.RATINGS[analysis.rating] == "Very strong"


def test_short_password_is_capped_at_weak() -> None:
    assert ps.analyze("k#9Q!z", KNOWN).rating <= ps.WEAK


def test_format_duration() -> None:
    assert ps.format_duration(5, 10) == "less than a second"
    assert ps.format_duration(120, 1) == "about 2 minutes"
    assert ps.format_duration(ps.SECONDS_PER_DAY, 1) == "about 1 day"
    assert ps.format_duration(95**256, 1).startswith("longer than")


# --- 4. Suggesting improvements ---------------------------------------------
def test_suggestions_match_findings() -> None:
    tips = ps.suggest_improvements(ps.analyze("Summer2024!", KNOWN))
    text = " ".join(tips)
    assert "longer" in text
    assert ps.ADVICE[ps.COMMON_WORD] in tips
    assert ps.ADVICE[ps.YEAR] in tips
    assert "passphrase" in text


def test_strong_password_gets_no_pattern_advice() -> None:
    tips = ps.suggest_improvements(ps.analyze("tB7#qZ!m2@Lp9$wXr4^", KNOWN))
    expected = (
        "Nothing to improve was found. Use it on one site only, "
        "and turn on two-factor login where you can."
    )
    assert tips == [expected]


# --- 6. Running the program --------------------------------------------------
def test_main_full_run(type_answers: TypeAnswers, capsys: pytest.CaptureFixture[str]) -> None:
    type_answers("Summer2024!", "y", "", "tB7#qZ!m2@Lp9$wXr4^", "n")
    assert ps.main() == ps.EXIT_OK
    out = capsys.readouterr().out
    assert '"Summer" is a common word' in out
    assert '"2024" looks like a year' in out
    assert "Please try again." in out
    assert "Very strong" in out
    # The full password is never printed.
    assert "tB7#qZ!m2@Lp9$wXr4^" not in out


def test_main_ctrl_c(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    def press_ctrl_c(prompt: str = "") -> str:
        raise KeyboardInterrupt

    monkeypatch.setattr(getpass, "getpass", press_ctrl_c)
    assert ps.main() == ps.EXIT_CANCELLED
    assert "Cancelled." in capsys.readouterr().out
