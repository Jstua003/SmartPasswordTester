# Smart Password Tester

A small teaching-style script in plain Python (standard library only). It checks
how strong a password is against the patterns that password-cracking tools try
first, estimates how long an attack would take, and suggests improvements.

## Usage

```
uv run python smart_password_tester.py
```

The script asks for a password without showing what you type, prints a report,
then asks whether to check another one. Ctrl+C or Ctrl+D quits at any time.
Nothing is saved or sent anywhere.

The report shows:

- the length and the kinds of characters used,
- an estimate of the guesses an attacker needs, and a rating from
  "Very weak" to "Very strong",
- how long trying every guess takes in an online attack (10 guesses a second
  against a website) and an offline attack (10 billion a second against a
  stolen password database),
- each weak pattern found, and a numbered list of improvements.

### Attack patterns checked

| Pattern | Example | Attack it helps |
|---|---|---|
| Leaked password (whole) | `123456`, `P@ssw0rd` | Dictionary attack |
| Leaked password or common word inside it | `Summer` in `Summer2024!` | Dictionary attack |
| Look-alike swaps | `p@ssw0rd` → `password` | Rule-based dictionary attack |
| Letters or numbers in order | `abc`, `987` | Pattern guessing |
| Keyboard walk | `qwerty`, `asdf` | Pattern guessing |
| Repeats | `aaa`, `abcabc` | Pattern guessing |
| Years and dates | `1990`, `25121990` | Pattern guessing |
| Word, then numbers and symbols | `Summer2024!` | Mask attack |
| Separated words (a number may be one part) | `blue-river-9-lamp` | Combination attack |
| Everything else | random characters | Brute force |

The estimate is rough. Real attackers use word lists with billions of entries,
so passing here is not a guarantee, but failing here means the password is weak.

### Password lists

The script reads every `.txt` file in `wordlists/`, one password per line, and
checks every part of the password of 4 or more characters against them. Most
lists are ordered from most to least used, so the script treats a password's
place in a list as the number of guesses needed to reach it: `monkey` is number
19 on the NCSC list, so it falls in about 19 guesses. Capitals and look-alike
swaps each double that. When a password is in several lists, its best place is
used. Together the lists hold about 955,000 different passwords.

To add a list, drop its `.txt` file into `wordlists/`; to remove one, delete it.
If the folder has no lists, the script warns and uses the short built-in lists
at the top of `smart_password_tester.py`.

All files come from [SecLists](https://github.com/danielmiessler/SecLists)
(MIT license), folder `Passwords/`:

| File | What it is |
|---|---|
| `Pwdb_top-1000000.txt` | 1,000,000 most common passwords across many leaked databases |
| `100k-most-used-passwords-NCSC.txt` | UK National Cyber Security Centre's 100,000 most used breached passwords |
| `xato-net-10-million-passwords-100000.txt` | top 100,000 from the 10-million-password Xato dataset |
| `probable-v2_top-12000.txt` | most common passwords across hundreds of breaches (2018) |
| `darkweb2017_top-10000.txt` | top 10,000 from a 2017 dark-web password dump |
| `10k-most-common.txt` | 10,000 most common passwords |
| `500-worst-passwords.txt`, `worst-passwords-2017-top100-slashdata.txt` | "worst passwords" lists |
| `2020-200_…`, `2023-200_…`, `2024-197_…`, `2025-199_most_used_passwords.txt` | NordPass's yearly most common passwords (see below) |
| `common-passwords-win.txt` | common Windows passwords |
| `default-passwords.txt` | factory default passwords of devices and software |
| `top-20-common-SSH-passwords.txt` | passwords most tried against SSH servers |
| `SSH-passwords_1000_14d_2026-08_LureScope.txt` | passwords bots tried on an SSH honeypot over 14 days (Aug 2026) |
| `conficker.txt` | passwords the Conficker worm tries |
| `Keyboard-Combinations.txt` | keyboard walks such as `zaq1xsw2` |

**NordPass:** nordpass.com blocks automated downloads, so its
[most common passwords list](https://nordpass.com/most-common-passwords-list/)
was not fetched from the site itself. SecLists' yearly `*_most_used_passwords.txt`
files carry the same yearly rankings (the 2025 one starts `123456`, `admin`,
`12345678`, `123456789`, `12345`, `password`, `Aa123456`, ...). To check a new
year, copy NordPass's list into a new `.txt` file in `wordlists/`, one password
per line.

## Code layout

`smart_password_tester.py` is one self-contained file in six sections:

1. **Asking the user**: `ask_password()` (hidden typing with `getpass`) and `ask_yes_no()`
   - **Loading the password lists**: `load_known_passwords()` reads every file in `wordlists/`
2. **Finding weak patterns**: one `find_*` function per attack pattern
3. **Scoring the password**: `cheapest_attack()` finds the mix of patterns and brute
   force that needs the fewest guesses; then `rate()`, `analyze()`, `format_duration()`
4. **Suggesting improvements**: `suggest_improvements()`
5. **Printing the report**: `print_report()`
6. **Running the program**: `main()`

Settings such as attack speeds, rating limits and the word lists are constants
at the top of the file.

## Development

```
uv run ruff check && uv run ruff format && uv run mypy && uv run pytest -q
```

Tests live in `tests/test_smart_password_tester.py`.
