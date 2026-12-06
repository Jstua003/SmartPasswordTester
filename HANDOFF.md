# Handoff: building another script in this project

This project holds small teaching-style networking scripts written in plain
Python (standard library only). Three exist so far:

| File | What it does |
|---|---|
| `port_scanner.py` | Asks for a target, a starting port and an ending port, then lists the open TCP ports |
| `server.py` | Echo server: asks for a port, then echoes each line a client sends back as `Echo: <message>` (one thread per client) |
| `client.py` | Asks for the server's address and port, connects, then sends what you type and prints each reply. `quit` leaves |

A new script should look and behave like these three. Read `server.py` or
`client.py` first, since they are the closest templates.

## What the user wants (these came up as corrections during the work)

1. **Easy to understand for someone who rarely uses Python.** Plain `for`
   loops and `if` checks instead of one-line comprehensions or clever shortcuts.
   Named constants instead of bare numbers.
2. **One self-contained file per script.** The user asked for this
   explicitly and rejected a multi-file package. Small helpers such as
   `to_port()` and `ask_port()` are copied into each script on purpose instead of
   shared. Tests are the only exception and live in `tests/`.
3. **Comments in a plain, neutral tone.** Explain the purpose of each part and
   any networking or Python term a newcomer won't know (what a port is,
   `with`, `set`, `encode()`, stderr, exit codes). A casual, jokey tone was tried
   and rejected as too casual. A dry, terse one was too hard to follow.
4. **Ask for inputs interactively, one at a time**, using `input()`, in a
   logical order (for example target, then starting port, then ending port). No
   command-line arguments. Settings the user doesn't type go in constants at
   the top of the file (`TIMEOUT`, `WORKERS`, `HOST`, `QUIT_COMMAND`).
5. **Follow Python best practices**: type hints everywhere, and ruff,
   ruff format and `mypy --strict` must all pass.

## File layout every script follows

```python
"""One-line summary.

What it does:
  Plain-language explanation, defining any networking term used.

How this file is organized:
  1. Asking the user      - ...
  2. <The network work>   - ...
  3. Running the program  - ...

Example:  uv run python <script>.py
"""

import socket  # every import gets a comment saying what it is used for

MIN_PORT = 1
MAX_PORT = 65535
SOME_SETTING = 5.0  # what it controls

EXIT_OK = 0  # each exit code is named and commented
EXIT_SOMETHING = 1


# =============================================================================
# 1. Asking the user
# =============================================================================
#   to_port(text) -> int     raises ValueError with a readable message
#   ask_port(question) -> int  loops: input -> to_port -> on ValueError print
#                              "  {error}. Please try again." and ask again

# =============================================================================
# 2. <The network work>
# =============================================================================


# =============================================================================
# 3. Running the program
# =============================================================================
def main() -> int:
    try:
        ...  # ask the questions, then do the work
    except (KeyboardInterrupt, EOFError):  # Ctrl+C / Ctrl+D
        print("\nCancelled.")  # short message, never a traceback
        return EXIT_SOMETHING
    return EXIT_OK


# This runs only when the file is started directly, not when it is imported.
if __name__ == "__main__":
    raise SystemExit(main())
```

Each function has a one-line docstring, followed by a comment block on its
purpose when that isn't obvious.

## Patterns to reuse

- **Validation:** bad input raises `ValueError("lower-case readable message")`.
  The `ask_*` loop prints `"  {error}. Please try again."` and asks the same
  question again. Network failures are `OSError`. Show `error.strerror or error`
  to the user, which prints something like "Connection refused" instead of a
  traceback.
- **Hostnames:** reject an empty answer, and reject anything containing a
  space before looking it up (see `ask_host()` in `client.py`). Entering
  `NOT A REAL SITE` into the scanner froze the terminal, most likely while the
  system tried to look up the name. The cause wasn't confirmed.
- **Text over sockets:** send lines ending in `"\n"` with
  `conn.sendall(text.encode())`. Read them with
  `conn.makefile("r", encoding="utf-8", errors="replace")` and `readline()` or
  `for line in reader`. An empty `readline()` means the other side closed the
  connection.
- **Concurrency:** use `ThreadPoolExecutor` for many short checks (as the
  scanner does), or `threading.Thread(..., daemon=True)` for one thread per
  connection (as the server does).
- **Listening:** `socket.create_server((HOST, port))` with
  `HOST = "127.0.0.1"` by default. A comment says to change it to `"0.0.0.0"`
  to accept other computers.

## Tests

- **Location:** `tests/test_<script>.py`, one file per script. Tests only use
  localhost and real sockets, with no mocks of the network.
- **Shared fixtures** live in `tests/conftest.py`:
  - `open_port`: a port that something is listening on.
  - `closed_port`: a free port with nothing listening.
  - `echo_server`: runs `server.serve` in a background thread and yields its port.
  - `type_answers("a", "b", ...)`: fakes what the user types into `input()`.
- **What to cover:** each `ask_*` loop asking again after bad answers (check
  the printed message), the main network behavior, a full `main()` run, and
  Ctrl+C (patch `builtins.input` to raise `KeyboardInterrupt`).
- **Thread races:** any test that runs a server in a background thread must
  stop quietly when the socket is closed. See `serve_until_closed` in
  `conftest.py`. Without it, pytest sometimes warns with
  `PytestUnhandledThreadExceptionWarning` (a race that showed up in about 1 of 15 runs).
- **Check for flaky tests** by running the suite many times:
  `for i in $(seq 30); do uv run pytest -q | tail -1; done | sort | uniq -c`

## Tooling and project setup

- **Tools:** uv, Python 3.13, dev dependencies `pytest`, `ruff` and `mypy`.
- **Build backend:** `hatchling`. `uv_build` refuses a single-file module,
  which is why the project was switched. Only `port_scanner.py` is packaged
  (`uv run port-scanner`). The other scripts run with `uv run python <file>.py`.
- **A new script must be added to `[tool.mypy] files` in `pyproject.toml`**,
  or `uv run mypy` won't check it. `[tool.pytest.ini_options] pythonpath = ["."]`
  lets the tests import scripts from the project root.
- **Ruff rules:** the defaults plus `B, I, UP, SIM, PT, RUF, ANN`, line length 100.
- **Run before finishing:** `uv run ruff check && uv run ruff format && uv run mypy && uv run pytest -q`
- **Real run:** check the script by hand too. When you pipe answers in, run
  with `python -u`, or output written to a file may be lost if the process is
  killed.
- **Docs:** update `README.md`, both the usage section and the code-layout
  list.

## Open items

- `port_scanner.py` doesn't yet reject hostnames with spaces (`client.py` does),
  so the freeze described above can still happen there. The user was asked
  whether to add the check but hasn't answered.
- Nothing is committed yet. The repository is on branch `master` with no
  commits, and the main branch is `main`. Commit only when the user asks.
