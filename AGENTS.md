# AGENTS.md

## Project
- Private, ephemeral P2P terminal chat over one SSH subsystem; Ed25519 mutual key pinning, no message history. Python 3.11+.
- Entrypoints: console script `kadak = kadak.cli:main` (`pyproject.toml`) and `python -m kadak` (`kadak/__main__.py`).
- Sources of truth: `pyproject.toml` (deps, ruff/pytest config) and `README.md`. No CI, pre-commit, or other instruction files.

## Commands
- Dev install: `python -m pip install -e '.[dev]'`
- Tests: `python -m pytest`; focused: `python -m pytest tests/test_transport.py -k bidirectional` (run from repo root).
- Lint/typecheck: `ruff check kadak tests`, `mypy kadak` — in `[dev]` extras but not installed in this checkout.
- `fingerprint_for_key()` must use `key.asbytes()`: paramiko 5.1 has no `key.get_bytes()`. Suite is currently green (15 passed) — do not assume an old baseline failure.

## Layout and invariants
- `kadak/`: `config.py` (on-disk `Store`: identity.key/settings.json/peers.json), `identity.py` (Ed25519), `protocol.py` (KDK1 length-prefixed JSON frames), `transport.py` (embedded SSH server/client), `cli.py` (argparse commands and line-oriented chat).
- `build/lib/kadak/` is a stale generated copy; edit `kadak/` only. `build/`, `*.egg-info/`, caches are gitignored.
- Messages must never hit disk or logs: `test_messages_are_never_written_to_disk` scans both peer homes for the sent text. Keep conversation state in memory.
- Transport security is load-bearing: server exposes only the `kadak` subsystem and accepts only pinned public keys; client verifies the host-key fingerprint before auth. Preserve when changing transport.

## Testing quirks
- `tests/conftest.py` `peers` fixture creates two real Ed25519 identities in `tmp_path` and pins both at `127.0.0.1:2222`; transport tests bind `Server(..., port=0)` and use `server.bound_port`, waiting on threading events with 5s timeouts.
- Tests import `from tests.conftest import ...`, so run pytest from the repo root.
- `KADAK_HOME` overrides default `~/.kadak` in `config.default_home()`; the CLI also has a global `--home DIR`; the `peers` fixture passes explicit homes instead.

