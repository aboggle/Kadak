# Contributing

Thanks for helping improve Kadak.

## Development setup

Kadak requires Python 3.11 or newer.

```bash
python -m pip install -e '.[dev]'
```

## Checks

Run these before opening a pull request:

```bash
python -m pytest
ruff check kadak tests
mypy kadak
```

Run tests from the repository root; the test suite imports helpers from
`tests.conftest`. To run a focused test:

```bash
python -m pytest tests/test_transport.py -k bidirectional
```

## Things to keep in mind

- Messages must never be written to disk or logs. Keep conversation state in
  memory and avoid adding logging that could capture message text.
- The transport security model is load-bearing: the client verifies the host
  key before authenticating, the server serves only the `kadak` subsystem, and
  only pinned public keys are accepted. Changes here need careful review and
  test coverage.
- Edit sources under `kadak/` only. `build/lib/kadak/` is a generated copy.

## Submitting changes

1. Fork the repository and create a branch for your change.
2. Add or update tests for behaviour changes.
3. Make sure the checks above pass.
4. Open a pull request describing the change and its motivation.

Please report security vulnerabilities privately as described in
[SECURITY.md](SECURITY.md), rather than in a public issue.
