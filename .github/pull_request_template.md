## Summary

<!-- Describe the change and why it is needed. -->

## Related issues

<!-- e.g. Closes #123 -->

## Checklist

- [ ] Tests added or updated for behaviour changes
- [ ] `python -m pytest` passes
- [ ] `ruff check kadak tests` passes
- [ ] `mypy kadak` passes
- [ ] No message text is written to disk or logs
- [ ] Transport security properties are preserved (key pinning, host-key
      verification before auth, `kadak` subsystem only)
