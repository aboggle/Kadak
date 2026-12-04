# Security Policy

Kadak is a privacy-focused chat tool. Security issues are taken seriously.

## Supported versions

Only the latest released version receives security fixes.

## Reporting a vulnerability

Please report suspected vulnerabilities privately using GitHub's **private
vulnerability reporting** on the repository's **Security** tab. Do not open a
public issue for a security problem.

A useful report includes:

- A description of the issue and its impact.
- Steps to reproduce, ideally with a minimal test case.
- The affected version, Python version, and operating system.

You should receive an acknowledgement within a few days. Please allow time for
a fix and coordinated disclosure before publishing details.

## Security model

Kadak's guarantees depend on the following properties. Please preserve them
when proposing changes:

- **Mutual Ed25519 key pinning** — peers are identified only by pinned public
  keys; unknown keys are rejected before a session opens.
- **Host-key verification before authentication** — the client checks the
  server fingerprint before sending credentials.
- **Minimal SSH surface** — only the `kadak` subsystem is served; shell, exec,
  PTY, X11, and forwarding requests are refused.
- **No message persistence** — message text must never be written to disk or
  logs; conversation state lives only in memory.

Reports that show a violation of any of these properties are treated as high
priority.
