# Kadak

Minimal, ephemeral peer-to-peer terminal chat over SSH.

Every peer has an Ed25519 keypair. Messages travel over a dedicated SSH subsystem between mutually pinned peers in a keyboard-driven terminal chat. **No message history is stored** — nothing is written to a database, log, or disk.

## Install

Requires Python 3.11+.

```bash
pip install .
```

Or install as an isolated CLI tool with `pipx` or `uv`:

```bash
pipx install .
# or: uv tool install .
```

For development:

```bash
pip install -e ".[dev]"
```

## Quick start

**1. Start Kadak (first run creates your identity) or share your key:**

```bash
kadak init          # optional: creates ~/.kadak/identity.key
kadak id --key      # print your OpenSSH public key to share with a peer
```

**2. Pin each other's public key:**

You can pass a key file, a raw `ssh-ed25519 ...` string, or `-` (stdin):

```bash
# Alice pins Bob
kadak add bob 192.168.1.20:2222 "ssh-ed25519 AAAA..."

# Bob pins Alice
kadak add alice 192.168.1.10:2222 alice.pub
```

**3. Chat:**

```bash
# Bob listens for peers
kadak

# Alice connects directly to Bob
kadak connect bob
```

For ad-hoc connections (`kadak connect host:port`), Kadak fetches the remote host key and asks you to confirm its fingerprint before pinning.

## Commands

| Command | Purpose |
| --- | --- |
| `kadak` | Start terminal chat and listen (runs setup on first use) |
| `kadak connect <alias\|host:port>` | Connect to a peer and open terminal chat |
| `kadak init` | Create or replace your Ed25519 identity |
| `kadak id [--key]` | Print your fingerprint and public key |
| `kadak add <alias> <host:port> <pubkey>` | Pin a peer (`file`, raw key, or `-`) |
| `kadak peers` | List pinned peers |
| `kadak rm <alias>` | Remove a pinned peer |

**In-chat commands:** `/connect <alias|host:port>`, `/use <alias>`, `/disconnect [alias]`, `/peers`, `/add <alias> <host:port> <key-file|key>`, `/rm <alias>`, `/id`, `/clear`, `/help`, `/quit`. Enter a line of text to send it to the active peer. Use `/use` to switch between connected peers. `Ctrl+C` or `Ctrl+D` exits.

## Security & No-History Design

- **Mutual key pinning:** Both sides authenticate with Ed25519 keys. Unknown clients and mismatched host keys are rejected before any session opens.
- **Minimal SSH surface:** Only the `kadak` subsystem is enabled — no shell, PTY, exec, X11, or port forwarding.
- **Ephemeral by design:** Messages live only in memory for the active session and vanish when you clear or quit.

## Development

```bash
python -m pytest
```

Set `KADAK_HOME` (or pass `--home DIR`) to use an isolated config directory.
