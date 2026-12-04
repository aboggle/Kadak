# Summary
Kadak implements ephemeral P2P terminal chat over a single authenticated SSH subsystem with mutual Ed25519 pinning and no message persistence; the implementation is clean and the security core holds up, but malformed local config and unauthenticated connection floods are not handled gracefully. Baseline: python -m pytest → 15 passed; ruff/mypy are not installed in this checkout.

Verdict: Request Changes
Critical Issues (Must Fix)
None found. I specifically verified the load-bearing claims: the client checks the host-key fingerprint before authenticating (kadak/transport.py:340-348); paramiko 5.1 verifies the public-key signature itself after check_auth_publickey (confirmed in installed paramiko/auth_handler.py:493-513); only the kadak subsystem is served and shell/exec/PTY/X11/forwarding are denied (kadak/transport.py:187-231); no message text is written to disk or logged.
Major Issues (Should Fix)
1. Corrupt on-disk config escapes as raw tracebacks — kadak/config.py:135-146, 104-110, 193-206, 180-187; kadak/cli.py:481-483. Peer.from_dict()/Settings.from_dict() index and cast raw JSON without guards, and Store.load_* only wraps the file read, not the conversion. Verified:
Peer.from_dict('junk')            -> TypeError: string indices must be integers
Peer.from_dict({... 'port':'abc'}) -> ValueError: invalid literal for int()
Settings.from_dict({'listen_port':'abc'}) -> ValueError
main() catches only CLIError/ConfigError/IdentityError, so all three surface as uncaught tracebacks.
try:
    alias = validate_alias(str(raw["alias"]))
    host, port = validate_endpoint(str(raw["host"]), int(raw["port"]))
except (KeyError, TypeError, ValueError) as exc:
    raise ConfigError(f"invalid peer entry: {exc}") from exc
(same pattern in Settings.from_dict, and validate listen_port through validate_endpoint).
2. Unbounded unauthenticated handshake threads — kadak/transport.py:282-292, 300-303. Every accepted TCP connection spawns a daemon thread that blocks up to 15s in transport.accept() with no cap. With --host set to a non-loopback address this is a trivial thread/socket exhaustion vector. Add a bounded semaphore for handshakes, shorten the pre-auth timeout, and release it in finally.
3. Security-critical assertions are untested — tests/test_transport.py. There is no test that shell/exec/PTY/X11/forwarding requests are actually rejected, nor that only the kadak subsystem opens a session — these are the core security claims in the module docstring. test_unpinned_client_is_rejected:103-114 uses pytest.raises(Exception), which would also pass on an unrelated crash; assert a specific auth failure and that no session opened.
Minor Issues (Nice to Have)
1. Alias regex accepts a trailing newline — kadak/config.py:22, 61-64. $ matches before a final \n; verified validate_alias("bob\n") == "bob\n". Such an alias can be stored and injected into terminal output (line spoofing). Use re.fullmatch(r"[A-Za-z0-9_.-]{1,32}", alias).
2. /add skips the trust confirmation that cmd_add performs — kadak/cli.py:289-303 vs 135-160. In-chat pinning has no "Pin this key?" step, no - stdin support, and can raise OSError on the key file. Reuse _read_pubkey_input() and show the fingerprint for confirmation.
3. Stale session on exception — kadak/transport.py:320-323: if session_opened or session.run() raises, self.sessions.discard(session) is skipped, leaving a stale entry that stop() double-closes. Move the discard into finally. Also unguarded self.transport.close() at 135 and 150.
4. invoke_subsystem() result ignored — kadak/transport.py:350. A False return yields a session reading from a channel with no subsystem. Check the return and raise SecurityError if refused.
5. nonce/ts stamped but never validated for freshness — kadak/protocol.py:38-39, 64-73; TEXT from is likewise unchecked at kadak/transport.py:120-121 (display correctly uses session.alias at cli.py:205-206). Either enforce/consume these fields or drop them to avoid implying authentication guarantees they don't provide.
6. IPv4-only server vs IPv6 endpoint parsing — kadak/transport.py:257 uses AF_INET, while config.py:83-87 accepts [::1]:port. Outbound IPv6 works via create_connection; listening does not. Document or support both.
7. Dead code — color_for_fingerprint() (identity.py:50-52), key_from_fingerprint_only() (79-84), PeerSession.wait() (transport.py:152-154) have no live callers; the first is only used by the stale build/lib/kadak/app.py.
Positive Feedback
- Host-key verification strictly before auth (transport.py:340-347) with a dedicated MITM test (test_transport.py:88-100) — exactly the right ordering and coverage.
- Strict wire validation: magic, length bounds, version, type, and field length checks (protocol.py:52-74, 114-134), plus a 256 KiB frame cap.
- Owner-only, atomic, fsynced config writes (config.py:36-58) and careful key generation with 0600, OpenSSH format, fsync, and unlink-on-failure (identity.py:95-118).
- Good design choice refusing fingerprint-only pinning (identity.py:79-84) — prevents a classic TOFU shortcut.
- No logging framework or message persistence anywhere; the disk-scan test (test_transport.py:117-135) directly protects the core privacy promise.
Questions for Author
- Is binding to non-loopback interfaces (--host) a supported deployment? If yes, should we cap in-flight handshakes?
- Should peers.json/settings.json be treated as untrusted input that degrades to a clean ConfigError rather than a traceback?
- Is the trailing-newline alias acceptance intentional, or should validate_alias use fullmatch?
- Should the from field be authenticated/displayed, or removed since display uses session.alias?
Test Coverage Assessment
- Happy paths: yes (identity, protocol round-trips, bidirectional chat, CLI lifecycle).
- Security invariants: partially — host-key mismatch and pinning covered; channel/subsystem restrictions not covered.
- Error/edge cases: thin — malformed config, malformed frames (bad length, truncated payload, bad JSON, wrong version/type), alias validation, endpoint/IPv6 parsing, _TerminalChat commands, and TOFU flow are untested.
Checklist: security core verified; config error handling needs work; handshake resource bound needs work; readability good; tests adequate for happy paths but not security invariants; documentation good.
▣ Hy4 flash Free