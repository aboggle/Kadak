"""Command-line entry point for Kadak."""

from __future__ import annotations

import argparse
import getpass
import shlex
import sys
import threading
from pathlib import Path
from queue import Queue, Empty

from rich.console import Console
from rich.prompt import Confirm, Prompt
from rich.table import Table
from rich.text import Text

from . import __version__
from .config import ConfigError, Peer, Settings, Store, parse_endpoint, validate_alias
from .identity import (
    Identity,
    IdentityError,
    fingerprint_for_key,
    key_from_public_line,
    public_key_line,
    short_fingerprint,
)
from .transport import PeerSession, SecurityError, Server, SessionEvents, connect_peer, probe_peer

console = Console()


class CLIError(Exception):
    pass


def _store(args: argparse.Namespace) -> Store:
    return Store(Path(args.home).expanduser() if args.home else None)


def _existing(store: Store) -> None:
    if not store.is_initialized():
        raise CLIError("not initialized — run `kadak init` first")


def _identity(store: Store) -> Identity:
    _existing(store)
    try:
        return Identity.load(store.identity_path)
    except IdentityError as exc:
        if "passphrase" not in str(exc):
            raise CLIError(str(exc)) from exc
        for _ in range(3):
            password = getpass.getpass("Identity passphrase: ")
            try:
                return Identity.load(store.identity_path, password)
            except IdentityError:
                console.print("[red]Wrong passphrase.[/red]")
        raise CLIError("too many failed passphrase attempts") from exc


def _create_identity(
    store: Store,
    *,
    name: str | None = None,
    port: int | None = None,
    no_passphrase: bool = False,
) -> Identity:
    display_name = name if name is not None else Prompt.ask("Display name", default="")
    settings = store.load_settings()
    settings.display_name = display_name.strip()
    if port is not None:
        settings.listen_port = port
    store.ensure()

    if no_passphrase:
        console.print("[yellow]Warning: private key will be stored without a passphrase.[/yellow]")
        passphrase: str | None = None
    else:
        passphrase = getpass.getpass("Passphrase (empty = none): ")
        if passphrase:
            confirm = getpass.getpass("Repeat passphrase: ")
            if confirm != passphrase:
                raise CLIError("passphrases do not match")
        else:
            passphrase = None

    identity = Identity.generate(store.identity_path, passphrase, settings.display_name)
    store.save_settings(settings)
    console.print(f"[green]Identity created.[/green] fingerprint: [bold]{identity.fingerprint}[/bold]")
    console.print("Share your public key with peers: [bold]kadak id --key[/bold]")
    return identity


def _read_pubkey_input(source: str) -> str:
    if source == "-":
        return sys.stdin.read()
    stripped = source.strip()
    if stripped.startswith("ssh-ed25519 "):
        return stripped
    path = Path(source).expanduser()
    try:
        return path.read_text(encoding="utf-8")
    except OSError as exc:
        raise CLIError(f"cannot read public key '{source}': {exc}") from exc


def cmd_init(args: argparse.Namespace) -> int:
    store = _store(args)
    if store.is_initialized() and not args.force:
        raise CLIError(f"identity already exists at {store.identity_path} (use --force to replace)")
    _create_identity(
        store,
        name=args.name,
        port=args.port,
        no_passphrase=args.no_passphrase,
    )
    return 0


def cmd_id(args: argparse.Namespace) -> int:
    store = _store(args)
    identity = _identity(store)
    display_name = store.load_settings().display_name
    if args.key:
        print(identity.public_key(display_name))
        return 0
    console.print(
        f"Fingerprint: [bold]{identity.fingerprint}[/bold]  "
        f"[dim](short: {short_fingerprint(identity.fingerprint)})[/dim]"
    )
    console.print(f"Public key:  {identity.public_key(display_name)}")
    return 0


def cmd_add(args: argparse.Namespace) -> int:
    store = _store(args)
    _existing(store)
    alias = validate_alias(args.alias)
    host, port = parse_endpoint(args.endpoint)
    line = _read_pubkey_input(args.pubkey)
    key = key_from_public_line(line)
    fingerprint = fingerprint_for_key(key)
    if alias in store.load_peers():
        raise CLIError(f"alias '{alias}' is already pinned")
    if not args.yes:
        console.print(f"Alias:       [bold]{alias}[/bold]")
        console.print(f"Endpoint:    [bold]{host}:{port}[/bold]")
        console.print(f"Fingerprint: [bold]{fingerprint}[/bold]")
        if not Confirm.ask("Pin this key?", default=True):
            raise CLIError("aborted")
    peer = Peer(
        alias=alias,
        host=host,
        port=port,
        public_key=public_key_line(key, alias),
        fingerprint=fingerprint,
    )
    store.add_peer(peer)
    console.print(f"[green]Pinned {alias}[/green] ({short_fingerprint(fingerprint)}).")
    return 0


def cmd_peers(args: argparse.Namespace) -> int:
    store = _store(args)
    peers = store.load_peers()
    if not peers:
        console.print("[dim]No pinned peers. Use `kadak add <alias> <host:port> <pubkey>`.[/dim]")
        return 0
    table = Table(title="Pinned peers", box=None, header_style="bold cyan")
    table.add_column("alias", style="bold green")
    table.add_column("endpoint")
    table.add_column("fingerprint", style="dim")
    for peer in sorted(peers.values(), key=lambda p: p.alias):
        table.add_row(peer.alias, peer.endpoint(), peer.fingerprint)
    console.print(table)
    return 0


def cmd_rm(args: argparse.Namespace) -> int:
    store = _store(args)
    if not store.remove_peer(args.alias):
        raise CLIError(f"unknown peer '{args.alias}'")
    console.print(f"[green]Removed {args.alias}.[/green]")
    return 0


class _TerminalChat(SessionEvents):
    """Plain line-oriented chat. Messages are kept only in active memory."""

    def __init__(self, identity: Identity, store: Store, settings: Settings) -> None:
        self.identity, self.store, self.settings = identity, store, settings
        self.events: Queue[tuple[str, PeerSession | None, str]] = Queue()
        self.sessions: dict[str, PeerSession] = {}
        self.active: str | None = None
        self.output_lock = threading.Lock()
        self.server: Server | None = None

    def _say(self, message: str) -> None:
        with self.output_lock:
            console.print()
            console.print(Text(message), markup=False)

    def session_opened(self, session: PeerSession) -> None:
        self.events.put(("opened", session, ""))

    def message_received(self, session: PeerSession, text: str) -> None:
        with self.output_lock:
            console.print(Text(f"{session.alias}: ", style="cyan") + Text(text))

    def session_closed(self, session: PeerSession, reason: str) -> None:
        self.events.put(("closed", session, reason))

    def transport_error(self, session: PeerSession | None, reason: str) -> None:
        self.events.put(("error", session, reason))

    def _drain_events(self) -> None:
        while True:
            try:
                kind, session, value = self.events.get_nowait()
            except Empty:
                return
            if kind == "error":
                self._say(f"transport error: {value}")
            elif session is not None and kind == "opened":
                self.sessions[session.alias] = session
                self.active = session.alias
                self._say(f"connected: {session.alias} ({session.short_id})")
            elif session is not None and kind == "closed":
                if self.sessions.get(session.alias) is session:
                    del self.sessions[session.alias]
                self._say(f"{session.alias} disconnected ({value})")

    def _connect(self, target: str) -> None:
        peers = self.store.load_peers()
        peer = peers.get(target)
        if peer is None:
            host, port = parse_endpoint(target, self.settings.listen_port)
            peer = next((p for p in peers.values() if (p.host, p.port) == (host, port)), None)
        if peer is None:
            raise CLIError("unknown peer; pin the peer first with `kadak add`")
        connect_peer(self.identity, peer, self)

    def _command(self, line: str) -> bool:
        try:
            parts = shlex.split(line[1:])
        except ValueError as exc:
            self._say(f"invalid command: {exc}")
            return True
        if not parts:
            return True
        command, *args = parts
        command = command.lower()
        try:
            if command in ("quit", "exit", "q"):
                return False
            if command in ("help", "?"):
                self._say(
                    "Commands: /connect <alias|host:port>, /use <alias>, "
                    "/disconnect [alias], /peers, /add <alias> <host:port> "
                    "<key-file|key>, /rm <alias>, /id, /clear, /quit. "
                    "Plain text sends to the active peer."
                )
            elif command == "connect" and len(args) == 1:
                self._connect(args[0])
            elif command == "use" and len(args) == 1:
                if args[0] not in self.sessions:
                    raise CLIError(f"no active connection to '{args[0]}'")
                self.active = args[0]
                self._say(f"active peer: {self.active}")
            elif command == "disconnect" and len(args) <= 1:
                alias = args[0] if args else self.active
                session = self.sessions.get(alias or "")
                if session is None:
                    raise CLIError("no such active connection")
                session.close()
                self.sessions.pop(alias, None)
                if self.active == alias:
                    self.active = next(iter(self.sessions), None)
            elif command == "peers" and not args:
                for alias, peer in sorted(self.store.load_peers().items()):
                    state = "online" if alias in self.sessions else "offline"
                    self._say(f"{alias}  {peer.endpoint()}  {peer.fingerprint}  {state}")
            elif command == "id" and not args:
                self._say(f"fingerprint: {self.identity.fingerprint}\n{self.identity.public_key(self.settings.display_name)}")
            elif command == "clear" and not args:
                print("\x1b[2J\x1b[H", end="", flush=True)
            elif command in ("rm", "remove") and len(args) == 1:
                if not self.store.remove_peer(args[0]):
                    raise CLIError(f"unknown peer '{args[0]}'")
                self._say(f"removed {args[0]}")
            elif command == "add" and len(args) >= 3:
                alias, endpoint, source = args[0], args[1], " ".join(args[2:])
                host, port = parse_endpoint(endpoint, self.settings.listen_port)
                alias = validate_alias(alias)
                if alias in self.store.load_peers():
                    raise CLIError(f"alias '{alias}' is already pinned")
                line_in = _read_pubkey_input(source)
                key = key_from_public_line(line_in)
                fingerprint = fingerprint_for_key(key)
                console.print(f"Alias: [bold]{alias}[/bold]  Endpoint: [bold]{host}:{port}[/bold]")
                console.print(f"Fingerprint: [bold]{fingerprint}[/bold]")
                if not Confirm.ask("Pin this key?", default=False):
                    raise CLIError("aborted")
                peer = Peer(alias, host, port, public_key_line(key, alias), fingerprint)
                self.store.add_peer(peer)
                self._say(f"pinned {alias} ({short_fingerprint(fingerprint)})")
            else:
                self._say("unknown command or wrong arguments; type /help")
        except (CLIError, ConfigError, OSError, SecurityError) as exc:
            self._say(str(exc))
        except Exception as exc:
            self._say(f"operation failed: {exc}")
        return True

    def run(self, auto_connect: str | None = None) -> int:
        self.server = Server(
            self.identity,
            self.store,
            self,
            self.settings.listen_host,
            self.settings.listen_port,
        )
        try:
            self.server.start()
            self._say(
                f"Kadak listening on {self.settings.listen_host}:{self.server.bound_port}; "
                "messages are not saved. Type /help."
            )
        except OSError as exc:
            self._say(f"could not listen on port {self.settings.listen_port}: {exc}")
        if auto_connect:
            try:
                self._connect(auto_connect)
            except Exception as exc:
                self._say(f"connect failed: {exc}")
        keep_running = True
        try:
            while keep_running:
                self._drain_events()
                try:
                    label = self.active or "no peer"
                    prompt = Text(f"[{label}] ", style="bold green" if self.active else "dim")
                    line = console.input(prompt + Text("> ", style="bold cyan")).strip()
                except EOFError:
                    break
                self._drain_events()
                if not line:
                    continue
                if line.startswith("/"):
                    keep_running = self._command(line)
                elif self.active and self.active in self.sessions:
                    session = self.sessions[self.active]
                    session.send_text(line)
                    with self.output_lock:
                        console.print(Text("you: ", style="green") + Text(line))
                else:
                    self._say("no active peer; use /connect <alias> or /help")
        except KeyboardInterrupt:
            self._say("\ninterrupted")
        finally:
            if self.server:
                self.server.stop()
            for session in list(self.sessions.values()):
                session.close()
        return 0


def _run_chat(
    store: Store,
    settings: Settings,
    identity: Identity,
    auto_connect: str | None,
) -> int:
    return _TerminalChat(identity, store, settings).run(auto_connect)


def cmd_chat(args: argparse.Namespace) -> int:
    store = _store(args)
    if not store.is_initialized():
        console.print("[dim]No identity found — setting up Kadak for first use.[/dim]")
        identity = _create_identity(store)
    else:
        identity = _identity(store)
    settings = store.load_settings()
    if getattr(args, "host", None):
        settings.listen_host = args.host
    if getattr(args, "port", None) is not None:
        settings.listen_port = args.port
    return _run_chat(store, settings, identity, None)


def cmd_connect(args: argparse.Namespace) -> int:
    store = _store(args)
    identity = _identity(store)
    settings = store.load_settings()
    peers = store.load_peers()
    target = args.target

    if target in peers:
        alias = target
    else:
        try:
            host, port = parse_endpoint(target, args.port or settings.listen_port)
        except ConfigError as exc:
            raise CLIError(str(exc)) from exc
        match = next((p for p in peers.values() if (p.host, p.port) == (host, port)), None)
        if match is not None:
            alias = match.alias
        else:
            console.print(f"[dim]Fetching host key from {host}:{port}…[/dim]")
            try:
                fingerprint, public_key = probe_peer(host, port)
            except Exception as exc:
                raise CLIError(f"could not reach peer: {exc}") from exc
            console.print(f"Host key: [bold]{fingerprint}[/bold]")
            console.print(f"Public key: [dim]{public_key}[/dim]")
            if not Confirm.ask("Trust and pin this key?", default=False):
                raise CLIError("aborted — key not pinned")
            alias = validate_alias(Prompt.ask("Alias for this peer", default=host.split(".")[0]))
            key = key_from_public_line(public_key)
            peer = Peer(
                alias=alias,
                host=host,
                port=port,
                public_key=public_key_line(key, alias),
                fingerprint=fingerprint,
            )
            store.add_peer(peer)
            console.print(f"[green]Pinned {alias}.[/green]")

    return _run_chat(store, settings, identity, alias)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="kadak",
        description="Private, ephemeral peer-to-peer terminal chat over SSH.",
    )
    parser.add_argument("--home", metavar="DIR", help="config directory (default: ~/.kadak)")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.set_defaults(func=cmd_chat)
    sub = parser.add_subparsers(dest="command")

    p_chat = sub.add_parser("chat", help="start line-oriented chat and listen (default)")
    p_chat.add_argument("--host", help="listen address")
    p_chat.add_argument("--port", type=int, help="listen port")
    p_chat.set_defaults(func=cmd_chat)

    p_conn = sub.add_parser("connect", help="connect to a peer (alias or host:port)")
    p_conn.add_argument("target")
    p_conn.add_argument("--port", type=int, help="default port for host:port targets")
    p_conn.set_defaults(func=cmd_connect)

    p_init = sub.add_parser("init", help="create your Ed25519 identity")
    p_init.add_argument("--name", help="display name")
    p_init.add_argument("--port", type=int, help="listen port (default 2222)")
    p_init.add_argument("--no-passphrase", action="store_true", help="leave key unencrypted")
    p_init.add_argument("--force", action="store_true", help="replace existing identity")
    p_init.set_defaults(func=cmd_init)

    p_id = sub.add_parser("id", help="show your fingerprint and public key")
    p_id.add_argument("--key", action="store_true", help="print only the OpenSSH public key line")
    p_id.set_defaults(func=cmd_id)

    p_add = sub.add_parser("add", help="pin a peer's public key")
    p_add.add_argument("alias")
    p_add.add_argument("endpoint", help="host:port")
    p_add.add_argument("pubkey", help="path to public key file, raw key string, or '-' for stdin")
    p_add.add_argument("-y", "--yes", action="store_true", help="pin without confirmation prompt")
    p_add.set_defaults(func=cmd_add)

    p_peers = sub.add_parser("peers", help="list pinned peers")
    p_peers.set_defaults(func=cmd_peers)

    p_rm = sub.add_parser("rm", aliases=["remove"], help="forget a pinned peer")
    p_rm.add_argument("alias")
    p_rm.set_defaults(func=cmd_rm)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (CLIError, ConfigError, IdentityError) as exc:
        console.print(f"[red]error:[/red] {exc}")
        return 2
    except KeyboardInterrupt:
        console.print("\n[dim]interrupted[/dim]")
        return 130


if __name__ == "__main__":
    sys.exit(main())
