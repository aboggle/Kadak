from __future__ import annotations

from pathlib import Path

from kadak.cli import build_parser, main
from kadak.config import Store


def test_default_command_is_chat() -> None:
    parser = build_parser()
    args = parser.parse_args([])
    assert args.command is None
    assert args.func.__name__ == "cmd_chat"


def test_cli_init_id_add_peers_rm(tmp_path: Path, capsys) -> None:
    alice_home = tmp_path / "alice"
    bob_home = tmp_path / "bob"

    assert main(["--home", str(alice_home), "init", "--name", "alice", "--no-passphrase"]) == 0
    assert main(["--home", str(bob_home), "init", "--name", "bob", "--no-passphrase"]) == 0

    capsys.readouterr()
    assert main(["--home", str(bob_home), "id", "--key"]) == 0
    bob_pubkey = capsys.readouterr().out.strip()
    assert bob_pubkey.startswith("ssh-ed25519 ")

    assert main(["--home", str(alice_home), "add", "bob", "127.0.0.1:2222", bob_pubkey, "-y"]) == 0
    assert "bob" in Store(alice_home).load_peers()

    assert main(["--home", str(alice_home), "peers"]) == 0
    assert "bob" in capsys.readouterr().out

    assert main(["--home", str(alice_home), "rm", "bob"]) == 0
    assert "bob" not in Store(alice_home).load_peers()
