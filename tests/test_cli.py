from vaultpy.cli import main


def feed(monkeypatch, passwords=(), inputs=()):
    """Pretend the user types these passwords (hidden prompts) and answers (normal prompts)."""
    pw, inp = iter(passwords), iter(inputs)
    monkeypatch.setattr("getpass.getpass", lambda prompt="": next(pw))
    monkeypatch.setattr("builtins.input", lambda prompt="": next(inp))


def test_full_flow(tmp_path, monkeypatch, capsys):
    vault = str(tmp_path / "v.json")

    feed(monkeypatch, passwords=["master-pw-1", "master-pw-1"])
    assert main(["--vault", vault, "init"]) == 0

    feed(monkeypatch, passwords=["master-pw-1", "gh-secret"], inputs=["tomide"])
    assert main(["--vault", vault, "add", "GitHub"]) == 0

    feed(monkeypatch, passwords=["master-pw-1"])
    assert main(["--vault", vault, "get", "github"]) == 0
    out = capsys.readouterr().out
    assert "tomide" in out and "gh-secret" in out

    feed(monkeypatch, passwords=["master-pw-1"])
    assert main(["--vault", vault, "list"]) == 0
    assert "- github" in capsys.readouterr().out

    feed(monkeypatch, passwords=["master-pw-1"])
    assert main(["--vault", vault, "delete", "github"]) == 0

    feed(monkeypatch, passwords=["master-pw-1"])
    assert main(["--vault", vault, "get", "github"]) == 1


def test_wrong_master_password(tmp_path, monkeypatch):
    vault = str(tmp_path / "v.json")
    feed(monkeypatch, passwords=["master-pw-1", "master-pw-1"])
    main(["--vault", vault, "init"])
    feed(monkeypatch, passwords=["wrong-one"])
    assert main(["--vault", vault, "list"]) == 1


def test_short_master_password_rejected(tmp_path, monkeypatch):
    feed(monkeypatch, passwords=["short"])
    assert main(["--vault", str(tmp_path / "v.json"), "init"]) == 1


def test_mismatched_confirmation(tmp_path, monkeypatch):
    feed(monkeypatch, passwords=["master-pw-1", "master-pw-2"])
    assert main(["--vault", str(tmp_path / "v.json"), "init"]) == 1
