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


def test_generate_command(capsys):
    assert main(["generate", "--length", "20"]) == 0
    assert len(capsys.readouterr().out.strip()) == 20


def test_generate_too_short(capsys):
    assert main(["generate", "--length", "3"]) == 1


def test_add_with_generate(tmp_path, monkeypatch, capsys):
    vault = str(tmp_path / "v.json")
    feed(monkeypatch, passwords=["master-pw-1", "master-pw-1"])
    main(["--vault", vault, "init"])
    feed(monkeypatch, passwords=["master-pw-1"], inputs=["tomide"])
    assert main(["--vault", vault, "add", "bank", "--generate"]) == 0
    generated = [l for l in capsys.readouterr().out.splitlines() if l.startswith("Generated password: ")][0].split(": ")[1]
    feed(monkeypatch, passwords=["master-pw-1"])
    main(["--vault", vault, "get", "bank"])
    assert generated in capsys.readouterr().out


def test_weak_password_gets_a_warning(tmp_path, monkeypatch, capsys):
    vault = str(tmp_path / "v.json")
    feed(monkeypatch, passwords=["master-pw-1", "master-pw-1"])
    main(["--vault", vault, "init"])
    feed(monkeypatch, passwords=["master-pw-1", "123456"], inputs=["tomide"])
    main(["--vault", vault, "add", "site"])
    assert "Weak" in capsys.readouterr().out


def test_breached_password_gets_a_warning(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr("vaultpy.cli.check_pwned", lambda password, timeout=5: 123456)
    vault = str(tmp_path / "v.json")
    feed(monkeypatch, passwords=["master-pw-1", "master-pw-1"])
    main(["--vault", vault, "init"])
    feed(monkeypatch, passwords=["master-pw-1", "Hunter2!Hunter2!"], inputs=["tomide"])
    main(["--vault", vault, "add", "site"])
    assert "123,456 known data breaches" in capsys.readouterr().out


def test_breach_service_down_does_not_block_saving(tmp_path, monkeypatch, capsys):
    from vaultpy.breach import BreachCheckError

    def down(password, timeout=5):
        raise BreachCheckError("offline")

    monkeypatch.setattr("vaultpy.cli.check_pwned", down)
    vault = str(tmp_path / "v.json")
    feed(monkeypatch, passwords=["master-pw-1", "master-pw-1"])
    main(["--vault", vault, "init"])
    feed(monkeypatch, passwords=["master-pw-1", "Hunter2!Hunter2!"], inputs=["tomide"])
    assert main(["--vault", vault, "add", "site"]) == 0
    assert "skipped" in capsys.readouterr().out


def test_check_command(monkeypatch, capsys):
    feed(monkeypatch, passwords=["123456"])
    assert main(["check"]) == 0
    assert "Weak" in capsys.readouterr().out
