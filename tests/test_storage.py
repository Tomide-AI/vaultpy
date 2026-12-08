import pytest

from vaultpy.crypto import WrongPasswordOrCorrupted
from vaultpy.storage import (
    VaultExistsError,
    VaultNotFoundError,
    create_vault,
    load_vault,
    save_vault,
)


def test_create_then_load(tmp_path):
    path = tmp_path / "vault.json"
    create_vault("master-pw", path)
    assert load_vault("master-pw", path) == {"entries": {}}


def test_save_and_reload(tmp_path):
    path = tmp_path / "vault.json"
    create_vault("master-pw", path)
    data = {"entries": {"github": {"username": "tomide", "password": "abc123"}}}
    save_vault(data, "master-pw", path)
    assert load_vault("master-pw", path) == data


def test_wrong_password(tmp_path):
    path = tmp_path / "vault.json"
    create_vault("master-pw", path)
    with pytest.raises(WrongPasswordOrCorrupted):
        load_vault("nope", path)


def test_cannot_overwrite_existing_vault(tmp_path):
    path = tmp_path / "vault.json"
    create_vault("master-pw", path)
    with pytest.raises(VaultExistsError):
        create_vault("other-pw", path)


def test_missing_vault(tmp_path):
    with pytest.raises(VaultNotFoundError):
        load_vault("pw", tmp_path / "missing.json")


def test_file_does_not_contain_plaintext(tmp_path):
    path = tmp_path / "vault.json"
    create_vault("master-pw", path)
    save_vault({"entries": {"bank": {"username": "u", "password": "SuperSecret99"}}}, "master-pw", path)
    assert "SuperSecret99" not in path.read_text()
