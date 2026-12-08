"""Saving and loading the encrypted vault file."""
import json
from pathlib import Path

from .crypto import decrypt_vault, encrypt_vault

# Where the vault lives by default: C:\Users\<you>\.vaultpy\vault.json
DEFAULT_PATH = Path.home() / ".vaultpy" / "vault.json"


class VaultExistsError(Exception):
    """A vault already exists at this path."""


class VaultNotFoundError(Exception):
    """No vault found at this path."""


def save_vault(data: dict, master_password: str, path: Path = DEFAULT_PATH) -> None:
    """Encrypt the data and write it to disk."""
    envelope = encrypt_vault(data, master_password)
    path.parent.mkdir(parents=True, exist_ok=True)
    # Write to a temp file first, then swap it in, so a crash can't leave a half-written vault.
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps(envelope), encoding="utf-8")
    temp.replace(path)


def create_vault(master_password: str, path: Path = DEFAULT_PATH) -> None:
    """Make a new, empty vault. Refuses to overwrite an existing one."""
    if path.exists():
        raise VaultExistsError(f"A vault already exists at {path}")
    save_vault({"entries": {}}, master_password, path)


def load_vault(master_password: str, path: Path = DEFAULT_PATH) -> dict:
    """Read the vault file and decrypt it."""
    if not path.exists():
        raise VaultNotFoundError("No vault found. Create one first with: init")
    envelope = json.loads(path.read_text(encoding="utf-8"))
    return decrypt_vault(envelope, master_password)
