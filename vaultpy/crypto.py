"""Core crypto for VaultPy: key derivation (Argon2id) + authenticated encryption (AES-256-GCM)."""
import base64
import json
import os

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Argon2id parameters (tune upward on your machine; stored in the file so they can change later)
KDF_PARAMS = {"time_cost": 3, "memory_cost": 64 * 1024, "parallelism": 4}  # 64 MiB
SALT_LEN = 16
NONCE_LEN = 12
KEY_LEN = 32  # 256-bit key


class WrongPasswordOrCorrupted(Exception):
    """Raised when decryption fails (wrong master password or tampered file)."""


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def _unb64(text: str) -> bytes:
    return base64.b64decode(text)


def derive_key(master_password: str, salt: bytes, params: dict) -> bytes:
    """Turn the master password into a 32-byte key. Slow and memory-hard on purpose."""
    return hash_secret_raw(
        secret=master_password.encode(),
        salt=salt,
        time_cost=params["time_cost"],
        memory_cost=params["memory_cost"],
        parallelism=params["parallelism"],
        hash_len=KEY_LEN,
        type=Type.ID,
    )


def encrypt_vault(data: dict, master_password: str) -> dict:
    """Encrypt the whole vault dict. Returns a JSON-serialisable envelope."""
    salt = os.urandom(SALT_LEN)
    nonce = os.urandom(NONCE_LEN)
    key = derive_key(master_password, salt, KDF_PARAMS)
    plaintext = json.dumps(data).encode()
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, None)
    return {
        "version": 1,
        "kdf": "argon2id",
        "kdf_params": KDF_PARAMS,
        "salt": _b64(salt),
        "nonce": _b64(nonce),
        "ciphertext": _b64(ciphertext),
    }


def decrypt_vault(envelope: dict, master_password: str) -> dict:
    """Decrypt an envelope made by encrypt_vault. GCM authenticates, so tampering is detected."""
    salt = _unb64(envelope["salt"])
    nonce = _unb64(envelope["nonce"])
    ciphertext = _unb64(envelope["ciphertext"])
    key = derive_key(master_password, salt, envelope["kdf_params"])
    try:
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, None)
    except InvalidTag:
        raise WrongPasswordOrCorrupted("Wrong master password or the vault file was modified.")
    return json.loads(plaintext)
