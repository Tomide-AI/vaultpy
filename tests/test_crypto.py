import pytest

from vaultpy.crypto import WrongPasswordOrCorrupted, decrypt_vault, encrypt_vault

DATA = {"entries": [{"site": "github.com", "username": "tomide", "password": "s3cret!"}]}


def test_round_trip():
    env = encrypt_vault(DATA, "correct horse battery staple")
    assert decrypt_vault(env, "correct horse battery staple") == DATA


def test_wrong_password_fails():
    env = encrypt_vault(DATA, "right-password")
    with pytest.raises(WrongPasswordOrCorrupted):
        decrypt_vault(env, "wrong-password")


def test_tampering_detected():
    env = encrypt_vault(DATA, "pw")
    env["ciphertext"] = env["ciphertext"][:-4] + "AAAA"
    with pytest.raises(WrongPasswordOrCorrupted):
        decrypt_vault(env, "pw")


def test_same_input_different_output():
    a = encrypt_vault(DATA, "pw")
    b = encrypt_vault(DATA, "pw")
    assert a["ciphertext"] != b["ciphertext"]  # fresh salt + nonce every time
