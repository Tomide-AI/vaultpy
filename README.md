# VaultPy 🔐

An encrypted, command-line password manager written in Python. Your passwords are stored in a single encrypted vault file that can only be opened with your master password.

Built as a hands-on cybersecurity project to practise applied cryptography, secure storage and safe handling of secrets.

## Features

- **Strong encryption:** the vault is encrypted with AES-256-GCM, which also detects any tampering with the file.
- **Hard-to-crack master password:** the key is derived with Argon2id, a slow, memory-hard function designed to resist brute-force attacks.
- **Password generator:** creates random passwords using Python's `secrets` module (cryptographically secure).
- **Strength checker:** rates passwords from Weak to Very strong and gives tips to improve them.
- **Breach check:** uses the [Have I Been Pwned](https://haveibeenpwned.com/API/v3#PwnedPasswords) range API with k-anonymity, so your password never leaves your computer.
- **Hidden input:** passwords are typed without being shown on screen.
- **Tested:** 36 automated tests (pytest).

## Security design

| Concern | How VaultPy handles it |
| --- | --- |
| Master password guessing | Argon2id key derivation (64 MiB memory, 3 passes) makes each guess expensive |
| Reading the vault file | Everything inside is encrypted with AES-256-GCM, so the file contains no plaintext |
| Editing the vault file | GCM authentication fails if even one byte is changed |
| Reusing keys | A fresh random salt and nonce are generated on every save |
| Corrupted saves | The vault is written to a temporary file first, then swapped in, so a crash cannot leave a half-written vault |
| Weak randomness | `secrets` is used instead of `random` |
| Breach checking | Only the first 5 characters of the password's SHA-1 hash are sent (k-anonymity) |
| Vault in Git | The vault lives in your home folder, outside the project, and `*.vault` files are git-ignored |

## Installation

Requires Python 3.10 or newer.

```
git clone https://github.com/Tomide-AI/vaultpy.git
cd vaultpy
pip install -r requirements.txt
```

## Usage

```
python -m vaultpy.cli init                   # create your vault
python -m vaultpy.cli add github             # save a username and password
python -m vaultpy.cli add gmail --generate   # create and save a strong password
python -m vaultpy.cli get github             # show a saved entry
python -m vaultpy.cli list                   # list saved sites
python -m vaultpy.cli delete github          # remove an entry
python -m vaultpy.cli generate --length 24   # print a random password
python -m vaultpy.cli check                  # check a password's strength and breach status
```

The vault is saved at `~/.vaultpy/vault.json` (for example `C:\Users\<you>\.vaultpy\vault.json` on Windows). Use `--vault PATH` before the command to choose a different location.

Example session:

```
$ python -m vaultpy.cli add github
Master password:
Username: tomide
Password for github:
Password strength: Weak
  Tip: Use at least 8 characters.
WARNING: this password appeared in 1,234 known data breaches. Choose another one.
Saved 'github'.
```

## Running the tests

```
python -m pytest
```

The tests never contact the real breach service. It is replaced with a fake during testing.

## Project structure

```
vaultpy/
├── vaultpy/
│   ├── crypto.py      # Argon2id key derivation + AES-256-GCM encryption
│   ├── storage.py     # saving and loading the encrypted vault file
│   ├── generator.py   # password generator and strength checker
│   ├── breach.py      # Have I Been Pwned k-anonymity check
│   └── cli.py         # command-line interface
├── tests/
├── requirements.txt
└── README.md
```

## Limitations and future work

This is a learning project and has not been independently audited, so do not rely on it for your most important accounts.

- Passwords are printed to the terminal by `get`. A clipboard option that clears itself after a few seconds would be safer.
- There is a single vault per file and no master password change command yet.
- No auto-lock or session timeout, because each command asks for the master password.
- The master password cannot be recovered if forgotten. This is by design.

## What I learned

- The difference between hashing, key derivation and encryption, and why Argon2 is used instead of a plain hash like SHA-256.
- Why salts and nonces must be unique, and what authenticated encryption (GCM) adds over plain encryption.
- How k-anonymity lets you check a secret against a public database without revealing it.
- Writing tests for security-sensitive code, including failure cases such as a wrong password or a tampered file.

## Author

Ayotomide Oluwatobi — [github.com/Tomide-AI](https://github.com/Tomide-AI)
