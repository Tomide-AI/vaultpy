"""Command-line interface for VaultPy.

Usage:
    python -m vaultpy.cli init
    python -m vaultpy.cli add <site> [--generate]
    python -m vaultpy.cli generate [--length N] [--no-symbols]
    python -m vaultpy.cli check
    python -m vaultpy.cli get <site>
    python -m vaultpy.cli list
    python -m vaultpy.cli delete <site>
"""
import argparse
import getpass
import sys
from pathlib import Path

from .breach import BreachCheckError, check_pwned
from .crypto import WrongPasswordOrCorrupted
from .generator import check_strength, generate_password
from .storage import (
    DEFAULT_PATH,
    VaultExistsError,
    VaultNotFoundError,
    create_vault,
    load_vault,
    save_vault,
)

MIN_MASTER_LENGTH = 8


def _unlock(args):
    """Ask for the master password and return (password, decrypted data)."""
    master = getpass.getpass("Master password: ")
    return master, load_vault(master, args.vault)


def _report_breach(password: str) -> None:
    """Tell the user if the password appears in known breaches. Never blocks saving."""
    try:
        count = check_pwned(password)
    except BreachCheckError:
        print("Breach check skipped (could not reach the service).")
        return
    if count:
        print(f"WARNING: this password appeared in {count:,} known data breaches. Choose another one.")
    else:
        print("Good news: not found in known data breaches.")


def cmd_init(args) -> int:
    master = getpass.getpass("Choose a master password: ")
    if len(master) < MIN_MASTER_LENGTH:
        print(f"Master password must be at least {MIN_MASTER_LENGTH} characters.")
        return 1
    if master != getpass.getpass("Confirm master password: "):
        print("Passwords do not match.")
        return 1
    create_vault(master, args.vault)
    print(f"Vault created at {args.vault}")
    print("Do not forget your master password: it cannot be recovered.")
    return 0


def cmd_add(args) -> int:
    master, data = _unlock(args)
    site = args.site.lower()
    if site in data["entries"]:
        answer = input(f"'{site}' already exists. Overwrite? (y/n): ")
        if answer.strip().lower() != "y":
            print("Cancelled.")
            return 1
    username = input("Username: ")
    if args.generate:
        password = generate_password()
        print(f"Generated password: {password}")
    else:
        password = getpass.getpass(f"Password for {site}: ")
        label, tips = check_strength(password)
        print(f"Password strength: {label}")
        if label == "Weak":
            for tip in tips:
                print(f"  Tip: {tip}")
        _report_breach(password)
    data["entries"][site] = {"username": username, "password": password}
    save_vault(data, master, args.vault)
    print(f"Saved '{site}'.")
    return 0


def cmd_generate(args) -> int:
    try:
        print(generate_password(args.length, use_symbols=not args.no_symbols))
    except ValueError as e:
        print(e)
        return 1
    return 0


def cmd_check(args) -> int:
    password = getpass.getpass("Password to check: ")
    label, tips = check_strength(password)
    print(f"Password strength: {label}")
    for tip in tips:
        print(f"  Tip: {tip}")
    _report_breach(password)
    return 0


def cmd_get(args) -> int:
    _, data = _unlock(args)
    entry = data["entries"].get(args.site.lower())
    if entry is None:
        print(f"No entry named '{args.site}'.")
        return 1
    print(f"Username: {entry['username']}")
    print(f"Password: {entry['password']}")
    return 0


def cmd_list(args) -> int:
    _, data = _unlock(args)
    sites = sorted(data["entries"])
    if not sites:
        print("The vault is empty.")
    for site in sites:
        print(f"- {site}")
    return 0


def cmd_delete(args) -> int:
    master, data = _unlock(args)
    site = args.site.lower()
    if site not in data["entries"]:
        print(f"No entry named '{args.site}'.")
        return 1
    del data["entries"][site]
    save_vault(data, master, args.vault)
    print(f"Deleted '{site}'.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="vaultpy", description="Encrypted password manager")
    parser.add_argument("--vault", type=Path, default=DEFAULT_PATH, help="path to the vault file")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("init", help="create a new vault").set_defaults(func=cmd_init)
    for name, func, helptext in [
        ("add", cmd_add, "add or update an entry"),
        ("get", cmd_get, "show an entry"),
        ("delete", cmd_delete, "remove an entry"),
    ]:
        p = sub.add_parser(name, help=helptext)
        p.add_argument("site")
        if name == "add":
            p.add_argument("--generate", action="store_true", help="create a strong password for me")
        p.set_defaults(func=func)
    sub.add_parser("check", help="check a password's strength and breach status").set_defaults(func=cmd_check)
    gen = sub.add_parser("generate", help="print a random strong password")
    gen.add_argument("--length", type=int, default=16)
    gen.add_argument("--no-symbols", action="store_true")
    gen.set_defaults(func=cmd_generate)
    sub.add_parser("list", help="list saved sites").set_defaults(func=cmd_list)
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except VaultNotFoundError as e:
        print(e, file=sys.stderr)
    except VaultExistsError as e:
        print(e, file=sys.stderr)
    except WrongPasswordOrCorrupted as e:
        print(e, file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
