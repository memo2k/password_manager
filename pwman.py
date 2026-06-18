#!/usr/bin/env python3
# pwman - CLI password manager. One encrypted file, one master password.

import argparse
import base64
import csv
import getpass
import json
import os
import secrets
import string
import sys
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

VAULT_PATH = Path(os.environ.get("PWMAN_VAULT", Path.home() / ".pwman" / "vault.json"))
# 600k is the current OWASP floor for PBKDF2-SHA256. Bump it if you're paranoid.
ITERATIONS = 600_000
PUNCT = "!@#$%^&*()-_=+[]{};:,.?"


def key_from(master, salt):
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=ITERATIONS)
    return base64.urlsafe_b64encode(kdf.derive(master.encode()))


def write_vault(path, salt, fernet, entries):
    blob = {
        "version": 1,
        "salt": base64.urlsafe_b64encode(salt).decode(),
        "iterations": ITERATIONS,
        "data": fernet.encrypt(json.dumps(entries).encode()).decode(),
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(blob))
    os.replace(tmp, path)
    try:
        path.chmod(0o600)
    except OSError:
        pass


def open_vault(path):
    if not path.exists():
        sys.exit(f"No vault at {path} - run 'pwman init' first.")
    blob = json.loads(path.read_text())
    salt = base64.urlsafe_b64decode(blob["salt"])
    fernet = Fernet(key_from(getpass.getpass("Master password: "), salt))
    try:
        entries = json.loads(fernet.decrypt(blob["data"].encode()))
    except InvalidToken:
        sys.exit("Wrong password (or the vault is corrupted).")
    return salt, fernet, entries


def lookup(entries, name):
    name = name.lower()
    return next((e for e in entries if e["name"].lower() == name), None)


def make_password(length, symbols):
    pool = string.ascii_letters + string.digits + (PUNCT if symbols else "")
    return "".join(secrets.choice(pool) for _ in range(length))


def init(args):
    path = Path(args.vault)
    if path.exists():
        sys.exit(f"Vault already exists at {path}.")
    master = getpass.getpass("Create master password: ")
    if not master:
        sys.exit("Empty master password, no thanks.")
    if master != getpass.getpass("Confirm master password: "):
        sys.exit("Passwords don't match.")
    salt = secrets.token_bytes(16)
    write_vault(path, salt, Fernet(key_from(master, salt)), [])
    print(f"Created empty vault at {path}.")


def add(args):
    path = Path(args.vault)
    salt, fernet, entries = open_vault(path)
    if lookup(entries, args.name):
        sys.exit(f"'{args.name}' already exists - use 'update' instead.")
    if args.generate:
        pw = make_password(args.length, not args.no_symbols)
        print("Generated:", pw)
    elif args.password is not None:
        pw = args.password
    else:
        pw = getpass.getpass("Password: ")
    entries.append({
        "name": args.name,
        "username": args.username or "",
        "password": pw,
        "url": args.url or "",
        "notes": args.notes or "",
    })
    write_vault(path, salt, fernet, entries)
    print(f"Added '{args.name}'.")


def import_csv(args):
    path = Path(args.vault)
    salt, fernet, entries = open_vault(path)
    with open(args.file, newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        cols = {(c or "").strip().lower() for c in (reader.fieldnames or [])}
        if not {"app", "name", "password"} <= cols:
            sys.exit(f"CSV needs app,name,password columns (found: {reader.fieldnames}).")
        added = updated = skipped = 0
        for raw in reader:
            row = {(k or "").strip().lower(): (v or "").strip() for k, v in raw.items()}
            app = row["app"]
            if not app:
                continue  # blank line
            existing = lookup(entries, app)
            if existing:
                if not args.overwrite:
                    skipped += 1
                    continue
                existing["username"] = row["name"]
                existing["password"] = row["password"]
                updated += 1
            else:
                entries.append({
                    "name": app,
                    "username": row["name"],
                    "password": row["password"],
                    "url": "",
                    "notes": "",
                })
                added += 1
    write_vault(path, salt, fernet, entries)
    msg = f"Imported {added} new"
    if updated:
        msg += f", updated {updated}"
    if skipped:
        msg += f", skipped {skipped} (already there - pass --overwrite to replace)"
    print(msg + ".")


def get(args):
    _, _, entries = open_vault(Path(args.vault))
    entry = lookup(entries, args.name)
    if not entry:
        sys.exit(f"No entry called '{args.name}'.")
    if args.password_only:
        print(entry["password"])
        return
    print("Name:    ", entry["name"])
    if entry["username"]:
        print("Username:", entry["username"])
    print("Password:", entry["password"])
    if entry["url"]:
        print("URL:     ", entry["url"])
    if entry["notes"]:
        print("Notes:   ", entry["notes"])


def list_(args):
    _, _, entries = open_vault(Path(args.vault))
    if not entries:
        print("(empty)")
        return
    for e in sorted(entries, key=lambda e: e["name"].lower()):
        print(e["name"] + (f"  ({e['username']})" if e["username"] else ""))


def update(args):
    path = Path(args.vault)
    salt, fernet, entries = open_vault(path)
    entry = lookup(entries, args.name)
    if not entry:
        sys.exit(f"No entry called '{args.name}'.")
    if args.username is not None:
        entry["username"] = args.username
    if args.url is not None:
        entry["url"] = args.url
    if args.notes is not None:
        entry["notes"] = args.notes
    if args.generate:
        entry["password"] = make_password(args.length, not args.no_symbols)
        print("Generated:", entry["password"])
    elif args.password:
        entry["password"] = getpass.getpass("New password: ")
    write_vault(path, salt, fernet, entries)
    print(f"Updated '{args.name}'.")


def delete(args):
    path = Path(args.vault)
    salt, fernet, entries = open_vault(path)
    entry = lookup(entries, args.name)
    if not entry:
        sys.exit(f"No entry called '{args.name}'.")
    if not args.yes and input(f"Delete '{args.name}'? [y/N] ").strip().lower() not in ("y", "yes"):
        print("Nope, leaving it.")
        return
    entries.remove(entry)
    write_vault(path, salt, fernet, entries)
    print(f"Deleted '{args.name}'.")


def generate(args):
    print(make_password(args.length, not args.no_symbols))


def parse_args(argv):
    p = argparse.ArgumentParser(prog="pwman", description="Tiny encrypted password manager.")
    p.add_argument("--vault", default=str(VAULT_PATH), help=f"vault file (default: {VAULT_PATH})")
    sub = p.add_subparsers(dest="command", required=True)

    sub.add_parser("init", help="create a new vault").set_defaults(func=init)

    a = sub.add_parser("add", help="add an entry")
    a.add_argument("name")
    a.add_argument("-u", "--username")
    a.add_argument("--url")
    a.add_argument("--notes")
    a.add_argument("--password", help="set this exact password (skips the prompt)")
    a.add_argument("-g", "--generate", action="store_true", help="generate the password")
    a.add_argument("-l", "--length", type=int, default=20)
    a.add_argument("--no-symbols", action="store_true")
    a.set_defaults(func=add)

    imp = sub.add_parser("import", help="bulk import from a CSV (app,name,password)")
    imp.add_argument("file")
    imp.add_argument("--overwrite", action="store_true", help="replace entries that already exist")
    imp.set_defaults(func=import_csv)

    g = sub.add_parser("get", help="show an entry")
    g.add_argument("name")
    g.add_argument("-p", "--password-only", action="store_true", help="print just the password")
    g.set_defaults(func=get)

    sub.add_parser("list", help="list entry names").set_defaults(func=list_)

    up = sub.add_parser("update", help="change an entry")
    up.add_argument("name")
    up.add_argument("-u", "--username")
    up.add_argument("--url")
    up.add_argument("--notes")
    up.add_argument("-p", "--password", action="store_true", help="prompt for a new password")
    up.add_argument("-g", "--generate", action="store_true", help="generate a new password")
    up.add_argument("-l", "--length", type=int, default=20)
    up.add_argument("--no-symbols", action="store_true")
    up.set_defaults(func=update)

    d = sub.add_parser("delete", help="remove an entry")
    d.add_argument("name")
    d.add_argument("-y", "--yes", action="store_true", help="don't ask")
    d.set_defaults(func=delete)

    gen = sub.add_parser("generate", help="print a random password")
    gen.add_argument("-l", "--length", type=int, default=20)
    gen.add_argument("--no-symbols", action="store_true")
    gen.set_defaults(func=generate)

    return p.parse_args(argv)


def main():
    args = parse_args(sys.argv[1:])
    try:
        args.func(args)
    except KeyboardInterrupt:
        sys.exit("\naborted")


if __name__ == "__main__":
    main()
