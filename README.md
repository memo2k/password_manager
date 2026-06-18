# pwman

A tiny command-line password manager. Everything lives in one file, encrypted
with a key derived from your master password (PBKDF2-SHA256 → Fernet/AES).
Nothing is stored in plaintext.

## Setup

```bash
pip install -r requirements.txt
python pwman.py init
```

If you want to just type `pwman` from anywhere, drop it on your PATH:

```bash
chmod +x pwman.py
ln -s "$PWD/pwman.py" ~/.local/bin/pwman
```

## Commands

```bash
pwman add github -u alice --url https://github.com   # prompts for the password
pwman add github -u alice --password 'hunter2'        # or set it inline
pwman add aws -u admin -g -l 24                       # or generate one
pwman get github                                      # show it
pwman get github -p                                   # just the password
pwman list
pwman update github -g                                # new random password
pwman delete github
pwman generate -l 32 --no-symbols                     # throwaway password
```

Entry names are case-insensitive.

## Importing from CSV

Bulk-load entries from a CSV with `app`, `name`, `password` columns (`app`
becomes the entry name, `name` becomes the username):

```csv
app,name,password
github,alice,hunter2
gmail,bob@example.com,s3cret!
```

```bash
pwman import passwords.csv              # skips entries that already exist
pwman import passwords.csv --overwrite  # replace existing ones instead
```

## Where the vault lives

Defaults to `~/.pwman/vault.json`. Override with `--vault path` or the
`PWMAN_VAULT` env var.

## Heads up

- No master password = no data. There's no recovery, that's the whole point.
- Pick a long master password; everything rides on it.
- `get` prints to the terminal, so mind your shell history/scrollback.
