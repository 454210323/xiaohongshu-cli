"""Local encrypted storage. A passphrase lives only for this CLI invocation."""
import json
import os
import sys
import tempfile
from functools import lru_cache
from pathlib import Path

import click
from Crypto.Cipher import AES
from Crypto.Protocol.KDF import scrypt

MAGIC = b"XHS1"


@lru_cache(maxsize=1)
def password() -> bytes:
    if not sys.stdin.isatty():
        raise click.ClickException("Unlock requires an interactive terminal.")
    new = click.get_current_context(silent=True)
    creating = bool(new and new.command.name == "login")
    value = click.prompt("Local vault passphrase", hide_input=True, confirmation_prompt=creating, err=True)
    if len(value) < 12:
        raise click.ClickException("Use at least 12 characters for the local passphrase.")
    return value.encode()


def cipher(path, salt, nonce):
    key = scrypt(password(), salt, 32, N=2**15, r=8, p=1)
    box = AES.new(key, AES.MODE_GCM, nonce=nonce)
    box.update(MAGIC + path.name.encode())
    return box


def save(path: Path, value) -> None:
    salt, nonce = os.urandom(16), os.urandom(12)
    data, tag = cipher(path, salt, nonce).encrypt_and_digest(json.dumps(value).encode())
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        try:
            tmp.write(MAGIC + salt + nonce + tag + data)
            tmp.close()
            os.replace(tmp.name, path)
        finally:
            Path(tmp.name).unlink(missing_ok=True)


def load(path: Path):
    if path.is_symlink():
        raise click.ClickException("Refusing a symlink in the vault.")
    raw = path.read_bytes()
    if not raw.startswith(MAGIC) or len(raw) < 49:
        raise ValueError("Invalid vault header")
    try:
        return json.loads(cipher(path, raw[4:20], raw[20:32]).decrypt_and_verify(raw[48:], raw[32:48]))
    except ValueError:
        raise click.ClickException("Wrong passphrase or damaged vault.") from None
