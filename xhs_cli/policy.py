"""Fail closed for new commands. Do not log arguments or API responses."""
import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from functools import wraps
from pathlib import Path

import click

from . import vault
from .cookies import get_config_dir, get_cookie_path

MEDIA_ROOT = Path("/media")
READ = {"status", "whoami", "search", "read", "comments", "sub-comments", "user", "user-posts",
        "feed", "hot", "topics", "search-user", "favorites", "my-notes", "notifications", "unread"}
LOCAL = {"login", "logout"}
WRITE = {"like", "favorite", "unfavorite", "comment", "reply", "follow", "unfollow", "post"}
DELETE = {"delete", "delete-comment"}


def audit(name, state):
    path = get_config_dir() / "audit.jsonl"
    fd = os.open(path, os.O_APPEND | os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "a") as stream:
        stream.write(json.dumps(dict(time=datetime.now(timezone.utc).isoformat(), command=name, state=state)) + "\n")


def authorize(name, params):
    ctx = click.get_current_context()
    mode = ctx.find_root().params
    if name not in WRITE | DELETE:
        raise click.UsageError("Unclassified command blocked")
    if name in DELETE and not mode["allow_delete"]:
        raise click.UsageError("Deletion requires --allow-delete and --write")
    if mode["write"] and name in WRITE and str(params.get("id_or_url", "")).isdigit():
        raise click.UsageError("Use the full note URL or ID for review, not a list index.")
    if name == "post" or mode["write"]:
        preview = {k: v for k, v in params.items() if k not in {"as_json", "as_yaml", "yes"}}
        if "id_or_url" in preview:
            preview["id_or_url"] = preview["id_or_url"].split("?")[0]
        if name == "post":
            preview["visibility"] = "private" if params["is_private"] else "PUBLIC"
        click.echo(json.dumps({name: preview}, ensure_ascii=False, indent=2), err=True)
    if name == "post":
        draft = get_config_dir() / "draft.enc"
        if not get_cookie_path().exists() and not mode["write"]:
            click.echo("Local preview only. Nothing uploaded. Log in before saving a draft.")
            return False
        hashes = []
        for item in params["images"]:
            path = Path(item)
            if not path.resolve().is_relative_to(MEDIA_ROOT):
                raise click.UsageError("Upload only from the sandbox /media directory")
            if path.is_symlink() or not path.is_file() or path.suffix.lower() not in {".jpg", ".jpeg", ".png", ".webp"}:
                raise click.UsageError("Choose a regular JPEG, PNG or WebP file")
            hashes.append(hashlib.sha256(path.read_bytes()).hexdigest())
        review = {"post": json.loads(json.dumps(preview)), "hashes": hashes}
        if not mode["write"]:
            click.echo("Local preview only. Nothing uploaded.")
            if click.confirm("Save as the current encrypted draft?", default=False, err=True):
                vault.load(get_cookie_path())
                vault.save(draft, review)
                click.echo("Draft saved locally.")
            return False
        if not draft.exists() or vault.load(draft) != review:
            raise click.UsageError("Save a matching draft before publishing")
        ctx.meta["image_hashes"] = hashes
    if not mode["write"]:
        raise click.UsageError("Read-only mode. Explicit --write required.")
    if not sys.stdin.isatty() or not sys.stderr.isatty():
        raise click.UsageError("Interactive approval required")
    if name in DELETE:
        target = params.get("comment_id") or params["id_or_url"]
        if click.prompt("Retype deletion target", err=True) != target:
            raise click.Abort()
    click.confirm(f"Execute {name} once?", default=False, abort=True, err=True)
    if name == "post":
        draft.unlink()  # Never reuse approval after an ambiguous network failure.
    return True


class SafeGroup(click.Group):
    def add_command(self, cmd, name=None):
        action = name or cmd.name
        original = cmd.callback

        @wraps(original)
        def guarded(*args, **kwargs):
            audit(action, "requested")
            try:
                if action not in READ | LOCAL and not authorize(action, kwargs):
                    audit(action, "preview")
                    return
                result = original(*args, **kwargs)
            except BaseException:
                audit(action, "aborted_or_failed")
                raise
            audit(action, "completed")
            return result

        cmd.callback = guarded
        super().add_command(cmd, name)
