import json

import click
import httpx
import pytest
from click.testing import CliRunner

from xhs_cli import cookies, policy, vault
from xhs_cli.cli import cli
from xhs_cli.client import XhsClient
from xhs_cli.exceptions import XhsApiError

runner = CliRunner()


def test_policy_coverage():
    assert set(cli.commands) == policy.READ | policy.LOCAL | policy.WRITE | policy.DELETE


@pytest.mark.parametrize("args", [
    ["like", "abc"], ["favorite", "abc"], ["unfavorite", "abc"],
    ["comment", "abc", "-c", "secret"], ["reply", "abc", "--comment-id", "id", "-c", "secret"],
    ["follow", "abc"], ["unfollow", "abc"], ["delete", "abc"], ["delete-comment", "abc", "id"],
])
def test_deny_writes(args):
    for flags in ([], ["--write", "--allow-delete"]):
        result = runner.invoke(cli, flags + args)
        assert result.exit_code == 2
        assert any(msg in result.output for msg in ("Read-only", "Deletion requires", "Interactive approval"))
    assert "secret" not in (cookies.get_config_dir() / "audit.jsonl").read_text()


def test_preview_never_uploads(monkeypatch):
    monkeypatch.setattr("xhs_cli.commands.creator.handle_command", lambda **k: pytest.fail("upload"))
    args = ["post", "--title", "secret", "--body", "sensitive", "--images", "missing.jpg"]
    result = runner.invoke(cli, args)
    assert result.exit_code == 0 and "PUBLIC" in result.output and "Nothing uploaded" in result.output
    assert runner.invoke(cli, ["--write", *args]).exit_code == 2
    for line in (cookies.get_config_dir() / "audit.jsonl").read_text().splitlines():
        assert set(json.loads(line)) == {"command", "state", "time"}


def test_no_legacy_flags():
    for args in (["delete", "abc", "-y"], ["login", "--cookie-source", "chrome"], ["--verbose", "status"]):
        assert runner.invoke(cli, args).exit_code == 2


def test_vault_authentication_and_logout(monkeypatch):
    cookies.save_cookies({"a1": "secret"})
    cookies.save_note_index([{"note_id": "abc", "xsec_token": "secret"}])
    cookies.cache_note_context("abc", "secret")
    path = cookies.get_cookie_path()
    for item in path.parent.iterdir():
        assert b"secret" not in item.read_bytes()
        assert item.stat().st_mode & 0o777 == 0o600
    with monkeypatch.context() as m:
        m.setattr(vault, "password", lambda: b"wrong passphrase")
        with pytest.raises(click.ClickException):
            vault.load(path)
    raw = path.read_bytes()
    path.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
    with pytest.raises(click.ClickException):
        vault.load(path)
    cookies.clear_cookies()
    assert not list(path.parent.iterdir())


def test_no_cross_origin_or_replay(monkeypatch):
    calls = []

    def request(method, url, **kwargs):
        calls.append(method)
        return httpx.Response(503 if method == "POST" else 302, request=httpx.Request(method, url),
                              headers={"location": "https://example.org"})

    with XhsClient({"a1": "dummy"}, request_delay=0) as client:
        monkeypatch.setattr(client._http, "request", request)
        for method, url in (("GET", "https://example.org"), ("GET", "http://www.xiaohongshu.com"),
                            ("GET", "https://www.xiaohongshu.com"), ("POST", "https://www.xiaohongshu.com")):
            with pytest.raises(XhsApiError):
                client._request_with_retry(method, url)
    assert calls == ["GET", "POST"]


def test_delete_requires_exact_target_and_confirmation(monkeypatch):
    import sys

    from xhs_cli.commands import creator

    called = []
    monkeypatch.setattr(creator, "run_client_action", lambda ctx, fn: called.append("delete"))
    with click.Context(cli) as root:
        root.params = {"allow_delete": True, "write": True}
        monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
        monkeypatch.setattr(sys.stderr, "isatty", lambda: True)
        monkeypatch.setattr(click, "prompt", lambda *a, **kw: "wrong")
        with pytest.raises(click.Abort):
            policy.authorize("delete", {"id_or_url": "note-abc"})
        monkeypatch.setattr(click, "prompt", lambda *a, **kw: "note-abc")
        monkeypatch.setattr(click, "confirm", lambda *a, **kw: called.append("confirm"))
        assert policy.authorize("delete", {"id_or_url": "note-abc"})
        assert called == ["confirm"]


def test_qr_saves_only_after_verification(monkeypatch):
    from xhs_cli.commands import auth

    monkeypatch.setattr("xhs_cli.qr_login.qrcode_login", lambda: {"a1": "sample", "web_session": "sensitive"})
    monkeypatch.setattr(auth.XhsClient, "get_self_info", lambda self: {"guest": True})
    assert runner.invoke(cli, ["login"]).exit_code != 0
    assert not cookies.get_cookie_path().exists()
    monkeypatch.setattr(auth.XhsClient, "get_self_info", lambda self: {"nickname": "Alice", "user_id": "abc"})
    result = runner.invoke(cli, ["login"])
    assert result.exit_code == 0
    assert cookies.get_cookies()[1]["web_session"] == "sensitive"
    assert "sensitive" not in result.output


def test_draft_matches_bytes_and_is_consumed(monkeypatch, tmp_path):
    import sys

    image = tmp_path / "note.jpg"
    image.write_bytes(b"original")
    monkeypatch.setattr(policy, "MEDIA_ROOT", tmp_path)
    cookies.save_cookies({"a1": "secret"})
    params = dict(title="sample", body="sensitive", images=(str(image),), is_private=True)
    with click.Context(cli) as root:
        root.params = {"write": False}
        monkeypatch.setattr(click, "confirm", lambda *args, **kwargs: True)
        monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
        monkeypatch.setattr(sys.stderr, "isatty", lambda: True)
        assert policy.authorize("post", params) is False
        draft = cookies.get_config_dir() / "draft.enc"
        assert b"sensitive" not in draft.read_bytes()
        root.params["write"] = True
        image.write_bytes(b"changed")
        with pytest.raises(click.UsageError):
            policy.authorize("post", params)
        image.write_bytes(b"original")
        assert policy.authorize("post", params)
        assert not draft.exists()
