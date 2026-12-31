from __future__ import annotations

import os
from functools import lru_cache

import pytest

os.environ.setdefault("OUTPUT", "rich")



@pytest.fixture(autouse=True)
def isolated_home(tmp_path, monkeypatch):
    """Offline tests must never open a real vault."""
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr("xhs_cli.vault.password", _test_password)
    monkeypatch.setattr("xhs_cli.cookies._TOKEN_CACHE_MEMORY", None)


def _fixture_password():
    return b"test passphrase only"



_test_password = lru_cache(maxsize=1)(_fixture_password)
