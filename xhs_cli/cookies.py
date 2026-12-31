"""Cookie extraction and management for XHS API client."""

from __future__ import annotations

import logging
import os
import threading
import time
from collections import OrderedDict
from pathlib import Path
from typing import Any

from . import vault
from .constants import CONFIG_DIR_NAME, COOKIE_FILE, INDEX_CACHE_FILE, TOKEN_CACHE_FILE

logger = logging.getLogger(__name__)

# Cookie TTL: require a new QR login after 7 days
COOKIE_TTL_DAYS = 7
_COOKIE_TTL_SECONDS = COOKIE_TTL_DAYS * 86400
_TOKEN_CACHE_LOCK = threading.RLock()
_TOKEN_CACHE_MEMORY: OrderedDict[str, dict[str, Any]] | None = None
_TOKEN_CACHE_PATH: Path | None = None
NOTE_CONTEXT_TTL_SECONDS = 86400



def get_config_dir() -> Path:
    """Get or create config directory."""
    config_dir = Path.home() / CONFIG_DIR_NAME
    config_dir.mkdir(mode=0o700, exist_ok=True)
    if config_dir.is_symlink() or config_dir.stat().st_uid != os.getuid():
        raise PermissionError("Unsafe vault directory")
    config_dir.chmod(0o700)
    return config_dir


def get_cookie_path() -> Path:
    """Get cookie file path."""
    return get_config_dir() / COOKIE_FILE


def get_token_cache_path() -> Path:
    """Get xsec token cache file path."""
    return get_config_dir() / TOKEN_CACHE_FILE


def get_index_cache_path() -> Path:
    """Get note index cache file path."""
    return get_config_dir() / INDEX_CACHE_FILE


def load_saved_cookies() -> dict[str, str] | None:
    """Load cookies from local storage."""
    cookie_path = get_cookie_path()
    if not cookie_path.exists():
        return None
    try:
        data = vault.load(cookie_path)
        if data.get("a1"):
            logger.debug("Loaded saved cookies from %s", cookie_path)
            return data
    except (OSError, ValueError) as e:
        logger.debug("Failed to load saved cookies: %s", e)
    return None


def save_cookies(cookies: dict[str, str]) -> None:
    """Save cookies to local storage with restricted permissions and TTL timestamp."""
    cookie_path = get_cookie_path()
    payload = {**cookies, "saved_at": time.time()}
    clear_cached_context()
    vault.save(cookie_path, payload)
    logger.debug("Saved cookies to %s", cookie_path)


def clear_cookies() -> None:
    """Remove saved cookies."""
    clear_cached_context()
    get_cookie_path().unlink(missing_ok=True)
    vault.password.cache_clear()


def clear_cached_context():
    global _TOKEN_CACHE_MEMORY
    _TOKEN_CACHE_MEMORY = None
    for path in (get_config_dir() / "search_sessions.enc", get_config_dir() / "draft.enc",
                 get_token_cache_path(), get_index_cache_path()):
        path.unlink(missing_ok=True)


def _normalize_token_entry(value: Any) -> dict[str, Any] | None:
    if isinstance(value, str):
        return {"token": value, "source": "", "ts": time.time()}
    if not isinstance(value, dict):
        return None

    token = str(value.get("token", "")).strip()
    if not token:
        return None

    source = str(value.get("source", "")).strip()
    context = str(value.get("context", "")).strip()
    ts = value.get("ts", 0)
    try:
        ts = float(ts)
    except (TypeError, ValueError):
        ts = 0.0

    entry = {"token": token, "source": source, "ts": ts}
    if context:
        entry["context"] = context
    return entry


def _load_token_cache_from_disk(cache_path: Path) -> OrderedDict[str, dict[str, Any]]:
    if not cache_path.exists():
        return OrderedDict()
    try:
        data = vault.load(cache_path)
    except (OSError, ValueError) as exc:
        logger.debug("Failed to load token cache: %s", exc)
        return OrderedDict()
    if not isinstance(data, dict):
        return OrderedDict()

    normalized: list[tuple[str, dict[str, Any]]] = []
    for key, value in data.items():
        if not key:
            continue
        entry = _normalize_token_entry(value)
        if entry:
            normalized.append((str(key), entry))
    normalized.sort(key=lambda item: float(item[1].get("ts", 0)))
    return OrderedDict(normalized)


def _prune_token_cache(
    cache: OrderedDict[str, dict[str, Any]],
    now: float | None = None,
) -> OrderedDict[str, dict[str, Any]]:
    now = now or time.time()
    pruned = OrderedDict(
        (key, value)
        for key, value in cache.items()
        if now - float(value.get("ts", 0)) <= NOTE_CONTEXT_TTL_SECONDS
    )
    while len(pruned) > TOKEN_CACHE_MAX_SIZE:
        pruned.popitem(last=False)
    return pruned


def load_token_cache() -> dict[str, dict[str, Any]]:
    """Load cached note_id -> token context mappings."""
    cache_path = get_token_cache_path()
    global _TOKEN_CACHE_MEMORY, _TOKEN_CACHE_PATH

    with _TOKEN_CACHE_LOCK:
        if _TOKEN_CACHE_MEMORY is None or _TOKEN_CACHE_PATH != cache_path:
            _TOKEN_CACHE_MEMORY = _prune_token_cache(_load_token_cache_from_disk(cache_path))
            _TOKEN_CACHE_PATH = cache_path
        return {
            key: dict(value)
            for key, value in _TOKEN_CACHE_MEMORY.items()
        }


def save_token_cache(cache: dict[str, dict[str, Any]]) -> None:
    """Persist xsec token cache with restricted permissions."""
    cache_path = get_token_cache_path()
    global _TOKEN_CACHE_MEMORY, _TOKEN_CACHE_PATH

    normalized = _prune_token_cache(OrderedDict(
        sorted(
            (
                (str(key), dict(value))
                for key, value in cache.items()
                if key and isinstance(value, dict)
            ),
            key=lambda item: float(item[1].get("ts", 0)),
        )
    ))

    with _TOKEN_CACHE_LOCK:
        vault.save(cache_path, normalized)
        _TOKEN_CACHE_MEMORY = normalized
        _TOKEN_CACHE_PATH = cache_path


TOKEN_CACHE_MAX_SIZE = 500


def cache_note_context(
    note_id: str,
    xsec_token: str,
    xsec_source: str = "",
    *,
    context: str = "",
) -> None:
    """Store a resolved note token and source for later access.

    Maintains an LRU-style cache capped at TOKEN_CACHE_MAX_SIZE entries.
    Each entry stores token/source/timestamp metadata; overflow evicts the
    oldest entries.
    """
    if not note_id or not xsec_token:
        return
    cache = load_token_cache()

    existing = cache.get(note_id)
    if (
        isinstance(existing, dict)
        and existing.get("token") == xsec_token
        and existing.get("source", "") == xsec_source
        and existing.get("context", "") == context
    ):
        existing["ts"] = time.time()
        save_token_cache(cache)
        return

    entry = {
        "token": xsec_token,
        "source": xsec_source,
        "ts": time.time(),
    }
    if context:
        entry["context"] = context
    cache[note_id] = entry

    # Evict oldest entries if over limit
    if len(cache) > TOKEN_CACHE_MAX_SIZE:
        sorted_keys = sorted(
            cache.keys(),
            key=lambda k: cache[k].get("ts", 0) if isinstance(cache[k], dict) else 0,
        )
        for key in sorted_keys[: len(cache) - TOKEN_CACHE_MAX_SIZE]:
            del cache[key]

    save_token_cache(cache)
    logger.debug("Cached xsec_token for note %s", note_id)


def invalidate_note_context(note_id: str) -> None:
    """Remove cached token/source metadata for a note ID."""
    if not note_id:
        return
    cache = load_token_cache()
    if note_id not in cache:
        return
    del cache[note_id]
    save_token_cache(cache)
    logger.debug("Invalidated cached note context for %s", note_id)


def _normalize_index_entry(value: Any) -> dict[str, str] | None:
    if not isinstance(value, dict):
        return None

    note_id = str(value.get("note_id", "")).strip()
    if not note_id:
        return None

    return {
        "note_id": note_id,
        "xsec_token": str(value.get("xsec_token", "")).strip(),
        "xsec_source": str(value.get("xsec_source", "")).strip(),
    }


def save_note_index(items: list[dict[str, str]]) -> None:
    """Persist the latest ordered note index for short-index navigation."""
    path = get_index_cache_path()
    normalized = [
        entry
        for entry in (_normalize_index_entry(item) for item in items)
        if entry
    ]
    vault.save(path, normalized)
    logger.debug("Saved note index with %d entries", len(normalized))


def get_note_by_index(index: int) -> dict[str, str] | None:
    """Resolve a 1-based short index to a cached note reference."""
    if index <= 0:
        return None

    path = get_index_cache_path()
    if not path.exists():
        return None

    try:
        data = vault.load(path)
    except (OSError, ValueError):
        return None

    if not isinstance(data, list) or index > len(data):
        return None

    return _normalize_index_entry(data[index - 1])


def cache_xsec_token(note_id: str, xsec_token: str) -> None:
    """Backwards-compatible wrapper for token-only caching."""
    cache_note_context(note_id, xsec_token)


def get_cached_note_context(note_id: str) -> dict[str, Any]:
    """Get cached token/source metadata for a note ID."""
    entry = load_token_cache().get(note_id)
    if not isinstance(entry, dict):
        return {}
    return {
        "token": str(entry.get("token", "")),
        "source": str(entry.get("source", "")),
        "context": str(entry.get("context", "")),
        "ts": entry.get("ts", 0.0),
    }


def get_cached_xsec_token(note_id: str) -> str:
    """Get a cached xsec token for a note ID."""
    return get_cached_note_context(note_id).get("token", "")


def get_cookies() -> tuple[str, dict[str, str]]:
    from .exceptions import NoCookieError

    saved = load_saved_cookies()
    if saved and 0 <= time.time() - float(saved.pop("saved_at", 0)) < _COOKIE_TTL_SECONDS:
        return "saved", saved
    raise NoCookieError("vault")


def cookies_to_string(cookies: dict[str, str]) -> str:
    """Format cookies as a cookie header string."""
    return "; ".join(f"{k}={v}" for k, v in cookies.items())
