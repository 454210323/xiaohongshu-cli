from __future__ import annotations

import logging
import random
import time
from typing import Any

from .client import XhsClient
from .exceptions import XhsApiError

logger = logging.getLogger(__name__)

# QR code status values
QR_WAITING = 0      # Waiting for scan
QR_SCANNED = 1      # Scanned, awaiting confirmation
QR_CONFIRMED = 2    # Login confirmed

# Poll config
POLL_INTERVAL_S = 2.0
POLL_TIMEOUT_S = 240  # 4 minutes
def _emit_status(on_status: callable[[str], None] | None, msg: str) -> None:
    """Send a status message to the callback or stdout."""
    if on_status:
        on_status(msg)
    else:
        print(msg)


def _apply_session_cookies(client: XhsClient, payload: dict[str, Any]) -> None:
    """Persist any session cookies returned by the QR login endpoints."""
    login_info = payload.get("login_info", {})
    if not isinstance(login_info, dict):
        login_info = {}
    session = payload.get("session") or login_info.get("session", "")
    secure_session = payload.get("secure_session") or login_info.get("secure_session", "")
    if session:
        client.cookies["web_session"] = str(session)
    if secure_session:
        client.cookies["web_session_sec"] = str(secure_session)


def _build_saved_cookies(a1: str, webid: str, payload: dict[str, Any]) -> dict[str, str]:
    """Build the cookie payload persisted after QR login succeeds."""
    login_info = payload.get("login_info", {})
    if not isinstance(login_info, dict):
        login_info = {}
    session = payload.get("session") or login_info.get("session") or payload.get("web_session", "")
    secure_session = (
        payload.get("secure_session")
        or login_info.get("secure_session")
        or payload.get("web_session_sec", "")
    )
    cookies = {
        "a1": a1,
        "webId": webid,
    }
    if session:
        cookies["web_session"] = str(session)
    if secure_session:
        cookies["web_session_sec"] = str(secure_session)
    return cookies


def _resolved_user_id(info: dict[str, object]) -> str:
    """Extract the current user ID from activate/self payloads."""
    if not isinstance(info, dict):
        return ""
    login_info = info.get("login_info")
    if isinstance(login_info, dict) and login_info.get("user_id"):
        return str(login_info["user_id"])
    basic = info.get("basic_info", info)
    if isinstance(basic, dict) and basic.get("user_id"):
        return str(basic["user_id"])
    if info.get("user_id"):
        return str(info["user_id"])
    if info.get("userid"):
        return str(info["userid"])
    return ""


def _complete_confirmed_session(
    client: XhsClient,
    qr_id: str,
    code: str,
    confirmed_user_id: str,
    *,
    retries: int = 5,
    wait_s: float = 1.0,
) -> dict[str, object]:
    """Finalize QR login after confirmation until the session switches users."""
    for attempt in range(retries):
        completion_data = client.complete_qr_login(qr_id, code)
        _apply_session_cookies(client, completion_data)
        completed_user_id = _resolved_user_id(completion_data)
        self_info_user_id = ""
        try:
            self_info_user_id = _resolved_user_id(client.get_self_info())
        except Exception as exc:
            logger.debug(
                "QR post-confirm self info check failed attempt=%d: %s",
                attempt + 1,
                exc,
            )
        if self_info_user_id and self_info_user_id != confirmed_user_id:
            raise XhsApiError("QR completion never returned the confirmed account")
        if completed_user_id and completed_user_id == confirmed_user_id:
            return completion_data
        if self_info_user_id and self_info_user_id == confirmed_user_id:
            return completion_data
        if attempt + 1 < retries:
            time.sleep(wait_s)

    raise XhsApiError(
        "QR login confirmed, but completion never returned the confirmed user session. "
    )


def _generate_a1() -> str:
    """Generate a fresh a1 cookie value (52 hex chars with embedded timestamp)."""
    prefix = "".join(random.choices("0123456789abcdef", k=24))
    ts = str(int(time.time() * 1000))
    suffix = "".join(random.choices("0123456789abcdef", k=15))
    return prefix + ts + suffix


def _generate_webid() -> str:
    """Generate a webId cookie value (32 hex chars)."""
    return "".join(random.choices("0123456789abcdef", k=32))


def _render_qr_half_blocks(matrix: list[list[bool]]) -> str:
    """Render QR matrix using half-block characters (▀▄█ and space)."""
    if not matrix:
        return ""

    size = len(matrix)
    lines: list[str] = []

    for row_idx in range(0, size, 2):
        line = ""
        for col_idx in range(size):
            top = matrix[row_idx][col_idx]
            bot = matrix[row_idx + 1][col_idx] if row_idx + 1 < size else False

            if top and bot:
                line += "█"
            elif top and not bot:
                line += "▀"
            elif not top and bot:
                line += "▄"
            else:
                line += " "

        lines.append(line)

    return "\n".join(lines)


def _display_qr_in_terminal(data: str) -> bool:
    """Display *data* as a QR code in the terminal.  Returns True on success."""
    try:
        import qrcode  # type: ignore[import-untyped]
    except ImportError:
        return False

    qr = qrcode.QRCode(border=4)
    qr.add_data(data)
    qr.make(fit=True)

    modules = qr.get_matrix()
    print(_render_qr_half_blocks(modules))
    return True


def qrcode_login(
    *,
    on_status: callable[[str], None] | None = None,
    timeout_s: int = POLL_TIMEOUT_S,
) -> dict[str, str]:
    """Run the pure-HTTP QR login flow."""
    a1 = _generate_a1()
    webid = _generate_webid()
    tmp_cookies = {"a1": a1, "webId": webid}

    _emit_status(on_status, "🔑 Starting QR code login...")

    with XhsClient(tmp_cookies, request_delay=0) as client:
        try:
            activate_data = client.login_activate()
            _apply_session_cookies(client, activate_data)
        except Exception as exc:
            logger.debug("Initial activate failed (non-fatal): %s", exc)

        qr_data = client.create_qr_login()
        qr_id = qr_data["qr_id"]
        code = qr_data["code"]
        qr_url = qr_data["url"]


        _emit_status(on_status, "\n📱 Scan the QR code below with the Xiaohongshu app:\n")
        if not _display_qr_in_terminal(qr_url):
            _emit_status(on_status, "⚠️  Install 'qrcode' for terminal rendering: pip install qrcode")
            _emit_status(on_status, f"QR URL: {qr_url}")
        _emit_status(on_status, "\n⏳ Waiting for QR code scan...")

        start = time.time()
        last_status = -1
        consecutive_errors = 0

        while (time.time() - start) < timeout_s:
            time.sleep(POLL_INTERVAL_S)

            try:
                status_data = client.check_qr_status(qr_id, code)
            except Exception as exc:
                logger.debug("QR status check error: %s", exc)
                consecutive_errors += 1
                if consecutive_errors >= 3:
                    raise XhsApiError(f"QR status polling failed repeatedly: {exc}") from exc
                continue
            else:
                consecutive_errors = 0

            code_status = status_data.get("codeStatus", -1)

            if code_status != last_status:
                last_status = code_status
                if code_status == QR_SCANNED:
                    _emit_status(on_status, "📲 Scanned! Waiting for confirmation...")
                elif code_status == QR_CONFIRMED:
                    _emit_status(on_status, "✅ Login confirmed!")

            if code_status == QR_CONFIRMED:
                confirmed_user_id = status_data.get("userId", "")
                if not confirmed_user_id:
                    raise XhsApiError("QR login confirmed but no confirmed userId was returned.")

                completion_data = _complete_confirmed_session(
                    client,
                    qr_id,
                    code,
                    confirmed_user_id,
                )
                user_id = _resolved_user_id(completion_data) or confirmed_user_id
                cookies = _build_saved_cookies(a1, webid, client.cookies)
                _emit_status(on_status, f"👤 User ID: {user_id}")
                return cookies

            elapsed = time.time() - start
            if int(elapsed) % 30 == 0 and int(elapsed) > 0:
                _emit_status(on_status, "  Still waiting...")

    raise XhsApiError("QR code login timed out after 4 minutes")
