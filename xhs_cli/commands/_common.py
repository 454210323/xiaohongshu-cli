"""Common helpers for CLI commands."""

from __future__ import annotations

from collections.abc import Callable
from typing import TypeVar

import click

from ..client import XhsClient
from ..cookies import get_cookies
from ..error_codes import error_code_for_exception
from ..exceptions import (
    NoCookieError,
    XhsApiError,
)
from ..formatter import emit_error, print_error

T = TypeVar("T")


def structured_output_options(command: Callable) -> Callable:
    """Add --json/--yaml options to a Click command."""
    command = click.option("--yaml", "as_yaml", is_flag=True, help="Output as YAML.")(command)
    command = click.option("--json", "as_json", is_flag=True, help="Output as JSON.")(command)
    return command


def get_client(ctx) -> XhsClient:
    _, cookies = get_cookies()
    return XhsClient(cookies)


def run_client_action(ctx, action: Callable[[XhsClient], T]) -> T:
    """Never replay a command automatically after session expiry."""
    with get_client(ctx) as client:
        return action(client)


def handle_command(
    ctx,
    *,
    action: Callable[[XhsClient], T],
    render: Callable[[T], None] | None,
    as_json: bool,
    as_yaml: bool,
    prefix: str | None = None,
):
    """Run a client action, emit structured output if requested, else render."""
    from ..formatter import maybe_print_structured

    try:
        data = run_client_action(ctx, action)
        if not maybe_print_structured(data, as_json=as_json, as_yaml=as_yaml) and render:
            render(data)
        return data
    except (XhsApiError, NoCookieError) as exc:
        exit_for_error(exc, as_json=as_json, as_yaml=as_yaml, prefix=prefix)


def handle_errors(
    fn: Callable[[], T],
    *,
    as_json: bool,
    as_yaml: bool,
    prefix: str | None = None,
) -> T:
    """Run arbitrary command logic and funnel failures through exit_for_error."""
    try:
        return fn()
    except (XhsApiError, NoCookieError) as exc:
        exit_for_error(exc, as_json=as_json, as_yaml=as_yaml, prefix=prefix)


def exit_for_error(
    exc: Exception,
    *,
    as_json: bool,
    as_yaml: bool,
    prefix: str | None = None,
) -> None:
    """Emit a structured/non-structured error and terminate the command."""
    message = str(exc)
    if prefix:
        message = f"{prefix}: {message}"

    if emit_error(error_code_for_exception(exc), message, as_json=as_json, as_yaml=as_yaml):
        raise SystemExit(1) from None

    print_error(message)
    raise SystemExit(1) from None
