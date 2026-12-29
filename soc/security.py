"""Input validation and browser-facing protections for the SOC API."""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

from flask import Flask, abort, request

_PROTOCOL = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._/-]{0,15}")
_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")

_CSP = "; ".join(
    [
        "default-src 'none'",
        "script-src 'self'",
        # The dashboard sets the probability bar width through a style attribute.
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
        "font-src https://fonts.gstatic.com",
        "connect-src 'self'",
        "img-src 'self' data:",
        "base-uri 'none'",
        "form-action 'self'",
        "frame-ancestors 'none'",
    ]
)


def _ip(flow: dict, key: str) -> str:
    value = flow.get(key, "0.0.0.0")
    if not isinstance(value, str):
        raise ValueError(f"{key} must be an IP address")
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        raise ValueError(f"{key} must be an IP address") from None


def _port(flow: dict, key: str) -> int:
    value = flow.get(key, 0)
    if isinstance(value, str) and re.fullmatch(r"[0-9]{1,5}", value):
        value = int(value)
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 65535:
        raise ValueError(f"{key} must be a port number from 0 to 65535")
    return value


def validate_flow(flow: object) -> dict:
    """Return a copy of ``flow`` with checked address fields, or raise ValueError."""
    if not isinstance(flow, dict):
        raise ValueError("body must be a JSON object")
    protocol = str(flow.get("protocol", "TCP"))
    if not _PROTOCOL.fullmatch(protocol):
        raise ValueError("protocol must be a short name such as TCP")
    return {
        **flow,
        "src_ip": _ip(flow, "src_ip"),
        "dst_ip": _ip(flow, "dst_ip"),
        "src_port": _port(flow, "src_port"),
        "dst_port": _port(flow, "dst_port"),
        "protocol": protocol,
    }


def csv_safe(value: object) -> object:
    """Stop spreadsheets from running text cells as formulas."""
    if isinstance(value, str) and value.startswith(_CSV_FORMULA_PREFIXES):
        return "'" + value
    return value


def init_security(app: Flask) -> None:
    # Only answer to local names, so a website cannot reach the API by pointing
    # its own domain at 127.0.0.1 (DNS rebinding).
    app.config["TRUSTED_HOSTS"] = ["127.0.0.1", "localhost"]
    app.config["MAX_CONTENT_LENGTH"] = 64 * 1024

    @app.before_request
    def refuse_cross_site_writes():
        if request.method in ("GET", "HEAD", "OPTIONS"):
            return
        origin = request.headers.get("Origin")
        if origin is not None and urlsplit(origin).netloc != request.host:
            abort(403, "cross-origin request refused")
        if request.headers.get("Sec-Fetch-Site", "same-origin") not in ("same-origin", "none"):
            abort(403, "cross-origin request refused")

    @app.after_request
    def add_security_headers(response):
        response.headers["Content-Security-Policy"] = _CSP
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        # "no-referrer" would make browsers send "Origin: null" on our own forms.
        response.headers["Referrer-Policy"] = "same-origin"
        return response
