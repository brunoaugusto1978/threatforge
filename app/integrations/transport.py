"""JSON over HTTPS to a server configured by a customer.

Same destination policy as the signed webhooks (see ``app.alerting.sender``), with
its own operator settings because these answers are read:
``THREATFORGE_INTEGRATION_ALLOWED_NETWORKS`` and ``THREATFORGE_INTEGRATION_CA_FILE``.
"""
from __future__ import annotations

import json

from app.alerting import sender

NETWORKS, CA = "THREATFORGE_INTEGRATION_ALLOWED_NETWORKS", "THREATFORGE_INTEGRATION_CA_FILE"
MAX_ANSWER = 64 * 1024 * 1024


def check(base_url: str, *, exact: bool = False) -> str:
    """Normalize and authorize a server address. Raises ``sender.SendError``.

    ``exact`` keeps a final slash, which is part of the address of an endpoint."""
    if "?" in base_url:
        raise sender.SendError("invalid_url", permanent=True)
    dest = sender.resolve(base_url, networks_env=NETWORKS)
    if dest.scheme != "https":  # the API key travels in every request
        raise sender.SendError("https_required", permanent=True)
    return f"{dest.scheme}://{dest.netloc}{dest.path if exact else dest.path.rstrip('/')}"


def client(base_url: str, *, timeout: float = 60.0, text: bool = False):
    """``http(method, path, headers, body)`` bound to one server. ``bytes`` are sent as they
    are; an empty path is the configured address itself. ``text`` gives the answer as text."""
    def call(method: str, path: str, headers: dict, body=None):
        # Resolved again for each call; the checked address is the one used.
        url = base_url.rstrip("/") + path if path else base_url
        dest = sender.resolve(url, networks_env=NETWORKS)
        raw = body if body is None or isinstance(body, bytes) else json.dumps(
            body, separators=(",", ":")).encode("utf-8")
        status, answer = sender.exchange(
            dest, method, {"Accept": "application/json", "Content-Type": "application/json",
                           "User-Agent": "ThreatForge-Integration/1", **headers},
            raw, timeout=timeout, max_answer=MAX_ANSWER, ca_env=CA)
        if 300 <= status < 400:
            raise sender.SendError("redirect_refused", permanent=True)
        if text:
            return status, answer.decode("utf-8", "replace")
        try:
            return status, json.loads(answer) if answer else None
        except (ValueError, RecursionError):
            return status, None
    return call
