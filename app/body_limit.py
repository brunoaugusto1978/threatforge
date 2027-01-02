"""Refuses a request body that is too large before it is kept in memory.

The server reads the body before it knows who is calling, so without a limit anyone could
exhaust the memory with one request.
"""
from __future__ import annotations

from fastapi.responses import JSONResponse

from app import config

JSON_BYTES = 10 * 1024 * 1024
PUBLIC_BYTES = 64 * 1024
_PUBLIC = {"/auth/login", "/auth/forgot", "/auth/reset", "/invites/accept", "/setup/operator"}
_MESSAGE = "The request is too large."


def limit_for(path: str, content_type: str) -> int:
    if path.rstrip("/") in _PUBLIC:
        return PUBLIC_BYTES
    if content_type.lower().startswith("multipart/form-data"):  # the routes check the exact size of the file
        return max(config.EVIDENCE_MAX_BYTES, config.EXPOSURE_IMPORT_MAX_BYTES) + 1024 * 1024
    return JSON_BYTES


class TooLarge(Exception):
    pass


class BodyLimit:
    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers = {k.lower(): v.decode("latin-1") for k, v in scope.get("headers") or []}
        limit = limit_for(scope.get("path", ""), headers.get(b"content-type", ""))
        declared = headers.get(b"content-length", "")
        if declared.isdigit() and int(declared) > limit:
            await JSONResponse({"detail": _MESSAGE}, status_code=413)(scope, receive, send)
            return
        seen = 0
        refused = started = False

        async def counted():
            nonlocal seen, refused
            message = await receive()
            if message["type"] == "http.request":
                seen += len(message.get("body") or b"")
                if seen > limit:  # the declared size was missing or false
                    refused = True
                    raise TooLarge(_MESSAGE)
            return message

        async def guarded(message):
            nonlocal started
            if refused and not started:
                return  # the framework answers a failed read with 400; the answer below says why
            started = started or message["type"] == "http.response.start"
            await send(message)

        try:
            await self.app(scope, counted, guarded)
        except Exception:
            if started or not refused:
                raise
        if refused and not started:
            await JSONResponse({"detail": _MESSAGE}, status_code=413)(scope, receive, send)
