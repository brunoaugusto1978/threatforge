"""Keeps the Public Suffix List current without a new version of ThreatForge.

A worker downloads it once a week from publicsuffix.org and stores it. Every process starts to
use the stored one in a few minutes. Nothing about this installation is sent. Without network,
or with an answer that does not look right, the last good list stays; the first one is the copy
that comes with ThreatForge.
"""
from __future__ import annotations

import hashlib
import logging
import time
from datetime import timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import config
from app.brand import public_suffix
from app.models import PublicSuffixList, utcnow

LOG = logging.getLogger("threatforge.public_suffix")
URL = "https://publicsuffix.org/list/public_suffix_list.dat"
EVERY, RETRY = timedelta(days=7), timedelta(days=1)
MAX_BYTES = 3_000_000
REFRESH_SECONDS = 600
# Endings that will not disappear. Without them, the file is not the list.
_EXPECTED = {"com", "org", "com.br", "gov.br", "sp.gov.br", "co.uk", "com.mx", "github.io"}
_MARKS = ("===BEGIN ICANN DOMAINS===", "===END ICANN DOMAINS===",
          "===BEGIN PRIVATE DOMAINS===", "===END PRIVATE DOMAINS===")
_state: dict = {"digest": None, "at": None}


def check(text: str) -> None:
    """``ValueError`` when the text cannot replace the list in use."""
    rules = public_suffix.parse(text)
    if any(mark not in text for mark in _MARKS) or not _EXPECTED <= rules:
        raise ValueError("incomplete")
    if len(rules) < 0.9 * len(public_suffix.bundled()):
        raise ValueError("too_small")


def download() -> str:
    import httpx
    body = bytearray()
    with httpx.stream("GET", URL, timeout=30.0, follow_redirects=False,
                      headers={"User-Agent": "ThreatForge (open-source CTI)"}) as answer:
        if answer.status_code != 200:
            raise ValueError("no_valid_answer")
        for chunk in answer.iter_bytes():
            body += chunk
            if len(body) > MAX_BYTES:
                raise ValueError("too_big")
    return body.decode("utf-8")


def update(session_factory) -> str:
    """Called several times a day by a worker. Works only when a week has passed."""
    if not config.PUBLIC_SUFFIX_UPDATES:
        return "off"
    with session_factory() as db:
        due = db.scalar(select(PublicSuffixList.next_check_at).where(PublicSuffixList.id == 1))
    if due is not None and (due if due.tzinfo else due.replace(tzinfo=timezone.utc)) > utcnow():
        return "current"
    text, result = None, "updated"
    try:
        text = download()
        check(text)
    except Exception as exc:
        text, result = None, "failed"
        LOG.warning("public suffix list not updated error_type=%s", type(exc).__name__)
    with session_factory() as db:
        row = db.get(PublicSuffixList, 1)
        if row is None:
            row = PublicSuffixList(id=1)
            db.add(row)
        row.next_check_at = utcnow() + (EVERY if text else RETRY)
        if text:
            row.content, row.digest = text, hashlib.sha256(text.encode("utf-8")).hexdigest()
            row.updated_at = utcnow()
        db.commit()
    return result


def use_latest(db: Session) -> None:
    """Make this process use the stored list. Cheap: asks the database every few minutes."""
    now = time.monotonic()
    if _state["at"] is not None and now - _state["at"] < REFRESH_SECONDS:
        return
    digest = db.scalar(select(PublicSuffixList.digest).where(PublicSuffixList.id == 1))
    if digest != _state["digest"]:
        text = db.scalar(select(PublicSuffixList.content).where(PublicSuffixList.id == 1)) if digest else None
        public_suffix.use(public_suffix.parse(text) if text else None)
    _state.update(digest=digest, at=now)
