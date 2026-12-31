"""Wait out a busy LLM endpoint instead of failing the call."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Mapping
from typing import Any

import httpx

logger = logging.getLogger("zidonghua-shentou.llm.retry")

RETRY_STATUSES = frozenset({429, 500, 502, 503, 504, 529})
ATTEMPTS = 4
# A longer wait than this means a quota, not a busy minute.
MAX_WAIT_S = 30.0


async def post_with_retry(client: httpx.AsyncClient, path: str, payload: dict[str, Any]) -> httpx.Response:
    """POST, retrying rate limits, overload and refused connections.

    The agent loop stops using the model after three failed calls in a row.
    Three 429s arrive within a second, so one busy moment took the model out
    of the whole scan.
    """
    for attempt in range(1, ATTEMPTS + 1):
        try:
            response = await client.post(path, json=payload)
        except httpx.ConnectError:
            if attempt == ATTEMPTS:
                raise
            wait = 2.0 ** (attempt - 1)
            logger.warning("LLM endpoint busy (connection failed), retrying in %.0fs", wait)
            await asyncio.sleep(wait)
        else:
            if not await waited_out(attempt, response.status_code, response.headers, response.text):
                return response
    raise AssertionError("unreachable")


async def waited_out(attempt: int, status: int | None, headers: Mapping[str, str], text: str) -> bool:
    """Wait if the answer says busy. False when another try is pointless."""
    if attempt >= ATTEMPTS or status not in RETRY_STATUSES or "insufficient_quota" in text:
        return False
    wait = _retry_after(headers) or 2.0 ** (attempt - 1)
    if wait > MAX_WAIT_S:
        return False
    logger.warning("LLM endpoint busy (HTTP %s), retrying in %.0fs", status, wait)
    await asyncio.sleep(wait)
    return True


def _retry_after(headers: Mapping[str, str]) -> float | None:
    """Seconds from Retry-After, or None when absent or given as a date."""
    try:
        return max(0.0, float(headers.get("retry-after", "")))
    except ValueError:
        return None
