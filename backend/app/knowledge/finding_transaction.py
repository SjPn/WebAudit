"""Match findings to persisted HTTP transactions."""

from __future__ import annotations

from typing import Any
from urllib.parse import quote, unquote

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.storage.models import HttpTransaction


def _url_matches(tx_url: str, ev_url: str, payload: str | None) -> bool:
  if not tx_url or not ev_url:
    return False
  if ev_url.split("?", 1)[0] not in tx_url and tx_url.split("?", 1)[0] not in ev_url:
    return False
  if not payload:
    return True
  raw = payload
  for variant in (raw, quote(raw, safe=""), unquote(raw)):
    if variant and variant in tx_url:
      return True
  if payload in (tx_url or ""):
    return True
  return False


async def find_transaction_for_finding(
  db: AsyncSession,
  scan_id: str,
  ev: dict[str, Any],
  *,
  limit: int = 500,
) -> HttpTransaction | None:
  if not scan_id:
    return None
  url = str(ev.get("request_url") or ev.get("url") or "").strip()
  payload = str(ev.get("payload") or ev.get("payload_used") or "").strip() or None
  if not url:
    return None

  result = await db.execute(
    select(HttpTransaction)
    .where(HttpTransaction.scan_id == scan_id)
    .order_by(HttpTransaction.created_at.desc())
    .limit(limit)
  )
  rows = list(result.scalars().all())
  for tx in rows:
    if _url_matches(tx.request_url or "", url, payload):
      return tx
  # Fallback: same path without payload match
  for tx in rows:
    if _url_matches(tx.request_url or "", url, None):
      return tx
  return None
