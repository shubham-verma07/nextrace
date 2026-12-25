"""Shared API helpers: time ranges, pagination, CSV/JSON export, ORM serialization."""
from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import HTTPException, Query
from fastapi.responses import Response, StreamingResponse

RANGES = {
    "15m": 15 * 60, "30m": 30 * 60, "1h": 3600, "3h": 3 * 3600, "6h": 6 * 3600, "12h": 12 * 3600,
    "24h": 86400, "48h": 2 * 86400, "7d": 7 * 86400, "30d": 30 * 86400, "90d": 90 * 86400,
}


class TimeRange:
    def __init__(
        self,
        range: str = Query("1h", description="15m|30m|1h|3h|6h|12h|24h|48h|7d|30d|custom"),
        start: datetime | None = Query(None),
        end: datetime | None = Query(None),
    ):
        now = datetime.now(timezone.utc)
        if start or end or range == "custom":
            if not start:
                raise HTTPException(400, "start is required for a custom range")
            self.end = (end or now).astimezone(timezone.utc) if (end or now).tzinfo else (end or now).replace(tzinfo=timezone.utc)
            self.start = start.astimezone(timezone.utc) if start.tzinfo else start.replace(tzinfo=timezone.utc)
        else:
            if range not in RANGES:
                raise HTTPException(400, f"Unknown range {range}")
            self.end = now
            self.start = now - timedelta(seconds=RANGES[range])
        if self.start >= self.end:
            raise HTTPException(400, "start must be before end")
        if self.end - self.start > timedelta(days=400):
            raise HTTPException(400, "Range too large (max 400 days)")


def to_dict(obj, exclude: set[str] | None = None) -> dict:
    exclude = exclude or set()
    return {c.name: getattr(obj, c.name) for c in obj.__table__.columns if c.name not in exclude}


def _cell(v: Any) -> Any:
    if isinstance(v, datetime):
        return v.isoformat()
    if isinstance(v, (list, dict)):
        return json.dumps(v, default=str) if isinstance(v, dict) else ";".join(str(x) for x in v)
    return v


def csv_response(rows: list[dict], filename: str, columns: list[str] | None = None) -> Response:
    columns = columns or (list(rows[0].keys()) if rows else [])
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(columns)
    for r in rows:
        w.writerow([_sanitize(_cell(r.get(c))) for c in columns])
    return StreamingResponse(
        iter([buf.getvalue()]), media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


def _sanitize(v: Any) -> Any:
    """Prevent CSV formula injection when exports are opened in spreadsheets."""
    if isinstance(v, str) and v[:1] in ("=", "+", "-", "@", "\t", "\r") and not _is_number(v):
        return "'" + v
    return v


def _is_number(v: str) -> bool:
    try:
        float(v)
        return True
    except ValueError:
        return False


def json_response(data: Any, filename: str) -> Response:
    return Response(
        content=json.dumps(data, default=str, indent=2), media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


def page_params(page: int = Query(1, ge=1), page_size: int = Query(50, ge=1, le=500)) -> tuple[int, int]:
    return page, page_size
