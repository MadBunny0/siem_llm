"""Private opt-in binary-bounded input for the fixed lab collector report."""

import hmac
import re
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from sqlalchemy.orm import Session
from starlette.requests import ClientDisconnect

from app.db import get_db
from app.services.triage_artifacts import MAX_REPORT_BYTES, signed_receiver_settings
from app.services.triage_report_receiver import receive_report, sign_report

router = APIRouter()
_SIGNATURE = re.compile(r"v1=[0-9a-f]{64}", re.ASCII)
_SIZE = re.compile(r"[0-9]{1,5}", re.ASCII)


def _reject(code: int) -> HTTPException:
    return HTTPException(code, "Отчёт Трианжа не принят.", headers={"Cache-Control": "no-store"})


async def _verified_payload(request: Request) -> tuple[bytes, str]:
    receiver = signed_receiver_settings()
    # Never infer TLS from a request header. If a private TLS proxy is
    # used, the ASGI server must trust only that configured proxy.
    if receiver is None or request.scope.get("scheme") != "https":
        raise _reject(404)
    signatures = request.headers.getlist("x-siem-triage-signature")
    if len(signatures) != 1 or not _SIGNATURE.fullmatch(signatures[0]):
        raise _reject(403)
    content_types = request.headers.getlist("content-type")
    if (len(content_types) != 1 or content_types[0].lower() != "application/json"
            or "content-encoding" in request.headers):
        raise _reject(415)
    lengths = request.headers.getlist("content-length")
    if lengths and (len(lengths) != 1 or not _SIZE.fullmatch(lengths[0])):
        raise _reject(400)
    size = int(lengths[0]) if lengths else None
    if size is not None and not 0 < size <= MAX_REPORT_BYTES:
        raise _reject(413)
    body = bytearray()
    try:
        async for chunk in request.stream():
            if len(body) + len(chunk) > MAX_REPORT_BYTES:
                raise _reject(413)
            body.extend(chunk)
    except ClientDisconnect:
        raise _reject(400) from None
    if not body or (size is not None and size != len(body)):
        raise _reject(400)
    raw = bytes(body)
    agent_id, key = receiver
    if not hmac.compare_digest(signatures[0], sign_report(raw, agent_id=agent_id, key=key)):
        raise _reject(403)
    return raw, agent_id


@router.post("/internal/triage-report", include_in_schema=False, status_code=204)
def return_triage_report(
    payload: Annotated[tuple[bytes, str], Depends(_verified_payload)], db: Session = Depends(get_db),
) -> Response:
    raw, agent_id = payload
    status = receive_report(db, raw=raw, agent_id=agent_id)
    if status != 204:
        raise _reject(status)
    return Response(status_code=204, headers={"Cache-Control": "no-store"})
