from fastapi import HTTPException, Request, status


async def read_bounded_body(request: Request, max_bytes: int) -> bytes:
    """Read a body with a byte limit even when the client omits Content-Length."""
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > max_bytes:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail={
                    "code": "payload_too_large",
                    "detail": f"Request body exceeds maximum size of {max_bytes} bytes.",
                    "max_bytes": max_bytes,
                },
            )
        body.extend(chunk)
    return bytes(body)
