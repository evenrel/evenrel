import json
from typing import Any, NoReturn, cast
from urllib.parse import urlsplit

import httpx


class EvenRelError(Exception):
    def __init__(self, code: str, status: int | None = None):
        self.code = code
        self.status = status
        super().__init__(code if status is None else f"{code} ({status})")


def text(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def endpoint(value: str) -> str:
    if not text(value):
        raise EvenRelError("INVALID_REQUEST")
    try:
        url = urlsplit(value)
        loopback = url.scheme == "http" and url.hostname in {"127.0.0.1", "::1"}
        if (
            not url.hostname
            or (url.scheme != "https" and not loopback)
            or url.port == 0
            or url.username is not None
            or any(c in "?#\\" or c.isspace() or not c.isprintable() for c in value)
        ):
            raise EvenRelError("INVALID_REQUEST")
    except (ValueError, TypeError, AttributeError):
        raise EvenRelError("INVALID_REQUEST") from None
    return value


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    if len({key.casefold() for key, _ in pairs}) != len(pairs):
        raise ValueError("duplicate JSON name")
    return dict(pairs)


def _invalid_number(_: str) -> NoReturn:
    raise ValueError("non-finite JSON number")


def json_object(data: bytes) -> dict[str, Any]:
    result: object = json.loads(
        data.decode("utf-8"), object_pairs_hook=_unique_object, parse_constant=_invalid_number
    )
    if not isinstance(result, dict):
        raise ValueError("expected a JSON object")
    return cast(dict[str, Any], result)


def check_response(response: httpx.Response, *, jwks: bool = False) -> None:
    if response.status_code != 200:
        raise EvenRelError("HTTP_ERROR", response.status_code)
    media = response.headers.get("content-type", "").partition(";")[0].strip().lower()
    if media != "application/json" and not (jwks and media == "application/jwk-set+json"):
        raise EvenRelError("UNAVAILABLE")


def append(data: bytearray, part: bytes) -> None:
    if len(data) + len(part) > 1 << 20:
        raise EvenRelError("UNAVAILABLE")
    data.extend(part)


def send(
    url: str, headers: dict[str, str], body: bytes | None = None
) -> dict[str, Any]:
    try:
        with httpx.stream(
            "GET" if body is None else "POST", url, headers=headers, content=body,
            timeout=5, follow_redirects=False, trust_env=False,
        ) as response:
            check_response(response, jwks=body is None)
            data = bytearray()
            for part in response.iter_bytes():
                append(data, part)
            return json_object(bytes(data))
    except (httpx.HTTPError, ValueError, RecursionError):
        raise EvenRelError("UNAVAILABLE") from None


async def send_async(url: str, headers: dict[str, str], body: bytes) -> dict[str, Any]:
    try:
        async with httpx.AsyncClient(timeout=5, follow_redirects=False, trust_env=False) as client:
            async with client.stream("POST", url, headers=headers, content=body) as response:
                check_response(response)
                data = bytearray()
                async for part in response.aiter_bytes():
                    append(data, part)
                return json_object(bytes(data))
    except (httpx.HTTPError, ValueError, RecursionError):
        raise EvenRelError("UNAVAILABLE") from None
