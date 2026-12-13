import asyncio
from collections.abc import Mapping, Sequence
from typing import Any

from pydantic import ValidationError

from ._generated import BatchCheckBody, BatchCheckOutputBody, CheckBody, CheckDecision, CheckOutputBody
from ._http import EvenRelError, endpoint, send, send_async, text
from ._tokens import Identity, SigningKeys, verify


def _check(value: Mapping[str, object]) -> CheckBody:
    try:
        request = CheckBody.model_validate(value, strict=True)
    except ValidationError:
        raise EvenRelError("INVALID_REQUEST") from None
    subject, resource = request.subject, request.resource
    if (
        request.model_fields_set & {"roles", "grants"}
        or not request.action.strip() or not resource.id.strip() or not resource.type.strip()
        or any(not item.strip() for item in (
            subject.token, subject.member_id, subject.user_id,
            resource.space_id, resource.group_id, resource.owner_member_id,
        ) if item is not None)
        or (subject.token and (subject.member_id or subject.user_id))
        or not (subject.token or subject.member_id or (subject.user_id and resource.space_id))
    ):
        raise EvenRelError("INVALID_REQUEST")
    return request


def _encode(request: CheckBody | BatchCheckBody) -> bytes:
    data = request.model_dump_json(exclude_none=True).encode()
    if len(data) > (65536 if isinstance(request, CheckBody) else 262144):
        raise EvenRelError("INVALID_REQUEST")
    return data


def _batch(items: Sequence[Mapping[str, object]]) -> bytes:
    if not 1 <= len(items) <= 100:
        raise EvenRelError("INVALID_REQUEST")
    return _encode(BatchCheckBody(requests=[_check(item) for item in items]))


def _decision(value: CheckDecision) -> CheckDecision:
    if value.decision_id.strip() and value.policy_version.strip():
        if value.decision == "allow" and "deny_code" not in value.model_fields_set:
            return value
        if value.decision == "deny" and value.deny_code and value.deny_code.strip():
            return value
    raise EvenRelError("UNAVAILABLE")


def _single_response(body: dict[str, Any]) -> CheckDecision:
    try:
        return _decision(CheckOutputBody.model_validate(body, strict=True).data)
    except ValidationError:
        raise EvenRelError("UNAVAILABLE") from None


def _batch_response(body: dict[str, Any], expected: int) -> list[CheckDecision]:
    try:
        results = BatchCheckOutputBody.model_validate(body, strict=True).data
    except ValidationError:
        raise EvenRelError("UNAVAILABLE") from None
    if results is None or len(results) != expected:
        raise EvenRelError("UNAVAILABLE")
    return [_decision(item) for item in results]


class _Base:
    def __init__(
        self, *, issuer: str, client_id: str, server_url: str, api_key: str, jwks_url: str | None = None
    ):
        if not text(client_id) or not text(api_key) or any(not 33 <= ord(ch) <= 126 for ch in api_key):
            raise EvenRelError("INVALID_REQUEST")
        self._issuer = endpoint(issuer)
        self._client_id = client_id
        self._base = endpoint(server_url).rstrip("/") + "/server/v1/authz/"
        self._headers = {
            "Authorization": f"Bearer {api_key}", "Accept": "application/json", "Content-Type": "application/json"
        }
        if jwks_url is None:
            jwks_url = issuer.rstrip("/") + "/.well-known/jwks.json"
        self._keys = SigningKeys(endpoint(jwks_url), lifespan=300, cooldown_duration=1)


class Client(_Base):
    def verify_access_token(self, token: str) -> Identity:
        return verify(self._keys, token, self._issuer, self._client_id)

    def check(self, request: Mapping[str, object]) -> CheckDecision:
        return _single_response(send(self._base + "check", self._headers, _encode(_check(request))))

    def batch_check(self, requests: Sequence[Mapping[str, object]]) -> list[CheckDecision]:
        return _batch_response(send(self._base + "batch-check", self._headers, _batch(requests)), len(requests))


class AsyncClient(_Base):
    async def verify_access_token(self, token: str) -> Identity:
        return await asyncio.to_thread(verify, self._keys, token, self._issuer, self._client_id)

    async def check(self, request: Mapping[str, object]) -> CheckDecision:
        body = await send_async(self._base + "check", self._headers, _encode(_check(request)))
        return _single_response(body)

    async def batch_check(self, requests: Sequence[Mapping[str, object]]) -> list[CheckDecision]:
        expected = len(requests)
        body = await send_async(self._base + "batch-check", self._headers, _batch(requests))
        return _batch_response(body, expected)
