import asyncio
import inspect
import json
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from evenrel import AsyncClient, Client, EvenRelError


ALLOW = {"decision": "allow", "decision_id": "dec_1", "policy_version": "4"}
DENY = {"decision": "deny", "decision_id": "dec_2", "policy_version": "4", "deny_code": "UNKNOWN_PERMISSION"}
READ = {"subject": {"token": secrets.token_urlsafe()}, "action": "self:read", "resource": {"type": "member", "id": "mem_1"}}


def resolve(value):
    return asyncio.run(value) if inspect.isawaitable(value) else value


def signing_key(kid, issuer):
    private = ec.generate_private_key(ec.SECP256R1())
    jwk = json.loads(jwt.algorithms.ECAlgorithm.to_jwk(private.public_key()))
    jwk.update({"kid": kid, "alg": "ES256", "use": "sig"})

    def sign(claims=None, header=None):
        now = int(time.time())
        values = {
            "sub": "mem_1", "mid": "mem_1", "typ": "agent", "jti": secrets.token_hex(),
            "iat": now, "exp": now + 90, "iss": issuer, "aud": ["test-app"],
        }
        values.update(claims or {})
        return jwt.encode(
            values, private, algorithm="ES256", headers={"typ": "at+jwt", "kid": kid, **(header or {})}
        )

    return jwk, sign


@pytest.fixture(params=[Client, AsyncClient])
def live(request):
    key = secrets.token_urlsafe()
    state = SimpleNamespace(records=[], keys=[], status=200, reply={"data": ALLOW}, media="application/json")

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            state.records.append((self.path, not self.headers.get("Authorization")))
            self.send_response(200)
            self.send_header("Content-Type", "application/jwk-set+json")
            self.end_headers()
            self.wfile.write(json.dumps({"keys": state.keys}).encode())

        def do_POST(self):
            data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            state.records.append((self.path, self.headers.get("Authorization") == "Bearer " + key, "requests" in data))
            self.send_response(state.status)
            self.send_header("Content-Type", state.media)
            self.send_header("Location", "/unexpected")
            self.end_headers()
            reply = state.reply if isinstance(state.reply, str) else json.dumps(state.reply)
            self.wfile.write(reply.encode())

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        thread.start()
        state.issuer = f"http://127.0.0.1:{server.server_port}"
        state.client = request.param(issuer=state.issuer, client_id="test-app", api_key=key, server_url=state.issuer)
        try:
            yield state
        finally:
            server.shutdown()
            thread.join()


def test_live_decisions_in_order(live):
    assert resolve(live.client.check(READ)).decision == "allow"
    live.reply = {"data": DENY}
    assert resolve(live.client.check(READ)).deny_code == "UNKNOWN_PERMISSION"
    live.reply = {"data": [DENY, ALLOW]}
    results = resolve(live.client.batch_check([{**READ, "action": "missing:read"}, READ]))
    assert [r.decision_id for r in results] == ["dec_2", "dec_1"]
    assert live.records == [
        ("/server/v1/authz/check", True, False), ("/server/v1/authz/check", True, False),
        ("/server/v1/authz/batch-check", True, True),
    ]


def test_redirect_and_errors_never_replay_or_disclose(live):
    live.reply = {"message": READ["subject"]["token"]}
    for status in (307, 401, 403, 429, 503):
        live.status = status
        with pytest.raises(EvenRelError) as rejected:
            resolve(live.client.check(READ))
        assert rejected.value.code == "HTTP_ERROR" and rejected.value.status == status
        assert READ["subject"]["token"] not in str(rejected.value)
    assert len(live.records) == 5


def test_ambiguous_success_and_partial_batch_fail_closed(live):
    for value in [
        {"data": {**ALLOW, "deny_code": "DENIED"}}, {"data": {**ALLOW, "decision_id": ""}},
        {"data": {**ALLOW, "policy_version": 4}}, {"data": {**DENY, "deny_code": ""}},
        {"data": ALLOW, "error": {}}, {"data": {**ALLOW, "extra": True}},
        '{"data":{"decision":"deny","decisi\\u006fn":"allow","decision_id":"dec","policy_version":"1"}}',
        "{", "[]", " " * (1 << 20) + json.dumps({"data": ALLOW}),
    ]:
        live.reply = value
        with pytest.raises(EvenRelError, match="UNAVAILABLE"):
            resolve(live.client.check(READ))
    for data in [[ALLOW], None, [ALLOW, {}], [DENY, ALLOW, ALLOW]]:
        live.reply = {"data": data}
        with pytest.raises(EvenRelError, match="UNAVAILABLE"):
            resolve(live.client.batch_check([READ, READ]))
    live.reply, live.media = {"data": ALLOW}, "text/html"
    with pytest.raises(EvenRelError, match="UNAVAILABLE"):
        resolve(live.client.check(READ))


def test_invalid_input_never_sent(live):
    for client_id, key in [(None, "demo"), ("demo", 4), ("demo", "a\nb")]:
        with pytest.raises(EvenRelError, match="INVALID_REQUEST"):
            type(live.client)(issuer=live.issuer, client_id=client_id, api_key=key, server_url=live.issuer)
    for bad in [
        "http://example.test", "https://person@example.test", "https://example.test/path?key=value",
        "https://example.test/\n", "https://[bad",
    ]:
        with pytest.raises(EvenRelError, match="INVALID_REQUEST"):
            type(live.client)(issuer=live.issuer, client_id="test-app", api_key="test", server_url=bad)
    for item in [
        {}, {**READ, "grants": []}, {**READ, "subject": {}}, {**READ, "subject": {"user_id": "usr_1"}},
        {**READ, "subject": {"member_id": "mem_1", "token": "test"}}, {**READ, "action": "z" * 65536},
    ]:
        with pytest.raises(EvenRelError, match="INVALID_REQUEST"):
            resolve(live.client.check(item))
    for items in [[], [READ] * 101, [READ, {}]]:
        with pytest.raises(EvenRelError, match="INVALID_REQUEST"):
            resolve(live.client.batch_check(items))
    assert not live.records


def test_rotation_and_unknown_key_cooldown(live):
    first, sign = signing_key("first", live.issuer)
    second, rotate = signing_key("second", live.issuer)
    live.keys = [first]
    token = sign()
    assert resolve(live.client.verify_access_token(token)).member_id == "mem_1"
    assert resolve(live.client.verify_access_token(sign())).type == "agent"
    live.keys = [second]
    assert resolve(live.client.verify_access_token(rotate())).subject == "mem_1"
    with pytest.raises(EvenRelError, match="INVALID_TOKEN"):
        resolve(live.client.verify_access_token(token))
    assert live.records == [("/.well-known/jwks.json", True)] * 2


def test_invalid_token_profiles(live):
    jwk, sign = signing_key("issuer", live.issuer)
    _, other = signing_key("issuer", live.issuer)
    live.keys = [jwk]
    for token in ["invalid", "a.b.c", sign(header={"typ": "JWT"})]:
        with pytest.raises(EvenRelError, match="INVALID_TOKEN"):
            resolve(live.client.verify_access_token(token))
    assert not live.records
    for claims in [
        {"iss": "https://other.example.test"}, {"aud": "other"}, {"aud": ["test-app", "other"]},
        {"exp": 1}, {"iat": 9_000_000_000}, {"nbf": 9_000_000_000}, {"exp": None},
        {"iat": None}, {"jti": None}, {"sub": ""}, {"mid": "mem_2"}, {"typ": "application"},
    ]:
        with pytest.raises(EvenRelError, match="INVALID_TOKEN"):
            resolve(live.client.verify_access_token(sign(claims)))
    with pytest.raises(EvenRelError, match="INVALID_TOKEN"):
        resolve(live.client.verify_access_token(other()))
    assert len(live.records) == 1


def test_unusable_key_sets(live):
    jwk, sign = signing_key("issuer", live.issuer)
    token = sign()
    for keys in [
        [], [jwk, jwk], [{**jwk, "d": "invalid"}], [{**jwk, "use": "enc"}],
        [{**jwk, "alg": "ES384"}], [{**jwk, "x": "invalid"}], [{**jwk, "key_ops": ["sign"]}], [jwk] * 33,
    ]:
        live.keys = keys
        with pytest.raises(EvenRelError, match="UNAVAILABLE"):
            resolve(live.client.verify_access_token(token))
