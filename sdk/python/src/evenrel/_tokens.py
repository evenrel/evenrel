import re
from dataclasses import dataclass
from typing import Any, cast

import jwt
from jwt.utils import base64url_decode

from ._http import EvenRelError, json_object, send, text


@dataclass(frozen=True)
class Identity:
    subject: str
    member_id: str | None
    type: str
    expires_at: int


class SigningKeys(jwt.PyJWKClient):
    def fetch_data(self) -> dict[str, Any]:
        # Use the same bounded transport as authorization, without its key.
        # Reject the entire set if a key is ambiguous or unusable.
        try:
            data = send(self.uri, {"Accept": "application/json"})
            if not isinstance(data.get("keys"), list):
                raise EvenRelError("UNAVAILABLE")
            keys = cast(list[dict[str, Any]], data["keys"])
            if not 1 <= len(keys) <= 32:
                raise EvenRelError("UNAVAILABLE")
            seen: set[str] = set()
            for key in keys:
                kid = key["kid"]
                if (
                    not text(kid) or len(kid) > 128 or kid in seen or "d" in key
                    or key["alg"] != "ES256" or key["use"] != "sig"
                    or key["crv"] != "P-256" or key["kty"] != "EC"
                    or key.get("key_ops", ["verify"]) != ["verify"]
                ):
                    raise EvenRelError("UNAVAILABLE")
                jwt.PyJWK.from_dict(key)
                seen.add(kid)
            return data
        except (EvenRelError, jwt.PyJWTError, ValueError, TypeError, KeyError, AttributeError):
            raise EvenRelError("UNAVAILABLE") from None


def verify(keys: SigningKeys, token: str, issuer: str, client_id: str) -> Identity:
    try:
        if len(token) > 16384 or not re.fullmatch(r"[\w-]+\.[\w-]+\.[\w-]+", token, re.ASCII):
            raise EvenRelError("INVALID_TOKEN")
        header, payload, _ = token.split(".")
        fields = json_object(base64url_decode(header.encode()))
        json_object(base64url_decode(payload.encode()))
        kid = fields["kid"]
        if (
            not text(kid) or len(kid) > 128 or fields["alg"] != "ES256"
            or fields["typ"] != "at+jwt" or "crit" in fields or "b64" in fields
        ):
            raise EvenRelError("INVALID_TOKEN")
        key = keys.get_signing_key(kid)
        claims = jwt.decode(
            token, key, algorithms=["ES256"], issuer=issuer, audience=client_id,
            options={"require": ["sub", "exp", "iat", "jti", "typ"]},
        )
        audience = claims["aud"]
        subject, kind, member = claims["sub"], claims["typ"], claims.get("mid")
        if (
            not text(subject) or not text(claims["jti"]) or kind not in ("user", "agent")
            or ("mid" in claims and not text(member)) or (kind == "agent" and member != subject)
            or (audience != client_id and audience != [client_id])
            or any(type(claims[name]) is not int for name in ("iat", "exp", "nbf") if name in claims)
        ):
            raise EvenRelError("INVALID_TOKEN")
        return Identity(subject, member, kind, claims["exp"])
    except (jwt.PyJWTError, ValueError, TypeError, KeyError, RecursionError, OverflowError):
        raise EvenRelError("INVALID_TOKEN") from None
