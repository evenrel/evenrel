import asyncio
import inspect
import json
import sys

from evenrel import AsyncClient, Client, EvenRelError


async def resolve(value):
    return await value if inspect.isawaitable(value) else value


async def exercise():
    config = json.load(sys.stdin)
    client_type = AsyncClient if sys.argv[1] == "async" else Client
    client = client_type(
        issuer=config["Issuer"], server_url=config["Endpoint"], client_id=config["ClientID"],
        api_key=config["APIKey"], jwks_url=config["Endpoint"] + "/.well-known/jwks.json",
    )
    token = config["Token"]
    identity = await resolve(client.verify_access_token(token))
    if identity.type != "user" or identity.member_id != config["MemberID"]:
        raise ValueError("unexpected identity")
    read = {
        "subject": {"token": token}, "action": "self:read",
        "resource": {"id": identity.member_id, "type": "member", "space_id": config["SpaceID"]},
    }
    first = await resolve(client.check(read))
    allowed, denied = await resolve(client.batch_check([read, {**read, "action": "missing:read"}]))
    if (
        first.decision != "allow" or allowed.decision != "allow" or first.decision_id == allowed.decision_id
        or denied.decision != "deny" or denied.deny_code != "UNKNOWN_PERMISSION"
    ):
        raise ValueError("unexpected decisions")
    for expected in (503, 401):
        try:
            await resolve(client.check(read))
        except EvenRelError as exc:
            if exc.status != expected:
                raise
        else:
            raise ValueError("unexpected success")
    sys.stdout.write(denied.decision_id)


if __name__ == "__main__":
    try:
        asyncio.run(exercise())
    except Exception:
        sys.exit("The Python SDK did not observe the expected live decisions.")
