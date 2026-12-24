"""A 2025-06-18 client and a 2026-07-28 client, both through the OAuth proxy."""

import asyncio

from tests.conftest import ALICE, BASE_URL, BOB
from veneto_mcp.testing import SignInFlow, call_tool, mcp_call, mcp_post

MODERN = "2026-07-28"


async def _token(client, provider, user=ALICE):
    provider.next_claims = {"id": user}
    return (await SignInFlow(client).connect())["access_token"]


async def test_modern_client_discovers(client, provider):
    token = await _token(client, provider)

    found = await mcp_call(client, token, "server/discover", mcp_era="modern")

    assert MODERN in found["supportedVersions"]
    assert found["resultType"] == "complete"
    assert found["ttlMs"] == 0
    assert found["cacheScope"] == "private"
    # Nothing to subscribe to: no client should hold a stream open.
    assert found["capabilities"]["tools"] == {"listChanged": False}
    assert found["instructions"] == "Test tools."


async def test_modern_client_lists_and_calls(client, provider):
    token = await _token(client, provider)

    # No `initialize` first: each request stands alone.
    listed = await mcp_call(client, token, "tools/list", mcp_era="modern")
    assert [t["name"] for t in listed["tools"]] == ["whoami"]
    assert listed["resultType"] == "complete"
    assert listed["ttlMs"] == 0
    # What a caller sees depends on who they are: never a shared cache.
    assert listed["cacheScope"] == "private"

    result = await call_tool(client, token, "whoami", mcp_era="modern")
    assert result["resultType"] == "complete"
    assert result["isError"] is False
    assert result["structuredContent"] == {"user": ALICE}


async def test_modern_client_without_token_is_401(client):
    metadata = f'resource_metadata="{BASE_URL}/.well-known/oauth-protected-resource/mcp"'
    for method in ("server/discover", "tools/list"):
        legacy = await mcp_post(client, None, method)
        modern = await mcp_post(client, None, method, mcp_era="modern")
        assert modern.status_code == legacy.status_code == 401
        challenge = modern.headers["www-authenticate"]
        assert challenge == legacy.headers["www-authenticate"]
        assert challenge.startswith("Bearer")
        assert metadata in challenge
    garbage = await mcp_post(client, "not-a-token", "tools/list", mcp_era="modern")
    assert garbage.status_code == 401
    assert metadata in garbage.headers["www-authenticate"]


async def test_legacy_client_still_works(client, provider):
    token = await _token(client, provider)

    hello = await mcp_call(
        client,
        token,
        "initialize",
        {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "old", "version": "1"},
        },
    )
    assert hello["protocolVersion"] == "2025-06-18"
    assert hello["serverInfo"]["name"] == "test"

    listed = await mcp_call(client, token, "tools/list")
    assert [t["name"] for t in listed["tools"]] == ["whoami"]
    # None of the 2026-07-28 fields reach an old client.
    assert not {"resultType", "ttlMs", "cacheScope"} & set(listed)
    result = await call_tool(client, token, "whoami")
    assert result["isError"] is False
    assert result["structuredContent"] == {"user": ALICE}


async def test_principal_is_per_request(client, provider, remote):
    """No session to hang an identity on: each request's principal comes from its own token.

    The two calls are held until both are inside the tool, so anything shared between requests
    ("the last token seen") would answer both with the same user."""
    both_inside = asyncio.Barrier(2)

    @remote.server.tool()
    async def whoami_together() -> dict:
        async with asyncio.timeout(5):
            await both_inside.wait()
        return {"user": await remote.principal()}

    alice = await _token(client, provider, ALICE)
    bob = await _token(client, provider, BOB)

    # Both orders of arrival.
    for first, second in (((alice, ALICE), (bob, BOB)), ((bob, BOB), (alice, ALICE))):
        answers = await asyncio.gather(
            call_tool(client, first[0], "whoami_together", mcp_era="modern"),
            call_tool(client, second[0], "whoami_together", mcp_era="modern"),
        )
        assert [a["structuredContent"] for a in answers] == [
            {"user": first[1]},
            {"user": second[1]},
        ]

    # And one after the other, so nothing is remembered from the previous request either.
    for token, user in ((alice, ALICE), (bob, BOB), (alice, ALICE)):
        result = await call_tool(client, token, "whoami", mcp_era="modern")
        assert result["structuredContent"] == {"user": user}
