import pytest
from fastmcp import Client

from tests.conftest import make_rt


SECRET = "test-confirmation-secret-123456789"


@pytest.fixture
def auth_env(tmp_path, monkeypatch):
    rt = make_rt(tmp_path)

    from mcp_server.server import mcp

    secret_file = tmp_path / "confirm_secret"
    secret_file.write_text(SECRET)

    monkeypatch.setenv(
        "NETASSIST_CONFIRM_SECRET_FILE",
        str(secret_file),
    )

    return rt, mcp


async def call_confirm(server, token, secret):
    async with Client(server) as client:
        result = await client.call_tool(
            "confirm_action",
            {
                "token": token,
                "agent_secret": secret,
            },
        )

    return result.structured_content


async def test_wrong_credential_is_rejected(auth_env):
    _, server = auth_env

    result = await call_confirm(
        server,
        "invalid-token",
        "wrong-secret",
    )

    assert result["ok"] is False
    assert result["error"] == "unauthorized"


async def test_empty_credential_is_rejected(auth_env):
    _, server = auth_env

    result = await call_confirm(
        server,
        "invalid-token",
        "",
    )

    assert result["ok"] is False
    assert result["error"] == "unauthorized"


async def test_valid_credential_reaches_token_validation(auth_env):
    _, server = auth_env

    result = await call_confirm(
        server,
        "invalid-token",
        SECRET,
    )

    assert result["ok"] is False
    assert result["error"] == "unknown or expired confirmation token"


async def test_valid_credential_confirms_pending_action(auth_env):
    rt, server = auth_env

    preview = rt.services.call(
        "block_ip",
        ip="172.30.0.64/26",
    )

    assert preview["needs_confirmation"] is True

    result = await call_confirm(
        server,
        preview["confirmation_token"],
        SECRET,
    )

    assert result["ok"] is True
    assert result["confirmed_by_human"] is True
    assert rt.services.get_firewall_rules()["assistant_rule_count"] == 1
