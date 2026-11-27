import base64
import json
from datetime import datetime, timezone

import httpx
import pytest

from py_home_connect import (
    AsyncHomeConnectClient,
    HobSessionTracker,
    HomeConnectAPIError,
    HomeConnectAuthError,
    HomeConnectClient,
    build_authorize_url,
    build_pkce_pair,
    is_hob_active,
    parse_hob_status,
    parse_power_level,
    parse_redirect_code,
)


def _fake_jwt(sub: str = "hc-user-1", exp: int = 9999999999) -> str:
    hdr = base64.urlsafe_b64encode(b'{"alg":"RS256"}').rstrip(b"=").decode()
    pay = base64.urlsafe_b64encode(json.dumps({"sub": sub, "exp": exp}).encode()).rstrip(b"=").decode()
    return f"{hdr}.{pay}.sig"


def test_pkce_and_redirect_parsing():
    verifier, challenge = build_pkce_pair()
    assert len(verifier) > 40
    assert "=" not in challenge
    url = build_authorize_url(code_challenge=challenge, state="st1")
    assert "code_challenge_method=S256" in url
    assert "hcauth%3A%2F%2Fauth%2Fprod" in url
    assert parse_redirect_code("hcauth://auth/prod?code=abc123&state=st1") == "abc123"
    assert parse_redirect_code("raw_code_42") == "raw_code_42"
    with pytest.raises(HomeConnectAuthError):
        parse_redirect_code("hcauth://auth/prod?error=access_denied&error_description=Cancelled")


def test_sync_client_oauth_and_appliances():
    jwt = _fake_jwt()

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url.endswith("/security/oauth/token"):
            body = request.content.decode()
            assert "grant_type=authorization_code" in body
            return httpx.Response(200, json={"access_token": jwt, "refresh_token": "ref1", "expires_in": 86400})
        if url.endswith("/api/homeappliances"):
            assert request.headers["Authorization"] == f"Bearer {jwt}"
            return httpx.Response(
                200,
                json={
                    "data": {
                        "homeappliances": [
                            {
                                "haId": "012345678901234567",
                                "name": "Hob",
                                "brand": "Bosch",
                                "type": "Hob",
                                "enumber": "PVS631HC1E/01",
                                "vib": "PVS631HC1E",
                                "connected": True,
                            }
                        ]
                    }
                },
            )
        if url.endswith("/api/homeappliances/012345678901234567/programs/active"):
            return httpx.Response(
                404,
                json={"error": {"key": "SDK.Error.NoProgramActive", "description": "There is no program active"}},
            )
        raise AssertionError(f"Unexpected URL {url}")

    with HomeConnectClient(transport=httpx.MockTransport(handler)) as client:
        sess = client.exchange_code("hcauth://auth/prod?code=c1", "ver1")
        assert sess.hc_id == "hc-user-1"
        assert sess.refresh_token == "ref1"
        apps = client.get_appliances()
        assert len(apps) == 1
        assert apps[0].name == "Hob"
        assert client.get_active_program("012345678901234567") is None


def test_auto_refresh_on_401_async():
    import asyncio

    jwt_old = _fake_jwt(exp=9999999999)
    jwt_new = _fake_jwt(sub="hc-user-2", exp=9999999999)
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        calls.append(url)
        if url.endswith("/security/oauth/token"):
            return httpx.Response(200, json={"access_token": jwt_new, "refresh_token": "ref2", "expires_in": 86400})
        if url.endswith("/api/homeappliances"):
            if request.headers["Authorization"] == f"Bearer {jwt_old}":
                return httpx.Response(401, json={"error": {"key": "invalid_token", "description": "Expired"}})
            return httpx.Response(200, json={"data": {"homeappliances": []}})
        raise AssertionError(url)

    async def run() -> None:
        async with AsyncHomeConnectClient(transport=httpx.MockTransport(handler)) as client:
            client.restore_session({"access_token": jwt_old, "refresh_token": "ref1", "expires_at": 9999999999})
            apps = await client.get_appliances()
            assert apps == []
            assert client.access_token == jwt_new
            assert client.refresh_token == "ref2"

    asyncio.run(run())
    assert any(u.endswith("/security/oauth/token") for u in calls)


def test_parse_hob_status_and_session_tracker():
    assert parse_power_level("Cooking.Hob.EnumType.PowerLevel.Off") == 0
    assert parse_power_level("Cooking.Hob.EnumType.PowerLevel.7") == 7

    idle_snap = parse_hob_status(
        [
            {"key": "BSH.Common.Status.OperationState", "value": "BSH.Common.EnumType.OperationState.Inactive"},
            {"key": "Cooking.Hob.Status.Zone.100.PowerLevel", "value": "Cooking.Hob.EnumType.PowerLevel.Off"},
            {"key": "Cooking.Hob.Status.Zone.100.ZoneSelector", "value": "Cooking.Hob.EnumType.ZoneSelector.FrontLeft"},
        ],
        [{"key": "BSH.Common.Setting.PowerState", "value": "BSH.Common.EnumType.PowerState.Off"}],
    )
    assert not is_hob_active(idle_snap)

    active_snap = parse_hob_status(
        [
            {"key": "BSH.Common.Status.OperationState", "value": "BSH.Common.EnumType.OperationState.Run"},
            {"key": "Cooking.Hob.Status.Zone.100.PowerLevel", "value": "Cooking.Hob.EnumType.PowerLevel.9"},
            {"key": "Cooking.Hob.Status.Zone.100.OperationState", "value": "BSH.Common.EnumType.OperationState.Run"},
            {"key": "Cooking.Hob.Status.Zone.200.PowerLevel", "value": "Cooking.Hob.EnumType.PowerLevel.Off"},
        ],
        [{"key": "BSH.Common.Setting.PowerState", "value": "BSH.Common.EnumType.PowerState.On"}],
    )
    assert is_hob_active(active_snap)
    assert active_snap.zones["100"].power_level == 9

    now = [100.0]
    tracker = HobSessionTracker(
        "012345678901234567",
        device_name="Hob",
        clock=lambda: now[0],
        wall_clock=lambda: datetime(2026, 11, 27, 1, 0, 0, tzinfo=timezone.utc),
    )
    running, interval, done = tracker.update(active_snap)
    assert running is True and interval == 5.0 and done is None
    now[0] = 145.5
    assert tracker.current_elapsed_seconds == 45.5

    running, interval, done = tracker.update(idle_snap)
    assert running is False and interval == 15.0 and done is not None
    assert done.active_seconds == 45.5
    assert done.zones_used == ["100"]
    assert done.peak_power_by_zone == {"100": 9}


def test_api_error_raises():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(409, json={"error": {"key": "SDK.Error.WrongOperationState", "description": "Busy"}})

    with HomeConnectClient(transport=httpx.MockTransport(handler)) as client:
        client.access_token = "tok"
        with pytest.raises(HomeConnectAPIError) as exc_info:
            client.set_setting("ha1", "BSH.Common.Setting.PowerState", "BSH.Common.EnumType.PowerState.On")
        assert exc_info.value.key == "SDK.Error.WrongOperationState"


def test_programs_available_select_and_start():
    sent: list[tuple[str, str, dict | None]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode()) if request.content else None
        sent.append((request.method, str(request.url), body))
        if request.url.path.endswith("/programs/available"):
            return httpx.Response(200, json={"data": {"programs": [{"key": "Cooking.Hob.Program.PowerLevelMode"}]}})
        if request.url.path.endswith("/programs/selected") and request.method == "GET":
            return httpx.Response(404, json={"error": {"key": "SDK.Error.NoProgramSelected", "description": "None"}})
        return httpx.Response(204)

    with HomeConnectClient(transport=httpx.MockTransport(handler)) as client:
        client.access_token = "tok"
        avail = client.get_available_programs("ha1")
        assert avail == [{"key": "Cooking.Hob.Program.PowerLevelMode"}]
        assert client.get_selected_program("ha1") is None
        client.select_program("ha1", "Cooking.Hob.Program.PowerLevelMode", [{"key": "Cooking.Hob.Option.PowerLevel", "value": "Cooking.Hob.EnumType.PowerLevel.5"}])
        client.start_program("ha1", "Cooking.Hob.Program.PowerLevelMode")

    assert sent[2][0] == "PUT" and sent[2][1].endswith("/programs/selected")
    assert sent[2][2]["data"]["options"][0]["value"] == "Cooking.Hob.EnumType.PowerLevel.5"
    assert sent[3][0] == "PUT" and sent[3][1].endswith("/programs/active")

