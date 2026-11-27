"""Home Connect sync and async clients based on observed mobile app API traffic."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
import time
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qs, urlencode, urlparse

import httpx

REGION_ENDPOINTS: dict[str, tuple[str, str]] = {
    "EU": ("https://api.home-connect.com", "https://eu.services.home-connect.com"),
    "NA": ("https://api.home-connect.com", "https://na.services.home-connect.com"),
}

DEFAULT_CLIENT_ID = "9B75AC9EC512F36C84256AC47D813E2C1DD0D6520DF774B020E1E6E2EB29B1F3"
DEFAULT_REDIRECT_URI = "hcauth://auth/prod"
DEFAULT_SCOPES = (
    "ReadAccount",
    "Control",
    "ReadOrigApi",
    "Monitor",
    "WriteOrigApi",
    "Images",
    "Settings",
    "IdentifyAppliance",
    "DeleteAppliance",
    "WriteAppliance",
)

SDK_ACCEPT = "application/vnd.bsh.sdk.v1+json"
SERVICES_ACCEPT = "application/json"
DEFAULT_USER_AGENT = "HomeConnect-appStore/13.5.0 (Python;py-home-connect)"

_ZONE_KEY_RE = re.compile(r"^Cooking\.Hob\.Status\.Zone\.(\d+)\.(.+)$")


class HomeConnectError(RuntimeError):
    """Base error for py-home-connect."""


class HomeConnectAPIError(HomeConnectError):
    """Raised when the Home Connect API returns an HTTP or SDK error."""

    def __init__(
        self,
        status_code: int,
        key: str,
        description: str,
        payload: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(f"Home Connect API error {status_code} ({key}): {description}")
        self.status_code = status_code
        self.key = key
        self.description = description
        self.payload = payload or {}


class HomeConnectAuthError(HomeConnectAPIError):
    """Raised on OAuth2 or Bearer token authentication failures."""


@dataclass(slots=True)
class OAuthSession:
    """Persisted OAuth2 token bundle."""

    access_token: str = ""
    refresh_token: str = ""
    expires_at: float = 0.0
    region: str = "EU"
    hc_id: str = ""
    token_type: str = "Bearer"


@dataclass(slots=True)
class HomeAppliance:
    """Representation of a Home Connect appliance from /api/homeappliances."""

    ha_id: str
    name: str
    brand: str
    type: str
    enumber: str
    vib: str
    connected: bool
    serial_number: str = ""
    ddf_version: int | None = None
    demo: bool = False
    mac: str | None = None
    raw: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_api(cls, item: dict[str, Any]) -> HomeAppliance:
        """Build a HomeAppliance from an /api/homeappliances entry."""
        return cls(
            ha_id=str(item.get("haId") or ""),
            name=str(item.get("name") or item.get("vib") or item.get("haId") or ""),
            brand=str(item.get("brand") or ""),
            type=str(item.get("type") or ""),
            enumber=str(item.get("enumber") or item.get("eNumber") or ""),
            vib=str(item.get("vib") or ""),
            connected=bool(item.get("connected", False)),
            serial_number=str(item.get("serialnumber") or item.get("serialNumber") or ""),
            ddf_version=item.get("ddfversion") if item.get("ddfversion") is not None else item.get("ddfVersion"),
            demo=bool(item.get("demo", item.get("isDemo", False))),
            mac=item.get("mac"),
            raw=dict(item),
        )


@dataclass(slots=True)
class HobZoneStatus:
    """Normalized state of a single cooking zone on a Home Connect hob."""

    zone_id: str
    selector: str = ""
    state: str = ""
    operation_state: str = ""
    power_level_raw: str = ""
    power_level: int | None = None
    current_temp: float | None = None
    heatup_progress: int | None = None
    duration_seconds: int | None = None
    elapsed_seconds: int | None = None
    remaining_seconds: int | None = None
    frying_sensor_level: str = ""
    join_zone: bool = False

    @property
    def is_active(self) -> bool:
        """Return True if this zone is currently heating or running."""
        op = self.operation_state.rsplit(".", 1)[-1].lower()
        st = self.state.rsplit(".", 1)[-1].lower()
        if op in {"run", "pause"} or st in {"active", "on", "heating"}:
            return True
        return self.power_level is not None and self.power_level > 0


@dataclass(slots=True)
class HobStatusSnapshot:
    """Normalized hob snapshot combining /status and optional /settings payloads."""

    operation_state: str = ""
    power_state: str = ""
    local_control_active: bool = False
    wipe_protection_active: bool = False
    child_lock: bool | None = None
    backend_connected: bool = False
    wifi_rssi: int | None = None
    alarm_clock_seconds: int | None = None
    zones: dict[str, HobZoneStatus] = field(default_factory=dict)
    raw_status: dict[str, Any] = field(default_factory=dict)
    raw_settings: dict[str, Any] = field(default_factory=dict)


def build_pkce_pair() -> tuple[str, str]:
    """Generate a (code_verifier, code_challenge) S256 PKCE pair."""
    verifier = secrets.token_urlsafe(64)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


def build_authorize_url(
    *,
    api_base: str = "https://api.home-connect.com",
    client_id: str = DEFAULT_CLIENT_ID,
    redirect_uri: str = DEFAULT_REDIRECT_URI,
    scopes: tuple[str, ...] | list[str] = DEFAULT_SCOPES,
    code_challenge: str,
    state: str | None = None,
) -> str:
    """Build the OAuth2 PKCE authorization URL for Home Connect."""
    params = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "scope": " ".join(scopes),
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
        "state": state or secrets.token_urlsafe(16),
    }
    return f"{api_base.rstrip('/')}/security/oauth/authorize?{urlencode(params)}"


def parse_redirect_code(url_or_code: str) -> str:
    """Extract the OAuth authorization code from a redirect URL or raw code string."""
    raw = url_or_code.strip()
    if not raw:
        raise ValueError("Empty authorization code or redirect URL")
    if "://" in raw or raw.startswith("?"):
        parsed = urlparse(raw)
        qs = parse_qs(parsed.query)
        if "error" in qs:
            desc = (qs.get("error_description") or qs["error"])[0]
            raise HomeConnectAuthError(400, qs["error"][0], desc)
        codes = qs.get("code")
        if not codes or not codes[0]:
            raise ValueError("No 'code' parameter found in redirect URL")
        return codes[0]
    return raw


def parse_power_level(raw: Any) -> int | None:
    """Parse a Home Connect PowerLevel enum string (e.g. 'Cooking.Hob.EnumType.PowerLevel.Off' -> 0)."""
    if raw is None:
        return None
    if isinstance(raw, (int, float)):
        return int(raw)
    tail = str(raw).rsplit(".", 1)[-1].strip()
    if tail.lower() == "off":
        return 0
    if tail.isdigit():
        return int(tail)
    return None


def _items_to_map(items: list[dict[str, Any]] | dict[str, Any] | None) -> dict[str, Any]:
    if isinstance(items, dict):
        return dict(items)
    if not isinstance(items, list):
        return {}
    return {str(it["key"]): it.get("value") for it in items if isinstance(it, dict) and "key" in it}


def parse_hob_status(
    status_items: list[dict[str, Any]] | dict[str, Any],
    settings_items: list[dict[str, Any]] | dict[str, Any] | None = None,
) -> HobStatusSnapshot:
    """Normalize a hob /status (and optional /settings) payload into a HobStatusSnapshot."""
    st_map = _items_to_map(status_items)
    set_map = _items_to_map(settings_items)

    zones: dict[str, HobZoneStatus] = {}
    for key, val in st_map.items():
        match = _ZONE_KEY_RE.match(key)
        if not match:
            continue
        zone_id, field_name = match.group(1), match.group(2)
        zone = zones.setdefault(zone_id, HobZoneStatus(zone_id=zone_id))
        if field_name == "ZoneSelector":
            zone.selector = str(val or "")
        elif field_name == "State":
            zone.state = str(val or "")
        elif field_name == "OperationState":
            zone.operation_state = str(val or "")
        elif field_name == "PowerLevel":
            zone.power_level_raw = str(val or "")
            zone.power_level = parse_power_level(val)
        elif field_name == "CurrentTemperature":
            zone.current_temp = float(val) if val is not None else None
        elif field_name == "HeatupProgress":
            zone.heatup_progress = int(val) if val is not None else None
        elif field_name == "Duration":
            zone.duration_seconds = int(val) if val is not None else None
        elif field_name == "ElapsedProgramTime":
            zone.elapsed_seconds = int(val) if val is not None else None
        elif field_name == "RemainingProgramTime":
            zone.remaining_seconds = int(val) if val is not None else None
        elif field_name == "FryingSensorLevel":
            zone.frying_sensor_level = str(val or "")
        elif field_name == "JoinZone":
            zone.join_zone = bool(val)

    return HobStatusSnapshot(
        operation_state=str(st_map.get("BSH.Common.Status.OperationState") or ""),
        power_state=str(set_map.get("BSH.Common.Setting.PowerState") or ""),
        local_control_active=bool(st_map.get("BSH.Common.Status.LocalControlActive", False)),
        wipe_protection_active=bool(st_map.get("BSH.Common.Status.WipeProtectionActive", False)),
        child_lock=set_map.get("BSH.Common.Setting.ChildLock"),
        backend_connected=bool(st_map.get("BSH.Common.Status.BackendConnected", False)),
        wifi_rssi=st_map.get("BSH.Common.Status.WiFiSignalStrength"),
        alarm_clock_seconds=set_map.get("BSH.Common.Setting.AlarmClock"),
        zones=dict(sorted(zones.items())),
        raw_status=st_map,
        raw_settings=set_map,
    )


def is_hob_active(snapshot: HobStatusSnapshot) -> bool:
    """Return True if the hob is powered on or any cooking zone is active."""
    op_tail = snapshot.operation_state.rsplit(".", 1)[-1].lower()
    pwr_tail = snapshot.power_state.rsplit(".", 1)[-1].lower()
    if op_tail in {"run", "pause"} or pwr_tail == "on":
        return True
    return any(z.is_active for z in snapshot.zones.values())


def _decode_jwt_claims(token: str) -> dict[str, Any]:
    parts = token.split(".")
    if len(parts) != 3:
        return {}
    try:
        padded = parts[1] + "=" * (-len(parts[1]) % 4)
        return json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
    except Exception:
        return {}


class _HomeConnectProtocolMixin:
    """Shared URL, header, OAuth, and response-parsing helpers for sync and async clients."""

    def _init_protocol(
        self,
        *,
        region: str = "EU",
        client_id: str = DEFAULT_CLIENT_ID,
        redirect_uri: str = DEFAULT_REDIRECT_URI,
        accept_language: str = "es-ES",
    ) -> None:
        region_key = region.upper()
        if region_key not in REGION_ENDPOINTS:
            raise ValueError(f"Unsupported region {region!r}; expected one of {tuple(REGION_ENDPOINTS)}")
        self.region = region_key
        self.api_base, self.services_base = REGION_ENDPOINTS[region_key]
        self.client_id = client_id
        self.redirect_uri = redirect_uri
        self.accept_language = accept_language
        self.access_token: str = ""
        self.refresh_token: str = ""
        self.expires_at: float = 0.0
        self.hc_id: str = ""

    def export_session(self) -> dict[str, Any]:
        """Export OAuth session state for persistence (e.g. Home Assistant or CLI)."""
        return {
            "access_token": self.access_token,
            "refresh_token": self.refresh_token,
            "expires_at": self.expires_at,
            "region": self.region,
            "hc_id": self.hc_id,
        }

    def restore_session(self, session: dict[str, Any]) -> None:
        """Restore a previously exported OAuth session."""
        region = str(session.get("region") or self.region).upper()
        if region in REGION_ENDPOINTS:
            self.region = region
            self.api_base, self.services_base = REGION_ENDPOINTS[region]
        self.access_token = str(session.get("access_token") or "")
        self.refresh_token = str(session.get("refresh_token") or "")
        self.expires_at = float(session.get("expires_at") or 0.0)
        self.hc_id = str(session.get("hc_id") or "")
        if self.access_token:
            self._sync_claims_from_token(self.access_token)

    def _sync_claims_from_token(self, token: str) -> None:
        claims = _decode_jwt_claims(token)
        if not self.hc_id and claims.get("sub"):
            self.hc_id = str(claims["sub"])
        if not self.expires_at and claims.get("exp"):
            self.expires_at = float(claims["exp"])

    def _apply_token_response(self, data: dict[str, Any]) -> OAuthSession:
        self.access_token = str(data.get("access_token") or "")
        if data.get("refresh_token"):
            self.refresh_token = str(data["refresh_token"])
        expires_in = data.get("expires_in")
        if expires_in is not None:
            self.expires_at = time.time() + float(expires_in)
        else:
            self.expires_at = 0.0
        if self.access_token:
            self._sync_claims_from_token(self.access_token)
        return OAuthSession(
            access_token=self.access_token,
            refresh_token=self.refresh_token,
            expires_at=self.expires_at,
            region=self.region,
            hc_id=self.hc_id,
            token_type=str(data.get("token_type") or "Bearer"),
        )

    def _build_token_exchange_form(self, code: str, code_verifier: str) -> dict[str, str]:
        return {
            "grant_type": "authorization_code",
            "client_id": self.client_id,
            "code": code,
            "redirect_uri": self.redirect_uri,
            "code_verifier": code_verifier,
        }

    def _build_refresh_form(self) -> dict[str, str]:
        if not self.refresh_token:
            raise HomeConnectAuthError(401, "missing_refresh_token", "No refresh_token available")
        return {
            "grant_type": "refresh_token",
            "client_id": self.client_id,
            "refresh_token": self.refresh_token,
        }

    def _headers_sdk(self, *, accept: str = SDK_ACCEPT, has_body: bool = False) -> dict[str, str]:
        headers = {
            "Authorization": f"Bearer {self.access_token}",
            "Accept": accept,
            "Accept-Language": self.accept_language,
            "User-Agent": DEFAULT_USER_AGENT,
        }
        if has_body:
            headers["Content-Type"] = SDK_ACCEPT
        return headers

    def _headers_services(self, *, accept: str = SERVICES_ACCEPT) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self.access_token}",
            "Accept": accept,
            "Accept-Language": self.accept_language.split("-")[0],
            "User-Agent": DEFAULT_USER_AGENT,
        }

    @staticmethod
    def _check_response(resp: httpx.Response, *, auth_context: bool = False) -> dict[str, Any]:
        if resp.status_code == 204 or not resp.content:
            if resp.status_code >= 400:
                exc_cls = HomeConnectAuthError if (auth_context or resp.status_code in (401, 403)) else HomeConnectAPIError
                raise exc_cls(resp.status_code, f"HTTP_{resp.status_code}", resp.reason_phrase or "HTTP error")
            return {}
        try:
            data = resp.json()
        except ValueError:
            if resp.status_code >= 400:
                raise HomeConnectAPIError(resp.status_code, f"HTTP_{resp.status_code}", resp.text[:300])
            return {}
        if resp.status_code >= 400:
            err = data.get("error") if isinstance(data, dict) else None
            if isinstance(err, dict):
                key = str(err.get("key") or f"HTTP_{resp.status_code}")
                desc = str(err.get("description") or resp.reason_phrase or "API error")
            else:
                key = str(data.get("error") or f"HTTP_{resp.status_code}") if isinstance(data, dict) else f"HTTP_{resp.status_code}"
                desc = str(data.get("error_description") or data.get("message") or resp.text[:300]) if isinstance(data, dict) else resp.text[:300]
            exc_cls = HomeConnectAuthError if (auth_context or resp.status_code == 401) else HomeConnectAPIError
            raise exc_cls(resp.status_code, key, desc, data if isinstance(data, dict) else None)
        return data if isinstance(data, dict) else {"data": data}


class HomeConnectClient(_HomeConnectProtocolMixin):
    """Synchronous Home Connect API client."""

    def __init__(
        self,
        *,
        region: str = "EU",
        client_id: str = DEFAULT_CLIENT_ID,
        redirect_uri: str = DEFAULT_REDIRECT_URI,
        accept_language: str = "es-ES",
        timeout: float = 15.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._init_protocol(
            region=region,
            client_id=client_id,
            redirect_uri=redirect_uri,
            accept_language=accept_language,
        )
        self._http = httpx.Client(timeout=timeout, transport=transport)

    def close(self) -> None:
        self._http.close()

    def __enter__(self) -> HomeConnectClient:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def exchange_code(self, code_or_url: str, code_verifier: str) -> OAuthSession:
        """Exchange an OAuth2 authorization code (or redirect URL) for access + refresh tokens."""
        code = parse_redirect_code(code_or_url)
        resp = self._http.post(
            f"{self.api_base}/security/oauth/token",
            data=self._build_token_exchange_form(code, code_verifier),
        )
        data = self._check_response(resp, auth_context=True)
        return self._apply_token_response(data)

    def refresh_access_token(self) -> OAuthSession:
        """Refresh the access token using the stored refresh_token."""
        resp = self._http.post(
            f"{self.api_base}/security/oauth/token",
            data=self._build_refresh_form(),
        )
        data = self._check_response(resp, auth_context=True)
        return self._apply_token_response(data)

    def _ensure_token(self) -> None:
        if (not self.access_token or (self.expires_at and time.time() >= self.expires_at - 60)) and self.refresh_token:
            self.refresh_access_token()

    def _request_sdk(
        self,
        method: str,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        self._ensure_token()
        url = f"{self.api_base}{path}"
        resp = self._http.request(
            method,
            url,
            headers=self._headers_sdk(has_body=json_body is not None),
            json=json_body,
        )
        if resp.status_code == 401 and self.refresh_token:
            self.refresh_access_token()
            resp = self._http.request(
                method,
                url,
                headers=self._headers_sdk(has_body=json_body is not None),
                json=json_body,
            )
        return self._check_response(resp)

    def _request_services(self, method: str, path: str, *, accept: str = SERVICES_ACCEPT) -> httpx.Response:
        self._ensure_token()
        url = f"{self.services_base}{path}"
        resp = self._http.request(method, url, headers=self._headers_services(accept=accept))
        if resp.status_code == 401 and self.refresh_token:
            self.refresh_access_token()
            resp = self._http.request(method, url, headers=self._headers_services(accept=accept))
        if resp.status_code >= 400:
            self._check_response(resp)
        return resp

    def get_appliances(self) -> list[HomeAppliance]:
        """List appliances via /api/homeappliances."""
        data = self._request_sdk("GET", "/api/homeappliances")
        items = (data.get("data") or {}).get("homeappliances") or []
        return [HomeAppliance.from_api(item) for item in items]

    def get_appliance(self, ha_id: str) -> HomeAppliance:
        """Fetch metadata for one appliance."""
        data = self._request_sdk("GET", f"/api/homeappliances/{ha_id}")
        return HomeAppliance.from_api(data.get("data") or data)

    def get_paired_appliances(self, hc_id: str | None = None) -> list[dict[str, Any]]:
        """List paired appliances from the private services API (/api/account/v2/.../paired-appliances)."""
        account_id = hc_id or self.hc_id
        if not account_id:
            raise HomeConnectError("Missing hc_id (account UUID); provide hc_id or restore a JWT session")
        resp = self._request_services("GET", f"/api/account/v2/accounts/{account_id}/paired-appliances")
        return list((resp.json() or {}).get("appliances") or [])

    def get_encryption_info(self, ha_id: str) -> dict[str, Any]:
        """Fetch local TLS-PSK encryption information for an appliance."""
        resp = self._request_services("GET", f"/api/appliance/v2/appliances/{ha_id}/encryption-information")
        return dict(resp.json() or {})

    def get_iddf_zip(self, ha_id: str) -> bytes:
        """Download the IDDF XML ZIP archive (DeviceDescription.xml + FeatureMapping.xml)."""
        resp = self._request_services("GET", f"/api/iddf/v1/iddf/{ha_id}", accept="application/octet-stream")
        return resp.content

    def get_status(self, ha_id: str) -> list[dict[str, Any]]:
        """Fetch current status items for an appliance."""
        data = self._request_sdk("GET", f"/api/homeappliances/{ha_id}/status")
        return list((data.get("data") or {}).get("status") or [])

    def get_status_key(self, ha_id: str, key: str) -> dict[str, Any]:
        """Fetch a single status item by key."""
        data = self._request_sdk("GET", f"/api/homeappliances/{ha_id}/status/{key}")
        return dict(data.get("data") or {})

    def get_settings(self, ha_id: str) -> list[dict[str, Any]]:
        """Fetch current settings for an appliance."""
        data = self._request_sdk("GET", f"/api/homeappliances/{ha_id}/settings")
        return list((data.get("data") or {}).get("settings") or [])

    def get_setting(self, ha_id: str, key: str) -> dict[str, Any]:
        """Fetch a single setting by key."""
        data = self._request_sdk("GET", f"/api/homeappliances/{ha_id}/settings/{key}")
        return dict(data.get("data") or {})

    def set_setting(self, ha_id: str, key: str, value: Any) -> dict[str, Any]:
        """Update a writable appliance setting (e.g. BSH.Common.Setting.PowerState)."""
        return self._request_sdk(
            "PUT",
            f"/api/homeappliances/{ha_id}/settings/{key}",
            json_body={"data": {"key": key, "value": value}},
        )

    def get_programs(self, ha_id: str) -> dict[str, Any]:
        """Fetch available programs for an appliance."""
        data = self._request_sdk("GET", f"/api/homeappliances/{ha_id}/programs")
        return dict(data.get("data") or {})

    def get_available_programs(self, ha_id: str) -> list[dict[str, Any]]:
        """Fetch currently available programs (/programs/available)."""
        data = self._request_sdk("GET", f"/api/homeappliances/{ha_id}/programs/available")
        return list((data.get("data") or {}).get("programs") or [])

    def get_available_program(self, ha_id: str, program_key: str) -> dict[str, Any]:
        """Fetch constraints and supported options for a specific available program."""
        data = self._request_sdk("GET", f"/api/homeappliances/{ha_id}/programs/available/{program_key}")
        return dict(data.get("data") or {})

    def get_active_program(self, ha_id: str) -> dict[str, Any] | None:
        """Fetch the active program, or None when no program is active."""
        try:
            data = self._request_sdk("GET", f"/api/homeappliances/{ha_id}/programs/active")
            return dict(data.get("data") or {})
        except HomeConnectAPIError as exc:
            if exc.status_code == 404 and exc.key == "SDK.Error.NoProgramActive":
                return None
            raise

    def start_program(
        self,
        ha_id: str,
        program_key: str,
        options: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Start a program via PUT /api/homeappliances/{haId}/programs/active."""
        body: dict[str, Any] = {"key": program_key}
        if options:
            body["options"] = options
        return self._request_sdk("PUT", f"/api/homeappliances/{ha_id}/programs/active", json_body={"data": body})

    def stop_program(self, ha_id: str) -> dict[str, Any]:
        """Stop the currently active program."""
        return self._request_sdk("DELETE", f"/api/homeappliances/{ha_id}/programs/active")

    def get_selected_program(self, ha_id: str) -> dict[str, Any] | None:
        """Fetch the currently selected program, or None when none is selected."""
        try:
            data = self._request_sdk("GET", f"/api/homeappliances/{ha_id}/programs/selected")
            return dict(data.get("data") or {})
        except HomeConnectAPIError as exc:
            if exc.status_code == 404 and exc.key == "SDK.Error.NoProgramSelected":
                return None
            raise

    def select_program(
        self,
        ha_id: str,
        program_key: str,
        options: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Select a program without starting it via PUT /api/homeappliances/{haId}/programs/selected."""
        body: dict[str, Any] = {"key": program_key}
        if options:
            body["options"] = options
        return self._request_sdk("PUT", f"/api/homeappliances/{ha_id}/programs/selected", json_body={"data": body})

    def get_commands(self, ha_id: str) -> list[dict[str, Any]]:
        """List supported commands for an appliance."""
        data = self._request_sdk("GET", f"/api/homeappliances/{ha_id}/commands")
        return list((data.get("data") or {}).get("commands") or [])

    def execute_command(self, ha_id: str, command_key: str, value: Any = True) -> dict[str, Any]:
        """Execute a command on an appliance."""
        return self._request_sdk(
            "PUT",
            f"/api/homeappliances/{ha_id}/commands/{command_key}",
            json_body={"data": {"key": command_key, "value": value}},
        )

    def stream_events(self, ha_id: str | None = None) -> Iterator[dict[str, Any]]:
        """Yield parsed SSE events from /api/homeappliances/events (or for a single ha_id)."""
        self._ensure_token()
        path = f"/api/homeappliances/{ha_id}/events" if ha_id else "/api/homeappliances/events"
        headers = self._headers_sdk(accept="text/event-stream")
        with self._http.stream("GET", f"{self.api_base}{path}", headers=headers, timeout=None) as resp:
            if resp.status_code >= 400:
                resp.read()
                self._check_response(resp)
            event_name = ""
            event_id = ""
            data_lines: list[str] = []
            for line in resp.iter_lines():
                if not line:
                    if data_lines or event_name:
                        raw_data = "\n".join(data_lines)
                        parsed: Any = raw_data
                        if raw_data:
                            try:
                                parsed = json.loads(raw_data)
                            except ValueError:
                                parsed = raw_data
                        yield {"event": event_name or "message", "id": event_id, "data": parsed}
                        event_name, event_id, data_lines = "", "", []
                    continue
                if line.startswith("event:"):
                    event_name = line[6:].strip()
                elif line.startswith("id:"):
                    event_id = line[3:].strip()
                elif line.startswith("data:"):
                    data_lines.append(line[5:].strip())


class AsyncHomeConnectClient(_HomeConnectProtocolMixin):
    """Asynchronous Home Connect API client for Home Assistant and asyncio tools."""

    def __init__(
        self,
        *,
        region: str = "EU",
        client_id: str = DEFAULT_CLIENT_ID,
        redirect_uri: str = DEFAULT_REDIRECT_URI,
        accept_language: str = "es-ES",
        timeout: float = 15.0,
        transport: httpx.AsyncBaseTransport | None = None,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self._init_protocol(
            region=region,
            client_id=client_id,
            redirect_uri=redirect_uri,
            accept_language=accept_language,
        )
        self._owns_client = http_client is None
        self._http = http_client or httpx.AsyncClient(timeout=timeout, transport=transport)

    async def aclose(self) -> None:
        if self._owns_client:
            await self._http.aclose()

    async def __aenter__(self) -> AsyncHomeConnectClient:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.aclose()

    async def exchange_code(self, code_or_url: str, code_verifier: str) -> OAuthSession:
        """Exchange an OAuth2 authorization code (or redirect URL) for access + refresh tokens."""
        code = parse_redirect_code(code_or_url)
        resp = await self._http.post(
            f"{self.api_base}/security/oauth/token",
            data=self._build_token_exchange_form(code, code_verifier),
        )
        data = self._check_response(resp, auth_context=True)
        return self._apply_token_response(data)

    async def refresh_access_token(self) -> OAuthSession:
        """Refresh the access token using the stored refresh_token."""
        resp = await self._http.post(
            f"{self.api_base}/security/oauth/token",
            data=self._build_refresh_form(),
        )
        data = self._check_response(resp, auth_context=True)
        return self._apply_token_response(data)

    async def _ensure_token(self) -> None:
        if (not self.access_token or (self.expires_at and time.time() >= self.expires_at - 60)) and self.refresh_token:
            await self.refresh_access_token()

    async def _request_sdk(
        self,
        method: str,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        await self._ensure_token()
        url = f"{self.api_base}{path}"
        resp = await self._http.request(
            method,
            url,
            headers=self._headers_sdk(has_body=json_body is not None),
            json=json_body,
        )
        if resp.status_code == 401 and self.refresh_token:
            await self.refresh_access_token()
            resp = await self._http.request(
                method,
                url,
                headers=self._headers_sdk(has_body=json_body is not None),
                json=json_body,
            )
        return self._check_response(resp)

    async def _request_services(self, method: str, path: str, *, accept: str = SERVICES_ACCEPT) -> httpx.Response:
        await self._ensure_token()
        url = f"{self.services_base}{path}"
        resp = await self._http.request(method, url, headers=self._headers_services(accept=accept))
        if resp.status_code == 401 and self.refresh_token:
            await self.refresh_access_token()
            resp = await self._http.request(method, url, headers=self._headers_services(accept=accept))
        if resp.status_code >= 400:
            self._check_response(resp)
        return resp

    async def get_appliances(self) -> list[HomeAppliance]:
        """List appliances via /api/homeappliances."""
        data = await self._request_sdk("GET", "/api/homeappliances")
        items = (data.get("data") or {}).get("homeappliances") or []
        return [HomeAppliance.from_api(item) for item in items]

    async def get_appliance(self, ha_id: str) -> HomeAppliance:
        """Fetch metadata for one appliance."""
        data = await self._request_sdk("GET", f"/api/homeappliances/{ha_id}")
        return HomeAppliance.from_api(data.get("data") or data)

    async def get_paired_appliances(self, hc_id: str | None = None) -> list[dict[str, Any]]:
        """List paired appliances from the private services API."""
        account_id = hc_id or self.hc_id
        if not account_id:
            raise HomeConnectError("Missing hc_id (account UUID); provide hc_id or restore a JWT session")
        resp = await self._request_services("GET", f"/api/account/v2/accounts/{account_id}/paired-appliances")
        return list((resp.json() or {}).get("appliances") or [])

    async def get_encryption_info(self, ha_id: str) -> dict[str, Any]:
        """Fetch local TLS-PSK encryption information for an appliance."""
        resp = await self._request_services("GET", f"/api/appliance/v2/appliances/{ha_id}/encryption-information")
        return dict(resp.json() or {})

    async def get_iddf_zip(self, ha_id: str) -> bytes:
        """Download the IDDF XML ZIP archive."""
        resp = await self._request_services("GET", f"/api/iddf/v1/iddf/{ha_id}", accept="application/octet-stream")
        return resp.content

    async def get_status(self, ha_id: str) -> list[dict[str, Any]]:
        """Fetch current status items for an appliance."""
        data = await self._request_sdk("GET", f"/api/homeappliances/{ha_id}/status")
        return list((data.get("data") or {}).get("status") or [])

    async def get_status_key(self, ha_id: str, key: str) -> dict[str, Any]:
        """Fetch a single status item by key."""
        data = await self._request_sdk("GET", f"/api/homeappliances/{ha_id}/status/{key}")
        return dict(data.get("data") or {})

    async def get_settings(self, ha_id: str) -> list[dict[str, Any]]:
        """Fetch current settings for an appliance."""
        data = await self._request_sdk("GET", f"/api/homeappliances/{ha_id}/settings")
        return list((data.get("data") or {}).get("settings") or [])

    async def get_setting(self, ha_id: str, key: str) -> dict[str, Any]:
        """Fetch a single setting by key."""
        data = await self._request_sdk("GET", f"/api/homeappliances/{ha_id}/settings/{key}")
        return dict(data.get("data") or {})

    async def set_setting(self, ha_id: str, key: str, value: Any) -> dict[str, Any]:
        """Update a writable appliance setting."""
        return await self._request_sdk(
            "PUT",
            f"/api/homeappliances/{ha_id}/settings/{key}",
            json_body={"data": {"key": key, "value": value}},
        )

    async def get_programs(self, ha_id: str) -> dict[str, Any]:
        """Fetch available programs for an appliance."""
        data = await self._request_sdk("GET", f"/api/homeappliances/{ha_id}/programs")
        return dict(data.get("data") or {})

    async def get_available_programs(self, ha_id: str) -> list[dict[str, Any]]:
        """Fetch currently available programs (/programs/available)."""
        data = await self._request_sdk("GET", f"/api/homeappliances/{ha_id}/programs/available")
        return list((data.get("data") or {}).get("programs") or [])

    async def get_available_program(self, ha_id: str, program_key: str) -> dict[str, Any]:
        """Fetch constraints and supported options for a specific available program."""
        data = await self._request_sdk("GET", f"/api/homeappliances/{ha_id}/programs/available/{program_key}")
        return dict(data.get("data") or {})

    async def get_active_program(self, ha_id: str) -> dict[str, Any] | None:
        """Fetch the active program, or None when no program is active."""
        try:
            data = await self._request_sdk("GET", f"/api/homeappliances/{ha_id}/programs/active")
            return dict(data.get("data") or {})
        except HomeConnectAPIError as exc:
            if exc.status_code == 404 and exc.key == "SDK.Error.NoProgramActive":
                return None
            raise

    async def start_program(
        self,
        ha_id: str,
        program_key: str,
        options: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Start a program via PUT /api/homeappliances/{haId}/programs/active."""
        body: dict[str, Any] = {"key": program_key}
        if options:
            body["options"] = options
        return await self._request_sdk("PUT", f"/api/homeappliances/{ha_id}/programs/active", json_body={"data": body})

    async def stop_program(self, ha_id: str) -> dict[str, Any]:
        """Stop the currently active program."""
        return await self._request_sdk("DELETE", f"/api/homeappliances/{ha_id}/programs/active")

    async def get_selected_program(self, ha_id: str) -> dict[str, Any] | None:
        """Fetch the currently selected program, or None when none is selected."""
        try:
            data = await self._request_sdk("GET", f"/api/homeappliances/{ha_id}/programs/selected")
            return dict(data.get("data") or {})
        except HomeConnectAPIError as exc:
            if exc.status_code == 404 and exc.key == "SDK.Error.NoProgramSelected":
                return None
            raise

    async def select_program(
        self,
        ha_id: str,
        program_key: str,
        options: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Select a program without starting it via PUT /api/homeappliances/{haId}/programs/selected."""
        body: dict[str, Any] = {"key": program_key}
        if options:
            body["options"] = options
        return await self._request_sdk("PUT", f"/api/homeappliances/{ha_id}/programs/selected", json_body={"data": body})

    async def get_commands(self, ha_id: str) -> list[dict[str, Any]]:
        """List supported commands for an appliance."""
        data = await self._request_sdk("GET", f"/api/homeappliances/{ha_id}/commands")
        return list((data.get("data") or {}).get("commands") or [])

    async def execute_command(self, ha_id: str, command_key: str, value: Any = True) -> dict[str, Any]:
        """Execute a command on an appliance."""
        return await self._request_sdk(
            "PUT",
            f"/api/homeappliances/{ha_id}/commands/{command_key}",
            json_body={"data": {"key": command_key, "value": value}},
        )

    async def stream_events(self, ha_id: str | None = None) -> AsyncIterator[dict[str, Any]]:
        """Yield parsed SSE events asynchronously from /api/homeappliances/events."""
        await self._ensure_token()
        path = f"/api/homeappliances/{ha_id}/events" if ha_id else "/api/homeappliances/events"
        headers = self._headers_sdk(accept="text/event-stream")
        async with self._http.stream("GET", f"{self.api_base}{path}", headers=headers, timeout=None) as resp:
            if resp.status_code >= 400:
                await resp.aread()
                self._check_response(resp)
            event_name = ""
            event_id = ""
            data_lines: list[str] = []
            async for line in resp.aiter_lines():
                if not line:
                    if data_lines or event_name:
                        raw_data = "\n".join(data_lines)
                        parsed: Any = raw_data
                        if raw_data:
                            try:
                                parsed = json.loads(raw_data)
                            except ValueError:
                                parsed = raw_data
                        yield {"event": event_name or "message", "id": event_id, "data": parsed}
                        event_name, event_id, data_lines = "", "", []
                    continue
                if line.startswith("event:"):
                    event_name = line[6:].strip()
                elif line.startswith("id:"):
                    event_id = line[3:].strip()
                elif line.startswith("data:"):
                    data_lines.append(line[5:].strip())
