"""Client for the opt-in, mutually authenticated OpenVPN host controller."""

import http.client
import ipaddress
import json
from pathlib import Path
import re
import ssl
from urllib.parse import urlsplit

from app.config import settings

VPN_ACTION = "terminate_vpn"
PROFILE = "openvpn-community-v1"
MAX_MESSAGE = 4096
TIMEOUT = 4.0
DISCONNECT_TIMEOUT = 10.0  # OpenVPN may retain the row for 5 s after one HALT.
_IPV4_NETWORKS = tuple(ipaddress.ip_network(net) for net in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
))
_BINDING_KEYS = {"asset_id", "asset_name", "account", "serial", "fingerprint"}
_IDENTITY_KEYS = {"profile", "server", "generation", "binding"}
_STATES = {
    "revoke": {"revoked", "not_revoked", "revoke_unknown"},
    "disconnect": {"disconnected", "no_session", "session_unknown"},
    "status": {"clear", "blocked_session_active", "blocked_session_absent", "blocked_session_unknown",
               "foreign_block", "status_unknown", "restored"},
    "restore": {"restored", "restore_unknown", "restore_rejected"},
}


class VPNControlError(Exception):
    """The endpoint or authenticated outcome cannot be verified."""


class VPNControlRejected(VPNControlError):
    """The authenticated fixed endpoint rejected the request before mutation."""


def _fullmatch(value: object, pattern: str) -> bool:
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def _address() -> tuple[str, int, str]:
    url = settings.vpn_control_url
    try:
        parts = urlsplit(url)
        ip = ipaddress.IPv4Address(parts.hostname)
        port = parts.port
    except (ValueError, TypeError):
        raise VPNControlError from None
    if not (
        parts.scheme == "https" and port and url == f"https://{ip}:{port}"
        and any(ip in net for net in _IPV4_NETWORKS)
        and _fullmatch(settings.vpn_control_server_id, r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}")
        and len(settings.jwt_secret.strip()) >= 32
        and settings.jwt_secret != "dev-secret-change-me-in-production"
    ):
        raise VPNControlError
    return str(ip), port, url


def _tls() -> ssl.SSLContext:
    files = (settings.vpn_control_ca, settings.vpn_control_client_cert, settings.vpn_control_client_key)
    if not all(name and Path(name).is_absolute() for name in files):
        raise VPNControlError
    try:
        # Only the dedicated controller CA is trusted; no ambient proxy or CA.
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_verify_locations(cafile=files[0])
        ctx.load_cert_chain(certfile=files[1], keyfile=files[2], password=b"")
        return ctx
    except (OSError, ValueError):
        raise VPNControlError from None


def _request(operation: str, data: dict) -> dict:
    if operation not in {"binding", *_STATES}:
        raise VPNControlError
    host, port, _ = _address()
    body = json.dumps(data, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    if len(body) > MAX_MESSAGE:
        raise VPNControlError
    timeout = DISCONNECT_TIMEOUT if operation == "disconnect" else TIMEOUT
    conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=_tls())
    try:
        conn.request("POST", f"/v1/{operation}", body, {"Content-Type": "application/json"})
        response = conn.getresponse()
        if response.status in {400, 403, 404, 409}:
            raise VPNControlRejected
        if response.status != 200 or response.headers.get_content_type() != "application/json":
            raise VPNControlError
        size = response.getheader("Content-Length", "")
        if not _fullmatch(size, r"[1-9][0-9]{0,3}") or int(size) > MAX_MESSAGE:
            raise VPNControlError
        raw = response.read(int(size))
        if len(raw) != int(size):
            raise VPNControlError
        parsed = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
    except (OSError, http.client.HTTPException, ValueError, RecursionError):
        raise VPNControlError from None
    finally:
        conn.close()
    if not isinstance(parsed, dict):
        raise VPNControlError
    return parsed


def _valid_identity(identity: object) -> bool:
    if not isinstance(identity, dict) or identity.keys() != _IDENTITY_KEYS:
        return False
    item = identity["binding"]
    return bool(
        identity["profile"] == PROFILE
        and _fullmatch(identity["server"], r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}")
        and _fullmatch(identity["generation"], r"[a-f0-9]{64}")
        and isinstance(item, dict) and item.keys() == _BINDING_KEYS
        and type(item["asset_id"]) is int and 0 < item["asset_id"] < 2**31
        and isinstance(item["asset_name"], str) and 0 < len(item["asset_name"]) <= 255
        and item["asset_name"].isprintable()
        and _fullmatch(item["account"], r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}")
        and _fullmatch(item["serial"], r"[1-9][0-9]{0,47}") and int(item["serial"]) < 2**159
        and _fullmatch(item["fingerprint"], r"[a-f0-9]{64}")
    )


def valid_vpn_route(route: object) -> bool:
    """Recognise the new frozen route; never treat a legacy Wazuh command as one."""
    if not isinstance(route, dict) or route.keys() != {"scope", "vpn", "vpn_endpoint"}:
        return False
    scope, identity = route["scope"], route["vpn"]
    if not isinstance(scope, dict) or not _valid_identity(identity) or not isinstance(route["vpn_endpoint"], str):
        return False
    binding = identity["binding"]
    return (scope.get("asset_id") == binding["asset_id"] and scope.get("asset_name") == binding["asset_name"]
            and scope.get("target") == binding["account"])


def prepare_vpn_route(scope: dict) -> dict:
    _, _, endpoint = _address()
    # The event account only narrows lookup in the authenticated inventory.
    # Effects still use the full, verified binding returned by the controller.
    identity = _request("binding", {
        "asset_id": scope["asset_id"], "asset_name": scope["asset_name"], "account": scope["target"],
    })
    route = {"scope": scope, "vpn": identity, "vpn_endpoint": endpoint}
    if not valid_vpn_route(route) or identity["server"] != settings.vpn_control_server_id:
        raise VPNControlRejected
    return route


def ensure_vpn_route(route: dict) -> None:
    if not valid_vpn_route(route) or prepare_vpn_route(route["scope"]) != route:
        raise VPNControlError


def vpn_effect(operation: str, route: dict, operation_id: str) -> str:
    """Ask only the frozen, authenticated server to apply one fixed stage."""
    if (
        operation not in _STATES or not valid_vpn_route(route)
        or not _fullmatch(operation_id, r"[a-f0-9]{32}")
        or _address()[2] != route["vpn_endpoint"]
        or settings.vpn_control_server_id != route["vpn"]["server"]
    ):
        raise VPNControlRejected
    payload = {**route["vpn"], "operation_id": operation_id}
    got = _request(operation, payload)
    if (
        got.keys() != {*payload, "state"}
        or not isinstance(got["state"], str) or got["state"] not in _STATES[operation]
        or {key: got[key] for key in payload} != payload
        or not _valid_identity({key: got[key] for key in _IDENTITY_KEYS})
    ):
        raise VPNControlError
    return got["state"]
