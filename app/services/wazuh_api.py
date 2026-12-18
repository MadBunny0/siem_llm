"""Read the manager inventory and submit existing responses without claiming endpoint execution."""

import logging
import re
from hashlib import sha256

import httpx

from app.config import settings

logger = logging.getLogger("wazuh_api")

# Wazuh 4.7 returns the distribution identifier in os.platform, not the
# generic OS family. Unsupported, missing, or changed identities fail closed.
LINUX_TRIAGE_PLATFORMS = frozenset({"kali", "debian", "ubuntu"})


class WazuhAPIError(Exception):
    """Ошибка обращения к Wazuh Manager API (сеть/HTTP)."""

    def __init__(self, detail: str, status_code: int | None = None):
        super().__init__(detail)
        self.detail = detail
        self.status_code = status_code


class WazuhUnreachable(WazuhAPIError):
    """Менеджер недоступен (сеть/таймаут) — HTTP-статуса нет."""


def is_agent_id(value: str) -> bool:
    # Never address the manager itself or pass a wildcard or list.
    return bool(re.fullmatch(r"[0-9]{1,12}", value)) and int(value) > 0


def manager_identity() -> str:
    """Pin plans to the currently configured manager without exposing its URL."""
    return sha256(settings.wazuh_api_url.rstrip("/").encode()).hexdigest()


def manager_accepted(payload: dict, agent_id: str) -> bool:
    """Wazuh 4.7 puts the ID in affected_items when it queues the request.

    This is a manager receipt, not acknowledgement from the agent or script.
    """
    data = payload.get("data") if isinstance(payload, dict) else None
    return (
        isinstance(data, dict) and payload.get("error") == 0
        and data.get("affected_items") == [agent_id]
        and data.get("total_affected_items") == 1
        and data.get("total_failed_items", 0) == 0
        and not data.get("failed_items")
    )


def _create_client() -> httpx.Client:
    """HTTP-клиент менеджера (отдельная функция — точка подмены в тестах
    через httpx.MockTransport)."""
    return httpx.Client(
        base_url=settings.wazuh_api_url.rstrip("/"),
        timeout=settings.wazuh_api_timeout_seconds,
        verify=settings.wazuh_api_verify_tls,
    )


class WazuhClient:
    """Клиент Wazuh Manager API с JWT-сессией одного экземпляра."""

    def __init__(self):
        self._http = _create_client()
        self._token: str | None = None

    def close(self) -> None:
        self._http.close()

    def __enter__(self) -> "WazuhClient":
        return self

    def __exit__(self, *args) -> None:
        self.close()

    # ------------------------------------------------------------------
    # Аутентификация
    # ------------------------------------------------------------------
    def _authenticate(self) -> str:
        """POST /security/user/authenticate (basic auth) → JWT токен."""
        try:
            response = self._http.post(
                "/security/user/authenticate",
                auth=(settings.wazuh_api_user, settings.wazuh_api_password),
            )
        except httpx.HTTPError as exc:
            raise WazuhUnreachable(f"Wazuh Manager недоступен: {exc}") from exc
        if response.status_code >= 400:
            raise WazuhAPIError(
                f"Аутентификация в Wazuh API не удалась (HTTP {response.status_code})",
                status_code=response.status_code,
            )
        try:
            payload = response.json()
            data = payload.get("data") if isinstance(payload, dict) else None
            token = data.get("token") if isinstance(data, dict) else None
        except ValueError as exc:
            raise WazuhAPIError("Некорректный ответ аутентификации") from exc
        if not token:
            raise WazuhAPIError("Wazuh API не вернул токен аутентификации")
        logger.debug("wazuh api: authenticated as %s", settings.wazuh_api_user)
        return token

    def _send(self, method: str, path: str, json: dict | None, params: dict | None):
        """Один запрос с Bearer-токеном; сетевая ошибка → WazuhUnreachable."""
        try:
            return self._http.request(
                method,
                path,
                json=json,
                params=params,
                headers={"Authorization": f"Bearer {self._token}"},
            )
        except httpx.HTTPError as exc:
            raise WazuhUnreachable(f"Wazuh Manager недоступен: {exc}") from exc

    def _request(
        self, method: str, path: str, json: dict | None = None,
        params: dict | None = None, *, retry_unauthorized: bool = True,
    ) -> dict:
        """Запрос с ре-аутентификацией: кэшированный токен, при 401 — одна
        повторная аутентификация и повтор запроса; прочие 4xx/5xx —
        WazuhAPIError с телом ответа."""
        if self._token is None:
            self._token = self._authenticate()
        response = self._send(method, path, json, params)
        if response.status_code == 401 and retry_unauthorized:
            logger.info("wazuh api: token rejected (401) — re-authenticating")
            self._token = self._authenticate()
            response = self._send(method, path, json, params)
        if response.status_code >= 400:
            raise WazuhAPIError(
                f"Wazuh API {method} {path} → HTTP {response.status_code}: "
                f"{response.text[:300]}",
                status_code=response.status_code,
            )
        try:
            payload = response.json()
        except ValueError as exc:
            raise WazuhAPIError("Некорректная квитанция Wazuh Manager") from exc
        if not isinstance(payload, dict):
            raise WazuhAPIError("Некорректная квитанция Wazuh Manager")
        return payload

    # ------------------------------------------------------------------
    # Операции
    # ------------------------------------------------------------------
    def _agents(self, params: dict) -> list[dict]:
        payload = self._request("GET", "/agents", params=params)
        data = payload.get("data")
        if not isinstance(data, dict):
            raise WazuhAPIError("Реестр агентов не подтверждён")
        items, total = data.get("affected_items"), data.get("total_affected_items")
        if (
            payload.get("error") != 0 or not isinstance(items, list)
            or not isinstance(total, int) or len(items) != total
            or any(not isinstance(item, dict) for item in items)
        ):
            raise WazuhAPIError("Получен неполный или некорректный реестр агентов")
        return items

    @staticmethod
    def _identity_record(item: dict) -> dict | None:
        agent_id = str(item.get("id"))
        name = item.get("name")
        if not is_agent_id(agent_id) or not isinstance(name, str) or not name:
            return None
        return {"id": agent_id, "name": name, "registered_at": item.get("dateAdd")}

    def find_agent(self, name: str) -> dict | None:
        items = self._agents({"limit": 500})
        matches = [item for item in items if item.get("name") == name]
        if len(matches) != 1:
            return None
        return self._identity_record(matches[0])

    def find_agent_id(self, name: str) -> str | None:
        match = self.find_agent(name)
        return match["id"] if match else None

    def matches_agent(self, recipient: dict, *, linux_platform: str | None = None) -> bool:
        agent_id = recipient.get("id")
        if not isinstance(agent_id, str) or not is_agent_id(agent_id):
            return False
        # Query and verify the recorded ID only. Never look up a replacement
        # by name or assume that a Linux-like string identifies the platform.
        items = self._agents({"agents_list": agent_id, "limit": 2})
        matches = [item for item in items if str(item.get("id")) == agent_id]
        if len(matches) != 1 or not (identity := self._identity_record(matches[0])):
            return False
        if linux_platform is not None:
            os_info = matches[0].get("os")
            platform = os_info.get("platform") if isinstance(os_info, dict) else None
            if (linux_platform not in LINUX_TRIAGE_PLATFORMS or not isinstance(platform, str)
                    or platform.casefold() != linux_platform):
                return False
            identity["platform"] = linux_platform
        return identity == recipient

    def active_response(self, agent_id: str, command: str, arguments: list[str]) -> dict:
        """PUT /active-response?agents_list=<id> (формат Wazuh 4.7.4, verified
        live): запуск AR-команды на агенте — доставку выполняет менеджер.
        agents_list — СТРОКОВЫЙ id агента в query-параметре."""
        payload = {
            "command": command,
            "arguments": [str(a) for a in arguments],
        }
        return self._request(
            "PUT", "/active-response", json=payload,
            params={"agents_list": str(agent_id)}, retry_unauthorized=False,
        )
