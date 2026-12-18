from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    database_url: str = "postgresql+psycopg://siem:siem@localhost:5432/siem"
    ollama_url: str = "http://localhost:11434"
    ollama_model: str = "qwen3:4b-instruct-2507-q4_K_M"
    # производительность инференса (stage-18, фидбек «qwen очень долго отрабатывает»):
    # num_ctx — окно контекста (дефолт Ollama 2048 меньше нашего промпта с
    # ECS-JSON — модель теряла контекст); num_predict — потолок генерации
    # (реальный ответ укладывается, ограничивает «расползание»); keep_alive —
    # сколько держать модель в памяти после запроса (иначе каждый холодный
    # анализ платит десятки секунд за загрузку модели)
    ollama_num_ctx: int = 4096
    ollama_timeout_seconds: float = 75.0  # native Ollama only
    ollama_num_predict: int = 2048
    ollama_keep_alive: str = "30m"
    # температура генерации (stage-24): строгий JSON-анализ на 3B-модели при
    # дефолтных 0.8 дрейфует и галлюцинирует — нужна детерминированность
    ollama_temperature: float = 0.2
    # провайдер LLM-бэкенда (тест test-glm-cloud-adapter): "ollama" — локальный
    # Ollama (стенд по умолчанию, §3.5); "openai" — OpenAI-совместимый API
    # (например Z.ai GLM) для экспериментов с качеством разбора на большой
    # модели. При "openai": ollama_url трактуется как базовый URL API
    # (.../chat/completions), ollama_model — имя модели у провайдера,
    # llm_api_key — Bearer-токен. Дефолт не меняет поведение стенда.
    llm_provider: str = "ollama"
    llm_api_key: str = ""
    correlation_window_minutes: int = 5
    # автоматический LLM-анализ инцидентов без задержек (§3.3.3 ВКР, p:80):
    # auto_analysis — главный выключатель, auto_analysis_levels — какие уровни
    # риска анализировать автоматически (плановый режим: перечислить все уровни).
    # Stage-18 (фидбек): автоанализ и автоконвейер реагирования — ТОЛЬКО для
    # low; critical/high/medium анализирует и закрывает оператор
    auto_analysis: bool = True
    auto_analysis_levels: str = "low"
    # автоматическое закрытие инцидента (stage-17): уровни, при которых система
    # АВТОМАТИЧЕСКИ закрывает инцидент после успешного автоанализа и выполнения
    # действий («фильтр автоматического закрытия»); пустая строка — выключено
    auto_close_levels: str = "low"
    # JWT-авторизация пользователей SOC (stage-09)
    jwt_secret: str = "dev-secret-change-me-in-production"
    jwt_algorithm: str = "HS256"
    token_expire_minutes: int = 480

    # Wazuh Manager API: block_ip / isolate_host уходят в PUT /active-response менеджера,
    # менеджер доставляет команду wazuh-агенту на ВМ актива (docs/E2E_STAND.md).
    # Self-signed сертификат менеджера — verify_tls=False по умолчанию.
    # Учётка wazuh/wazuh — дефолт стенда (read-only роль включает
    # active-response:run, verified live); wazuh-wui требует run_as.
    wazuh_api_url: str = "https://wazuh-manager:55000"
    wazuh_api_user: str = "wazuh"
    wazuh_api_password: str = "wazuh"
    wazuh_api_verify_tls: bool = False
    # таймаут вызова Wazuh API (сек): реакции быстрые, долгих операций нет
    wazuh_api_timeout_seconds: int = 15

    # Explicitly enabled by a lab operator; no implicit target or mount.
    triage_report_root: str = ""
    triage_allowed_targets: str = ""
    # Optional signed HTTPS return for one dedicated lab agent. No default key.
    triage_report_receiver_agent_id: str = ""
    triage_report_receiver_key: SecretStr = SecretStr("")

    # Dedicated private mTLS controller on an enrolled OpenVPN host. Disabled
    # unless explicitly configured; never use the legacy Wazuh process kill.
    vpn_control_url: str = ""
    vpn_control_server_id: str = ""
    vpn_control_ca: str = ""
    vpn_control_client_cert: str = ""
    vpn_control_client_key: str = ""

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")


settings = Settings()
