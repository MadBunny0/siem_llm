from datetime import datetime, timezone
from sqlalchemy import String, Text, DateTime, ForeignKey, JSON, Table, Column, Integer, Boolean, Float, Index
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.db import Base

incident_events = Table(
    "incident_events", Base.metadata,
    Column("incident_id", ForeignKey("incidents.id"), primary_key=True),
    Column("event_id", ForeignKey("events.id"), primary_key=True),
)

class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(100), unique=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(50), default="analyst")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )

class Event(Base):
    __tablename__ = "events"
    # индексы под корреляцию (stage-11): окно по времени + совпадение атрибутов в SQL
    __table_args__ = (
        Index("ix_events_timestamp", "timestamp"),
        Index("ix_events_src_ip", "src_ip"),
        Index("ix_events_user", "user"),
        Index("ix_events_asset_id", "asset_id"),
    )
    id: Mapped[int] = mapped_column(primary_key=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    source: Mapped[str] = mapped_column(String(255))
    event_type: Mapped[str] = mapped_column(String(100))
    user: Mapped[str | None] = mapped_column(String(255))
    src_ip: Mapped[str | None] = mapped_column(String(50))
    asset_id: Mapped[int | None] = mapped_column(ForeignKey("assets.id"), nullable=True)
    criticality_level: Mapped[int | None] = mapped_column(Integer, nullable=True)
    raw_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    raw_data: Mapped[dict] = mapped_column(JSON)
    incidents: Mapped[list["Incident"]] = relationship(
        secondary=incident_events, back_populates="events"
    )

class Incident(Base):
    __tablename__ = "incidents"
    # индексы под ленту инцидентов (legacy-cleanup): фильтры и сортировка
    # GET /incidents — самые частые запросы дашборда
    __table_args__ = (
        Index("ix_incidents_status", "status"),
        Index("ix_incidents_severity", "severity"),
        Index("ix_incidents_created_at", "created_at"),
    )
    id: Mapped[int] = mapped_column(primary_key=True)
    title: Mapped[str] = mapped_column(String(255))
    description: Mapped[str] = mapped_column(Text)
    severity: Mapped[str] = mapped_column(String(20), default="low")
    status: Mapped[str] = mapped_column(String(30), default="new")
    asset_id: Mapped[int | None] = mapped_column(ForeignKey("assets.id"), nullable=True)
    attack_type: Mapped[str | None] = mapped_column(String(100))
    risk_score: Mapped[int] = mapped_column(Integer, default=0)
    # Разбор оценки критичности (stage-22): почему инцидент получил свой
    # уровень — база по матрице MITRE + повышения с объяснениями и/или
    # числа модели риска §3.3.3 (база, бонус серии, p_implement,
    # достоверность корреляции). Заполняется при ingest; в карточке —
    # блок «Оценка критичности»
    severity_factors: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    # Правило корреляции, при котором инцидент СФОРМИРОВАН (фидбек заказчика
    # 2026-11-18): тактика в разборе критичности стабильна при доклейке
    # событий других правил — пересчёт использует правило формирования,
    # а не правило последнего события. Integer без FK: правило может быть
    # удалено оператором после формирования инцидента
    rule_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # Итоговый Summary оператора (фидбек заказчика 2026-11-18): при закрытии
    # инцидента сохраняется редактируемое резюме (предзаполняется из
    # последнего анализа LLM); отображается в карточке рядом с историей анализов
    summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
    analyst_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    # владение инцидентом (stage-14): аналитик, взявший инцидент в работу;
    # другой аналитик работать с ним не может (админ — исключение)
    analyst: Mapped["User | None"] = relationship("User")
    # Карта ручных запусков playbook-действий по инциденту (stage-18, фидбек):
    # {action: {"mode", "at", "by"}} — отметки хранятся на сервере, состояние
    # кнопок действий видно всем операторам, а не только в localStorage
    manual_actions: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    events: Mapped[list[Event]] = relationship(
        secondary=incident_events, back_populates="incidents"
    )
    analyses: Mapped[list["Analysis"]] = relationship(back_populates="incident")
    # связь с защищаемым активом
    asset: Mapped["Asset"] = relationship(back_populates="incidents")
    # связь с выполненными ответными действиями
    response_actions: Mapped[list["ResponseAction"]] = relationship(
        back_populates="incident", cascade="all, delete-orphan"
    )

# ---------------------------------------------------------------------------
# Сущность Analysis (LLMAnalysis) — результаты интеллектуального анализа LLM
# ---------------------------------------------------------------------------
class Analysis(Base):
    __tablename__ = "analyses"
    # индексы (legacy-cleanup): последний анализ инцидента (confirm-action,
    # карточка) и сортировка /analyses
    __table_args__ = (
        Index("ix_analyses_incident_id", "incident_id"),
        Index("ix_analyses_created_at", "created_at"),
    )
    id: Mapped[int] = mapped_column(primary_key=True)
    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.id"), nullable=False)
    model: Mapped[str] = mapped_column(String(100))
    prompt: Mapped[str] = mapped_column(Text)
    # поля по Таблице 3.1 (глава 3.2 ВКР) — отдельные колонки для статистики качества
    description: Mapped[str] = mapped_column(Text)  # сформированное описание инцидента
    attack_type: Mapped[str | None] = mapped_column(String(100))  # предполагаемый тип атаки
    confidence: Mapped[float | None] = mapped_column(Float, default=None)  # уровень достоверности (0.0–1.0)
    explanation: Mapped[str | None] = mapped_column(Text)  # текстовое обоснование
    recommended_action: Mapped[str | None] = mapped_column(Text)  # перечень рекомендуемых действий
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
    incident: Mapped[Incident] = relationship(back_populates="analyses")
    # сохраняем полный ответ LLM в JSON для расследований
    response_raw: Mapped[dict | None] = mapped_column(JSON)


class AnalysisJob(Base):
    __tablename__ = "analysis_jobs"
    __table_args__ = (
        Index("ix_analysis_jobs_state_id", "state", "id"),
        Index("ix_analysis_jobs_incident_id", "incident_id"),
    )
    id: Mapped[int] = mapped_column(primary_key=True)
    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.id"), nullable=False)
    initiated_by: Mapped[str] = mapped_column(String(30), nullable=False)
    state: Mapped[str] = mapped_column(String(20), default="queued", nullable=False)
    request_key: Mapped[str | None] = mapped_column(String(64), unique=True)
    incident_status: Mapped[str] = mapped_column(String(30), nullable=False)
    incident_updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    analysis_id: Mapped[int | None] = mapped_column(ForeignKey("analyses.id"))
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    lease_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    lease_token: Mapped[str | None] = mapped_column(String(32))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    error: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )


class AnalysisRequest(Base):
    __tablename__ = "analysis_requests"
    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    job_id: Mapped[int] = mapped_column(ForeignKey("analysis_jobs.id"), nullable=False)


class IngestReceipt(Base):
    __tablename__ = "ingest_receipts"
    key: Mapped[str] = mapped_column(String(70), primary_key=True)
    payload_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    result: Mapped[dict | None] = mapped_column(JSON)


# ---------------------------------------------------------------------------
# Сущность Asset — защищаемые активы корпоративной информационной системы
# ---------------------------------------------------------------------------
class Asset(Base):
    __tablename__ = "assets"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    type: Mapped[str] = mapped_column(String(100))  # server, workstation, network_device, application
    criticality: Mapped[str] = mapped_column(String(50), default="medium")  # low, medium, high, critical
    network_segment: Mapped[str | None] = mapped_column(String(255))
    description: Mapped[str | None] = mapped_column(Text)
    ip_addresses: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
    # связь с инцидентами — один актив может порождать несколько инцидентов
    incidents: Mapped[list["Incident"]] = relationship(back_populates="asset")


# ---------------------------------------------------------------------------
# Сущность Notification — ITSM-уведомления аналитикам SOC
# ---------------------------------------------------------------------------
class Notification(Base):
    __tablename__ = "notification_logs"
    # сортировка /notifications (legacy-cleanup)
    __table_args__ = (Index("ix_notification_logs_created_at", "created_at"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    event_type: Mapped[str] = mapped_column(String(100))  # incident_created, incident_analyzed, action_executed, correlation_triggered
    incident_id: Mapped[int | None] = mapped_column(ForeignKey("incidents.id"))
    recipient: Mapped[str] = mapped_column(String(255))  # email аналитика / Slack-канал
    channel: Mapped[str] = mapped_column(String(50))  # email, slack, teams
    message: Mapped[str] = mapped_column(Text)
    payload: Mapped[dict | None] = mapped_column(JSON)
    status: Mapped[str] = mapped_column(String(50), default="pending")  # pending, sent, failed
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
    # колонка БД осталась "metadata" — имя атрибута зарезервировано SQLAlchemy (Declarative API)
    metadata_json: Mapped[dict | None] = mapped_column("metadata", JSON)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
    # связь с инцидентом (many-to-one по incident_id)
    incident: Mapped["Incident | None"] = relationship()


# ---------------------------------------------------------------------------
# Сущность CorrelationRule — правила выявления инцидентов
# ---------------------------------------------------------------------------
class CorrelationRule(Base):
    __tablename__ = "correlation_rules"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str | None] = mapped_column(Text)  # nullable: описание опционально в API (stage-11)
    conditions: Mapped[dict] = mapped_column(JSON)  # список условий срабатывания
    time_window_minutes: Mapped[int] = mapped_column(Integer, default=5)
    min_events: Mapped[int] = mapped_column(Integer, default=1)  # порог повторений (§3.3.2 ВКР)
    priority: Mapped[int] = mapped_column(Integer, default=1)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    # матрица критичности (stage-17): тактика/техника MITRE ATT&CK правила;
    # тактика задаёт базовую критичность (app/services/criticality.py),
    # None — критичность по числовой модели риска (fallback)
    mitre_tactic: Mapped[str | None] = mapped_column(String(50), nullable=True)
    mitre_technique: Mapped[str | None] = mapped_column(String(50), nullable=True)
    # ручной флаг «отдельно отмеченные критичные события поставщика логов»
    # (п.7 процедуры определения критичности, v3.1) — повышает критичность
    escalated_by_vendor: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )


# ---------------------------------------------------------------------------
# Сущность NetworkZone — справочник подсетей-источников (правка заказчика
# №3): по CIDR определяется принадлежность источника активности — аналитик
# видит зону в карточке, LLM учитывает её в вердикте (внутрикорпоративный
# легитимный источник → закрыть как разрешённую активность; внешний → блок)
# ---------------------------------------------------------------------------
class NetworkZone(Base):
    __tablename__ = "network_zones"
    id: Mapped[int] = mapped_column(primary_key=True)
    cidr: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    # internal — внутрикорпоративная (легитимная активность); external — внешняя
    zone_type: Mapped[str] = mapped_column(String(16), nullable=False, default="external")
    owner: Mapped[str | None] = mapped_column(String(255), nullable=True)
    description: Mapped[str | None] = mapped_column(Text)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )


# ---------------------------------------------------------------------------
# Сущность Playbook — сценарии автоматизированного реагирования
# ---------------------------------------------------------------------------
class Playbook(Base):
    __tablename__ = "playbooks"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str | None] = mapped_column(Text)  # nullable: описание опционально в API (stage-11)
    trigger_conditions: Mapped[dict] = mapped_column(JSON)  # условия применения
    allowed_actions: Mapped[list[str]] = mapped_column(JSON)  # допустимые действия
    steps: Mapped[list[dict]] = mapped_column(JSON)  # порядок выполнения операций
    success_criteria: Mapped[list | None] = mapped_column(JSON, default=None)  # критерии успешного завершения (§3.4, p:105)
    priority: Mapped[int] = mapped_column(Integer, default=1)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )


# Immutable scope made visible to the operator before any dispatch.
class ResponsePlan(Base):
    __tablename__ = "response_plans"
    __table_args__ = (Index("ix_response_plans_incident_version", "incident_id", "analysis_version"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.id"), nullable=False)
    # Analysis.id is the version; 0 means no saved analysis yet.
    analysis_version: Mapped[int] = mapped_column(Integer, nullable=False)
    action: Mapped[str] = mapped_column(String(100), nullable=False)
    playbook_id: Mapped[int] = mapped_column(Integer, nullable=False)
    route: Mapped[dict] = mapped_column(JSON, nullable=False)
    requires_confirmation: Mapped[bool] = mapped_column(Boolean, nullable=False)
    requested_by: Mapped[str] = mapped_column(String(100), nullable=False)
    state: Mapped[str] = mapped_column(String(20), default="prepared", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )


# ---------------------------------------------------------------------------
# Сущность ResponseAction — журнал попыток ответных действий
# ---------------------------------------------------------------------------
class ResponseAction(Base):
    __tablename__ = "response_actions"
    # выборки по инциденту (legacy-cleanup): сводка «Реакции (ВМ)», откат
    # реакций при reset-actions
    __table_args__ = (Index("ix_response_actions_incident_id", "incident_id"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.id"), nullable=False)
    playbook_id: Mapped[int | None] = mapped_column(ForeignKey("playbooks.id"))
    action_type: Mapped[str] = mapped_column(String(100), nullable=False)
    executed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
    result: Mapped[str | None] = mapped_column(Text)
    initiated_by: Mapped[str] = mapped_column(String(100))  # playbook, validation, manual
    # колонка БД осталась "metadata" — имя атрибута зарезервировано SQLAlchemy (Declarative API)
    metadata_json: Mapped[dict | None] = mapped_column("metadata", JSON)
    incident: Mapped["Incident"] = relationship(back_populates="response_actions")


# ---------------------------------------------------------------------------
# Сущность ValidationPolicy — формализованная политика DVE в БД (§3.4, p:103):
# какие действия разрешены для каждого уровня риска инцидента
# ---------------------------------------------------------------------------
class ValidationPolicy(Base):
    __tablename__ = "validation_policy"
    id: Mapped[int] = mapped_column(primary_key=True)
    severity: Mapped[str] = mapped_column(String(20), unique=True, nullable=False)  # low/medium/high/critical
    allowed_actions: Mapped[list[str]] = mapped_column(JSON)


# ---------------------------------------------------------------------------
# Сущность AuditLog — журнал аудита всех этапов обработки инцидента
# ---------------------------------------------------------------------------
class AuditLog(Base):
    __tablename__ = "audit_logs"
    # журнальная таблица — всегда последние записи (legacy-cleanup): limit-
    # выборка /audit-logs и отбор по инциденту в карточке
    __table_args__ = (
        Index("ix_audit_logs_timestamp", "timestamp"),
        Index("ix_audit_logs_incident_id", "incident_id"),
    )
    id: Mapped[int] = mapped_column(primary_key=True)
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
    event_type: Mapped[str] = mapped_column(String(100), nullable=False)  # event_ingested, normalized, correlated, risk_calculated, llm_analyzed, playbook_selected, action_executed, validation_result
    incident_id: Mapped[int | None] = mapped_column(ForeignKey("incidents.id"))
    event_id: Mapped[int | None] = mapped_column(ForeignKey("events.id"))
    details: Mapped[dict] = mapped_column(JSON)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
