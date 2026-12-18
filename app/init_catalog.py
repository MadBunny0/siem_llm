"""Engineering defaults and deliberately synthetic demo assets/zones.

The core rules and playbooks are installed once on a fresh database.
The demo catalog uses documentation address space (RFC 5737).
"""

GUARDED_IMPORT_RULE = {
    "name": "guarded_import_outcomes",
    "description": "Сверка решения валидации и исхода записи партий в контролируемом импорте",
    "conditions": [
        {"field": "event_type", "operator": "in", "value": [
            "guarded_import_validation", "guarded_import_persistence",
        ]},
    ],
    "time_window_minutes": 5,
    "min_events": 2,
    "priority": 9,
    "is_active": True,
}

CORRELATION_RULES = [
    {
        # T1110 Метод перебора (§3.3.2: «подбор паролей»)
        "name": "brute_force_attempts",
        "description": "T1110 Метод перебора: множественные неудачные попытки входа с одного IP за короткое время",
        "conditions": [
            {"field": "event_type", "operator": "like", "value": "authentication_failed"},
            {"field": "user", "operator": "neq", "value": ""},
        ],
        "time_window_minutes": 5,
        "min_events": 3,
        "priority": 2,
        "is_active": True,
        "mitre_tactic": "credential_access",
        "mitre_technique": "T1110",
    },
    {
        # T1110 Успешная компрометация после подбора (С1-бис, фидбек
        # заказчика 2026-11-18): успешный вход с того же адреса после
        # неудачных попыток — прямое доказательство компрометации учётной
        # записи; событие доклеивается к инциденту брутфорса (связанность
        # по активу в окне) и даёт LLM доказательства для TP-вердикта
        "name": "brute_force_succeeded",
        "description": "T1110 Успешный вход после неудачных попыток: признак компрометации учётной записи",
        "conditions": [
            {"field": "event_type", "operator": "like", "value": "authentication_success"},
        ],
        "time_window_minutes": 5,
        "min_events": 1,
        "priority": 2,
        # по умолчанию ВЫКЛЮЧЕНО: успешный вход сам по себе легитимен и
        # без инцидента брутфорса в окне создавал бы шумовой инцидент на
        # каждый легитимный вход. Активируется для С1-бис прогона
        "is_active": False,
        "mitre_tactic": "credential_access",
        "mitre_technique": "T1110",
    },
    {
        # T1110.003 Распыление паролей (§3.3.2: «перебор учётных записей»):
        # одна учётка после другой с одного IP — совпадение по src_ip
        "name": "password_spraying",
        "description": "T1110.003 Распыление паролей: перебор разных учётных записей с одного IP за окно",
        "conditions": [
            {"field": "event_type", "operator": "like", "value": "authentication_failed"},
            {"field": "src_ip", "operator": "neq", "value": ""},
        ],
        "time_window_minutes": 10,
        "min_events": 5,  # выше brute_force: 4 события одной учётки = brute, 5+ разных = spraying
        "priority": 3,  # spraying специфичнее brute_force — детерминированно перебивает его
        "is_active": True,
        "mitre_tactic": "credential_access",
        "mitre_technique": "T1110.003",
    },
    {
        # T1046 Изучение сетевых служб (§3.3.2: «сетевое сканирование»).
        # БЕЗ тактики (mitre_tactic=None): универсальное правило-«шумосборка»
        # ловит любой повторяющийся трафик, включая легитимный, — критичность
        # остаётся по числовой модели §3.3.3 (fallback, stage-17)
        "name": "repeated_scan",
        "description": "T1046 Изучение сетевых служб: повторяющиеся события с одного IP в течение окна корреляции",
        "conditions": [
            {"field": "src_ip", "operator": "neq", "value": ""},
        ],
        "time_window_minutes": 10,
        "min_events": 2,
        "priority": 1,
        "is_active": True,
        "mitre_tactic": None,
        "mitre_technique": "T1046",
    },
    {
        # T1068 / T1548 Повышение привилегий (§3.3.2: «попытки получения НСД»)
        "name": "privilege_escalation_attempt",
        "description": "T1068/T1548 Повышение привилегий: эксплуатация уязвимостей или обход контроля привилегий",
        "conditions": [
            {"field": "event_type", "operator": "like", "value": "privilege"},
        ],
        "time_window_minutes": 10,
        "min_events": 1,
        "priority": 3,
        "is_active": True,
        "mitre_tactic": "privilege_escalation",
        "mitre_technique": "T1068",
    },
    {
        # T1190 Недостатки в общедоступном приложении
        "name": "web_attack",
        "description": "T1190 Недостатки в общедоступном приложении: попытки эксплуатации веб-ресурсов",
        "conditions": [
            {"field": "event_type", "operator": "like", "value": "web"},
        ],
        "time_window_minutes": 5,
        "min_events": 2,
        "priority": 2,
        "is_active": True,
        "mitre_tactic": "initial_access",
        "mitre_technique": "T1190",
    },
    {
        # T1595 Разведка периметра (скан). Единственное правило с LOW-базой
        # (reconnaissance — матрица критичности): даёт low-инциденты для
        # демонстрации автоанализа/автозакрытия (AUTO_ANALYSIS/AUTO_CLOSE_LEVELS)
        "name": "recon_scan",
        "description": "T1595 Разведка периметра: сканирование и сбор информации о ресурсах",
        "conditions": [
            {"field": "event_type", "operator": "like", "value": "recon"},
        ],
        "time_window_minutes": 5,
        "min_events": 1,
        "priority": 1,
        "is_active": True,
        "mitre_tactic": "reconnaissance",
        "mitre_technique": "T1595",
    },
    {
        # T1204 Выполнение с участием пользователя (запуск вредоносного ПО)
        "name": "malware_detection",
        "description": "T1204 Вредоносное ПО: обнаружение вредоносной активности или выполнения",
        "conditions": [
            {"field": "event_type", "operator": "like", "value": "malware"},
        ],
        "time_window_minutes": 10,
        "min_events": 1,
        "priority": 3,
        "is_active": True,
        "mitre_tactic": "execution",
        "mitre_technique": "T1204",
    },
    {
        # T1048 Эксфильтрация по альтернативному протоколу
        "name": "data_exfiltration",
        "description": "T1048 Эксфильтрация данных: признаки несанкционированной передачи данных",
        "conditions": [
            {"field": "event_type", "operator": "like", "value": "exfiltration"},
        ],
        "time_window_minutes": 15,
        "min_events": 1,
        "priority": 3,
        "is_active": True,
        "mitre_tactic": "exfiltration",
        "mitre_technique": "T1048",
    },
]

PLAYBOOKS = [
    {
        "name": "block_ip",
        "description": "Блокировка IP-адреса источника подозрительной активности",
        "trigger_conditions": {"attack_type": ["network_scan", "brute_force"]},
        "allowed_actions": ["block_ip"],
        "steps": [
            {"action": "block_ip", "target": "{{src_ip}}", "tool": "firewall"}
        ],
        "success_criteria": [
            "Новые соединения с заблокированного IP-адреса отсутствуют",
            "Правило блокировки подтверждено межсетевым экраном",
            "Инцидент переведён в статус in_progress",
        ],
        "priority": 1,
        "is_active": True,
    },
    {
        "name": "disable_account",
        "description": "Временная блокировка учётной записи при признаках компрометации",
        "trigger_conditions": {"attack_type": ["credential_attack"]},
        "allowed_actions": ["disable_account"],
        "steps": [
            {"action": "disable_account", "target": "{{user}}", "tool": "idm"}
        ],
        "success_criteria": [
            "Учётная запись заблокирована в подсистеме управления пользователями",
            "Попытки входа под учётной записью отклоняются",
        ],
        "priority": 2,
        "is_active": True,
    },
    {
        # правка заказчика (2026-11-29): «отключение учётки — ломать VPN-сессию»
        "name": "terminate_vpn",
        "description": "Разрыв VPN-сессии нарушителя (OpenVPN management: kill по учётной записи)",
        "trigger_conditions": {"attack_type": ["credential_attack", "brute_force"]},
        "allowed_actions": ["terminate_vpn"],
        "steps": [
            {"action": "terminate_vpn", "target": "{{user}}", "tool": "openvpn-management"}
        ],
        "success_criteria": [
            "VPN-сессия нарушителя разорвана (management kill)",
            "Трафик нарушителя через туннель прекращается",
        ],
        "priority": 2,
        "is_active": True,
    },
    {
        "name": "isolate_host",
        "description": "Изоляция скомпрометированного узла от корпоративной сети",
        "trigger_conditions": {"attack_type": ["malware", "privilege_escalation"]},
        "allowed_actions": ["isolate_host"],
        "steps": [
            {"action": "isolate_host", "target": "{{asset}}", "tool": "edr"}
        ],
        "success_criteria": [
            "Узел изолирован от корпоративной сети (карантин EDR)",
            "Доступ к узлу сохранён только для администратора безопасности",
        ],
        "priority": 3,
        "is_active": True,
    },
    {
        "name": "collect_evidence",
        "description": "Ограниченный Linux-Трианж для допущенного актива",
        "trigger_conditions": {"attack_type": ["monitor", "collect_evidence"]},
        "allowed_actions": ["collect_evidence"],
        "steps": [
            {"action": "collect_evidence", "target": "{{incident}}", "tool": "linux_triage"}
        ],
        "success_criteria": [
            "Получен и проверен ограниченный отчёт подтверждённого Linux-агента",
            "Состав отчёта и состояние сбора зафиксированы в аудите",
        ],
        "priority": 1,
        "is_active": True,
    },
    {
        "name": "monitor",
        "description": "Наблюдение за инцидентом без активного вмешательства",
        "trigger_conditions": {"attack_type": ["monitor"]},
        "allowed_actions": ["monitor"],
        "steps": [
            {"action": "monitor", "target": "{{incident}}", "tool": "none"}
        ],
        "success_criteria": [
            "Инцидент взят под наблюдение",
            "Повторные события фиксируются в журнале аудита",
        ],
        "priority": 1,
        "is_active": True,
    },
]

DEMO_ASSETS = [
    dict(name="demo-web-01", type="application", criticality="medium", network_segment="internal",
         description="Synthetic demo asset", ip_addresses="192.0.2.10"),
]

DEMO_ZONES = [
    dict(cidr="192.0.2.0/24", name="Demo internal", zone_type="internal"),
    dict(cidr="198.51.100.0/24", name="Demo external", zone_type="external"),
]
