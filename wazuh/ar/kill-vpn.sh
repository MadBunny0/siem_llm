#!/bin/sh
# ---------------------------------------------------------------------------
# kill-vpn.sh — кастомная AR-реакция стенда SIEM+LLM (правка заказчика:
# «отключение учётки — ломать VPN-сессию»): разрыв VPN-сессии нарушителя
# через management-интерфейс OpenVPN (kill <CN>). Цель — VPN common name,
# он же учётная запись из событий инцидента (compromised account).
#
# Сервер OpenVPN на ВМ актива (docs/E2E_STAND.md): TLS-режим, management
# 127.0.0.1:7505. Повторный kill идемпотентен — «Сбросить реакции» рвёт
# сессию ещё раз, если клиент успел переподключиться (сертификат сохраняется,
# поэтому переподключение возможно — полный отзыв доступа = revoke сертификата,
# вне рамок прототипа).
#
# Запускается execd wazuh-АГЕНТА на ВМ; менеджер вызывает '!kill-vpn.sh'
# (префикс '!' — исполнение из active-response/bin без ar.conf). Параметры —
# JSON через stdin: arguments = ["kill", "<VPN common name>"].
# ---------------------------------------------------------------------------

LOG="/var/ossec/logs/active-responses.log"
MGMT_HOST="127.0.0.1"
MGMT_PORT="7505"

IFS= read -r INPUT
ARGS=$(printf '%s\n' "$INPUT" | grep -Eo '"(extra_args|arguments)": *\[[^]]*\]' | head -1 | sed 's/^"[^"]*": *\[//; s/\]$//')
ACTION=$(printf '%s\n' "$ARGS" | cut -d '"' -f2)
TARGET=$(printf '%s\n' "$ARGS" | cut -d '"' -f4)

log() {
  echo "$(date '+%a %b %d %H:%M:%S %Z %Y') kill-vpn.sh: $1" >> "$LOG" 2>/dev/null || true
}

# CN обязателен (пустой kill выведет список клиентов вместо разрыва)
case "$TARGET" in
  ''|*[!A-Za-z0-9._-]*)
    log "не распознаны аргументы (нужны kill и VPN common name): arguments=$ARGS"
    exit 1
    ;;
esac

case "$ACTION" in
  kill)
    if ! command -v nc >/dev/null 2>&1; then
      log "nc недоступен — разрыв сессии невозможен"
      exit 1
    fi
    # stdin держится открытым 2 с (подконсеил): nc должен успеть прочитать
    # ответ management на kill, прежде чем получит quit
    RESPONSE=$( (printf 'kill %s\n' "$TARGET"; sleep 2; printf 'quit\n') | nc -w 5 "$MGMT_HOST" "$MGMT_PORT" 2>/dev/null | tr -d '\r')
    case "$RESPONSE" in
      *"SUCCESS"*)
        log "VPN-сессия $TARGET разорвана (management kill)"
        ;;
      *"ERROR"*)
        log "management вернул ошибку для $TARGET (нет такой сессии?): $(echo "$RESPONSE" | grep -i error | head -1)"
        ;;
      *)
        log "management не ответил корректно для $TARGET: $(echo "$RESPONSE" | head -2 | tr '\n' ' ')"
        ;;
    esac
    ;;
  *)
    log "неизвестное действие '$ACTION' (ожидался kill)"
    ;;
esac
