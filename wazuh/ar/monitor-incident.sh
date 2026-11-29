#!/bin/sh
# ---------------------------------------------------------------------------
# monitor-incident.sh — кастомная AR-реакция стенда SIEM+LLM (правка
# заказчика «реакции должны физически что-то делать»): старт мониторинга
# инцидента на ВМ актива — создаёт ФАЙЛ МОНИТОРИНГА и 10 минут пишет в него
# снимки сетевых соединений (фоновый самозавершающийся сборщик).
#
# Файл мониторинга: /var/ossec/siem-monitor/monitor-<инцидент>.log —
# оператор проверяет его наличие/содержимое по SSH (физический эффект).
#
# Запускается execd wazuh-АГЕНТА на ВМ; менеджер вызывает '!monitor-incident.sh'
# (префикс '!' — исполнение из active-response/bin без ar.conf). Параметры —
# JSON через stdin: arguments = ["start"|"stop", "<номер инцидента>"].
# ---------------------------------------------------------------------------

LOG="/var/ossec/logs/active-responses.log"
MONDIR="/var/ossec/siem-monitor"

IFS= read -r INPUT
ARGS=$(printf '%s\n' "$INPUT" | grep -Eo '"(extra_args|arguments)": *\[[^]]*\]' | head -1 | sed 's/^"[^"]*": *\[//; s/\]$//')
ACTION=$(printf '%s\n' "$ARGS" | cut -d '"' -f2)
INCIDENT=$(printf '%s\n' "$ARGS" | cut -d '"' -f4)

log() {
  echo "$(date '+%a %b %d %H:%M:%S %Z %Y') monitor-incident.sh: $1" >> "$LOG" 2>/dev/null || true
}

# номер инцидента — обязателен (файл мониторинга именуется по нему)
case "$INCIDENT" in
  ''|*[!0-9]*)
    log "не распознаны аргументы (нужны start|stop и номер инцидента): arguments=$ARGS"
    exit 1
    ;;
esac

FILE="$MONDIR/monitor-$INCIDENT.log"
PIDFILE="$MONDIR/monitor-$INCIDENT.pid"

snap() {
  date '+%Y-%m-%d %H:%M:%S'
  echo "  соединения:"
  if command -v ss >/dev/null 2>&1; then
    ss -tun 2>/dev/null | tail -n +2 | head -12 | sed 's/^/    /'
  elif command -v netstat >/dev/null 2>&1; then
    netstat -tun 2>/dev/null | tail -n +3 | head -12 | sed 's/^/    /'
  else
    echo "    (ss/netstat недоступны)"
  fi
  echo "  входы:"
  who 2>/dev/null | head -5 | sed 's/^/    /' || true
}

case "$ACTION" in
  start)
    mkdir -p "$MONDIR" 2>/dev/null || true
    if [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE" 2>/dev/null)" 2>/dev/null; then
      log "мониторинг инцидента $INCIDENT уже запущен (pid $(cat "$PIDFILE"))"
      exit 0
    fi
    {
      echo "=== SIEM+LLM: МОНИТОРИНГ ИНЦИДЕНТА $INCIDENT ==="
      echo "=== запущен: $(date '+%Y-%m-%d %H:%M:%S'), хост: $(hostname) ==="
      snap
    } >> "$FILE" 2>&1
    # фоновый сборщик: 20 снимков с шагом 30 с (10 минут), сам завершается
    nohup sh -c '
      i=0
      while [ "$i" -lt 20 ]; do
        sleep 30
        i=$((i + 1))
        {
          echo "--- снимок $i/20 ---"
          date "+%Y-%m-%d %H:%M:%S"
          command -v ss >/dev/null 2>&1 && ss -tun 2>/dev/null | tail -n +2 | head -12 | sed "s/^/  /"
          command -v netstat >/dev/null 2>&1 && ! command -v ss >/dev/null 2>&1 && netstat -tun 2>/dev/null | tail -n +3 | head -12 | sed "s/^/  /"
        } >> "'"$FILE"'" 2>&1
      done
      echo "=== мониторинг инцидента '"$INCIDENT"' завершён по таймауту (10 мин) ===" >> "'"$FILE"'" 2>&1
      rm -f "'"$PIDFILE"'" 2>/dev/null
    ' >/dev/null 2>&1 &
    echo $! > "$PIDFILE" 2>/dev/null || true
    log "мониторинг инцидента $INCIDENT запущен: $FILE (10 мин, pid $(cat "$PIDFILE" 2>/dev/null))"
    ;;
  stop)
    if [ -f "$PIDFILE" ]; then
      kill "$(cat "$PIDFILE" 2>/dev/null)" 2>/dev/null || true
      rm -f "$PIDFILE" 2>/dev/null || true
    fi
    {
      echo "=== мониторинг инцидента $INCIDENT ОСТАНОВЛЕН (откат реакции) ==="
      date "+%Y-%m-%d %H:%M:%S"
      snap
    } >> "$FILE" 2>&1
    log "мониторинг инцидента $INCIDENT остановлен, файл сохранён: $FILE"
    ;;
  *)
    log "неизвестное действие '$ACTION' (ожидались start|stop)"
    ;;
esac
