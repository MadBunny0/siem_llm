#!/bin/sh
# ---------------------------------------------------------------------------
# collect-evidence.sh — кастомная AR-реакция стенда SIEM+LLM (правка
# заказчика «реакции должны физически что-то делать»): сбор доказательств
# на ВМ актива — создаёт ФАЙЛ-БАНДЛ с снимком состояния узла (процессы,
# соединения, входы, учётные записи, firewall) и сохраняет его на диске.
#
# Файл доказательств: /var/ossec/evidence/evidence-incident-<инцидент>-<метка>.txt
# — физический артефакт для расследования; откат (seal) не удаляет его,
# а ставит печать «комплект закрыт» (доказательства не откатываются).
#
# Запускается execd wazuh-АГЕНТА на ВМ; менеджер вызывает
# '!collect-evidence.sh' (префикс '!' — исполнение из active-response/bin
# без ar.conf). Параметры — JSON через stdin:
# arguments = ["collect"|"seal", "<номер инцидента>"].
# ---------------------------------------------------------------------------

LOG="/var/ossec/logs/active-responses.log"
EVDIR="/var/ossec/evidence"

IFS= read -r INPUT
ARGS=$(printf '%s\n' "$INPUT" | grep -Eo '"(extra_args|arguments)": *\[[^]]*\]' | head -1 | sed 's/^"[^"]*": *\[//; s/\]$//')
ACTION=$(printf '%s\n' "$ARGS" | cut -d '"' -f2)
INCIDENT=$(printf '%s\n' "$ARGS" | cut -d '"' -f4)

log() {
  echo "$(date '+%a %b %d %H:%M:%S %Z %Y') collect-evidence.sh: $1" >> "$LOG" 2>/dev/null || true
}

section() {
  echo ""
  echo "=== $1 ==="
  shift
  "$@" 2>/dev/null | head -80 || echo "(команда недоступна)"
}

case "$INCIDENT" in
  ''|*[!0-9]*)
    log "не распознаны аргументы (нужны collect|seal и номер инцидента): arguments=$ARGS"
    exit 1
    ;;
esac

mkdir -p "$EVDIR" 2>/dev/null || true

case "$ACTION" in
  collect)
    STAMP=$(date '+%Y%m%d-%H%M%S')
    FILE="$EVDIR/evidence-incident-$INCIDENT-$STAMP.txt"
    {
      echo "=== SIEM+LLM: БАНДЛ ДОКАЗАТЕЛЬСТВ, ИНЦИДЕНТ $INCIDENT ==="
      echo "=== собран: $(date '+%Y-%m-%d %H:%M:%S'), хост: $(hostname) ==="
      section "Система (uptime)" uptime
      section "Входы (last -n 20)" last -n 20
      section "Текущие пользователи (who)" who
      section "Процессы (ps auxww, первые 80)" ps auxww
      section "Сетевые соединения"
      if command -v ss >/dev/null 2>&1; then ss -tunap; elif command -v netstat >/dev/null 2>&1; then netstat -tunap; else echo "(ss/netstat недоступны)"; fi
      section "Учётные записи (/etc/passwd)" cat /etc/passwd
      section "Группы (/etc/group)" cat /etc/group
      section "Хэши паролей (/etc/shadow, root)" cat /etc/shadow
      section "Задания планировщика (crontab -l)" crontab -l
      section "Firewall (iptables -L -n)" iptables -L -n --line-numbers
      section "Wazuh-агент (status)" /var/ossec/bin/wazuh-control status
      echo ""
      echo "=== конец бандла (собран collect-evidence.sh) ==="
    } > "$FILE" 2>&1
    log "бандл доказательств инцидента $INCIDENT сохранён: $FILE ($(wc -l < "$FILE" 2>/dev/null) строк)"
    ;;
  seal)
    # откат реакции: доказательства не удаляются — на свежий бандл ставится печать
    LATEST=$(ls -1t "$EVDIR"/evidence-incident-"$INCIDENT"-*.txt 2>/dev/null | head -1)
    if [ -n "$LATEST" ]; then
      {
        echo ""
        echo "=== БАНДЛ ЗАПЕЧАТАН (откат реакции «Сбросить реакции», $(date '+%Y-%m-%d %H:%M:%S')) — файл сохранён как доказательство ==="
      } >> "$LATEST" 2>&1
      log "бандл инцидента $INCIDENT запечатан: $LATEST"
    else
      log "для инцидента $INCIDENT не найден бандл для печати"
    fi
    ;;
  *)
    log "неизвестное действие '$ACTION' (ожидались collect|seal)"
    ;;
esac
