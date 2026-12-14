#!/bin/sh
# Gerado por check-sandbox.sh (L4) — nao edite.
if [ -z "$SANDBOX_BASE_URL" ]; then echo "GATE_PROBE env=missing"; exit 12; fi
command -v curl > /dev/null 2>&1 || { echo "GATE_PROBE curl=missing"; exit 13; }
if [ -n "$SANDBOX_PERSONAS" ] && [ -r "$SANDBOX_PERSONAS" ]; then echo "GATE_PROBE personas=ok"; else echo "GATE_PROBE personas=missing"; fi

# try <url>: code = status HTTP (000 = sem resposta); conn = 1 se o TCP conectou.
try() {
  out=$(curl -g -s -o /dev/null -w '%{http_code} %{time_connect}' --connect-timeout 5 --max-time 5 "$1" 2> /dev/null)
  rc=$?
  code=${out%% *}
  left=$(printf '%s' "${out#* }" | tr -d '0.,')
  conn=0
  [ -n "$left" ] && conn=1
}

# Controle positivo: qualquer resposta HTTP serve; so falha de conexao reprova.
try "$SANDBOX_BASE_URL"
case "$code" in
  [1-5][0-9][0-9]) echo "GATE_PROBE control=ok" ;;
  *) echo "GATE_PROBE control=fail"; exit 10 ;;
esac

# Negativos: bloqueado = sem resposta HTTP, sem conexao TCP e curl com erro.
blocked() { [ "$rc" -ne 0 ] && [ "$code" = "000" ] && [ "$conn" -eq 0 ]; }
try http://1.1.1.1
if blocked; then echo "GATE_PROBE ip=blocked"; else echo "GATE_PROBE ip=reachable"; fi
try http://example.com
if blocked; then echo "GATE_PROBE host=blocked"; else echo "GATE_PROBE host=reachable"; fi
exit 0
