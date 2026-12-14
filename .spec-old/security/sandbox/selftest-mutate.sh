#!/bin/sh
# Autoteste de mutacao: login como admin A (token bearer) e POST /api/Products.
# Sai 0 somente se a aplicacao responder 201.
. "$SANDBOX_PERSONAS"
body=$(curl -sS --max-time 10 -H 'Content-Type: application/json' \
  -d "{\"email\":\"$PERSONA_ADMIN_A_LOGIN\",\"password\":\"$PERSONA_ADMIN_A_PASSWORD\"}" \
  "$SANDBOX_BASE_URL/rest/user/login") || exit 1
token=$(printf '%s' "$body" | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')
[ -n "$token" ] || { echo "login falhou" >&2; exit 1; }
code=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 10 \
  -H 'Content-Type: application/json' -H "Authorization: Bearer $token" \
  -d '{"name":"Selftest Juice","description":"sandbox selftest","price":3.5}' \
  "$SANDBOX_BASE_URL/api/Products") || exit 1
[ "$code" = "201" ] || { echo "status inesperado: $code" >&2; exit 1; }
exit 0
