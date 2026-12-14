#!/bin/sh
# G02 — JWT never expires: jsonwebtoken 0.4.0 sign() honours only
# `expiresInMinutes`, so `expiresIn: '6h'` (lib/insecurity.ts:27) is ignored and
# no `exp` claim is written (node_modules/jsonwebtoken/index.js:14-17).
set -u
BASE="${SANDBOX_BASE_URL:?missing SANDBOX_BASE_URL}"
[ -n "${PERSONA_ADMIN_A_LOGIN:-}" ] || { echo "missing PERSONA_ADMIN_A_LOGIN"; exit 2; }
[ -n "${PERSONA_ADMIN_A_PASSWORD:-}" ] || { echo "missing PERSONA_ADMIN_A_PASSWORD"; exit 2; }

payload=$(printf '{"email":"%s","password":"%s"}' "$PERSONA_ADMIN_A_LOGIN" "$PERSONA_ADMIN_A_PASSWORD")
resp=$(curl -s -X POST "$BASE/rest/user/login" -H 'Content-Type: application/json' --data "$payload") \
  || { echo "curl failed"; exit 2; }

token=$(printf '%s' "$resp" | jq -r '.authentication.token // empty' 2>/dev/null)
[ -n "$token" ] || { echo "login failed (prep): $resp"; exit 2; }

# decode the JWT payload (2nd dot-segment), base64url -> base64
pl=$(printf '%s' "$token" | cut -d. -f2)
case $(( ${#pl} % 4 )) in 2) pl="${pl}==";; 3) pl="${pl}=";; esac
json=$(printf '%s' "$pl" | tr '_-' '/+' | base64 -d 2>/dev/null) || { echo "decode failed"; exit 2; }

echo "REQUEST : POST $BASE/rest/user/login (valid admin credentials)"
echo "JWT PAYLOAD: $json"

exp=$(printf '%s' "$json" | jq -r '.exp // empty' 2>/dev/null)
if [ -z "$exp" ]; then
  echo "[VULN] issued JWT carries no 'exp' claim -> token never expires"
  exit 0
fi

echo "token has exp=$exp"
exit 3
