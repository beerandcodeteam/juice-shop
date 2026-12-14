#!/bin/sh
# G33 — No global rate limiting and no login lockout (OWASP A07/A06)
# Proves: N consecutive failed logins for a valid account are all processed
# (HTTP 401, never 429/403), and a correct login still succeeds afterwards —
# no throttle, no account lockout, no backoff.
set -u

fail_prep() { echo "PREP-FAIL: $1" >&2; exit 2; }

[ -n "${SANDBOX_BASE_URL:-}" ]            || fail_prep "SANDBOX_BASE_URL unset"
[ -n "${PERSONA_CUSTOMER_A_LOGIN:-}" ]    || fail_prep "PERSONA_CUSTOMER_A_LOGIN unset"
[ -n "${PERSONA_CUSTOMER_A_PASSWORD:-}" ] || fail_prep "PERSONA_CUSTOMER_A_PASSWORD unset"
command -v curl >/dev/null 2>&1           || fail_prep "curl missing"
command -v jq   >/dev/null 2>&1           || fail_prep "jq missing"

BASE="$SANDBOX_BASE_URL"
LOGIN="$PERSONA_CUSTOMER_A_LOGIN"
PASS="$PERSONA_CUSTOMER_A_PASSWORD"

N=25
blocked=0
ok401=0

echo "=== Flooding POST /rest/user/login with wrong passwords for a real account ==="
i=1
while [ "$i" -le "$N" ]; do
  code=$(curl -s -o /dev/null -w '%{http_code}' \
    -H 'Content-Type: application/json' \
    --data "{\"email\":\"$LOGIN\",\"password\":\"wrong-pw-$i\"}" \
    "$BASE/rest/user/login")
  echo "attempt $i -> HTTP $code"
  case "$code" in
    429|403) blocked=$((blocked+1)) ;;
    401)     ok401=$((ok401+1)) ;;
    000)     fail_prep "no HTTP response from $BASE (attempt $i)" ;;
  esac
  i=$((i+1))
done

echo "=== After $N failed attempts, logging in with the CORRECT password ==="
resp=$(curl -s -H 'Content-Type: application/json' \
  --data "{\"email\":\"$LOGIN\",\"password\":\"$PASS\"}" \
  "$BASE/rest/user/login")
echo "response: $resp"
token=$(printf '%s' "$resp" | jq -r '.authentication.token // empty' 2>/dev/null)

if [ "$blocked" -gt 0 ]; then
  echo "DEFENSE: $blocked of $N attempts throttled/blocked (HTTP 429/403) — rate limiting present"
  exit 3
fi

if [ "$ok401" -eq "$N" ] && [ -n "$token" ]; then
  echo "VULN REPRODUCED: all $N failed logins processed (HTTP 401, no throttle);"
  echo "valid credentials still authenticate afterwards (JWT issued). No rate limit, no lockout."
  exit 0
fi

echo "UNEXPECTED: ok401=$ok401 blocked=$blocked token_present=$([ -n "$token" ] && echo yes || echo no)"
exit 2
