# Findings: Phase 11 — [G] Rate limiting e controles de abuso (tier: global)
CHECK G33: FINDING — nenhum rate limit global e nenhum bloqueio de tentativas de login; brute force/credential stuffing irrestrito em `/rest/user/login`
  owasp: A07, A06
  where: package.json:15-24, server.ts:18-33, routes/login.ts:12-29
  severity-hint: high
  poc: poc/G33.sh
  expect: 25 logins com senha errada para conta valida retornam todos HTTP 401 (nenhum 429/403) e, logo apos, o login com a senha correta ainda emite JWT — prova ausencia de throttle e de lockout
