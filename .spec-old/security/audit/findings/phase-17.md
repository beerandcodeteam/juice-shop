# Findings: Phase 17 — [A] Usuário atual — routes/currentUser.ts (tier: medium)
CHECK E006: FINDING — whoami aceita JWT forjado (alg=none / sem allowlist de algoritmo) e ecoa identidade admin forjada
  owasp: A07, A08
  where: routes/currentUser.ts:12-15, lib/insecurity.ts:28, lib/insecurity.ts:40-51, node_modules/jws/index.js:95-101, node_modules/jwa/index.js:72-76
  severity-hint: high
  poc: poc/E006.sh
  expect: GET /rest/user/whoami com cookie token forjado (header alg=none, assinatura vazia, data.role=admin, email/id inexistentes) responde user.role=admin / user.email=forged@attacker.test / user.id=9999 — sessao nunca autenticada aceita como admin
