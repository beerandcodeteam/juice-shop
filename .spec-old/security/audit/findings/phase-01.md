# Findings: Phase 1 — [G] Autenticação (tier: global)
CHECK G01: FINDING — Login interpola `req.body.email` em SQL bruto; injeção (`' OR 1=1--`) emite JWT sem credencial válida (bypass de autenticação)
  owasp: A05, A07
  where: routes/login.ts:14, routes/login.ts:17-21
  severity-hint: critical
  poc: poc/G01.sh
  expect: POST /rest/user/login com email injetado retorna HTTP 200 e `authentication.token` para o primeiro usuário (admin), sem senha válida
CHECK G02: FINDING — `jwt.sign(..., {expiresIn:'6h'})` é ignorado pelo jsonwebtoken 0.4.0 (só lê `expiresInMinutes`); JWT emitido sem claim `exp`, nunca expira
  owasp: A07
  where: lib/insecurity.ts:27, node_modules/jsonwebtoken/index.js:14-17
  severity-hint: high
  poc: poc/G02.sh
  expect: payload do JWT de login legítimo não contém `exp` — token válido indefinidamente, sem expiração nem forma de encurtar vida útil
CHECK G03: FINDING — `jwt.verify`/`jws.verify` sem lista de algoritmos; jws 0.2.6 lê `alg` do header e jwa 0.0.1 aceita `alg:none` (assinatura vazia), permitindo forjar token de admin
  owasp: A07, A08
  where: lib/insecurity.ts:40-51, lib/insecurity.ts:28, node_modules/jws/index.js:95-101, node_modules/jwa/index.js:72-76
  severity-hint: critical
  poc: poc/G03.sh
  expect: GET /rest/user/whoami com cookie `token` forjado (header alg:none, assinatura vazia, `role:admin`) retorna a identidade controlada pelo atacante — verificação de assinatura efetivamente anulada
CHECK G04: FINDING — Sessões em mapa em memória (`authenticatedUsers.tokenMap`) sem remoção, invalidação ou TTL; token cacheado nunca é reverificado (`get(token)!==undefined` pula `jwt.verify`)
  owasp: A07
  where: lib/insecurity.ts:30-38, lib/insecurity.ts:42
  severity-hint: low
CHECK G05: FINDING — Ausentes logout, revogação, reset de senha, remember-me, MFA e API keys; combinado com G02 (sem `exp`) e G04 (sem remoção), um token comprometido não pode ser invalidado
  owasp: A07
  where: server.ts:25-33, lib/insecurity.ts:30-38
  severity-hint: medium
