CHECK G03: FINDING — `jwt.verify`/`jws.verify` sem lista de algoritmos; jws 0.2.6 lê `alg` do header e jwa 0.0.1 aceita `alg:none` (assinatura vazia), permitindo forjar token de admin
  owasp: A07, A08
  where: lib/insecurity.ts:40-51, lib/insecurity.ts:28, node_modules/jws/index.js:95-101, node_modules/jwa/index.js:72-76
  severity-hint: critical
  poc: poc/G03.sh
  expect: GET /rest/user/whoami com cookie `token` forjado (header alg:none, assinatura vazia, `role:admin`) retorna a identidade controlada pelo atacante — verificação de assinatura efetivamente anulada
