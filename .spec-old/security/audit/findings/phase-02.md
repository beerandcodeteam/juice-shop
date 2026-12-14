# Findings: Phase 2 — [G] Infraestrutura de autorização (tier: global)
CHECK G06: FINDING — gate expressJwt({secret:publicKey}) sem allowlist de algoritmo; jws/jwa escolhem o alg pelo header do token e aceitam `none`, permitindo forjar JWT válido sem chave nem login (também confusão RS256→HS256 com a pub key versionada)
  owasp: A01, A08
  where: lib/insecurity.ts:26, node_modules/express-jwt/lib/index.js:40, node_modules/jws/index.js:95-101, node_modules/jwa/index.js:66-76
  severity-hint: critical
  poc: poc/G06.sh
  expect: POST /api/Products com Bearer de um token alg:none forjado (sem assinatura, sem login) retorna 201 e cria o produto — o gate aceita token não assinado
CHECK G07: FINDING — gate de PUT /api/Products/:id comentado no registro; a rota PUT é montada sem nenhuma guarda, então guest sem token altera qualquer produto (ACCESS.md E005 exige admin)
  owasp: A01
  where: server.ts:30, server.ts:33, routes/products.ts:22-33
  severity-hint: critical
  poc: poc/G07.sh
  expect: PUT /api/Products/1 sem Authorization nem cookie retorna 200 e o corpo mostra o produto 1 com price/name alterados pelo atacante não autenticado
CHECK G08: FINDING — nenhuma checagem de papel (role) ou escopo de dono/tenant; o único gate só valida a assinatura do JWT e não compara role, então um customer autenticado executa POST /api/Products que o ACCESS.md E004 restringe a admin
  owasp: A01
  where: server.ts:29-33, routes/products.ts:16-20, models/user.ts:27-31
  severity-hint: high
  poc: poc/G08.sh
  expect: login da persona customer (role=customer confirmado por /rest/user/whoami) seguido de POST /api/Products retorna 201 e cria o produto, provando ausência de verificação de papel
