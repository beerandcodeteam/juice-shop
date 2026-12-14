# Findings: Phase 16 — [A] Produtos — routes/products.ts (tier: critical)
CHECK E003: CLEAN — `GET /api/Products` lista o catalogo semeado (sem dado de usuario, sem escopo de dono); ACCESS marca allow para todos os papeis
  owasp: A01
  where: routes/products.ts:10-12, server.ts:31
CHECK E004: FINDING — `isAuthorized()` e `expressJwt` sem checagem de papel; qualquer JWT valido (customer) cria produto, mas ACCESS exige admin
  owasp: A01
  where: routes/products.ts:16-19, server.ts:29,32, lib/insecurity.ts:26
  severity-hint: high
  poc: poc/E004.sh
  expect: login como PERSONA_CUSTOMER_A (role=customer), POST /api/Products com Bearer retorna HTTP 201 e JSON do produto criado, provando criacao por nao-admin (ACCESS: deny customer/authenticated)
CHECK E005: FINDING — gate `isAuthorized()` do PUT comentado (server.ts:30); guest sem token atualiza qualquer produto por id, com body inteiro (mass-assign de price), mas ACCESS exige admin
  owasp: A01
  where: routes/products.ts:22-32, server.ts:30,33
  severity-hint: critical
  poc: poc/E005.sh
  expect: sem Authorization nem cookie, PUT /api/Products/1 com {"price":0.01,"name":"HACKED"} retorna HTTP 200 e o GET /api/Products seguinte mostra o produto 1 com price=0.01/name alterado, provando escrita sem autenticacao e manipulacao de preco
