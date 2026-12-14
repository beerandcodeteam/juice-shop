# Findings: Phase 19 — [F] Conteúdo de produto: escrita e exibição (tier: critical)
CHECK F02: FINDING — escrita de conteudo de produto sem autorizacao (E005 guest, E004 qualquer JWT) propaga-se aos caminhos publicos de exibicao (E003 listagem, E002 busca); cadeia escrita->exibicao percorrivel sem auth permite defacement e manipulacao de preco visiveis a todos
  owasp: A01, A08
  where: server.ts:29-33, routes/products.ts:16-33, routes/search.ts:10-21, models/product.ts:15-25, public/app.js:3-18
  severity-hint: high
  poc: poc/F02.sh
  expect: guest sem token faz PUT /api/Products/1 (E005, gate comentado em server.ts:30) com {"name":"PWNED_F02_...","price":0.01} retornando HTTP 200; o mesmo conteudo aparece em GET /api/Products (E003) e em GET /rest/products/search?q=PWNED_F02_... (E002), provando a cadeia escrita->exibicao completa sem autenticacao (exibicao via textContent em public/app.js:9,11 evita DOM-XSS, mas name/description/price exibidos a todos sao controlados pelo atacante)
