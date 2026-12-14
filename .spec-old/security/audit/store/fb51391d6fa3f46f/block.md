CHECK G07: FINDING — gate de PUT /api/Products/:id comentado no registro; a rota PUT é montada sem nenhuma guarda, então guest sem token altera qualquer produto (ACCESS.md E005 exige admin)
  owasp: A01
  where: server.ts:30, server.ts:33, routes/products.ts:22-33
  severity-hint: critical
  poc: poc/G07.sh
  expect: PUT /api/Products/1 sem Authorization nem cookie retorna 200 e o corpo mostra o produto 1 com price/name alterados pelo atacante não autenticado
