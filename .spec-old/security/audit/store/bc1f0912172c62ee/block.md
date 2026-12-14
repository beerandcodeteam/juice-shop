CHECK E005: FINDING — gate `isAuthorized()` do PUT comentado (server.ts:30); guest sem token atualiza qualquer produto por id, com body inteiro (mass-assign de price), mas ACCESS exige admin
  owasp: A01
  where: routes/products.ts:22-32, server.ts:30,33
  severity-hint: critical
  poc: poc/E005.sh
  expect: sem Authorization nem cookie, PUT /api/Products/1 com {"price":0.01,"name":"HACKED"} retorna HTTP 200 e o GET /api/Products seguinte mostra o produto 1 com price=0.01/name alterado, provando escrita sem autenticacao e manipulacao de preco
