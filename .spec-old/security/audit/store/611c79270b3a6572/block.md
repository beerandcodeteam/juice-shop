CHECK G24: FINDING — persistência repassa o `req.body` inteiro ao ORM sem allowlist de atributos: `ProductModel.create(req.body)` (`routes/products.ts:18`) e `product.update(req.body)` (`routes/products.ts:29`), alvo resolvido por `findByPk(req.params.id)` (`routes/products.ts:24`) sem escopo de dono/tenant → mass assignment; qualquer atributo do modelo nomeado pelo cliente é gravado, inclusive o campo interno `deletedAt` (paranoid), permitindo soft-delete de produto por requisição não autenticada (gate PUT comentado em `server.ts:30`)
  owasp: A05, A01
  where: routes/products.ts:18, routes/products.ts:24, routes/products.ts:29, server.ts:30
  severity-hint: high
  poc: poc/G24.sh
  expect: produto id 1 presente em GET /api/Products antes; PUT /api/Products/1 com corpo só `{"deletedAt":...}` → 2xx; produto some da listagem depois — campo interno mass-assigned via corpo inteiro
