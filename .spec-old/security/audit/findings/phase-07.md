# Findings: Phase 7 — [G] Tratamento de entrada e persistência (tier: global)
CHECK G22: FINDING — SQL bruto com interpolação de entrada não confiável via `sequelize.query`: login concatena `req.body.email` direto no literal (`routes/login.ts:14`) e busca concatena `req.query.q` no `LIKE` (`routes/search.ts:14`); nenhum uso de `replacements`/bind; injeção `' OR 1=1-- ` no email encerra a string e comenta `password`/`deletedAt`, com `{plain:true}` retornando a primeira linha → bypass total de autenticação sem credencial; a busca permite UNION/exfiltração análoga
  owasp: A05
  where: routes/login.ts:14, routes/search.ts:12-14
  severity-hint: critical
  poc: poc/G22.sh
  expect: baseline (credenciais inexistentes) → 401; email `' OR 1=1-- ` sem senha válida → 200 com token de sessão emitido (payload JWT de um usuário real) — autenticação burlada por SQLi na consulta interpolada
CHECK G23: FINDING — validação de entrada ausente: `Product` sem nenhum validador (`models/product.ts:15-25`) e `User` só com `isIn` em `role` (`models/user.ts:27-31`); sem biblioteca de validação no pipeline, sem checagem de presença/tipo/tamanho/faixa; único saneamento é o truncamento de `q` em 200 chars (`routes/search.ts:13`); corpo de produto chega cru ao ORM → nome de 2 KB e preço negativo aceitos e persistidos verbatim
  owasp: A05, A06
  where: models/product.ts:15-25, models/user.ts:27-31
  severity-hint: medium
  poc: poc/G23.sh
  expect: PUT /api/Products/1 com nome de 2000 chars e preço -99999.99 → 2xx e valores persistidos sem alteração (comprimento=2000, preço negativo) — nenhuma camada de validação rejeita a entrada
CHECK G24: FINDING — persistência repassa o `req.body` inteiro ao ORM sem allowlist de atributos: `ProductModel.create(req.body)` (`routes/products.ts:18`) e `product.update(req.body)` (`routes/products.ts:29`), alvo resolvido por `findByPk(req.params.id)` (`routes/products.ts:24`) sem escopo de dono/tenant → mass assignment; qualquer atributo do modelo nomeado pelo cliente é gravado, inclusive o campo interno `deletedAt` (paranoid), permitindo soft-delete de produto por requisição não autenticada (gate PUT comentado em `server.ts:30`)
  owasp: A05, A01
  where: routes/products.ts:18, routes/products.ts:24, routes/products.ts:29, server.ts:30
  severity-hint: high
  poc: poc/G24.sh
  expect: produto id 1 presente em GET /api/Products antes; PUT /api/Products/1 com corpo só `{"deletedAt":...}` → 2xx; produto some da listagem depois — campo interno mass-assigned via corpo inteiro
CHECK G25: NA — não há templates de servidor nem execução de comando/código no app: todas as respostas são JSON (`res.json`, `server.ts:41`; handlers em `routes/`), sem motor de template (helmet/express.json/cookie-parser/static é todo o pipeline, `server.ts:19-22`), e busca por `child_process`/`exec(`/`execSync`/`spawn`/`eval(`/`new Function`/`vm.`/render/pug/ejs/handlebars em `routes/ lib/ models/ data/ server.ts` não retornou nada — não existe sink de SSTI ou RCE a avaliar
  owasp: A05
  where: server.ts:19-22, server.ts:41
