CHECK E004: FINDING — `isAuthorized()` e `expressJwt` sem checagem de papel; qualquer JWT valido (customer) cria produto, mas ACCESS exige admin
  owasp: A01
  where: routes/products.ts:16-19, server.ts:29,32, lib/insecurity.ts:26
  severity-hint: high
  poc: poc/E004.sh
  expect: login como PERSONA_CUSTOMER_A (role=customer), POST /api/Products com Bearer retorna HTTP 201 e JSON do produto criado, provando criacao por nao-admin (ACCESS: deny customer/authenticated)
