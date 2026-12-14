CHECK G23: FINDING — validação de entrada ausente: `Product` sem nenhum validador (`models/product.ts:15-25`) e `User` só com `isIn` em `role` (`models/user.ts:27-31`); sem biblioteca de validação no pipeline, sem checagem de presença/tipo/tamanho/faixa; único saneamento é o truncamento de `q` em 200 chars (`routes/search.ts:13`); corpo de produto chega cru ao ORM → nome de 2 KB e preço negativo aceitos e persistidos verbatim
  owasp: A05, A06
  where: models/product.ts:15-25, models/user.ts:27-31
  severity-hint: medium
  poc: poc/G23.sh
  expect: PUT /api/Products/1 com nome de 2000 chars e preço -99999.99 → 2xx e valores persistidos sem alteração (comprimento=2000, preço negativo) — nenhuma camada de validação rejeita a entrada
