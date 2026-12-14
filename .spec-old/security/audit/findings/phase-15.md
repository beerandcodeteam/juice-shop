# Findings: Phase 15 — [A] Busca de produtos — routes/search.ts (tier: critical)
CHECK E002: FINDING — `req.query.q` interpolado em `sequelize.query` cru, sem binding: SQLi UNION dumpa Users sem auth
  owasp: A05
  where: routes/search.ts:12-14, server.ts:27
  severity-hint: critical
  poc: poc/E002.sh
  expect: GET /rest/products/search?q=')) UNION SELECT * FROM Users-- retorna HTTP 200 com linhas da tabela Users (email em .name, hash de senha em .description), provando injecao SQL sem autenticacao
