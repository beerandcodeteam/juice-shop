CHECK G22: FINDING — SQL bruto com interpolação de entrada não confiável via `sequelize.query`: login concatena `req.body.email` direto no literal (`routes/login.ts:14`) e busca concatena `req.query.q` no `LIKE` (`routes/search.ts:14`); nenhum uso de `replacements`/bind; injeção `' OR 1=1-- ` no email encerra a string e comenta `password`/`deletedAt`, com `{plain:true}` retornando a primeira linha → bypass total de autenticação sem credencial; a busca permite UNION/exfiltração análoga
  owasp: A05
  where: routes/login.ts:14, routes/search.ts:12-14
  severity-hint: critical
  poc: poc/G22.sh
  expect: baseline (credenciais inexistentes) → 401; email `' OR 1=1-- ` sem senha válida → 200 com token de sessão emitido (payload JWT de um usuário real) — autenticação burlada por SQLi na consulta interpolada
