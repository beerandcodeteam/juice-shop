CHECK G34: FINDING — logging resume-se a `console.error(err)` cru so para status 500 (sem timestamp, sem contexto de requisicao/ator); falhas 4xx (401 do express-jwt, JSON invalido) nunca sao registradas; o objeto de erro do Sequelize despejado inteiro inclui `err.sql`, levando ao log o e-mail e o hash MD5 sem salt da senha submetida no login quando a consulta falha (ex.: payload de SQLi)
  owasp: A09
  where: server.ts:38-41, app.ts:8-10, server.ts:61, models/index.ts:16, routes/login.ts:14, routes/login.ts:25-26, lib/insecurity.ts:24
  severity-hint: low
