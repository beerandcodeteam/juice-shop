# Findings: Phase 12 — [G] Logging e alertas (tier: global)
CHECK G34: FINDING — logging resume-se a `console.error(err)` cru so para status 500 (sem timestamp, sem contexto de requisicao/ator); falhas 4xx (401 do express-jwt, JSON invalido) nunca sao registradas; o objeto de erro do Sequelize despejado inteiro inclui `err.sql`, levando ao log o e-mail e o hash MD5 sem salt da senha submetida no login quando a consulta falha (ex.: payload de SQLi)
  owasp: A09
  where: server.ts:38-41, app.ts:8-10, server.ts:61, models/index.ts:16, routes/login.ts:14, routes/login.ts:25-26, lib/insecurity.ts:24
  severity-hint: low
CHECK G35: FINDING — nenhum evento de seguranca e registrado: login com sucesso/falha, emissao de JWT, criacao (POST) e alteracao (PUT sem auth) de produtos nao geram log nem trilha de auditoria; nenhum mecanismo de alerta/monitoracao existe (grep por console/logger/winston/morgan/pino em routes/ e lib/ sem resultado)
  owasp: A09
  where: routes/login.ts:12-29, routes/products.ts:16-33, lib/insecurity.ts:40-51, server.ts:25-33, package.json:13-22
  severity-hint: medium
