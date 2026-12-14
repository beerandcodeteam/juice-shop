CHECK G35: FINDING — nenhum evento de seguranca e registrado: login com sucesso/falha, emissao de JWT, criacao (POST) e alteracao (PUT sem auth) de produtos nao geram log nem trilha de auditoria; nenhum mecanismo de alerta/monitoracao existe (grep por console/logger/winston/morgan/pino em routes/ e lib/ sem resultado)
  owasp: A09
  where: routes/login.ts:12-29, routes/products.ts:16-33, lib/insecurity.ts:40-51, server.ts:25-33, package.json:13-22
  severity-hint: medium
