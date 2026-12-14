CHECK G08: FINDING — nenhuma checagem de papel (role) ou escopo de dono/tenant; o único gate só valida a assinatura do JWT e não compara role, então um customer autenticado executa POST /api/Products que o ACCESS.md E004 restringe a admin
  owasp: A01
  where: server.ts:29-33, routes/products.ts:16-20, models/user.ts:27-31
  severity-hint: high
  poc: poc/G08.sh
  expect: login da persona customer (role=customer confirmado por /rest/user/whoami) seguido de POST /api/Products retorna 201 e cria o produto, provando ausência de verificação de papel
