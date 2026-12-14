CHECK G21: FINDING — ausência de gestão de segredos por ambiente: única variável lida é `PORT` (server.ts:60) e não há `.env.example`; todo material criptográfico (chave privada RSA, lib/insecurity.ts:15) e credenciais de seed (data/datacreator.ts) estão embutidos no código em vez de injetados via env → segredos não rotacionáveis sem recompilar, versionados junto ao código (raiz de G18)
  owasp: A04
  where: server.ts:60, lib/insecurity.ts:14-15
  severity-hint: low
