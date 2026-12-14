CHECK G18: FINDING — chave privada RSA é literal no código-fonte (lib/insecurity.ts:15) e `authorize()` assina todo JWT com ela (lib/insecurity.ts:27, `jwt.sign(user, privateKey, {algorithm:'RS256'})`); fonte pública (keypair default do Juice Shop) → qualquer um que lê o código forja token RS256 válido com role=admin sem login e burla o único gate (E004)
  owasp: A04, A07
  where: lib/insecurity.ts:15, lib/insecurity.ts:27, server.ts:29
  severity-hint: critical
  poc: poc/G18.sh
  expect: baseline POST /api/Products sem token → 401; token RS256 assinado com a chave privada extraída de lib/insecurity.ts (role=admin) → 2xx (gate admin-only E004 burlado sem credenciais)
