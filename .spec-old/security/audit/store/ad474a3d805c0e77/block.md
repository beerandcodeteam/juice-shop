CHECK G19: FINDING — chave pública versionada `encryptionkeys/jwt.pub` é a âncora de confiança única de TODA verificação de JWT (lib/insecurity.ts:14 lida no boot; usada em isAuthorized/express-jwt lib/insecurity.ts:26, jws.verify lib/insecurity.ts:28 e jwt.verify lib/insecurity.ts:43), estática e nunca rotacionada, do keypair default conhecido do Juice Shop; sem allowlist de algoritmo torna-se também segredo HMAC efetivo (confusão RS256→HS256) — reprodução em poc/G17.sh
  owasp: A04
  where: lib/insecurity.ts:14, encryptionkeys/jwt.pub:1, lib/insecurity.ts:26, lib/insecurity.ts:28, lib/insecurity.ts:43
  severity-hint: medium
