# Findings: Phase 6 — [G] Segredos e criptografia (tier: global)
CHECK G18: FINDING — chave privada RSA é literal no código-fonte (lib/insecurity.ts:15) e `authorize()` assina todo JWT com ela (lib/insecurity.ts:27, `jwt.sign(user, privateKey, {algorithm:'RS256'})`); fonte pública (keypair default do Juice Shop) → qualquer um que lê o código forja token RS256 válido com role=admin sem login e burla o único gate (E004)
  owasp: A04, A07
  where: lib/insecurity.ts:15, lib/insecurity.ts:27, server.ts:29
  severity-hint: critical
  poc: poc/G18.sh
  expect: baseline POST /api/Products sem token → 401; token RS256 assinado com a chave privada extraída de lib/insecurity.ts (role=admin) → 2xx (gate admin-only E004 burlado sem credenciais)
CHECK G19: FINDING — chave pública versionada `encryptionkeys/jwt.pub` é a âncora de confiança única de TODA verificação de JWT (lib/insecurity.ts:14 lida no boot; usada em isAuthorized/express-jwt lib/insecurity.ts:26, jws.verify lib/insecurity.ts:28 e jwt.verify lib/insecurity.ts:43), estática e nunca rotacionada, do keypair default conhecido do Juice Shop; sem allowlist de algoritmo torna-se também segredo HMAC efetivo (confusão RS256→HS256) — reprodução em poc/G17.sh
  owasp: A04
  where: lib/insecurity.ts:14, encryptionkeys/jwt.pub:1, lib/insecurity.ts:26, lib/insecurity.ts:28, lib/insecurity.ts:43
  severity-hint: medium
CHECK G20: FINDING — hash de senha MD5 sem salt: `hash()`=`crypto.createHash('md5')` (lib/insecurity.ts:24), setter do modelo armazena `hash(clearText)` (models/user.ts:21-26), login compara `hash(password)` em SQL bruto (routes/login.ts:14); digest determinístico sem salt/segredo → crackável por rainbow-table/força bruta e senhas iguais colidem
  owasp: A04
  where: lib/insecurity.ts:24, models/user.ts:21-26, routes/login.ts:14
  severity-hint: high
  poc: poc/G20.sh
  expect: hash de senha armazenado no SQLite para a persona == md5(senha em claro) computado offline (32 hex, sem salt/segredo) → confirma MD5 não-salgado do plaintext
CHECK G21: FINDING — ausência de gestão de segredos por ambiente: única variável lida é `PORT` (server.ts:60) e não há `.env.example`; todo material criptográfico (chave privada RSA, lib/insecurity.ts:15) e credenciais de seed (data/datacreator.ts) estão embutidos no código em vez de injetados via env → segredos não rotacionáveis sem recompilar, versionados junto ao código (raiz de G18)
  owasp: A04
  where: server.ts:60, lib/insecurity.ts:14-15
  severity-hint: low
