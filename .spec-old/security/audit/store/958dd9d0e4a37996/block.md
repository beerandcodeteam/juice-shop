CHECK G20: FINDING — hash de senha MD5 sem salt: `hash()`=`crypto.createHash('md5')` (lib/insecurity.ts:24), setter do modelo armazena `hash(clearText)` (models/user.ts:21-26), login compara `hash(password)` em SQL bruto (routes/login.ts:14); digest determinístico sem salt/segredo → crackável por rainbow-table/força bruta e senhas iguais colidem
  owasp: A04
  where: lib/insecurity.ts:24, models/user.ts:21-26, routes/login.ts:14
  severity-hint: high
  poc: poc/G20.sh
  expect: hash de senha armazenado no SQLite para a persona == md5(senha em claro) computado offline (32 hex, sem salt/segredo) → confirma MD5 não-salgado do plaintext
