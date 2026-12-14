CHECK G02: FINDING — `jwt.sign(..., {expiresIn:'6h'})` é ignorado pelo jsonwebtoken 0.4.0 (só lê `expiresInMinutes`); JWT emitido sem claim `exp`, nunca expira
  owasp: A07
  where: lib/insecurity.ts:27, node_modules/jsonwebtoken/index.js:14-17
  severity-hint: high
  poc: poc/G02.sh
  expect: payload do JWT de login legítimo não contém `exp` — token válido indefinidamente, sem expiração nem forma de encurtar vida útil
