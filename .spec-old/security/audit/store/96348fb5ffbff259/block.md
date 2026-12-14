CHECK G06: FINDING — gate expressJwt({secret:publicKey}) sem allowlist de algoritmo; jws/jwa escolhem o alg pelo header do token e aceitam `none`, permitindo forjar JWT válido sem chave nem login (também confusão RS256→HS256 com a pub key versionada)
  owasp: A01, A08
  where: lib/insecurity.ts:26, node_modules/express-jwt/lib/index.js:40, node_modules/jws/index.js:95-101, node_modules/jwa/index.js:66-76
  severity-hint: critical
  poc: poc/G06.sh
  expect: POST /api/Products com Bearer de um token alg:none forjado (sem assinatura, sem login) retorna 201 e cria o produto — o gate aceita token não assinado
