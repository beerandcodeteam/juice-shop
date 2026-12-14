CHECK G37: FINDING — `updateAuthenticatedUsers` nao contem a propria falha: cookie `token` nao-string (cookie-parser `j:1` vira numero) faz `utils.unquote` lancar TypeError antes do `next()`, e jsonwebtoken 0.4.0 decodifica payload/`exp` fora do try (token com assinatura valida e payload malformado lanca); a excecao derruba a requisicao inteira em 500 em toda rota roteada (inclusive login e GET publico) em vez de ignorar o token; express-jwt falha fechado (sem header/formato/assinatura → `next(UnauthorizedError)` 401 preservado), mas o throw do decode vira 500 em vez de 401
  owasp: A10
  where: lib/insecurity.ts:41-42, lib/insecurity.ts:36, lib/utils.ts:11, lib/insecurity.ts:43, node_modules/jsonwebtoken/index.js:38-50, node_modules/express-jwt/lib/index.js:34-41, server.ts:21-23
  severity-hint: low
  poc: poc/G37.sh
  expect: GET /api/Products sem cookie responde 200 e o mesmo GET com `Cookie: token=j:1` responde HTTP 500 {"status":"error","message":"Internal Server Error"} (excecao nao tratada no middleware global)
