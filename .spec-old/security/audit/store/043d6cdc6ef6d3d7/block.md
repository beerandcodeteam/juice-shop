CHECK G01: FINDING — Login interpola `req.body.email` em SQL bruto; injeção (`' OR 1=1--`) emite JWT sem credencial válida (bypass de autenticação)
  owasp: A05, A07
  where: routes/login.ts:14, routes/login.ts:17-21
  severity-hint: critical
  poc: poc/G01.sh
  expect: POST /rest/user/login com email injetado retorna HTTP 200 e `authentication.token` para o primeiro usuário (admin), sem senha válida
