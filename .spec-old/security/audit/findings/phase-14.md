# Findings: Phase 14 — [A] Login — routes/login.ts (tier: critical)
CHECK E001: FINDING — `req.body.email` interpolado cru em `sequelize.query`; injeção de SQL permite bypass de autenticação (login como admin sem senha)
  owasp: A05, A07
  where: routes/login.ts:14, lib/insecurity.ts:24
  severity-hint: critical
  poc: poc/E001.sh
  expect: POST /rest/user/login com email `admin@juice-sh.op'--` e senha arbitraria retorna HTTP 200 com `authentication.token` (JWT valido) e `umail=admin@juice-sh.op`, provando autenticacao sem conhecer a senha
