# Findings: Phase 18 — [F] Sessão: login, token e consumo (tier: critical)
CHECK F01: FINDING — sessão de customer (não-admin) emitida em E001 completa o passo admin-only E004; token JWT sem expiração efetiva (replay)
  owasp: A01, A07
  where: lib/insecurity.ts:26, server.ts:29-32, routes/products.ts:16-18, lib/insecurity.ts:27, .spec/security/ACCESS.md:21
  severity-hint: high
  poc: poc/F01.sh
  expect: login como PERSONA_CUSTOMER_A (role=customer confirmado em E006/whoami) e, com esse mesmo token de sessão como Bearer, POST /api/Products responde 201 e cria um produto — passo que o ACCESS.md declara deny para customer (só admin). Prova que a sessão de uma persona não-admin executa um passo admin-only: `isAuthorized()` só valida a assinatura do JWT (sem checagem de `role`), e a mesma sessão emitida no login é consumida sem distinção de papel.
