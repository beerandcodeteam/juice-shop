# Findings: Phase 10 — [G] Requisições de saída (tier: global)
CHECK G32: NA — servidor nao faz requisicao HTTP de saida: nenhum fetch/axios/http.request/undici/net em routes/, lib/, models/, data/, server.ts; `node:http` em server.ts so usa STATUS_CODES; nenhuma entrada (URL/host) do usuario chega a cliente HTTP; express-jwt 0.1.3/jsonwebtoken 0.4.0 verificam com chave local (sem jku/JWKS); fetch existe apenas no front estatico contra a propria origem (sem superficie de SSRF)
  owasp: A01
  where: server.ts:6, server.ts:41, lib/insecurity.ts:26, routes/products.ts:18, routes/products.ts:29, public/app.js:21, public/app.js:33
