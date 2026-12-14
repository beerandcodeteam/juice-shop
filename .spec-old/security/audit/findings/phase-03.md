# Findings: Phase 3 — [G] Endurecimento de requisições (tier: global)
CHECK G09: CLEAN — helmet() registrado como primeiro middleware, antes de todas as rotas e do static, cobre toda resposta; defaults do helmet 4.6.0 são seguros (CSP default-src 'self', HSTS, noSniff, frameguard, hidePoweredBy, referrerPolicy, X-XSS-Protection:0), sem opção que os enfraqueça
  owasp: A02
  where: server.ts:19, node_modules/helmet/dist/index.js:40-124
CHECK G10: FINDING — res.cookie('token', token) sem opções grava o cookie de sessão (JWT) sem HttpOnly, Secure nem SameSite, deixando o token legível por JavaScript (roubo via XSS) e sem defesa CSRF
  owasp: A02, A04
  where: lib/insecurity.ts:46
  severity-hint: medium
  poc: poc/G10.sh
  expect: resposta a uma requisição com Bearer válido traz Set-Cookie: token=... sem os atributos HttpOnly/Secure/SameSite — o PoC lista o cabeçalho e aponta os ausentes
CHECK G11: FINDING — CSRF ausente (sem pacote/middleware) enquanto o cookie `token` é aceito como sessão (updateAuthenticatedUsers/whoami leem req.cookies.token) e é gravado sem SameSite; CORS ausente é default seguro (sem Access-Control-Allow-Origin, cross-origin bloqueado pelo navegador). Impacto limitado hoje porque os writes (POST/PUT /api/Products) exigem Authorization header, não cookie
  owasp: A02
  where: server.ts:18-33, lib/insecurity.ts:41-46, routes/currentUser.ts:12-13, package.json:15-24
  severity-hint: low
CHECK G12: CLEAN — `trust proxy` ausente mantém o default do Express (false): X-Forwarded-* são ignorados para req.ip/req.protocol; nenhum código lê req.ip, req.protocol ou X-Forwarded-* para decisão de segurança (sem rate limit, sem log de IP), logo o default não-confiante é a escolha segura sem proxy no repositório
  owasp: A02
  where: server.ts:18-43, lib/insecurity.ts:41
