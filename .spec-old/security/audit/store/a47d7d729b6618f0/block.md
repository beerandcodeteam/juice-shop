CHECK G11: FINDING — CSRF ausente (sem pacote/middleware) enquanto o cookie `token` é aceito como sessão (updateAuthenticatedUsers/whoami leem req.cookies.token) e é gravado sem SameSite; CORS ausente é default seguro (sem Access-Control-Allow-Origin, cross-origin bloqueado pelo navegador). Impacto limitado hoje porque os writes (POST/PUT /api/Products) exigem Authorization header, não cookie
  owasp: A02
  where: server.ts:18-33, lib/insecurity.ts:41-46, routes/currentUser.ts:12-13, package.json:15-24
  severity-hint: low
