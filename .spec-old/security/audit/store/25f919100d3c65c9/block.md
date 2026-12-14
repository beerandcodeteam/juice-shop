CHECK G12: CLEAN — `trust proxy` ausente mantém o default do Express (false): X-Forwarded-* são ignorados para req.ip/req.protocol; nenhum código lê req.ip, req.protocol ou X-Forwarded-* para decisão de segurança (sem rate limit, sem log de IP), logo o default não-confiante é a escolha segura sem proxy no repositório
  owasp: A02
  where: server.ts:18-43, lib/insecurity.ts:41
