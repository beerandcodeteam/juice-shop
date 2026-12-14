CHECK G05: FINDING — Ausentes logout, revogação, reset de senha, remember-me, MFA e API keys; combinado com G02 (sem `exp`) e G04 (sem remoção), um token comprometido não pode ser invalidado
  owasp: A07
  where: server.ts:25-33, lib/insecurity.ts:30-38
  severity-hint: medium
