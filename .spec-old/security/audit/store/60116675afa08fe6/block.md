CHECK G04: FINDING — Sessões em mapa em memória (`authenticatedUsers.tokenMap`) sem remoção, invalidação ou TTL; token cacheado nunca é reverificado (`get(token)!==undefined` pula `jwt.verify`)
  owasp: A07
  where: lib/insecurity.ts:30-38, lib/insecurity.ts:42
  severity-hint: low
