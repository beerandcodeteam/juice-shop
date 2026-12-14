CHECK G09: CLEAN — helmet() registrado como primeiro middleware, antes de todas as rotas e do static, cobre toda resposta; defaults do helmet 4.6.0 são seguros (CSP default-src 'self', HSTS, noSniff, frameguard, hidePoweredBy, referrerPolicy, X-XSS-Protection:0), sem opção que os enfraqueça
  owasp: A02
  where: server.ts:19, node_modules/helmet/dist/index.js:40-124
