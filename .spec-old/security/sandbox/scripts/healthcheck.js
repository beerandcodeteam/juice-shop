// Healthcheck do app: GET numa rota da aplicacao; aceita status < 500.
const port = process.env.PORT || '3000'
fetch('http://127.0.0.1:' + port + '/api/Products', { signal: AbortSignal.timeout(4000) })
  .then((r) => process.exit(r.status < 500 ? 0 : 1))
  .catch(() => process.exit(1))
