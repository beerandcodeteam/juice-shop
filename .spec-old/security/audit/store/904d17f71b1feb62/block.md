CHECK G30: CLEAN — SQLite em data/juiceshop.sqlite (relativo ao cwd) fica fora da raiz estatica public/; traversal bloqueado pelo send e nenhuma rota le/serve o arquivo
  owasp: A01, A05
  where: models/index.ts:15, server.ts:22
