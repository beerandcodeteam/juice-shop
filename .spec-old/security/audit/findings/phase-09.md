# Findings: Phase 9 — [G] Tratamento de arquivos (tier: global)
CHECK G29: CLEAN — express.static('public') com opcoes padrao (serve-static/send: dotfiles ignorados, '..' rejeitado com 403, sem serve-index/listagem); public/ contem so index.html, app.js e style.css, sem segredo
  owasp: A01, A05
  where: server.ts:22, public/index.html:1, public/app.js:1, public/style.css:1
CHECK G30: CLEAN — SQLite em data/juiceshop.sqlite (relativo ao cwd) fica fora da raiz estatica public/; traversal bloqueado pelo send e nenhuma rota le/serve o arquivo
  owasp: A01, A05
  where: models/index.ts:15, server.ts:22
CHECK G31: NA — sem upload, download nem sendFile: package.json sem multer/similar; busca por sendFile|download|upload|createReadStream|writeFile em routes/, lib/, server.ts so acha lib/insecurity.ts:14 (readFileSync de caminho fixo encryptionkeys/jwt.pub no boot, sem entrada externa)
