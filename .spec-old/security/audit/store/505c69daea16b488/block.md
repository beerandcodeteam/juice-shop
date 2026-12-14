CHECK G29: CLEAN — express.static('public') com opcoes padrao (serve-static/send: dotfiles ignorados, '..' rejeitado com 403, sem serve-index/listagem); public/ contem so index.html, app.js e style.css, sem segredo
  owasp: A01, A05
  where: server.ts:22, public/index.html:1, public/app.js:1, public/style.css:1
