CHECK G14: CLEAN — nenhuma ferramenta de debug/painel/listagem registrada: dependências de runtime não incluem serve-index, errorhandler, morgan, swagger ou similar; express.static('public') usa defaults (sem listagem de diretório, dotfiles ignorados) e public/ só tem index.html/app.js/style.css; error handler global devolve só STATUS_CODES sem stack; nenhum --inspect no start
  owasp: A02
  where: package.json:9-24, server.ts:22, server.ts:38-42, app.ts:6-11
