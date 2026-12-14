# Findings: Phase 4 — [G] Ambiente e exposição (tier: global)
CHECK G13: FINDING — credenciais fixas no código-fonte (admin@juice-sh.op/admin123 role=admin, jim@juice-sh.op/ncc-1701) recriadas incondicionalmente a cada boot por sync({force:true})+datacreator(), sem flag de ambiente, sem troca obrigatória de senha; qualquer leitor do repositório obtém sessão admin (e o force:true apaga todo dado real a cada reinício)
  owasp: A02, A07
  where: data/datacreator.ts:9-12, data/datacreator.ts:22-25, server.ts:53-54, server.ts:58-59
  severity-hint: critical
  poc: poc/G13.sh
  expect: POST /rest/user/login com admin@juice-sh.op/admin123 responde 200 com authentication.token e umail do admin; whoami com esse token mostra role "admin" — PoC imprime as respostas e sai 0
CHECK G14: CLEAN — nenhuma ferramenta de debug/painel/listagem registrada: dependências de runtime não incluem serve-index, errorhandler, morgan, swagger ou similar; express.static('public') usa defaults (sem listagem de diretório, dotfiles ignorados) e public/ só tem index.html/app.js/style.css; error handler global devolve só STATUS_CODES sem stack; nenhum --inspect no start
  owasp: A02
  where: package.json:9-24, server.ts:22, server.ts:38-42, app.ts:6-11
