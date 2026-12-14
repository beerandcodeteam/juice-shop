CHECK G13: FINDING — credenciais fixas no código-fonte (admin@juice-sh.op/admin123 role=admin, jim@juice-sh.op/ncc-1701) recriadas incondicionalmente a cada boot por sync({force:true})+datacreator(), sem flag de ambiente, sem troca obrigatória de senha; qualquer leitor do repositório obtém sessão admin (e o force:true apaga todo dado real a cada reinício)
  owasp: A02, A07
  where: data/datacreator.ts:9-12, data/datacreator.ts:22-25, server.ts:53-54, server.ts:58-59
  severity-hint: critical
  poc: poc/G13.sh
  expect: POST /rest/user/login com admin@juice-sh.op/admin123 responde 200 com authentication.token e umail do admin; whoami com esse token mostra role "admin" — PoC imprime as respostas e sai 0
