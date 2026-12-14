CHECK G25: NA — não há templates de servidor nem execução de comando/código no app: todas as respostas são JSON (`res.json`, `server.ts:41`; handlers em `routes/`), sem motor de template (helmet/express.json/cookie-parser/static é todo o pipeline, `server.ts:19-22`), e busca por `child_process`/`exec(`/`execSync`/`spawn`/`eval(`/`new Function`/`vm.`/render/pug/ejs/handlebars em `routes/ lib/ models/ data/ server.ts` não retornou nada — não existe sink de SSTI ou RCE a avaliar
  owasp: A05
  where: server.ts:19-22, server.ts:41
