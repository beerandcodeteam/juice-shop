# Findings: Phase 5 — [G] Dependências e cadeia de suprimentos (tier: global)
CHECK G15: FINDING — pins exatos congelam express-jwt/jsonwebtoken/jws vulneráveis sem caminho de patch, e o package-lock.json não tem campos `integrity`/`resolved` (0 ocorrências) → instalação sem verificação de hash (A03)
  owasp: A03, A08
  where: package.json:18-21, package-lock.json:4, package-lock.json:2349-2383, package-lock.json:3349-3384
  severity-hint: medium
CHECK G16: FINDING — Dockerfile usa imagem base por tag mutável `node:24-slim` (sem digest) → build não reprodutível/drift de cadeia; sem pipeline de CI que rode auditoria de dependências (A03)
  owasp: A03
  where: Dockerfile:1, Dockerfile:8, Dockerfile:4
  severity-hint: medium
CHECK G17: FINDING — advisories em jws 0.2.6 + jsonwebtoken 0.4.0/0.1.0 + express-jwt 0.1.3 são alcançáveis: o verificador escolhe o algoritmo do header do token (jws/index.js:95-101), permitindo forjar token admin HS256 com a chave pública como segredo HMAC; demais advisories são build/dev-only ou feature não usada
  owasp: A03, A07
  where: package-lock.json:3377-3384 (jws@0.2.6), package-lock.json:3349-3355 (jsonwebtoken@0.4.0), package-lock.json:2349-2365 (express-jwt@0.1.3), lib/insecurity.ts:26-28, lib/insecurity.ts:40-51, node_modules/jws/index.js:95-101, node_modules/jwa/index.js:36-41,85-89
  severity-hint: critical
  poc: poc/G17.sh
  expect: baseline POST /api/Products sem token → 401; com token forjado alg=HS256 assinado com encryptionkeys/jwt.pub como segredo HMAC → 201 (gate admin-only E004 burlado sem chave privada)
      advisory: GHSA-gjcw-v447-2w7q jws@0.2.6 => alcançável — jws.verify(token,publicKey) (lib/insecurity.ts:28) deriva o algoritmo do header (node_modules/jws/index.js:99 algoFromJWS); alg=HS256 força HMAC com a chave pública como segredo (node_modules/jwa/index.js:36-41) — forja de token (PoC)
      advisory: GHSA-869p-cjfg-cm3x jws@0.2.6 => alcançável — mesmo caminho jws.verify; verificação HMAC imprópria (lib/insecurity.ts:28, node_modules/jws/index.js:95-101)
      advisory: GHSA-c7hr-j4mj-j2w6 jsonwebtoken@0.4.0+0.1.0 => alcançável — jwt.verify(token,publicKey) em updateAuthenticatedUsers (lib/insecurity.ts:43) e express-jwt (node_modules/express-jwt/lib/index.js:40) sem allowlist de algoritmo → bypass de verificação
      advisory: GHSA-8cf7-32gw-wr33 jsonwebtoken@0.4.0+0.1.0 => alcançável — chave RSA aceita como HMAC (confusão de tipo de chave) no mesmo jwt.verify (lib/insecurity.ts:43, node_modules/jsonwebtoken/index.js:39)
      advisory: GHSA-hjrf-2m68-5959 jsonwebtoken@0.4.0+0.1.0 => alcançável — retrieval de chave insegura RSA→HMAC, mesmo caminho de verificação (lib/insecurity.ts:28,43)
      advisory: GHSA-qwph-4952-7xr6 jsonwebtoken@0.4.0+0.1.0 => alcançável — algoritmo padrão inseguro em jwt.verify() sem `algorithms` (lib/insecurity.ts:43, node_modules/jsonwebtoken/index.js:33-39)
      advisory: GHSA-6g6m-m6h5-w9gf express-jwt@0.1.3 => alcançável — isAuthorized()=expressJwt({secret:publicKey}) sem `algorithms` (lib/insecurity.ts:26, server.ts:29) → bypass de autorização em POST /api/Products
      advisory: GHSA-rvg8-pwq2-xj7q base64url@0.0.6 => incerto — leitura OOB; base64url decodifica header/payload de todo token recebido (node_modules/jws/index.js:51,83) com entrada controlada pelo atacante; impacto (moderate) não provado no sandbox
      advisory: GHSA-27r3-jxmh-p828 body-parser@1.20.6 => alcançável — express.json() ativo (server.ts:20) aceita corpo gzip por padrão; DoS por bytes após corpo comprimido atinge todas as rotas POST/PUT (não executado — DoS)
      advisory: GHSA-x5fp-wj9c-mxmx qs@6.15.3 => incerto — qs faz parse da query em GET /rest/products/search (routes/search.ts:12) e demais rotas; 6.15.3 na faixa; bypass de array-limit de baixo impacto, não provado
      advisory: GHSA-4mjr-xmp4-gh2g qs@6.15.3 => incerto — mesmo parser de query (server.ts/express); DoS via isBuffer controlado, condição não confirmada neste app
      advisory: GHSA-6pq8-jhm2-2vcw qs@6.15.3 => não-alcançável — afeta qs.stringify (serialização); o servidor só faz parse de query, não serializa entrada do usuário com qs (routes/*.ts)
      advisory: GHSA-87vv-r9j6-g5qv moment@2.0.0,2.30.1 => não-alcançável — moment usado só para timestamps unix() em sign/verify (node_modules/.../jsonwebtoken/index.js:9,20); nenhuma string de data do atacante é parseada
      advisory: GHSA-446m-mv8f-q348 moment@2.0.0,2.30.1 => não-alcançável — idem; sem parse de data controlada pelo usuário
      advisory: GHSA-8hfj-j24r-96c4 moment@2.0.0 => não-alcançável — path traversal exige moment.locale(entrada); nunca chamado (grep sem `moment.locale`)
      advisory: GHSA-4p3w-j4w9-5jqw moment@2.30.1 => não-alcançável — path traversal via locale não-string; moment.locale não é invocado com entrada do usuário
      advisory: GHSA-jqcg-44mw-7w3h proxy-addr@2.0.7 => não-alcançável — IP spoofing exige `trust proxy`; não configurado (LIFECYCLE.md:62, server.ts:18-43); proxy-addr não é consultado
      advisory: GHSA-w5hq-g745-h8pq uuid@8.3.2 => não-alcançável — bug só com `buf` em v3/v5/v6; modelos usam id inteiro (models/user.ts, models/product.ts), sem colunas UUID; sequelize não passa buf
      advisory: GHSA-rpw4-54j3-4h4q,GHSA-2vr4-cq9g-pvrc,GHSA-j6r3-76f7-8jcv,GHSA-h3mg-xc3c-68pw,GHSA-rxp7-6hxx-x8q5 ip-address@10.4.0 => não-alcançável — dependência opcional de build do sqlite3/node-gyp (package-lock.json:2940 optional:true); sem requisições de saída no servidor (LIFECYCLE.md:86)
      advisory: GHSA-34x7-hfp2-rc4v,GHSA-8qq5-rm4j-mr97,GHSA-83g3-92jg-28cx,GHSA-qffp-2rhf-9h96,GHSA-9ppj-qmqm-q256,GHSA-r6q2-hw4h-h46w,GHSA-vmf3-w455-68vh,GHSA-w8wr-v893-vjvp,GHSA-23hp-3jrh-7fpw,GHSA-8x88-c5mf-7j5w,GHSA-gvwx-54wh-qm9j,GHSA-r292-9mhp-454m,GHSA-mhqm-9wj8-w7r4,GHSA-hqgx-p3r3-2cfg,GHSA-gvrf-jx37-rjv5,GHSA-wpwg-r92p-fjjh,GHSA-qv2w-fc3h-pm27,GHSA-mpg7-vg3p-wc3m,GHSA-ffhw-4r4q-5cwv,GHSA-7c32-79xj-j3jp,GHSA-xm6h-2993-3ch9,GHSA-9hmx-4f52-v64x,GHSA-9239-v992-p74f,GHSA-5qxq-cgm8-6j7r,GHSA-343g-5v7x-x325 tar@6.2.1 => não-alcançável — tar só no toolchain de build do sqlite3 (package-lock.json:5071); a aplicação nunca extrai/parseia arquivos tar em runtime
      advisory: sqlite3@5.1.7 (via node-gyp,tar) => não-alcançável — node-gyp/tar são build-time; em runtime o sqlite3 carrega o binding compilado, não a cadeia node-gyp (models/index.ts)
      advisory: GHSA-c6wh-w8c3-cv3g glob@<=14.0.5 => não-alcançável — glob via sqlite3/node-gyp/rimraf (build-only, package-lock.json:4996 optional:true); não invocado por handler
      advisory: GHSA-vpq2-c234-7xj6 @tootallnate/once@1.1.2 => não-alcançável — opcional de build do sqlite3 (package-lock.json:408 optional:true); sem uso em runtime
      advisory: rimraf,cacache,make-fetch-happen,http-proxy-agent,node-gyp,@npmcli/move-file => não-alcançável — cadeia de instalação/build nativo do sqlite3 (optional, node_modules/sqlite3/node_modules/*); nenhum é carregado pelos handlers nem no boot (server.ts, models/index.ts)
      advisory: GHSA-q2hr-2g5m-vwhr,GHSA-qhr7-859c-m2p7,GHSA-6j4f-fj2g-mc7p brace-expansion@1.1.18 => não-alcançável — dev-only (eslint/estree); removido por `npm prune --omit=dev` (Dockerfile:6) e nunca chamado por handler
      advisory: GHSA-g3hv-75wg-m249,GHSA-c859-jr93-m5j4 minimatch@7.0.0-11.0.7 => não-alcançável — dev-only (typescript-eslint); não entra no runtime de produção
      advisory: GHSA-5p4m-2wfm-xmqj,GHSA-2883-xcg3-v3hh js-yaml@4.0.0-4.3.1 => não-alcançável — dev-only (eslintrc); nenhum YAML parseado em runtime
      advisory: GHSA-ghv9-86vm-4v8m,GHSA-m6qr-m48x-3xhh,GHSA-w3gc-668g-rf8f cross-spawn@7.0.6 => não-alcançável — dev-only e específico de Windows; sem spawn de processo no app (LIFECYCLE.md:83 execução de comandos absent)
      advisory: @typescript-eslint/* + typescript-eslint => não-alcançável — ferramentas de lint dev-only; removidas na imagem de produção (Dockerfile:6)
      advisory: sequelize@6.37.8 (via uuid) => não-alcançável — advisory herdado do uuid (GHSA-w5hq-g745-h8pq); sem colunas UUID neste app (models/*)
