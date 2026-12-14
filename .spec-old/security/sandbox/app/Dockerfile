# Imagem do app no sandbox: mesmo runtime do Dockerfile do projeto (node:24-slim).
# Copia apenas os manifestos; o codigo-fonte entra por binds somente-leitura.
FROM node:24-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends sqlite3 \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /juice-shop
COPY package.json package-lock.json ./
# package-lock.json do projeto esta fora de sincronia com package.json (npm ci falha com EUSAGE):
# npm install respeita as versoes travadas que ainda batem e completa o restante.
RUN npm install --no-audit --no-fund \
 && mkdir -p /juice-shop/data /juice-shop/build /sandbox-snapshot \
 && chown -R node:node /juice-shop /sandbox-snapshot
USER node
EXPOSE 3000
# Comandos do projeto: npm run build (tsc -> build/, tmpfs) e o CMD do Dockerfile do projeto.
CMD ["sh", "-c", "npm run build && exec node build/app.js"]
