#!/usr/bin/env bash
# Enumeração independente de entradas — gerado por /security:recon.
# Somente leitura: escreve apenas em .spec/security/.enum/
set -uo pipefail

cd "$(git rev-parse --show-toplevel)" || exit 1
OUT=.spec/security/.enum
mkdir -p "$OUT" || exit 1
rm -f "$OUT"/*.txt

# kind: http — runtime
# Carrega server.ts via tsx (dependência do projeto, usada em "npm run dev"/"npm test"),
# chama configureApp() sobre um express() novo e percorre a pilha do router.
# NÃO chama createApp()/start(): nenhum sync/seed do banco, nenhum listen.
# TSX_DISABLE_CACHE=1 evita escrita de cache do tsx.
http_out=$(TSX_DISABLE_CACHE=1 node --import tsx -e '
const express = require("express")
const { configureApp } = require("./server.ts")
const app = express()
configureApp(app)
const lines = []
for (const layer of app._router.stack) {
  if (!layer.route) continue
  for (const m of Object.keys(layer.route.methods)) {
    if (m === "_all") { lines.push("ALL " + layer.route.path); continue }
    const M = m.toUpperCase()
    if (M === "HEAD" || M === "OPTIONS") continue
    lines.push(M + " " + layer.route.path)
  }
}
if (lines.length === 0) { console.error("no routes found"); process.exit(1) }
process.stdout.write(lines.join("\n") + "\n")
process.exit(0)
') || { echo "http enumeration failed" >&2; exit 1; }
printf '%s\n' "$http_out" | tr -d '`|' | sed '/^$/d' | LC_ALL=C sort -u > "$OUT/http.txt"
[ -s "$OUT/http.txt" ] || { echo "http.txt empty" >&2; exit 1; }

exit 0
