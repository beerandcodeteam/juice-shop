#!/usr/bin/env bash
# Auditoria de dependências — gerado por /security:recon.
# Somente leitura no repositório: escreve apenas em .spec/security/audit/deps/
# Rede apenas para consultar a base de advisories. Não interpreta resultados.
set -uo pipefail

cd "$(git rev-parse --show-toplevel)" || exit 1
OUT=.spec/security/audit/deps
mkdir -p "$OUT" || exit 1

# run_tool <tool> <cmd...>: stdout -> <tool>.json, stderr -> <tool>.stderr (se não vazio), exit -> <tool>.exit
run_tool () {
  local tool=$1; shift
  "$@" > "$OUT/$tool.json" 2> "$OUT/$tool.stderr"
  echo $? > "$OUT/$tool.exit"
  [ -s "$OUT/$tool.stderr" ] || rm -f "$OUT/$tool.stderr"
}

# ecosystem: npm — package-lock.json
if [ -f package-lock.json ]; then
  if command -v npm >/dev/null 2>&1; then
    # resolução: binário no host
    run_tool npm npm audit --json --package-lock-only
  elif command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
    # resolução: imagem oficial node:24 (mesma major do Dockerfile), repo montado somente leitura
    run_tool npm docker run --rm -v "$PWD":/app:ro -w /app -e npm_config_cache=/tmp/.npm node:24-slim npm audit --json --package-lock-only
  elif command -v osv-scanner >/dev/null 2>&1; then
    # resolução: fallback osv-scanner no host
    echo "npm: não encontrado no host; docker indisponível" > "$OUT/npm.missing"
    run_tool osv-scanner osv-scanner scan source -r --format json .
  else
    echo "npm: tentado binário no host, docker (node:24-slim) e osv-scanner — nenhum disponível" > "$OUT/npm.missing"
  fi
fi

exit 0
