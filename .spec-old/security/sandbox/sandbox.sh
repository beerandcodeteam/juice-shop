#!/usr/bin/env bash
# Sandbox de seguranca do juice-shop (mini). Executar a partir da raiz do repositorio:
#   bash .spec/security/sandbox/sandbox.sh <up|health|reset|fingerprint|exec|status|down>
set -uo pipefail

SANDBOX_DIR=.spec/security/sandbox
if [ ! -f "$SANDBOX_DIR/compose.yaml" ]; then
  echo "sandbox.sh: $SANDBOX_DIR/compose.yaml nao encontrado (execute a partir da raiz do repositorio)" >&2
  exit 2
fi

# Fixa o projeto Compose: uma variavel herdada do shell nunca aponta para outro projeto.
export COMPOSE_PROJECT_NAME=juice-shop-secsandbox
export COMPOSE_PROFILES=

dc() { docker compose -f "$SANDBOX_DIR/compose.yaml" "$@"; }

log() { echo "sandbox: $*" >&2; }

# 0 se o app responde (status < 500) a uma rota da aplicacao, testado a partir do runner.
probe_health() {
  local code
  code=$(dc exec -T runner sh -c 'curl -s -o /dev/null -w "%{http_code}" --max-time 5 "$SANDBOX_BASE_URL/api/Products"' < /dev/null) || return 1
  case "$code" in
    [1-4][0-9][0-9]) return 0 ;;
    *) return 1 ;;
  esac
}

wait_health() {
  local i
  for i in $(seq 1 60); do
    probe_health && return 0
    sleep 1
  done
  log "aplicacao nao respondeu a tempo"
  return 1
}

has_snapshot() {
  dc exec -T app test -f /sandbox-snapshot/pristine.sqlite < /dev/null
}

app_running() {
  local ids
  ids=$(dc ps --status running -q app 2>/dev/null) || return 1
  [ -n "$ids" ]
}

restore_db() {
  dc exec -T app sh /sandbox/scripts/restore.sh < /dev/null || { log "falha ao restaurar o banco"; return 1; }
}

case "${1:-}" in
  up)
    was_running=no
    app_running && was_running=yes
    dc up -d --wait --wait-timeout 600 || { log "falha ao subir os servicos"; exit 1; }
    wait_health || exit 1
    if has_snapshot; then
      # O boot do app recria o banco (sync force + datacreator): se ele foi (re)iniciado agora, volta ao pristino.
      if [ "$was_running" = no ]; then
        restore_db || exit 1
      fi
    else
      # Migracao e seed do projeto rodam no boot (createApp); aqui entram as personas e o snapshot.
      dc exec -T app node /sandbox/scripts/personas.js < /dev/null || { log "falha na semeadura das personas"; exit 1; }
      dc exec -T app sh /sandbox/scripts/snapshot.sh < /dev/null || { log "falha ao gravar o snapshot"; exit 1; }
    fi
    wait_health || exit 1
    exit 0
    ;;
  health)
    probe_health || exit 1
    exit 0
    ;;
  reset)
    has_snapshot || { log "sem snapshot pristino: rode up"; exit 1; }
    # Reinicia o processo (limpa o tokenMap em memoria e o tmpfs build/), espera ficar saudavel
    # e so entao restaura o banco, pois o boot recria o banco.
    dc restart app || { log "falha ao reiniciar o app"; exit 1; }
    dc up -d --wait --wait-timeout 300 app || { log "app nao ficou saudavel"; exit 1; }
    restore_db || exit 1
    wait_health || exit 1
    exit 0
    ;;
  fingerprint)
    fp=$(dc exec -T app sh /sandbox/scripts/fingerprint.sh < /dev/null) || { log "falha ao calcular o fingerprint"; exit 1; }
    case "$fp" in
      *[!0-9a-f]*|"") log "fingerprint invalido"; exit 1 ;;
    esac
    [ ${#fp} -eq 64 ] || { log "fingerprint invalido"; exit 1; }
    echo "$fp"
    exit 0
    ;;
  exec)
    shift
    svc=runner
    if [ "${1:-}" = "--in" ]; then
      svc="${2:-}"
      shift 2 || exit 2
    fi
    case "$svc" in
      runner|app) ;;
      *) log "--in aceita apenas runner ou app"; exit 2 ;;
    esac
    script="${1:-}"
    if [ -z "$script" ] || [ ! -f "$script" ] || [ ! -r "$script" ]; then
      log "script ilegivel ou inexistente: $script"
      exit 2
    fi
    dc exec -T "$svc" sh -c 'cat > /tmp/sbx-exec.sh' < "$script" || exit 1
    dc exec -T "$svc" sh /tmp/sbx-exec.sh < /dev/null
    exit $?
    ;;
  status)
    ids=$(dc ps --status running -q 2>/dev/null) || ids=""
    if [ -n "$ids" ]; then echo running; else echo stopped; fi
    exit 0
    ;;
  down)
    dc down -v --remove-orphans || { log "falha no down"; exit 1; }
    if [ -d "$SANDBOX_DIR/.state" ]; then
      find "$SANDBOX_DIR/.state" -mindepth 1 -delete || exit 1
    fi
    exit 0
    ;;
  *)
    echo "uso: sandbox.sh up|health|reset|fingerprint|exec [--in runner|app] <script>|status|down" >&2
    exit 2
    ;;
esac
