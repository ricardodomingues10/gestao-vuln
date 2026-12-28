#!/bin/sh
# Exporta os segredos de /run/segredos (ficheiros em memória escritos pelo cofre-agente) como variáveis
# de ambiente do processo, e só dele, antes de arrancar a aplicação: ficam fora do compose, do .env.lab
# e da configuração guardada do contentor. Ficheiro dd_secret_key -> variável DD_SECRET_KEY.
set -eu
dir="${SEGREDOS_DIR:-/run/segredos}"
# Depois de reiniciar a máquina, o agente só volta a escrever os ficheiros quando o cofre for aberto
# (./scripts/lab.sh restart): espera por eles em vez de arrancar sem segredos.
espera="${SEGREDOS_ESPERAR:-}"
for nome in $espera; do
  n=0
  until [ -s "$dir/$nome" ]; do
    [ "$n" -eq 0 ] && echo "à espera do segredo $nome (abre o cofre: ./scripts/lab.sh restart)" >&2
    n=$((n + 1))
    [ "$n" -gt 1800 ] && { echo "sem o segredo $nome ao fim de 30 min" >&2; exit 1; }
    sleep 1
  done
done
for f in "$dir"/*; do
  [ -f "$f" ] || continue
  name="$(basename "$f" | tr '[:lower:]' '[:upper:]')"
  case "$name" in *[!A-Z0-9_]*) continue ;; esac
  value="$(cat "$f")"
  export "$name=$value"
done
# O DefectDojo quer a password da base de dados dentro do URL
if [ -n "${DD_DATABASE_PASSWORD:-}" ] && [ -n "${DD_DATABASE_HOST:-}" ]; then
  export DD_DATABASE_URL="postgresql://${DD_DATABASE_USER:-defectdojo}:${DD_DATABASE_PASSWORD}@${DD_DATABASE_HOST}:${DD_DATABASE_PORT:-5432}/${DD_DATABASE_NAME:-defectdojo}"
fi
exec "$@"
