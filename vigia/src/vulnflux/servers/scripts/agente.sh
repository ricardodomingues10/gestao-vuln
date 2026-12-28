#!/bin/sh
# Agente do Adamastor SOC num servidor. Corre como root, por um timer (systemd ou cron) de 15 em 15 min.
#
#   agente.sh ciclo       pergunta ao Vigia se há pedidos; manda o relatório quando é altura (ou quando
#                         foi pedido) e aplica atualizações quando o anel deste servidor foi autorizado
#   agente.sh relatorio   manda já o relatório
#   agente.sh estado      configuração e último envio
#
# O Vigia nunca entra no servidor: é o agente que liga, só por HTTPS e com o token deste servidor, e só
# corre os scripts instalados aqui (collect.sh e patch.sh). Do Vigia só vêm decisões, validadas aqui:
# mandar o relatório (sim/não) e atualizar (identificador, modo seguranca|tudo, reiniciar 0|1). Atualizar
# só acontece se este servidor o permitir (PERMITIR_ATUALIZAR=1 na configuração local).
set -eu
export LC_ALL=C PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
VERSAO=1
BASE=${AGENTE_BASE:-/opt/adamastor-agente}
ETC=${AGENTE_ETC:-/etc/adamastor-agente}
STATE=${AGENTE_STATE:-/var/lib/adamastor-agente}
URL=""
INTERVALO_H=6
LYNIS=0
PERMITIR_ATUALIZAR=0
SBOM_SYFT=0
CA=""
# shellcheck source=/dev/null
[ -r "$ETC/agente.conf" ] && . "$ETC/agente.conf"
[ -n "$URL" ] || { echo "agente: falta URL em $ETC/agente.conf" >&2; exit 2; }
[ -s "$ETC/token" ] || { echo "agente: falta o token em $ETC/token" >&2; exit 2; }
umask 077
mkdir -p "$STATE"
TMP=$(mktemp -d /tmp/adamastor-agente.XXXXXX)
trap 'rm -rf "$TMP"' EXIT INT TERM

log() { echo "agente: $*" >&2; command -v logger >/dev/null 2>&1 && logger -t adamastor-agente "$*" || true; }

# O token vai num ficheiro de cabeçalhos: não aparece na lista de processos nem no histórico
vigia() { # caminho [argumentos do curl…]
  path=$1
  shift
  printf 'Authorization: Bearer %s\nX-Agente-Versao: %s\n' "$(cat "$ETC/token")" "$VERSAO" >"$TMP/cabecalhos"
  if [ -n "$CA" ]; then
    curl -fsS --max-time 600 --cacert "$CA" -H @"$TMP/cabecalhos" "$@" "$URL$path"
  else
    curl -fsS --max-time 600 -H @"$TMP/cabecalhos" "$@" "$URL$path"
  fi
}

pacotes() { # pacotes instalados: nome, versão, arquitetura, pacote fonte (o Vigia faz o SBOM e pergunta ao OSV)
  if command -v dpkg-query >/dev/null 2>&1; then
    echo "#formato deb"
    dpkg-query -W -f='${Package}\t${Version}\t${Architecture}\t${db:Status-Abbrev}\t${source:Package}\n' 2>/dev/null | awk -F'\t' '$4 ~ /^ii/ { print $1 "\t" $2 "\t" $3 "\t" $5 }'
  elif command -v rpm >/dev/null 2>&1; then
    echo "#formato rpm"
    rpm -qa --qf '%{NAME}\t%{EPOCH}:%{VERSION}-%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\n' 2>/dev/null | sed 's/\t(none):/\t/'
  elif command -v apk >/dev/null 2>&1; then
    echo "#formato apk"
    apk info -v 2>/dev/null | sed -E 's/^(.+)-([0-9][^-]*-r[0-9]+)$/\1\t\2\t-/'
  fi
}

relatorio() {
  VF_LYNIS="$LYNIS" sh "$BASE/collect.sh" >"$TMP/recolha.txt" 2>"$TMP/recolha.err" || true
  pacotes >"$TMP/pacotes.txt" || true
  set -- -X POST -F "recolha=@$TMP/recolha.txt;type=text/plain" -F "pacotes=@$TMP/pacotes.txt;type=text/plain"
  if [ "$LYNIS" = 1 ] && [ -r /var/log/lynis-report.dat ]; then
    set -- "$@" -F "lynis=@/var/log/lynis-report.dat;type=text/plain"
  fi
  if [ "$SBOM_SYFT" = 1 ] && command -v syft >/dev/null 2>&1; then
    if syft scan dir:/ -q -o cyclonedx-json --exclude './proc/**' --exclude './sys/**' --exclude './dev/**' \
      --exclude './run/**' --exclude './tmp/**' >"$TMP/sbom.json" 2>/dev/null; then
      set -- "$@" -F "sbom=@$TMP/sbom.json;type=application/json"
    fi
  fi
  vigia /api/agente/relatorio "$@" >/dev/null
  date +%s >"$STATE/ultimo_relatorio"
  log "relatório enviado"
}

valor() { awk -F'\t' -v k="$1" '$1 == k { print $2; exit }' "$TMP/politica"; }

atualizar() { # id modo reiniciar
  id=$1 modo=$2 reiniciar=$3
  sh "$BASE/collect.sh" >"$TMP/antes.txt" 2>/dev/null || true
  # Debian/Ubuntu sem unattended-upgrades: os pacotes de segurança saem da simulação feita aqui
  sec=$(awk -F'\t' '$1 == "aptinst" && tolower($2) ~ /\(.*security/ { split($2, p, " "); print p[1] }' \
    "$TMP/antes.txt" | grep -E '^[A-Za-z0-9][A-Za-z0-9.+:_~-]*$' | tr '\n' ' ')
  VF_MODE="$modo" VF_SEC_PKGS="$sec" sh "$BASE/patch.sh" >"$TMP/saida.txt" 2>&1 || true
  sh "$BASE/collect.sh" >"$TMP/depois.txt" 2>/dev/null || true
  vigia "/api/agente/atualizacao/$id" -X POST -F "antes=@$TMP/antes.txt;type=text/plain" \
    -F "saida=@$TMP/saida.txt;type=text/plain" -F "depois=@$TMP/depois.txt;type=text/plain" >/dev/null
  log "atualização $id ($modo) aplicada e relatada"
  if [ "$reiniciar" = 1 ] && grep -q '^@@reboot 1' "$TMP/saida.txt"; then
    : >"$STATE/relatorio_apos_reinicio"
    log "a reiniciar dentro de 1 minuto (pedido pela atualização)"
    shutdown -r +1 "Adamastor SOC: reinício pedido pela atualização" 2>/dev/null || (sleep 60 && reboot) &
  fi
}

ciclo() {
  if ! vigia /api/agente/politica >"$TMP/politica"; then
    log "o Vigia não respondeu"
    exit 1
  fi
  ultimo=$(cat "$STATE/ultimo_relatorio" 2>/dev/null || echo 0)
  agora=$(date +%s)
  if [ "$(valor relatorio)" = 1 ] || [ -e "$STATE/relatorio_apos_reinicio" ] \
    || [ $((agora - ultimo)) -ge $((INTERVALO_H * 3600)) ]; then
    rm -f "$STATE/relatorio_apos_reinicio"
    relatorio
  fi
  id=$(valor atualizacao)
  [ -n "$id" ] || return 0
  case "$id" in *[!A-Za-z0-9_-]* | ????????????????????????????????????????????????????????????????*) log "pedido inválido"; return 1 ;; esac
  modo=$(valor modo)
  case "$modo" in seguranca | tudo) ;; *) log "modo inválido: $modo"; return 1 ;; esac
  reiniciar=$(valor reiniciar)
  case "$reiniciar" in 1) ;; *) reiniciar=0 ;; esac
  if [ "$PERMITIR_ATUALIZAR" != 1 ]; then
    printf '@@error este servidor não permite atualizações pelo agente (PERMITIR_ATUALIZAR=0)\n@@rc 9\n@@end 1\n' >"$TMP/saida.txt"
    : >"$TMP/antes.txt"
    : >"$TMP/depois.txt"
    vigia "/api/agente/atualizacao/$id" -X POST -F "antes=@$TMP/antes.txt" -F "saida=@$TMP/saida.txt" \
      -F "depois=@$TMP/depois.txt" >/dev/null || true
    log "atualização recusada: não permitida neste servidor"
    return 0
  fi
  atualizar "$id" "$modo" "$reiniciar"
}

case "${1:-ciclo}" in
  ciclo) ciclo ;;
  relatorio) relatorio ;;
  estado)
    echo "Vigia: $URL"
    echo "relatório de $INTERVALO_H em $INTERVALO_H h · Lynis: $LYNIS · atualizações permitidas: $PERMITIR_ATUALIZAR"
    u=$(cat "$STATE/ultimo_relatorio" 2>/dev/null || echo "")
    if [ -n "$u" ]; then echo "último relatório: $(date -d "@$u" 2>/dev/null || echo "$u")"; else echo "último relatório: nunca"; fi
    ;;
  *) echo "uso: $0 ciclo | relatorio | estado" >&2; exit 2 ;;
esac
