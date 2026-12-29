#!/usr/bin/env bash
# Instala ou atualiza o ambiente de testes (Vigia + n8n + DefectDojo) neste servidor.
#
#   ./scripts/instalar.sh            gera o que falta, constrói, publica os workflows e levanta tudo
#   ./scripts/instalar.sh verificar  só verifica o Docker, o .env e o Greenbone (não muda nada)
#
# Pode correr-se as vezes que se quiser: os segredos gerados mantêm-se; os que vêm do .env (Greenbone,
# UCMDB, WPScan) voltam a ser copiados para ./segredos em cada corrida.
set -euo pipefail
cd "$(dirname "$0")/.."

ok() { printf '  \033[32m✓\033[0m %s\n' "$*"; }
aviso() { printf '  \033[33m!\033[0m %s\n' "$*" >&2; }
morre() { printf '  \033[31m✗\033[0m %s\n' "$*" >&2; exit 1; }
passo() { printf '\n\033[1m%s\033[0m\n' "$*"; }

DC=(docker compose)

passo "1/6 Verificar"
command -v docker >/dev/null || morre "docker não encontrado"
docker info >/dev/null 2>&1 || morre "o Docker não responde (sudo systemctl start docker, ou o utilizador no grupo docker)"
docker compose version >/dev/null 2>&1 || morre "falta o plugin docker compose"
ok "Docker $(docker version --format '{{.Server.Version}}')"
if [ ! -f .env ]; then
  cp .env.example .env
  aviso "criei o .env a partir do .env.example: preencha-o (Greenbone, UCMDB) e volte a correr"
  exit 1
fi

# Lê uma variável do .env sem o executar (os valores podem ter espaços, como o Docker Compose aceita)
env_de() {
  local v
  v="$(grep -E "^[[:space:]]*$1=" .env | tail -1 | cut -d= -f2-)"
  v="${v%$'\r'}"
  v="${v#\"}"; v="${v%\"}"; v="${v#\'}"; v="${v%\'}"
  printf '%s' "$v"
}
for k in GVMD_SOCKET_VOLUME GREENBONE_PASSWORD UCMDB_USER UCMDB_PASSWORD DEFENDER_CLIENT_SECRET WPSCAN_API_TOKEN SERVIDOR \
  VIGIA_PORTA N8N_PORTA DD_PORTA DD_URL_PUBLICO; do
  printf -v "$k" '%s' "$(env_de "$k")"
done
vol="${GVMD_SOCKET_VOLUME:-greenbone-community-container_gvmd_socket_vol}"
if docker volume inspect "$vol" >/dev/null 2>&1; then
  ok "Greenbone: volume do socket $vol"
else
  aviso "não encontrei o volume $vol; os volumes do gvmd neste servidor:"
  docker volume ls --format '{{.Name}}' | grep -i gvmd >&2 || true
  morre "acerte GVMD_SOCKET_VOLUME no .env"
fi
[ -n "${GREENBONE_PASSWORD:-}" ] || aviso "GREENBONE_PASSWORD vazio: os scans do Greenbone vão falhar até o preencher"
[ -n "${UCMDB_USER:-}" ] || aviso "UCMDB_USER vazio: o inventário da CMDB fica por configurar"
[ "${1:-}" = verificar ] && exit 0

passo "2/6 Segredos (./segredos, só para testes)"
# Os segredos ficam só para este utilizador e para os contentores, que entram pelo grupo dele (group_add no
# compose, SEGREDOS_GID): nenhum outro utilizador do servidor os lê.
SEGREDOS_GID="$(id -g)"
export SEGREDOS_GID
if grep -q '^SEGREDOS_GID=' .env; then
  sed -i "s/^SEGREDOS_GID=.*/SEGREDOS_GID=$SEGREDOS_GID/" .env
else
  printf '\n# grupo que dá aos contentores acesso a ./segredos (escrito pelo instalar.sh)\nSEGREDOS_GID=%s\n' "$SEGREDOS_GID" >> .env
fi
umask 027
chmod 0600 .env  # tem passwords: só para este utilizador
# o ambiente dos contentores: só as definições VF_* (os segredos vão para ./segredos, abaixo)
grep -E '^[[:space:]]*VF_[A-Z0-9_]*=' .env > .vigia.env || true
chmod 0600 .vigia.env
mkdir -p segredos/{vigia,scanners,n8n,dd}
# 4096 bytes chegam (≈ 990 caracteres): ler um bocado finito evita o SIGPIPE do tr </dev/urandom | head
aleatorio() { head -c 4096 /dev/urandom | LC_ALL=C tr -dc 'A-Za-z0-9' | cut -c "1-${1:-40}"; }
# gerado uma vez e copiado para cada destino (o mesmo valor dos dois lados)
gerado() {
  local tam="$1"; shift
  local v=""
  for f in "$@"; do [ -s "segredos/$f" ] && { v="$(cat "segredos/$f")"; break; }; done
  [ -n "$v" ] || v="$(aleatorio "$tam")"
  for f in "$@"; do printf '%s' "$v" > "segredos/$f"; done
}
# vem do .env (vazio apaga o ficheiro)
do_env() {
  local v="$1"; shift
  for f in "$@"; do
    if [ -n "$v" ]; then printf '%s' "$v" > "segredos/$f"; else rm -f "segredos/$f"; fi
  done
}
gerado 20 vigia/vf_admin_password
gerado 48 vigia/vf_secret_key
gerado 32 vigia/vf_automatismos_token n8n/vigia_token
gerado 32 vigia/vf_n8n_webhook_token n8n/webhook_token
gerado 32 scanners/vf_scanners_token n8n/scanners_token
gerado 48 n8n/encryption_key
gerado 50 dd/dd_secret_key
gerado 32 dd/dd_credential_aes_256_key
gerado 32 dd/dd_database_password
gerado 20 dd/dd_admin_password
do_env "${GREENBONE_PASSWORD:-}" vigia/vf_greenbone_password scanners/vf_greenbone_password
do_env "${UCMDB_USER:-}" vigia/vf_ucmdb_user n8n/ucmdb_user
do_env "${UCMDB_PASSWORD:-}" vigia/vf_ucmdb_password n8n/ucmdb_password
do_env "${DEFENDER_CLIENT_SECRET:-}" vigia/vf_defender_client_secret n8n/defender_client_secret
do_env "${WPSCAN_API_TOKEN:-}" vigia/vf_wpscan_api_token scanners/vf_wpscan_api_token
# legíveis por este utilizador e pelo grupo dele, que os contentores recebem (Vigia 10001, n8n 1000,
# DefectDojo 1001); os outros utilizadores do servidor não entram na pasta
# (só os ficheiros deste utilizador: o token do DefectDojo é escrito pelo contentor dd-token, como root)
find segredos -type f -user "$(id -u)" -exec chmod 0640 {} +
find segredos -mindepth 1 -type d -user "$(id -u)" -exec chmod 0750 {} +
chmod 0750 segredos
ok "segredos prontos"

passo "3/6 Construir o Vigia"
"${DC[@]}" build vulnflux
ok "imagem gestao-vuln/vigia:local"

passo "4/6 Workflows do n8n"
mkdir -p n8n/workflows
rm -f n8n/workflows/*.json
"${DC[@]}" run --rm --no-deps -T --user "$(id -u):$(id -g)" -v "$PWD/n8n/workflows:/saida" \
  --entrypoint python vulnflux -m vulnflux.automatismos workflows /saida >/dev/null
n="$(find n8n/workflows -name '*.json' | wc -l)"
[ "$n" -gt 0 ] || morre "nenhum workflow gerado"
chmod 0644 n8n/workflows/*.json
ok "$n workflows em n8n/workflows (importados e publicados no arranque do n8n)"

passo "5/6 Levantar"
"${DC[@]}" up -d --remove-orphans
# o n8n só importa os workflows ao arrancar: recriá-lo para apanhar os novos
"${DC[@]}" up -d --force-recreate --no-deps n8n
ok "contentores a arrancar (o DefectDojo demora alguns minutos na primeira vez)"

passo "6/6 Esperar pelo Vigia e pelo n8n"
espera() {  # serviço, segundos
  local i=0
  until [ "$("${DC[@]}" ps --format '{{.Health}}' "$1" 2>/dev/null)" = healthy ]; do
    i=$((i + 5)); [ "$i" -ge "$2" ] && return 1; sleep 5
  done
}
if espera vulnflux 900; then ok "Vigia pronto"; else aviso "o Vigia ainda não está pronto: ${DC[*]} logs vulnflux dd-token"; fi
if espera n8n 600; then ok "n8n pronto"; else aviso "o n8n ainda não está pronto: ${DC[*]} logs n8n"; fi

host="${SERVIDOR:-localhost}"
cat <<EOF

Pronto.
  Vigia       http://$host:${VIGIA_PORTA:-8080}   utilizador admin · password: cat segredos/vigia/vf_admin_password
  n8n         http://$host:${N8N_PORTA:-5678}   na primeira visita cria-se a conta do dono
  DefectDojo  ${DD_URL_PUBLICO:-http://$host:${DD_PORTA:-8081}}   utilizador admin · password: cat segredos/dd/dd_admin_password

Próximo passo: no Vigia, Inventário → Recolher (lê a CMDB pelo n8n) → Servidores da CMDB → escolher → Acrescentar aos scans.
EOF
