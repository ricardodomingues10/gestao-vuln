#!/bin/sh
# Arranque do n8n do Adamastor SOC.
#
# 1. importa a credencial "Vigia (automatismos)" com o token que o cofre entrega em /run/secrets
#    (o ficheiro temporário fica em memória e é apagado logo a seguir; no n8n fica cifrado com a chave do cofre);
# 2. importa os workflows de /workflows (gerados do registo do Vigia: python -m vulnflux.automatismos workflows)
#    — cada um tem um id fixo, por isso reimportar substitui em vez de duplicar;
# 3. publica-os (o de falhas também: o n8n recusa chamar um workflow de erros que não esteja publicado)
#    e arranca o n8n.
# O repositório é a fonte dos workflows: uma alteração feita só na interface volta ao que está no repositório
# no arranque seguinte (a agenda é a exceção que se muda no .env: VF_*_CRON, e gerar outra vez).
set -eu
S=/run/secrets
for f in encryption_key vigia_token webhook_token; do
  [ -s "$S/$f" ] || { echo "n8n: falta $S/$f (o cofre está aberto? ./scripts/lab.sh restart)" >&2; exit 1; }
done

umask 077
cred="$(mktemp /tmp/credencial.XXXXXX)"
trap 'rm -f "$cred"' EXIT
# As credenciais, a partir dos ficheiros do cofre (só as que estão preenchidas): o Vigia (token dos pedidos ao
# Vigia), os pedidos do Vigia (token dos webhooks) e as fontes do inventário (contas só de leitura). Ficam
# cifradas na base de dados do n8n com a chave do cofre; o ficheiro temporário é apagado logo a seguir.
node - "$cred" <<'JS'
const fs = require("fs");
const ler = (f) => { try { return fs.readFileSync("/run/secrets/" + f, "utf8").replace(/[\r\n]+$/, ""); } catch { return ""; } };
const token = (t) => { if (/[^A-Za-z0-9_-]/.test(t)) { console.error("n8n: token com caracteres inesperados"); process.exit(1); } return t; };
const creds = [
  { id: "adamastorVigiaTok", name: "Vigia (automatismos)", type: "httpHeaderAuth",
    data: { name: "Authorization", value: "Bearer " + token(ler("vigia_token")) } },
];
// Todas existem sempre (o n8n recusa arrancar um workflow com uma credencial que não existe, mesmo num ramo
// que não corre): a de uma fonte por configurar fica com valores vazios e o workflow nem chega a usá-la.
const por = (v, nome) => (v ? nome : nome + " — por configurar");
creds.push({ id: "adamastorScanner", name: "Serviço de scanners", type: "httpHeaderAuth",
  data: { name: "Authorization", value: "Bearer " + token(ler("scanners_token")) } });
creds.push({ id: "adamastorWordfenc", name: por(ler("watch_wordfence_token"), "Wordfence (feed de vulnerabilidades)"),
  type: "httpHeaderAuth", data: { name: "Authorization", value: "Bearer " + ler("watch_wordfence_token") } });
creds.push({ id: "adamastorPedidosV", name: "Pedidos do Vigia (webhooks)", type: "httpHeaderAuth",
  data: { name: "Authorization", value: "Bearer " + token(ler("webhook_token")) } });
creds.push({ id: "adamastorUcmdb00", name: por(ler("ucmdb_user"), "UCMDB (inventário, só leitura)"), type: "httpCustomAuth",
  data: { json: JSON.stringify({ body: { username: ler("ucmdb_user"), password: ler("ucmdb_password") } }) } });
const login = (process.env.DEFENDER_LOGIN || "https://login.microsoftonline.com").replace(/\/+$/, "");
creds.push({ id: "adamastorDefende", name: por(ler("defender_client_secret"), "Defender (inventário, só leitura)"),
  type: "oAuth2Api", data: { grantType: "clientCredentials", authentication: "body",
    accessTokenUrl: login + "/" + (process.env.DEFENDER_TENANT || "por-configurar") + "/oauth2/v2.0/token",
    clientId: process.env.DEFENDER_CLIENT_ID || "", clientSecret: ler("defender_client_secret"),
    scope: "https://api.securitycenter.microsoft.com/.default", authUrl: "", authQueryParameters: "" } });
creds.push({ id: "adamastorVcenter0", name: por(ler("vcenter_user"), "vCenter (inventário, só leitura)"), type: "httpBasicAuth",
  data: { user: ler("vcenter_user"), password: ler("vcenter_password") } });
const ad = (process.env.AD_URL || "").match(/^ldaps:\/\/([^:/]+)(?::(\d+))?/i);
let ca = ""; try { ca = fs.readFileSync("/ca/ca.pem", "utf8"); } catch {}
creds.push({ id: "adamastorAdLdap00", name: por(ler("ad_user") && ad, "Active Directory (inventário, só leitura)"), type: "ldap",
  data: { hostname: ad ? ad[1] : "por-configurar.invalid", port: (ad && ad[2]) || "636", connectionSecurity: "tls",
          bindDN: ler("ad_user"), bindPassword: ler("ad_password"), allowUnauthorizedCerts: false, caCertificate: ca,
          timeout: 120 } });
fs.writeFileSync(process.argv[2], JSON.stringify(creds));
console.error("n8n: credenciais: " + creds.map((c) => c.name).join(", "));
JS
n8n import:credentials --input="$cred"
rm -f "$cred"

n8n import:workflow --separate --input=/workflows
# a linha de comandos do n8n sai com 0 mesmo quando falha: confirmar pelo que ficou na base de dados
esperados="$(find /workflows -maxdepth 1 -name '*.json' | wc -l)"
importados="$(N8N_LOG_LEVEL=info n8n list:workflow --onlyId 2>&1 | grep -cE '^[A-Za-z0-9]{16}$' || true)"
[ "$importados" -ge "$esperados" ] || { echo "n8n: só $importados de $esperados workflows importados" >&2; exit 1; }
# Todos publicados, incluindo o de falhas (o n8n só chama um workflow de erros publicado). Os sub-workflows
# primeiro: o n8n recusa publicar um workflow que chama um sub-workflow por publicar.
publicar() {
  id="$(node -e 'process.stdout.write(String(require(process.argv[1]).id))' "$1")"
  # (a linha de comandos sai com 0 mesmo quando recusa: confirmar pela mensagem)
  if ! saida="$(N8N_LOG_LEVEL=info n8n publish:workflow --id="$id" 2>&1)" || printf '%s' "$saida" | grep -q "Cannot publish"; then
    printf '%s\n' "$saida" | tail -3 >&2
    echo "n8n: não foi possível publicar $1" >&2
    exit 1
  fi
}
for f in /workflows/*.json; do grep -q executeWorkflowTrigger "$f" && publicar "$f"; done
for f in /workflows/*.json; do grep -q executeWorkflowTrigger "$f" || publicar "$f"; done
echo "n8n: $esperados workflows importados e publicados" >&2
# A CA da organização (servidores internos com certificados próprios), só se existir: um caminho em falta
# faz o node avisar em cada comando
if [ -s /ca/ca.pem ]; then export NODE_EXTRA_CA_CERTS=/ca/ca.pem; fi
exec n8n start
