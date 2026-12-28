"""Cofre de segredos do laboratório (OpenBao): o mapa dos segredos e o cliente usado pelo lab.sh.

Todos os segredos (passwords, tokens, chaves de API) vivem no cofre, cifrados. Nenhum fica no .env.lab,
em ficheiros no disco ou em argumentos de comandos: o agente do cofre (cofre-agente) escreve cada um
como ficheiro num volume em memória (tmpfs) que só o serviço que o usa monta, em /run/secrets.

Este módulo é o único sítio que diz que segredos existem, de onde vêm (para migrar um .env.lab antigo)
e em que ficheiros aparecem. O agente.hcl é gerado a partir daqui:

    python -m vulnflux.cofre agente-hcl > deploy/cofre/agente.hcl

O lab.sh chama os outros comandos dentro de um contentor ligado à rede do cofre. Valores secretos só
entram por stdin e só saem por stdout; o token da sessão vem da variável BAO_TOKEN.

    estado                 iniciado? selado? (JSON)
    iniciar                stdin: password do operador (1.ª linha) e o .env.lab antigo, com os segredos
                           antigos do Atalaia em linhas __atalaia__<nome>=<valor>; inicia, abre, configura
                           e migra. stdout: a chave de abertura (1.ª linha) e as variáveis migradas (2.ª)
    abrir                  stdin: chave de abertura
    entrar                 stdin: password do operador; stdout: token (válido 1 h)
    agente                 stdout: role_id e secret_id de uso único para o cofre-agente
    completar              junta as chaves que faltam (geradas ou vazias); stdin opcional com linhas
                           caminho/chave=valor para preencher as que estão vazias
    ficheiro CAMINHO CHAVE stdout: o ficheiro em que o agente escreve esse segredo (volume/nome)
    definir CAMINHO CHAVE  stdin: o valor
    definir-json CAMINHO   stdin: {"chave": "valor", ...} (vários do mesmo caminho de uma vez)
    ler CAMINHO [CHAVE]    stdout: o valor (ou o JSON do caminho)
    senha                  troca a password do operador (stdin: nova, vazio = gerar; stdout: a nova)
    recuperar-senha        sem a password: stdin chave de abertura + nova (ou nada = gerar); stdout: a nova
    chaves                 que chaves existem e quais estão preenchidas (sem valores)
    agente-hcl             a configuração do agente (gerada deste mapa)
    importar-bitwarden     stdin: export JSON do Bitwarden/Vaultwarden (bw export --format json --raw)
    exportar-bitwarden     stdout: os segredos preenchidos em JSON para importar no Vaultwarden

Ponte com o Vaultwarden (as pessoas continuam a usá-lo; os serviços leem do cofre): um item entra no
cofre se se chamar adamastor/<caminho>/<chave> ou tiver um campo personalizado "cofre" com
<caminho>/<chave>. O valor é a password do item (ou as notas, se não tiver password).
"""

from __future__ import annotations

import base64
import json
import os
import secrets
import string
import sys
import time
from dataclasses import dataclass
from typing import Any

import requests

MOUNT = "soc"
ROLE = "entrega"
OPERATOR = "operador"
_ALPHABET = string.ascii_letters + string.digits  # sem símbolos: há segredos que entram em URLs


@dataclass(frozen=True)
class Segredo:
    caminho: str  # soc/<caminho>
    chave: str
    origem: str  # variável do .env.lab antigo, ou "atalaia:<nome>" (ficheiro em .lab/atalaia/secrets)
    gerar: int  # comprimento a gerar quando não há valor; 0 = opcional (vazio desliga a funcionalidade)
    ficheiros: tuple[str, ...]  # "<volume>/<nome>": volume segredos_<volume>, montado em /run/secrets


SEGREDOS: tuple[Segredo, ...] = (
    # Vigia
    Segredo("vigia", "admin_password", "VF_ADMIN_PASSWORD", 20, ("vigia/vf_admin_password",)),
    # chave que assina as sessões (antes gerada no volume de dados, e por isso dentro dos backups)
    Segredo("vigia", "session_key", "VF_SECRET_KEY", 48, ("vigia/vf_secret_key",)),
    Segredo("vigia", "status_token", "VF_STATUS_TOKEN", 32, ("vigia/vf_status_token", "portal/vf_status_token")),
    Segredo("vigia", "exposure_token", "VF_EXPOSURE_TOKEN", 32, ("vigia/vf_exposure_token",)),
    Segredo(
        "vigia",
        "wpscan_api_tokens",
        "VF_WPSCAN_API_TOKENS",
        0,
        ("vigia/vf_wpscan_api_tokens", "scanners/vf_wpscan_api_tokens"),
    ),
    Segredo(
        "vigia",
        "wpscan_api_token",
        "VF_WPSCAN_API_TOKEN",
        0,
        ("vigia/vf_wpscan_api_token", "scanners/vf_wpscan_api_token"),
    ),
    Segredo(
        "vigia",
        "watch_wordfence_token",
        "VF_WATCH_WORDFENCE_TOKEN",
        0,
        ("vigia/vf_watch_wordfence_token", "scanners/vf_watch_wordfence_token", "n8n/watch_wordfence_token"),
    ),
    Segredo("vigia", "watch_github_token", "VF_WATCH_GITHUB_TOKEN", 0, ("vigia/vf_watch_github_token",)),
    Segredo("vigia", "smtp_password", "VF_SMTP_PASSWORD", 0, ("vigia/vf_smtp_password",)),
    Segredo("vigia", "ticket_webhook_token", "VF_TICKET_WEBHOOK_TOKEN", 0, ("vigia/vf_ticket_webhook_token",)),
    # Automatismos: o n8n chama o Vigia com este token (POST /api/automatismos/<id>)
    Segredo(
        "vigia", "automatismos_token", "VF_AUTOMATISMOS_TOKEN", 32, ("vigia/vf_automatismos_token", "n8n/vigia_token")
    ),
    # Inventário: contas só de leitura (vazio = conector desligado)
    Segredo("vigia", "ucmdb_user", "VF_UCMDB_USER", 0, ("vigia/vf_ucmdb_user", "n8n/ucmdb_user")),
    Segredo("vigia", "ucmdb_password", "VF_UCMDB_PASSWORD", 0, ("vigia/vf_ucmdb_password", "n8n/ucmdb_password")),
    Segredo(
        "vigia",
        "defender_client_secret",
        "VF_DEFENDER_CLIENT_SECRET",
        0,
        ("vigia/vf_defender_client_secret", "n8n/defender_client_secret"),
    ),
    Segredo("vigia", "vcenter_user", "VF_VCENTER_USER", 0, ("vigia/vf_vcenter_user", "n8n/vcenter_user")),
    Segredo(
        "vigia", "vcenter_password", "VF_VCENTER_PASSWORD", 0, ("vigia/vf_vcenter_password", "n8n/vcenter_password")
    ),
    Segredo("vigia", "ad_user", "VF_AD_USER", 0, ("vigia/vf_ad_user", "n8n/ad_user")),
    Segredo("vigia", "ad_password", "VF_AD_PASSWORD", 0, ("vigia/vf_ad_password", "n8n/ad_password")),
    # Portal SOC
    Segredo("portal", "admin_password", "SP_ADMIN_PASSWORD", 20, ("portal/sp_admin_password",)),
    Segredo("portal", "session_key", "SP_SECRET_KEY", 48, ("portal/sp_secret_key",)),
    Segredo("portal", "github_token", "SP_GITHUB_TOKEN", 0, ("portal/sp_github_token",)),
    Segredo("portal", "webhook_url", "SP_WEBHOOK_URL", 0, ("portal/sp_webhook_url",)),
    # DefectDojo. No modo local o dd-token obtém o token da API a cada arranque com a password do admin;
    # no modo externo (DefectDojo noutra máquina) usa o token_api, de um utilizador de serviço de lá.
    Segredo("defectdojo", "admin_password", "DD_ADMIN_PASSWORD", 20, ("dd/dd_admin_password",)),
    Segredo("defectdojo", "token_api", "", 0, ("dd/dd_token_api",)),
    Segredo("defectdojo", "portal_password", "", 24, ("dd/dd_portal_password",)),  # svc-portal (sem poderes)
    Segredo("defectdojo", "secret_key", "DD_SECRET_KEY", 32, ("dd/dd_secret_key",)),
    Segredo("defectdojo", "credential_aes_256_key", "DD_CREDENTIAL_AES_256_KEY", 32, ("dd/dd_credential_aes_256_key",)),
    Segredo(
        "defectdojo",
        "database_password",
        "DD_DATABASE_PASSWORD",
        20,
        ("dd/dd_database_password", "backup/dd_database_password"),
    ),
    # n8n: chave que cifra as credenciais na base de dados do n8n e a password da conta de quem o gere
    Segredo("n8n", "encryption_key", "", 48, ("n8n/encryption_key",)),
    Segredo("n8n", "admin_password", "", 24, ()),
    # serviço de scanners: o n8n pede-lhe os scans com este token
    Segredo("scanners", "token", "VF_SCANNERS_TOKEN", 32, ("scanners/vf_scanners_token", "n8n/scanners_token")),
    # o Vigia chama os webhooks dos workflows (botões) com este token; o n8n confirma-o (credencial)
    Segredo("n8n", "webhook_token", "VF_N8N_WEBHOOK_TOKEN", 32, ("n8n/webhook_token", "vigia/vf_n8n_webhook_token")),
    # Greenbone (o lab.sh alinha a password do utilizador GMP com esta)
    Segredo(
        "greenbone",
        "admin_password",
        "GB_ADMIN_PASSWORD",
        20,
        ("vigia/vf_greenbone_password", "scanners/vf_greenbone_password"),
    ),
    # Sonda de descoberta
    Segredo(
        "sonda",
        "token",
        "SONDA_TOKEN",
        32,
        ("sonda/sonda_token", "vigia/vf_greenbone_discovery_token", "scanners/vf_greenbone_discovery_token"),
    ),
    # Atalaia (os nomes dos ficheiros são os que o Atalaia lê em /run/secrets)
    Segredo(
        "atalaia", "status_token", "ATALAIA_STATUS_TOKEN", 32, ("atalaia/status_token", "portal/atalaia_status_token")
    ),
    Segredo("atalaia", "db_password", "atalaia:db_password", 24, ("atalaia/db_password", "backup/atalaia_db_password")),
    Segredo("atalaia", "admin_password", "atalaia:admin_password", 24, ("atalaia/admin_password",)),
    Segredo("atalaia", "ucmdb_user", "atalaia:ucmdb_user", 0, ("atalaia/ucmdb_user",)),
    Segredo("atalaia", "ucmdb_password", "atalaia:ucmdb_password", 0, ("atalaia/ucmdb_password",)),
    Segredo("atalaia", "smax_user", "atalaia:smax_user", 0, ("atalaia/smax_user",)),
    Segredo("atalaia", "smax_password", "atalaia:smax_password", 0, ("atalaia/smax_password",)),
    Segredo("atalaia", "smtp_password", "atalaia:smtp_password", 0, ("atalaia/smtp_password",)),
    Segredo("atalaia", "avi_user", "atalaia:avi_user", 0, ("atalaia/avi_user",)),
    Segredo("atalaia", "avi_password", "atalaia:avi_password", 0, ("atalaia/avi_password",)),
    # Entrada (nginx): certificado e chave do servidor para o nginx; a CA interna só fica no cofre
    # (a chave da CA nunca sai daqui; o certificado público da CA vai para quem tem de confiar nela)
    # Biblioteca (BookStack): o lab.sh cria o administrador e o token da API com estes valores
    Segredo("biblioteca", "app_key", "", 32, ("biblioteca/app_key",)),
    Segredo("biblioteca", "db_password", "", 24, ("biblioteca/db_password",)),
    Segredo("biblioteca", "db_root_password", "", 24, ("biblioteca/db_root_password",)),
    Segredo("biblioteca", "admin_password", "", 20, ()),
    Segredo("biblioteca", "api_token_id", "", 32, ()),
    Segredo("biblioteca", "api_token_secret", "", 32, ()),
    Segredo("biblioteca", "ldap_password", "", 0, ("biblioteca/ldap_password",)),  # bind da AD (opcional)
    Segredo("biblioteca", "oidc_client_secret", "", 0, ("biblioteca/oidc_client_secret",)),
    # Entrada única (produção: Entra ID pela entrada). O segredo_entrada prova ao Vigia e ao Portal que os
    # cabeçalhos com o utilizador vêm mesmo da entrada; o client_secret é o da aplicação no Entra ID.
    Segredo(
        "identidade",
        "segredo_entrada",
        "",
        48,
        ("entrada/segredo_entrada", "vigia/vf_entrada_segredo", "portal/sp_entrada_segredo"),
    ),
    Segredo("identidade", "cookie_secret", "", 32, ("identidade/cookie_secret",)),
    Segredo("identidade", "client_secret", "", 0, ("identidade/client_secret",)),
    Segredo("entrada", "tls_cert", "", 0, ("entrada/tls.crt",)),
    Segredo("entrada", "tls_key", "", 0, ("entrada/tls.key",)),
    Segredo("entrada", "ca_cert", "", 0, ("entrada/ca.crt",)),
    Segredo("entrada", "ca_key", "", 0, ()),
)

CAMINHOS: tuple[str, ...] = tuple(dict.fromkeys(s.caminho for s in SEGREDOS))
# Ficheiros sem os quais o laboratório não arranca: o healthcheck do agente espera por eles
OBRIGATORIOS = ("vigia/vf_admin_password", "portal/sp_admin_password", "dd/dd_secret_key", "sonda/sonda_token")

POLICY_OPERADOR = f"""
# Operador do SOC: gere os segredos e dá identidade ao agente
path "{MOUNT}/*" {{ capabilities = ["create", "read", "update", "patch", "delete", "list"] }}
path "auth/approle/role/{ROLE}/role-id" {{ capabilities = ["read"] }}
path "auth/approle/role/{ROLE}/secret-id" {{ capabilities = ["update"] }}
path "auth/userpass/users/{OPERATOR}/password" {{ capabilities = ["update"] }}
path "auth/token/lookup-self" {{ capabilities = ["read"] }}
"""
POLICY_ENTREGA = f"""
# Agente: só lê os segredos para os escrever nos volumes em memória
path "{MOUNT}/data/*" {{ capabilities = ["read"] }}
"""


class CofreErro(Exception):
    pass


def gerar(n: int) -> str:
    return "".join(secrets.choice(_ALPHABET) for _ in range(n))


def parse_env(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
            value = value[1:-1]
        out[key.strip()] = value
    return out


def env_sem_segredos(text: str) -> str:
    """O .env.lab sem as linhas dos segredos (passam a viver no cofre)."""
    secret_vars = {s.origem for s in SEGREDOS if not s.origem.startswith("atalaia:")}
    kept = []
    for raw in text.splitlines():
        key = raw.split("=", 1)[0].strip()
        if "=" in raw and not raw.lstrip().startswith("#") and key in secret_vars:
            continue
        kept.append(raw)
    return "\n".join(kept).rstrip("\n") + "\n"


# Valores por omissão das versões antigas do laboratório: se o .env.lab não tinha a variável, o serviço
# arrancou com este valor e a base de dados já o tem. Gerar um novo deixaria o serviço sem acesso.
LEGADO = {"DD_DATABASE_PASSWORD": "defectdojo"}


def valores_iniciais(env: dict[str, str], atalaia: dict[str, str]) -> tuple[dict[str, dict[str, str]], list[str]]:
    """Valor de cada segredo: o do .env.lab/ficheiro antigo, senão gerado, senão vazio."""
    data: dict[str, dict[str, str]] = {c: {} for c in CAMINHOS}
    migrated: list[str] = []
    for s in SEGREDOS:
        source = atalaia if s.origem.startswith("atalaia:") else env
        value = source.get(s.origem.removeprefix("atalaia:"), "")
        if (not value or value == "GERAR") and env and s.origem in LEGADO:
            # laboratório antigo: a BD já tem este valor (não veio do .env.lab, por isso não conta como migrado)
            data[s.caminho][s.chave] = LEGADO[s.origem]
            continue
        if value and value != "GERAR":
            migrated.append(s.origem)
        else:
            value = gerar(s.gerar) if s.gerar else ""
        data[s.caminho][s.chave] = value.strip()
    return data, migrated


# ---------------------------------------------------------------------- HTTP
class Cofre:
    def __init__(self, url: str, token: str = "", timeout: float = 15) -> None:
        self.url = url.rstrip("/")
        self.token = token
        self.timeout = timeout
        self.http = requests.Session()

    def _req(self, method: str, path: str, body: Any = None, *, ok404: bool = False, patch: bool = False) -> Any:
        headers = {"X-Vault-Request": "true"}
        if self.token:
            headers["X-Vault-Token"] = self.token
        if patch:
            headers["Content-Type"] = "application/merge-patch+json"
        r = self.http.request(
            method,
            f"{self.url}/v1/{path}",
            headers=headers,
            data=json.dumps(body) if body is not None else None,
            timeout=self.timeout,
        )
        if ok404 and r.status_code == 404:
            return None
        if r.status_code >= 400:
            try:
                errors = "; ".join(r.json().get("errors") or [])
            except ValueError:
                errors = r.text[:200]
            raise CofreErro(f"{method} {path}: HTTP {r.status_code} {errors}")
        return r.json() if r.content else {}

    # estado
    def estado(self) -> dict[str, Any]:
        seal = self._req("GET", "sys/seal-status")
        return {
            "iniciado": bool(seal.get("initialized")),
            "selado": bool(seal.get("sealed")),
            "versao": seal.get("version"),
        }

    def abrir(self, chave: str) -> bool:
        if self._req("PUT", "sys/unseal", {"key": chave.strip()}).get("sealed", True):
            return False
        self.esperar_ativo()
        return True

    def esperar_ativo(self, timeout_s: float = 60) -> None:
        """Depois de aberto, o nó raft demora uns segundos a ficar ativo (até lá recusa escritas)."""
        deadline = time.monotonic() + timeout_s
        while True:
            r = self.http.get(f"{self.url}/v1/sys/health", timeout=self.timeout)
            if r.status_code == 200:
                return
            if time.monotonic() > deadline:
                raise CofreErro(f"o cofre abriu mas não ficou ativo (sys/health HTTP {r.status_code})")
            time.sleep(0.5)

    def entrar(self, senha: str) -> str:
        r = self._req("POST", f"auth/userpass/login/{OPERATOR}", {"password": senha})
        return str(r["auth"]["client_token"])

    # configuração inicial
    def iniciar(self, senha: str, env_text: str, atalaia: dict[str, str]) -> dict[str, Any]:
        if self.estado()["iniciado"]:
            raise CofreErro("o cofre já está iniciado")
        if len(senha) < 12:
            raise CofreErro("a password do operador tem de ter pelo menos 12 caracteres")
        init = self._req("PUT", "sys/init", {"secret_shares": 1, "secret_threshold": 1})
        chave = init["keys_base64"][0]
        self.token = init["root_token"]
        if not self.abrir(chave):
            raise CofreErro("o cofre não abriu depois de iniciado")
        self._req("POST", f"sys/mounts/{MOUNT}", {"type": "kv", "options": {"version": "2"}})
        self._req("POST", "sys/auth/approle", {"type": "approle"})
        self._req("POST", "sys/auth/userpass", {"type": "userpass"})
        self._req("PUT", "sys/policies/acl/operador", {"policy": POLICY_OPERADOR})
        self._req("PUT", "sys/policies/acl/entrega", {"policy": POLICY_ENTREGA})
        self._req(
            "POST",
            f"auth/approle/role/{ROLE}",
            {
                "token_policies": ["entrega"],
                "token_period": "24h",  # renovado pelo agente enquanto corre
                "secret_id_num_uses": 1,
                "secret_id_ttl": "15m",
            },
        )
        self._req(
            "POST",
            f"auth/userpass/users/{OPERATOR}",
            {"password": senha, "token_policies": ["operador"], "token_ttl": "1h", "token_max_ttl": "8h"},
        )
        data, migrated = valores_iniciais(parse_env(env_text), atalaia)
        for caminho, values in data.items():
            self._req("POST", f"{MOUNT}/data/{caminho}", {"data": values})
        self._req("POST", "auth/token/revoke-self")  # o token de root não fica em lado nenhum
        self.token = ""
        return {
            "chave": chave,
            "migrados": sorted(set(migrated)),
            "env_limpo": env_sem_segredos(env_text),
        }

    # password do operador
    def mudar_senha(self, nova: str) -> None:
        """Com a sessão do operador: troca a password dele."""
        if len(nova) < 12:
            raise CofreErro("a password do operador tem de ter pelo menos 12 caracteres")
        self._req("POST", f"auth/userpass/users/{OPERATOR}/password", {"password": nova})

    def raiz_temporaria(self, chave: str) -> str:
        """Token de root de uso imediato, gerado com a chave de abertura (para recuperar o acesso)."""
        self._req("DELETE", "sys/generate-root/attempt", ok404=True)  # cancela tentativas antigas
        attempt = self._req("PUT", "sys/generate-root/attempt", {})
        otp, nonce = attempt["otp"], attempt["nonce"]
        done = self._req("PUT", "sys/generate-root/update", {"key": chave.strip(), "nonce": nonce})
        if not done.get("complete"):
            raise CofreErro("a chave de abertura não chegou para gerar o acesso de recuperação")
        enc = base64.b64decode(done["encoded_token"] + "=" * (-len(done["encoded_token"]) % 4))
        return bytes(a ^ b for a, b in zip(enc, otp.encode(), strict=False)).decode()

    def recuperar_senha(self, chave: str, nova: str) -> None:
        """Esqueceu-se da password do operador: com a chave de abertura, define uma nova."""
        if len(nova) < 12:
            raise CofreErro("a password do operador tem de ter pelo menos 12 caracteres")
        self.token = self.raiz_temporaria(chave)
        try:
            self._req("POST", f"auth/userpass/users/{OPERATOR}/password", {"password": nova})
        finally:
            self._req("POST", "auth/token/revoke-self")  # o root temporário não sobrevive
            self.token = ""

    # segredos
    def ler(self, caminho: str) -> dict[str, str]:
        r = self._req("GET", f"{MOUNT}/data/{caminho}", ok404=True)
        return dict(((r or {}).get("data") or {}).get("data") or {})

    def definir(self, caminho: str, chave: str, valor: str) -> None:
        if not any(s.caminho == caminho and s.chave == chave for s in SEGREDOS):
            raise CofreErro(f"segredo desconhecido: {caminho}/{chave} (ver: chaves)")
        self._req("PATCH", f"{MOUNT}/data/{caminho}", {"data": {chave: valor.strip()}}, patch=True)

    def definir_varios(self, caminho: str, valores: dict[str, str]) -> None:
        conhecidas = {s.chave for s in SEGREDOS if s.caminho == caminho}
        desconhecidas = sorted(set(valores) - conhecidas)
        if not conhecidas or desconhecidas:
            raise CofreErro(f"segredos desconhecidos em {caminho}: {', '.join(desconhecidas) or caminho}")
        self._req("PATCH", f"{MOUNT}/data/{caminho}", {"data": {k: v.strip() for k, v in valores.items()}}, patch=True)

    def completar(self, valores: dict[str, dict[str, str]] | None = None) -> list[str]:
        """Junta as chaves novas do mapa (geradas ou vazias) e preenche as vazias com `valores`."""
        valores = valores or {}
        changed: list[str] = []
        for caminho in CAMINHOS:
            current = self.ler(caminho)
            update: dict[str, str] = {}
            for s in (x for x in SEGREDOS if x.caminho == caminho):
                given = (valores.get(caminho) or {}).get(s.chave, "").strip()
                if s.chave not in current:
                    update[s.chave] = given or (gerar(s.gerar) if s.gerar else "")
                elif not current[s.chave] and given:
                    update[s.chave] = given
            if update:
                if current:
                    self._req("PATCH", f"{MOUNT}/data/{caminho}", {"data": update}, patch=True)
                else:
                    self._req("POST", f"{MOUNT}/data/{caminho}", {"data": update})
                changed += [f"{caminho}/{k}" for k in update]
        return changed

    def chaves(self) -> list[dict[str, Any]]:
        out = []
        for caminho in CAMINHOS:
            current = self.ler(caminho)
            for s in (x for x in SEGREDOS if x.caminho == caminho):
                out.append({"caminho": caminho, "chave": s.chave, "preenchido": bool(current.get(s.chave))})
        return out

    def identidade_agente(self) -> tuple[str, str]:
        role_id = self._req("GET", f"auth/approle/role/{ROLE}/role-id")["data"]["role_id"]
        secret_id = self._req("POST", f"auth/approle/role/{ROLE}/secret-id", {})["data"]["secret_id"]
        return str(role_id), str(secret_id)


# ---------------------------------------------------------------------- Vaultwarden / Bitwarden
BW_PREFIX = "adamastor/"


def _bw_target(item: dict[str, Any]) -> str:
    for f in item.get("fields") or []:
        if isinstance(f, dict) and str(f.get("name", "")).strip().lower() == "cofre" and f.get("value"):
            return str(f["value"]).strip()
    name = str(item.get("name") or "").strip()
    return name[len(BW_PREFIX) :] if name.lower().startswith(BW_PREFIX) else ""


def bitwarden_valores(export: dict[str, Any]) -> tuple[dict[str, dict[str, str]], list[str]]:
    """Do export do Bitwarden, os valores para o cofre e o que foi ignorado (sem valores, só nomes)."""
    known = {(s.caminho, s.chave) for s in SEGREDOS}
    valores: dict[str, dict[str, str]] = {}
    ignored: list[str] = []
    if export.get("encrypted"):
        raise CofreErro("export cifrado: usa bw export --format json (sem --password nem encrypted_json)")
    for item in export.get("items") or []:
        if not isinstance(item, dict):
            continue
        target = _bw_target(item)
        if not target:
            continue
        caminho, _, chave = target.partition("/")
        if (caminho, chave) not in known:
            ignored.append(f"{item.get('name')}: {target} não existe no cofre (ver: chaves)")
            continue
        login = item.get("login") or {}
        value = str(login.get("password") or item.get("notes") or "").strip()
        if not value:
            ignored.append(f"{item.get('name')}: sem password nem notas")
            continue
        valores.setdefault(caminho, {})[chave] = value
    return valores, ignored


def bitwarden_export(data: dict[str, dict[str, str]]) -> dict[str, Any]:
    folder = "adamastor-soc"
    items = []
    for s in SEGREDOS:
        value = (data.get(s.caminho) or {}).get(s.chave, "")
        if not value:
            continue
        items.append(
            {
                "type": 1,
                "name": f"{BW_PREFIX}{s.caminho}/{s.chave}",
                "folderId": folder,
                "notes": f"Cofre do Adamastor SOC ({MOUNT}/{s.caminho}, chave {s.chave})",
                "login": {"username": None, "password": value, "uris": []},
                "fields": [{"name": "cofre", "value": f"{s.caminho}/{s.chave}", "type": 0}],
                "favorite": False,
                "reprompt": 1,  # o Vaultwarden pede a password mestra antes de mostrar
            }
        )
    return {"encrypted": False, "folders": [{"id": folder, "name": "Adamastor SOC"}], "items": items}


# ---------------------------------------------------------------------- agente
def agente_hcl() -> str:
    lines = [
        "# Gerado por: python -m vulnflux.cofre agente-hcl > deploy/cofre/agente.hcl  (não editar à mão)",
        "#",
        "# O agente entra no cofre com uma identidade AppRole de uso único (entregue pelo lab.sh em /boot,",
        "# um tmpfs) e escreve cada segredo num volume em memória que só o serviço que o usa monta.",
        "",
        'vault {\n  address = "http://cofre:8200"\n}',
        "",
        "auto_auth {",
        '  method "approle" {',
        '    mount_path  = "auth/approle"',
        '    min_backoff = "1s"',
        '    max_backoff = "10s"',
        "    config = {",
        '      role_id_file_path                   = "/boot/role_id"',
        '      secret_id_file_path                 = "/boot/secret_id"',
        "      remove_secret_id_file_after_reading = true",
        "    }",
        "  }",
        '  sink "file" {',
        '    config = {\n      path = "/boot/token"\n      mode = 0600\n    }',
        "  }",
        "}",
        "",
        "template_config {",
        '  static_secret_render_interval = "1m"',
        "  exit_on_retry_failure         = false",
        "}",
    ]
    for s in SEGREDOS:
        for f in s.ficheiros:
            contents = (
                f'{{{{ with secret "{MOUNT}/data/{s.caminho}" }}}}{{{{ or .Data.data.{s.chave} "" }}}}{{{{ end }}}}'
            )
            lines += [
                "",
                "template {",
                f'  destination = "/segredos/{f}"',
                '  perms       = "0444"',
                "  contents    = " + json.dumps(contents),
                "}",
            ]
    return "\n".join(lines) + "\n"


def volumes() -> list[str]:
    return sorted({f.split("/", 1)[0] for s in SEGREDOS for f in s.ficheiros})


# ---------------------------------------------------------------------- CLI
def _stdin() -> str:
    return sys.stdin.read()


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args:
        print(__doc__, file=sys.stderr)
        return 2
    cmd, rest = args[0], args[1:]
    if cmd == "agente-hcl":
        sys.stdout.write(agente_hcl())
        return 0
    cofre = Cofre(os.environ.get("COFRE_URL", "http://cofre:8200"), os.environ.get("BAO_TOKEN", ""))
    try:
        if cmd == "estado":
            print(json.dumps(cofre.estado()))
        elif cmd == "iniciar":
            senha, _, env_text = _stdin().partition("\n")
            env = parse_env(env_text)
            atalaia = {k[len("__atalaia__") :]: v for k, v in env.items() if k.startswith("__atalaia__")}
            clean = "\n".join(x for x in env_text.splitlines() if not x.startswith("__atalaia__"))
            out = cofre.iniciar(senha.strip(), clean, atalaia)
            print(out["chave"])
            print(",".join(out["migrados"]))
        elif cmd == "abrir":
            if not cofre.abrir(_stdin()):
                raise CofreErro("a chave não abriu o cofre")
        elif cmd == "entrar":
            print(cofre.entrar(_stdin().strip()))
        elif cmd == "agente":
            role_id, secret_id = cofre.identidade_agente()
            print(role_id)
            print(secret_id)
        elif cmd == "completar":
            valores: dict[str, dict[str, str]] = {}
            for key, value in parse_env(_stdin()).items():
                caminho, _, chave = key.partition("/")
                if caminho and chave:
                    valores.setdefault(caminho, {})[chave] = value
            for item in cofre.completar(valores):
                print(item)
        elif cmd == "ficheiro" and len(rest) == 2:
            found = next((s for s in SEGREDOS if s.caminho == rest[0] and s.chave == rest[1]), None)
            if not found:
                raise CofreErro(f"segredo desconhecido: {rest[0]}/{rest[1]}")
            print(found.ficheiros[0])
        elif cmd == "definir-json" and len(rest) == 1:  # stdin: {"chave": "valor", ...} (vários de uma vez)
            dados = json.loads(_stdin() or "{}")
            if not isinstance(dados, dict) or not all(isinstance(v, str) for v in dados.values()):
                raise CofreErro("definir-json: um objeto JSON de textos")
            cofre.definir_varios(rest[0], dados)
        elif cmd == "definir" and len(rest) == 2:
            cofre.definir(rest[0], rest[1], _stdin())
        elif cmd == "ler" and len(rest) in (1, 2):
            data = cofre.ler(rest[0])
            if len(rest) == 2:
                if rest[1] not in data:
                    raise CofreErro(f"sem {rest[0]}/{rest[1]}")
                print(data[rest[1]])
            else:
                print(json.dumps(data))
        elif cmd == "gerar":  # uma password forte (para o operador)
            print(gerar(24))
        elif cmd == "senha":  # stdin: password nova (vazio = gerar); stdout: a password em vigor
            nova = _stdin().strip() or gerar(24)
            cofre.mudar_senha(nova)
            print(nova)
        elif cmd == "recuperar-senha":  # stdin: chave de abertura na 1.ª linha, password nova (ou nada) na 2.ª
            chave, _, nova = _stdin().partition("\n")
            nova = nova.strip() or gerar(24)
            cofre.recuperar_senha(chave, nova)
            print(nova)
        elif cmd == "chaves":
            print(json.dumps(cofre.chaves()))
        elif cmd == "importar-bitwarden":
            valores, ignored = bitwarden_valores(json.loads(_stdin() or "{}"))
            for caminho, values in valores.items():
                for chave, value in values.items():
                    cofre.definir(caminho, chave, value)
                    print(f"importado {caminho}/{chave}")
            for line in ignored:
                print(f"ignorado {line}", file=sys.stderr)
        elif cmd == "exportar-bitwarden":
            print(json.dumps(bitwarden_export({c: cofre.ler(c) for c in CAMINHOS}), indent=2, ensure_ascii=False))
        else:
            print(__doc__, file=sys.stderr)
            return 2
    except (CofreErro, requests.RequestException, KeyError, ValueError) as exc:
        print(f"cofre: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
