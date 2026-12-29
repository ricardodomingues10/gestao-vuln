"""Inventário → plano de pesquisas: que produtos distintos há, e a que fonte se pergunta cada um.

Pergunta-se por produto e versão distintos, não por servidor: 8 servidores com IIS 10.0 são uma pesquisa.

    rpm   pacotes RPM de servidores RHEL (versão com .elN): Red Hat no OSV, por versão da distribuição
    nvd   software do MAPA com CPE, que não vem de um pacote da distribuição: NVD por CPE
    eol   SO (Windows Server, RHEL) e produtos do MAPA com ciclo no endoflife.date
    sem   o resto (por exemplo os programas Windows: vêm com as vulnerabilidades do Defender, passo seguinte)
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class Produto:
    id: str
    nome: str
    padrao: str  # expressão sobre o nome do software, como a CMDB o escreve
    cpe: str = ""  # fabricante:produto no dicionário CPE do NVD
    eol: str = ""  # produto no endoflife.date
    rpm: tuple[str, ...] = ()  # pacotes RPM que o trazem: num RHEL com estes pacotes, a Red Hat é a fonte


# A tabela que liga os nomes da CMDB às fontes. Acrescentar um produto é acrescentar uma linha.
MAPA: tuple[Produto, ...] = (
    Produto(
        "iis",
        "Microsoft IIS",
        r"\biis\b|internet information services",
        "microsoft:internet_information_services",
        "iis",
    ),
    # só o motor de base de dados (como a CMDB o vê a correr, ou o programa principal): não os drivers ODBC/OLE DB,
    # o Native Client, o Management Studio, ferramentas ou bibliotecas que trazem «SQL Server» no nome
    Produto(
        "sqlserver",
        "Microsoft SQL Server",
        r"^mssql\b|^microsoft sql server (19|20)\d\d( r2)?( \((64|32)-bit\))?$",
        "microsoft:sql_server",
        "mssqlserver",
    ),
    Produto("exchange", "Microsoft Exchange", r"exchange server", "microsoft:exchange_server", "msexchange"),
    Produto("tomcat", "Apache Tomcat", r"tomcat", "apache:tomcat", "tomcat", ("tomcat",)),
    Produto(
        "httpd",
        "Apache HTTP Server",
        r"apache (http|web) ?server|^httpd$|apache2",
        "apache:http_server",
        "apache-http-server",
        ("httpd",),
    ),
    Produto("nginx", "nginx", r"\bnginx\b", "f5:nginx", "nginx", ("nginx",)),
    Produto("oracledb", "Oracle Database", r"^oracle (db|database)", "oracle:database_server", "oracle-database"),
    Produto("weblogic", "Oracle WebLogic", r"weblogic", "oracle:weblogic_server"),
    Produto("mysql", "MySQL", r"\bmysql\b", "oracle:mysql", "mysql", ("mysql-server", "mysql")),
    Produto("mariadb", "MariaDB", r"mariadb", "mariadb:mariadb", "mariadb", ("mariadb-server", "mariadb")),
    Produto(
        "postgresql",
        "PostgreSQL",
        r"postgres",
        "postgresql:postgresql",
        "postgresql",
        ("postgresql-server", "postgresql"),
    ),
    Produto(
        "jboss",
        "JBoss / WildFly",
        r"jboss|wildfly",
        "redhat:jboss_enterprise_application_platform",
        "",
        ("eap7-wildfly",),
    ),
    Produto("php", "PHP", r"^php\b", "php:php", "php", ("php", "php-common")),
    Produto("python", "Python", r"^python \d", "python:python", "python"),
    Produto("nodejs", "Node.js", r"node\.?js", "nodejs:node.js", "nodejs", ("nodejs",)),
    Produto("openssl", "OpenSSL", r"^openssl\b", "openssl:openssl", "openssl", ("openssl", "openssl-libs")),
)
_RX = [(p, re.compile(p.padrao, re.I)) for p in MAPA]


def mapear(nome: str) -> Produto | None:
    for p, rx in _RX:
        if rx.search(nome or ""):
            return p
    return None


# Pacotes e programas que contam para as vulnerabilidades (os outros só se contam): base do sistema, acesso
# remoto, criptografia, servidores e linguagens. Os do MAPA contam sempre.
_RELEVANTES = re.compile(
    # pacotes RPM base (com os subpacotes que trazem o mesmo código), não os módulos (python3-*, perl-*)
    r"^(kernel(-core|-modules|-tools)?|glibc(-common)?|openssl(-libs)?|openssh(-server|-clients)?|libssh2?|gnutls|"
    r"nss|krb5-libs|sudo|polkit|bash|systemd(-libs)?|pam|xz(-libs)?|zlib|curl|libcurl|httpd(-tools|-core)?|"
    r"mod_ssl|nginx(-core)?|php(-common|-cli|-fpm)?|python3(\.\d+)?(-libs)?|python\d\d|platform-python|"
    r"perl(-interpreter|-libs)?|java-[\d.]+-openjdk(-headless)?|tomcat|postgresql(-server|-libs)?|"
    r"mariadb(-server)?|mysql(-server)?|samba(-common)?|bind(-libs)?|squid|haproxy|openldap|cyrus-sasl|cups|"
    r"postfix|sendmail|dovecot|vsftpd|rsync|git|docker-ce|containerd\.io|podman|runc|nodejs|ruby|libxml2|"
    r"expat|sqlite(-libs)?|grub2-common|shim-x64|dnsmasq|chrony|ntp|log4j)$"
    # programas Windows e produtos com nome descritivo
    r"|apache|tomcat|\bjava\b|\bjre\b|\bjdk\b|\.net (framework|runtime|core)|sql server|\biis\b|oracle|"
    r"openssl|^python \d|node\.?js|7-zip|winrar|adobe|acrobat|putty|winscp|filezilla|teamviewer|anydesk|"
    r"google chrome|firefox|silverlight|citrix|veeam",
    re.I,
)


def relevante(nome: str) -> bool:
    """Conta para as vulnerabilidades (mostra-se); os outros pacotes só se contam."""
    n = (nome or "").strip()
    return bool(n) and not n.lower().startswith("gpg-pubkey") and (bool(mapear(n)) or bool(_RELEVANTES.search(n)))


# ---------------------------------------------------------------------------- versões e sistemas
_ARCH = re.compile(r"\.(x86_64|noarch|i[3-6]86|aarch64|ppc64le|ppc64|s390x)$")
_EL = re.compile(r"\.el(\d+)")


def versao_rpm(v: str) -> str:
    """'2.4.46-21.el8_10.x86_64' → '2.4.46-21.el8_10' (sem arquitetura; a CMDB não dá a época)."""
    return _ARCH.sub("", (v or "").strip())


def rhel(ativo: dict[str, Any]) -> str:
    """Versão principal do RHEL ('8'), ou '' se não for RHEL."""
    so = (ativo.get("so") or "").lower()
    if not re.search(r"red ?hat|rhel", so):
        return ""
    m = re.match(r"\s*(\d+)", ativo.get("so_versao") or "") or re.search(r"\b(\d+)(\.\d+)?\b", so)
    return m.group(1) if m else ""


def windows_server(ativo: dict[str, Any]) -> str:
    """Ciclo do Windows Server no endoflife.date ('2012-r2', '2019'), pelo nome e pela versão do núcleo."""
    so = (ativo.get("so") or "").lower()
    if "windows" not in so:
        return ""
    m = re.search(r"\b(2003|2008|2012|2016|2019|2022|2025)\b", so)
    if not m:
        return ""
    ano = m.group(1)
    ver = ativo.get("so_versao") or ""
    r2 = "r2" in so or (ano == "2008" and ver.startswith("6.1")) or (ano == "2012" and ver.startswith("6.3"))
    return f"{ano}-r2" if r2 and ano in ("2003", "2008", "2012") else ano


def ciclos(versao: str) -> list[str]:
    """Nomes de ciclo possíveis, do mais específico para o mais geral: '6.0.32' → ['6.0.32', '6.0', '6'];
    '2008 R2' → ['2008-r2', '2008']."""
    v = re.sub(r"\s+", "-", (versao or "").strip().lower())
    partes = re.split(r"[.]", v)
    out = [".".join(partes[:i]) for i in range(len(partes), 0, -1)]
    if "-" in v:
        out += [v.split("-")[0]]
    return [c for i, c in enumerate(out) if c and c not in out[:i]]


# ---------------------------------------------------------------------------- plano
@dataclass
class Plano:
    ativos: dict[str, dict[str, Any]] = field(default_factory=dict)
    # rpm: versão do RHEL → (pacote, versão) → ids dos ativos
    rpm: dict[str, dict[tuple[str, str], list[str]]] = field(default_factory=dict)
    # nvd: cpe → versão → [(ativo, nome como está na CMDB)]
    nvd: dict[str, dict[str, list[tuple[str, str]]]] = field(default_factory=dict)
    # eol: produto endoflife.date → [(ativo, versão, o que é)]
    eol: dict[str, list[tuple[str, str, str]]] = field(default_factory=dict)
    sem: dict[str, int] = field(default_factory=dict)  # software sem pesquisa (nome → nº de ativos)
    sem_software: list[str] = field(default_factory=list)  # ativos sem software conhecido
    confirmados: dict[str, Produto] = field(default_factory=dict)  # cpe → produto com identidade confirmada
    ignorados: dict[str, int] = field(default_factory=dict)  # nomes marcados para não pesquisar

    def produto(self, cpe: str) -> Produto | None:
        return self.confirmados.get(cpe) or next((p for p in MAPA if p.cpe == cpe), None)


def lite(a: dict[str, Any]) -> dict[str, Any]:
    return {
        k: a.get(k) or ""
        for k in ("id", "nome", "fqdn", "tipo", "so", "so_versao", "host_id", "exposicao", "criticidade", "dono")
    }


def planear(ativos: list[dict[str, Any]], resolver: Callable[[str], tuple[str, Produto | None]] | None = None) -> Plano:
    """O que pesquisar e onde. `resolver(nome)` → (estado, produto): a identidade confirmada pelo analista
    (identidades.resolver) vence a tabela do Vigia; "ignorar" não se pesquisa; sem identidade não vai ao NVD."""
    p = Plano()
    for a in ativos:
        if a.get("tipo") not in ("servidor", "rede", "posto", "outro"):
            continue
        aid = a["id"]
        p.ativos[aid] = lite(a)
        major = rhel(a)
        software = a.get("software") or []
        if not software:
            p.sem_software.append(aid)
        rpms = {s["produto"] for s in software if major and _EL.search(s.get("versao") or "")}
        nomes_rpm = {(s.get("nome") or "").lower() for s in software if s["produto"] in rpms}
        if major:
            p.eol.setdefault("rhel", []).append((aid, major, f"Red Hat Enterprise Linux {major}"))
        ws = windows_server(a)
        if ws:
            p.eol.setdefault("windows-server", []).append((aid, ws, f"Windows Server {ws.replace('-r2', ' R2')}"))
        vistos: set[tuple[str, str]] = set()
        for s in software:
            nome, ver = s.get("nome") or s.get("produto") or "", s.get("versao") or ""
            if s["produto"] in rpms:
                pkg = (nome or s["produto"]).strip()
                p.rpm.setdefault(major, {}).setdefault((pkg, versao_rpm(ver)), []).append(aid)
                continue
            estado, prod = resolver(nome) if resolver else (("tabela", mapear(nome)) if mapear(nome) else ("", None))
            if estado == "ignorar":
                p.ignorados[nome] = p.ignorados.get(nome, 0) + 1
                continue
            if prod is None:
                p.sem[nome] = p.sem.get(nome, 0) + 1
                continue
            if estado == "confirmado" and prod.cpe:
                p.confirmados[prod.cpe] = prod
            if prod.rpm and nomes_rpm.intersection(prod.rpm):
                continue  # o pacote da distribuição já o cobre (as versões são as da Red Hat)
            if (prod.id, ver) in vistos:
                continue
            vistos.add((prod.id, ver))
            if prod.cpe:
                p.nvd.setdefault(prod.cpe, {}).setdefault(ver, []).append((aid, nome))
            if prod.eol and ver:
                p.eol.setdefault(prod.eol, []).append((aid, ver, nome))
    return p
