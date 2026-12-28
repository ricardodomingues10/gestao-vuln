"""Saída do n8n para fora, pelo nginx (deploy/saida): só para os destinos que o SOC usa.

O n8n não tem rota para a internet (rede automatismos, interna). Para os destinos autorizados, o nome resolve
(extra_hosts do n8n) para o nginx de saída, que lê o nome do servidor pedido no início da ligação TLS (SNI) e
só passa a ligação se o par nome:porta estiver na lista. Tudo o resto: ligação recusada. O nginx não decifra
nada (o TLS é de ponta a ponta entre o n8n e o destino) e regista cada ligação (nome, porta, bytes, duração).

A lista sai da configuração (as fontes dos feeds, do radar, do inventário e dos scans) mais SAIDA_EXTRA
("host:porta, host" — porta 443 por omissão), para nunca divergir do que os workflows pedem:

    python -m vulnflux.saida destinos            uma linha por destino (host:porta)
    python -m vulnflux.saida compose IP          extra_hosts do n8n (ficheiro compose a juntar)
    python -m vulnflux.saida nginx               o mapa de destinos do nginx de saída
"""

from __future__ import annotations

import ipaddress
import os
import re
import sys
from urllib.parse import urlsplit

from vulnflux.config import Settings

# Para onde as fontes reencaminham (redirects) ou de onde servem os ficheiros
_SEMPRE = (
    "objects.githubusercontent.com",  # ficheiros "raw" e releases do GitHub
    "release-assets.githubusercontent.com",
    "rdap.arin.net",  # o RDAP do RIPE reencaminha os blocos de outras regiões
    "rdap.apnic.net",
    "rdap.lacnic.net",
    "rdap.afrinic.net",
)
_NOME = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$")


def _e_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _de_url(url: str, porta_omissao: int = 443) -> tuple[str, int] | None:
    url = (url or "").strip()
    if not url or url.startswith("file:"):
        return None
    p = urlsplit(url if "://" in url else f"https://{url}")
    if p.scheme not in ("https", "ldaps", ""):
        return None  # só TLS: o nginx de saída escolhe o destino pelo nome no início do TLS
    host = (p.hostname or "").lower()
    if not _NOME.match(host) or _e_ip(host):
        return None  # IP solto: sem nome não há SNI para o nginx escolher
    porta = p.port or (636 if p.scheme == "ldaps" else porta_omissao)
    return host, porta


def destinos(settings: Settings, extra: str | None = None) -> list[tuple[str, int]]:
    urls: list[str] = [
        settings.risk_kev_url,
        settings.risk_epss_url,
        settings.risk_exploitdb_url,
        settings.risk_metasploit_url,
        settings.risk_nuclei_url,
        settings.radar_cvelist_delta,
        settings.radar_cve_api,
        settings.radar_euvd,
        settings.radar_github,
        settings.radar_kev,
        settings.osv_api,
        settings.wpscan_api_url,
        settings.watch_wordfence_url,
        "https://api.wordpress.org",
        "https://rest.db.ripe.net",  # perímetro: RIPE Database, RIPEstat, crt.sh e RDAP
        "https://stat.ripe.net",
        "https://crt.sh",
        "https://rdap.db.ripe.net",
        "https://api.github.com",
        "https://raw.githubusercontent.com",
        settings.ucmdb_url,
        settings.ad_url,
    ]
    if settings.defender_client_id:
        urls += [settings.defender_api, settings.defender_login]
    urls += [u for u in settings.vcenter_urls.split(",") if u.strip()]
    for parte in settings.radar_rss.split(";"):
        if "=" in parte:
            urls.append(parte.split("=", 1)[1])
    urls += list(_SEMPRE)
    extra = os.environ.get("SAIDA_EXTRA", "") if extra is None else extra
    urls += [e for e in re.split(r"[,\s]+", extra) if e]
    vistos: dict[tuple[str, int], None] = {}
    for u in urls:
        d = _de_url(u)
        if d:
            vistos[d] = None
    return sorted(vistos)


def compose(settings: Settings, ip: str) -> str:
    """extra_hosts do n8n: cada nome autorizado resolve para o nginx de saída."""
    nomes = sorted({h for h, _ in destinos(settings)})
    linhas = [
        "# Gerado pelo lab.sh (python -m vulnflux.saida compose): não editar à mão.",
        "services:",
        "  n8n:",
        "    extra_hosts:",
    ]
    linhas += [f'      - "{h}:{ip}"' for h in nomes]
    return "\n".join(linhas) + "\n"


def nginx(settings: Settings) -> str:
    """Mapa nome:porta → destino (o que não está na lista vai para um porto fechado) e as portas a ouvir."""
    ds = destinos(settings)
    linhas = ["# Gerado pelo lab.sh (python -m vulnflux.saida nginx): não editar à mão."]
    linhas.append('map "$ssl_preread_server_name:$server_port" $destino {')
    linhas.append("    default 127.0.0.1:9;  # fora da lista: ligação recusada")
    linhas += [f'    "{h}:{p}" "{h}:{p}";' for h, p in ds]
    linhas.append("}")
    portas = sorted({p for _, p in ds})
    linhas += [
        "server {",
        *[f"    listen {p};" for p in portas],
        "    ssl_preread on;",
        "    proxy_pass $destino;",
        "    proxy_connect_timeout 10s;",
        "    proxy_timeout 10m;",
        "}",
    ]
    return "\n".join(linhas) + "\n"


if __name__ == "__main__":  # pragma: no cover
    s = Settings()
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "destinos":
        print("\n".join(f"{h}:{p}" for h, p in destinos(s)))
    elif cmd == "compose" and len(sys.argv) == 3:
        sys.stdout.write(compose(s, sys.argv[2]))
    elif cmd == "nginx":
        sys.stdout.write(nginx(s))
    else:
        print("uso: python -m vulnflux.saida destinos | compose IP | nginx", file=sys.stderr)
        sys.exit(2)
