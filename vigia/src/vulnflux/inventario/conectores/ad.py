"""Active Directory (LDAP só de leitura): os computadores ativos e o sistema operativo de cada um.

    ldaps://dc:636  bind com uma conta de serviço sem privilégios (no cofre)
    pesquisa paginada em VF_AD_BASE_DN com VF_AD_FILTRO (por omissão, computadores não desativados)
    atributos: name, dNSHostName, operatingSystem, operatingSystemVersion, lastLogonTimestamp, whenCreated,
               description, managedBy, distinguishedName

A AD é a lista mais completa de "o que está no domínio": cruzada com o Defender diz que máquinas não têm
EDR; cruzada com a CMDB diz o que falta registar. Um computador sem início de sessão há mais de
VF_AD_INATIVO_DIAS conta como inativo (e não gera lacunas).
"""

from __future__ import annotations

import ssl
from datetime import UTC, datetime, timedelta
from typing import Any

from vulnflux.inventario.conectores import Conector, ErroConector
from vulnflux.inventario.modelo import Observacao, nova

ATRIBUTOS = [
    "name",
    "dNSHostName",
    "operatingSystem",
    "operatingSystemVersion",
    "lastLogonTimestamp",
    "whenCreated",
    "description",
    "managedBy",
    "distinguishedName",
]


def filetime(valor: Any) -> datetime | None:
    """lastLogonTimestamp (intervalos de 100 ns desde 1601) → datetime UTC."""
    if isinstance(valor, datetime):
        return valor if valor.tzinfo else valor.replace(tzinfo=UTC)
    try:
        n = int(valor)
    except (TypeError, ValueError):
        return None
    if n <= 0:
        return None
    return datetime(1601, 1, 1, tzinfo=UTC) + timedelta(microseconds=n // 10)


def _um(v: Any) -> str:
    if isinstance(v, list):
        v = v[0] if v else ""
    if isinstance(v, bytes):
        v = v.decode("utf-8", "replace")
    return str(v or "").strip()


def converter(entradas: list[dict[str, Any]], inativo_dias: int, agora: datetime | None = None) -> list[Observacao]:
    agora = agora or datetime.now(UTC)
    out = []
    for e in entradas:
        a = e.get("attributes") or e
        nome = _um(a.get("name"))
        if not nome:
            continue
        ultimo = filetime(_um(a.get("lastLogonTimestamp")) or a.get("lastLogonTimestamp"))
        so = _um(a.get("operatingSystem"))
        ativo = ultimo is not None and agora - ultimo <= timedelta(days=inativo_dias)
        out.append(
            nova(
                "ad",
                _um(a.get("distinguishedName")) or nome,
                "servidor"
                if "server" in so.lower()
                else ("posto" if so.lower().startswith(("windows", "mac")) else "servidor"),
                nome=_um(a.get("dNSHostName")) or nome,
                fqdn=_um(a.get("dNSHostName")),
                so=so,
                so_versao=_um(a.get("operatingSystemVersion")),
                dono=_um(a.get("managedBy")).split(",")[0].removeprefix("CN="),
                estado="ativo" if ativo else "inativo",
                visto_em=ultimo.isoformat() if ultimo else "",
                extra={"descricao": _um(a.get("description"))[:200], "criado": _um(a.get("whenCreated"))},
            )
        )
    return out


class ActiveDirectory(Conector):
    id = "ad"
    nome = "Active Directory"
    para = "Computadores do domínio (ativos e inativos) e sistema operativo"
    chamadas = (
        ("BIND", "ldaps://{dc}:636", "conta de serviço sem privilégios (no cofre)"),
        ("SEARCH", "{base DN} · filtro VF_AD_FILTRO", "computadores e atributos, paginado"),
    )

    def configurado(self) -> tuple[bool, str]:
        s = self.settings
        if not s.ad_url or not s.ad_base_dn:
            return False, "Defina VF_AD_URL (ldaps://dc:636) e VF_AD_BASE_DN."
        if not self.credenciais_no_n8n and not (s.ad_user.get_secret_value() and s.ad_password.get_secret_value()):
            return False, "Faltam as credenciais no cofre (vigia/ad_user e vigia/ad_password)."
        if s.ad_url.lower().startswith("ldap://"):
            return False, "Use ldaps:// (a password da conta não pode ir em claro)."
        return True, s.ad_url

    def recolher(self) -> dict[str, list[Observacao]]:
        try:
            import ldap3
        except ImportError as exc:  # pragma: no cover - dependência da imagem
            raise ErroConector("Falta o pacote ldap3 na imagem do Vigia") from exc
        s = self.settings
        if s.ad_url.lower().startswith("ldap://"):
            raise ErroConector("Use ldaps:// (a password da conta não pode ir em claro).")
        tls = ldap3.Tls(
            validate=ssl.CERT_REQUIRED, ca_certs_file=s.ad_ca_bundle or None, version=ssl.PROTOCOL_TLS_CLIENT
        )
        server = ldap3.Server(s.ad_url, use_ssl=True, tls=tls, get_info=ldap3.NONE, connect_timeout=15)
        try:
            conn = ldap3.Connection(
                server,
                user=s.ad_user.get_secret_value(),
                password=s.ad_password.get_secret_value(),
                auto_bind=True,
                read_only=True,
                receive_timeout=120,
            )
        except ldap3.core.exceptions.LDAPException as exc:
            raise ErroConector(f"Ligação à AD falhou: {exc}") from exc
        try:
            entradas = list(
                conn.extend.standard.paged_search(
                    s.ad_base_dn, s.ad_filtro, attributes=ATRIBUTOS, paged_size=500, generator=True
                )
            )
        except ldap3.core.exceptions.LDAPException as exc:
            raise ErroConector(f"Pesquisa na AD falhou: {exc}") from exc
        finally:
            conn.unbind()
        entradas = [e for e in entradas if e.get("type") == "searchResEntry"]
        return {"ad": converter(entradas, s.ad_inativo_dias)}
