"""Perímetro da organização: que domínios e que redes (blocos IP) são nossos, e com que prova.

O registo é a fonte de verdade para "isto é nosso?". Cada entrada guarda a origem e a evidência:

    domínios   apex (exemplo.pt) e tudo o que estiver por baixo; registados à mão ou aceites das sugestões
    redes      CIDR IPv4/IPv6, de dois tipos:
               - própria:   endereços atribuídos à organização (inetnum/inet6num no RIPE, PA do operador)
               - terceiro:  cloud, CDN, alojamento contratado (não é da organização, mas está autorizado)

A descoberta só sugere; nada entra no perímetro sem alguém aceitar. Fontes (todas públicas, com o que
a organização já declarou: os identificadores do RIPE, os ASN e os domínios registados aqui):

    RIPE Database   inetnum/inet6num com org: ou mnt-by: da organização (consulta inversa)
    RIPEstat        prefixos anunciados pelos ASN da organização
    crt.sh (CT)     nomes nos certificados dos domínios registados → subdomínios e outros apex
    DNS             cada nome resolvido; IP fora das redes → RDAP diz de quem é o bloco

Exposição: cada host do inventário e cada subdomínio visto na CT é resolvido e classificado. Um nome
fora dos domínios, ou um IP fora das redes (próprias e de terceiros), é assinalado: ou falta registar,
ou alguém publicou um serviço fora do perímetro conhecido.
"""

from __future__ import annotations

import ipaddress
import logging
import re
import socket
import time
from collections.abc import Callable, Iterable
from typing import Any
from urllib.parse import urlsplit

import requests

from vulnflux import events
from vulnflux.config import Settings
from vulnflux.models import new_id, utcnow
from vulnflux.store import JsonStore

log = logging.getLogger(__name__)

STATE = "perimetro"
TIPOS_REDE = {"propria": "Própria", "terceiro": "Terceiro (cloud, CDN, alojamento)"}
ORIGENS = {
    "manual": "Registo manual",
    "ripe": "RIPE Database",
    "asn": "Anunciado pelo ASN",
    "ct": "Certificados (CT)",
    "rdap": "RDAP do bloco",
    "inventario": "Inventário do Vigia",
}
RIPE_SEARCH = "https://rest.db.ripe.net/search.json"
RIPESTAT_PREFIXES = "https://stat.ripe.net/data/announced-prefixes/data.json"
RDAP_IP = "https://rdap.db.ripe.net/ip/"
CRTSH = "https://crt.sh/"
MAX_CT_NAMES = 2000
MAX_RESOLVE = 600
MAX_RDAP = 80
_DOMAIN = re.compile(r"^(?=.{1,253}$)(?!-)(?:[a-z0-9-]{1,63}(?<!-)\.)+[a-z]{2,63}$")
_ORG = re.compile(r"^ORG-[A-Z0-9-]{2,40}$")
_MNT = re.compile(r"^[A-Z0-9][A-Z0-9_-]{1,79}$")
_ASN = re.compile(r"^(?:AS)?(\d{1,10})$", re.IGNORECASE)

Resolver = Callable[[str], list[str]]
# Endereços que nunca são perímetro exposto (RFC 1918, CGNAT, loopback, link-local, multicast, ULA…).
# As redes de documentação (RFC 5737/3849) não entram aqui: o Python marca-as como privadas.
_INTERNAS = [
    ipaddress.ip_network(n)
    for n in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "::/128",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    )
]


def is_internal(value: str | ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """IP interno/especial (RFC 1918, CGNAT, loopback, link-local, multicast, ULA)."""
    try:
        addr = ipaddress.ip_address(value) if isinstance(value, str) else value
    except ValueError:
        return False
    return any(addr.version == n.version and addr in n for n in _INTERNAS)


class PerimetroError(ValueError):
    """Entrada inválida (mostrada ao utilizador)."""


# ---------------------------------------------------------------------------- estado
def _empty() -> dict[str, Any]:
    return {
        "dominios": [],
        "redes": [],
        "identificadores": {"orgs": [], "mnts": [], "asns": []},
        "sugestoes": [],
        "rejeitadas": [],
        "descoberta": {},
        "exposicao": {},
    }


def load(store: JsonStore) -> dict[str, Any]:
    data = store.get_state(STATE, None) or {}
    out = _empty()
    out.update({k: v for k, v in data.items() if k in out})
    return out


def _save(store: JsonStore, data: dict[str, Any]) -> None:
    store.set_state(STATE, data)


def norm_domain(value: str) -> str:
    v = (value or "").strip().lower().rstrip(".")
    if "://" in v:
        v = urlsplit(v).hostname or ""
    v = v.removeprefix("*.")
    try:
        v = v.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise PerimetroError(f"domínio inválido: {value}") from exc
    if not _DOMAIN.match(v):
        raise PerimetroError(f"domínio inválido: {value}")
    return v


def norm_network(value: str) -> str:
    try:
        net = ipaddress.ip_network((value or "").strip(), strict=False)
    except ValueError as exc:
        raise PerimetroError(f"rede inválida (CIDR, ex.: 192.0.2.0/24): {value}") from exc
    if any(net.version == n.version and (net.subnet_of(n) or n.subnet_of(net)) for n in _INTERNAS):
        # redes internas não fazem parte do perímetro exposto (estão no inventário/CMDB)
        raise PerimetroError(f"{net} é uma rede privada ou reservada: o perímetro é o que se vê da Internet")
    if net.prefixlen < (8 if net.version == 4 else 19):
        raise PerimetroError(f"{net} é demasiado grande para ser de uma organização")
    return str(net)


def _entry(**kw: Any) -> dict[str, Any]:
    return {"id": new_id(), "em": utcnow().isoformat(), **kw}


def add_domain(store: JsonStore, nome: str, *, evidencia: str = "", origem: str = "manual", por: str = "") -> dict:
    d = norm_domain(nome)
    with store.locked():
        data = load(store)
        if any(x["nome"] == d for x in data["dominios"]):
            raise PerimetroError(f"{d} já está no perímetro")
        if any(d.endswith("." + x["nome"]) for x in data["dominios"]):
            raise PerimetroError(f"{d} já está coberto por um domínio registado")
        item = _entry(nome=d, origem=origem, evidencia=evidencia.strip()[:500], por=por)
        data["dominios"].append(item)
        data["sugestoes"] = [s for s in data["sugestoes"] if not (s["tipo"] == "dominio" and s["valor"] == d)]
        _save(store, data)
    return item


def add_network(
    store: JsonStore,
    cidr: str,
    *,
    nome: str = "",
    tipo: str = "propria",
    evidencia: str = "",
    origem: str = "manual",
    por: str = "",
) -> dict:
    net = norm_network(cidr)
    if tipo not in TIPOS_REDE:
        raise PerimetroError("tipo de rede inválido")
    new = ipaddress.ip_network(net)
    with store.locked():
        data = load(store)
        for x in data["redes"]:
            cur = ipaddress.ip_network(x["cidr"])
            if cur.version == new.version and (new.subnet_of(cur) or cur == new):
                raise PerimetroError(f"{net} já está coberta por {x['cidr']}")
        item = _entry(
            cidr=net, nome=nome.strip()[:120], tipo=tipo, origem=origem, evidencia=evidencia.strip()[:500], por=por
        )
        data["redes"].append(item)
        data["sugestoes"] = [s for s in data["sugestoes"] if not (s["tipo"] == "rede" and s["valor"] == net)]
        _save(store, data)
    return item


def remove(store: JsonStore, kind: str, item_id: str) -> dict | None:
    key = {"dominio": "dominios", "rede": "redes"}.get(kind)
    if key is None:
        return None
    with store.locked():
        data = load(store)
        found = next((x for x in data[key] if x["id"] == item_id), None)
        if found:
            data[key] = [x for x in data[key] if x["id"] != item_id]
            _save(store, data)
    return found


def set_identifiers(store: JsonStore, orgs: str, mnts: str, asns: str) -> dict[str, list[str]]:
    """Identificadores públicos da organização no RIPE (handle ORG-…, maintainers) e ASN."""

    def split(text: str) -> list[str]:
        return [x for x in re.split(r"[\s,;]+", (text or "").strip().upper()) if x]

    out: dict[str, list[str]] = {"orgs": [], "mnts": [], "asns": []}
    for v in split(orgs):
        if not _ORG.match(v):
            raise PerimetroError(f"handle de organização inválido: {v} (ex.: ORG-EX1-RIPE)")
        out["orgs"].append(v)
    for v in split(mnts):
        if not _MNT.match(v):
            raise PerimetroError(f"maintainer inválido: {v}")
        out["mnts"].append(v)
    for v in split(asns):
        m = _ASN.match(v)
        if not m:
            raise PerimetroError(f"ASN inválido: {v} (ex.: AS64500)")
        out["asns"].append(f"AS{m.group(1)}")
    for k in out:
        out[k] = sorted(set(out[k]))[:20]
    with store.locked():
        data = load(store)
        data["identificadores"] = out
        _save(store, data)
    return out


def decide(store: JsonStore, sugestao_id: str, aceitar: bool, por: str, tipo_rede: str = "") -> dict | None:
    """Aceita (entra no perímetro, com a evidência da sugestão) ou rejeita (não volta a ser sugerida)."""
    data = load(store)
    sug = next((s for s in data["sugestoes"] if s["id"] == sugestao_id), None)
    if sug is None:
        return None
    if aceitar:
        ev = f"{ORIGENS.get(sug['origem'], sug['origem'])}: {sug['evidencia']}"
        if sug["tipo"] == "dominio":
            add_domain(store, sug["valor"], evidencia=ev, origem=sug["origem"], por=por)
        else:
            add_network(
                store,
                sug["valor"],
                nome=sug.get("nome", ""),
                tipo=tipo_rede or sug.get("tipo_rede", "propria"),
                evidencia=ev,
                origem=sug["origem"],
                por=por,
            )
    with store.locked():
        data = load(store)
        data["sugestoes"] = [s for s in data["sugestoes"] if s["id"] != sugestao_id]
        if not aceitar:
            data["rejeitadas"] = sorted({*data["rejeitadas"], f"{sug['tipo']}:{sug['valor']}"})[-2000:]
        _save(store, data)
    return sug


# ---------------------------------------------------------------------------- classificação
def _nets(data: dict[str, Any]) -> list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, dict]]:
    out = []
    for x in data["redes"]:
        try:
            out.append((ipaddress.ip_network(x["cidr"]), x))
        except ValueError:
            continue
    return out


def network_of(data: dict[str, Any], ip: str, nets: list | None = None) -> dict | None:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    best = None
    for net, x in nets if nets is not None else _nets(data):
        if addr.version == net.version and addr in net and (best is None or net.prefixlen > best[0].prefixlen):
            best = (net, x)
    return best[1] if best else None


def domain_of(data: dict[str, Any], name: str) -> dict | None:
    n = (name or "").lower().rstrip(".")
    return next((d for d in data["dominios"] if n == d["nome"] or n.endswith("." + d["nome"])), None)


def default_resolver(name: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(name, None, proto=socket.IPPROTO_TCP)
    except (OSError, UnicodeError):
        return []
    return sorted({i[4][0] for i in infos})


def _host_names(store: JsonStore) -> list[tuple[str, str]]:
    """(nome a resolver, de onde vem) para cada host ativo do inventário."""
    out = []
    for h in store.list_hosts():
        if not h.enabled or h.passivo:  # só registo: nem o nome se resolve
            continue
        for value in (h.url, h.scan_target, h.name):
            if not value:
                continue
            name = urlsplit(value).hostname if "://" in value else value
            if name:
                out.append((name.strip().lower(), h.name))
                break
    return out


def classify(data: dict[str, Any], name: str, ips: list[str], nets: list | None = None) -> dict[str, Any]:
    """Um nome e os seus IPs face ao perímetro: domínio conhecido? cada IP em que rede?"""
    nets = nets if nets is not None else _nets(data)
    dom = None
    try:
        ipaddress.ip_address(name)
        is_ip = True
    except ValueError:
        is_ip = False
        dom = domain_of(data, name)
    addrs = []
    for ip in ips:
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            continue
        net = network_of(data, ip, nets)
        addrs.append(
            {
                "ip": ip,
                "rede": net["cidr"] if net else "",
                "rede_nome": (net or {}).get("nome", ""),
                "tipo": net["tipo"] if net else ("interno" if is_internal(a) else ""),
            }
        )
    problemas = []
    if not is_ip and dom is None:
        problemas.append("domínio fora do perímetro")
    if not ips and not is_ip:
        problemas.append("não resolve")
    if any(not a["tipo"] for a in addrs):
        problemas.append("IP fora das redes registadas")
    return {"nome": name, "dominio": (dom or {}).get("nome", ""), "ips": addrs, "problemas": problemas}


def evaluate_exposure(
    store: JsonStore, data: dict[str, Any], extra: Iterable[tuple[str, str]] = (), resolver: Resolver | None = None
) -> list[dict[str, Any]]:
    resolver = resolver or default_resolver
    nets = _nets(data)
    seen: dict[str, dict[str, Any]] = {}
    for name, origem in [*_host_names(store), *extra]:
        if name in seen:
            seen[name]["origens"] = sorted({*seen[name]["origens"], origem})
            continue
        if len(seen) >= MAX_RESOLVE:
            break
        try:
            ipaddress.ip_address(name)
            ips = [name]
        except ValueError:
            ips = resolver(name)
        item = classify(data, name, ips, nets)
        item["origens"] = [origem]
        seen[name] = item
    return sorted(seen.values(), key=lambda x: (not x["problemas"], x["nome"]))


# ---------------------------------------------------------------------------- descoberta
def _http(session: requests.Session, url: str, params: dict | None = None, timeout: int = 30) -> Any:
    resp = session.get(url, params=params, timeout=timeout, headers={"Accept": "application/json"})
    if resp.status_code == 404:
        return None
    resp.raise_for_status()
    return resp.json()


def _attrs(obj: dict[str, Any]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for a in (obj.get("attributes") or {}).get("attribute") or []:
        out.setdefault(str(a.get("name", "")), []).append(str(a.get("value", "")))
    return out


def range_to_cidrs(value: str) -> list[str]:
    """'193.0.0.0 - 193.0.7.255' → ['193.0.0.0/21']; um prefixo IPv6 passa como está."""
    v = value.strip()
    if "-" in v:
        a, b = (x.strip() for x in v.split("-", 1))
        try:
            first, last = ipaddress.ip_address(a), ipaddress.ip_address(b)
            return [str(n) for n in ipaddress.summarize_address_range(first, last)]
        except (ValueError, TypeError):
            return []
    try:
        return [str(ipaddress.ip_network(v, strict=False))]
    except ValueError:
        return []


def ripe_networks(session: requests.Session, ids: dict[str, list[str]]) -> list[dict[str, str]]:
    """inetnum/inet6num cujo org: ou mnt-by: é da organização."""
    out = []
    queries = [("org", v) for v in ids.get("orgs", [])] + [("mnt-by", v) for v in ids.get("mnts", [])]
    for attr, value in queries:
        for otype in ("inetnum", "inet6num"):
            params = {
                "query-string": value,
                "inverse-attribute": attr,
                "type-filter": otype,
                "flags": "no-referenced",
                "source": "RIPE",
            }
            body = _http(session, RIPE_SEARCH, params)
            for obj in ((body or {}).get("objects") or {}).get("object") or []:
                at = _attrs(obj)
                prim = (at.get(otype) or [""])[0]
                for cidr in range_to_cidrs(prim):
                    out.append(
                        {
                            "cidr": cidr,
                            "nome": (at.get("netname") or [""])[0],
                            "evidencia": f"{otype} {prim} · netname {(at.get('netname') or ['?'])[0]} · "
                            f"{attr} {value} · status {(at.get('status') or ['?'])[0]}",
                        }
                    )
    return out


def asn_prefixes(session: requests.Session, asns: list[str]) -> list[dict[str, str]]:
    out = []
    for asn in asns:
        body = _http(session, RIPESTAT_PREFIXES, {"resource": asn})
        for p in ((body or {}).get("data") or {}).get("prefixes") or []:
            prefix = str(p.get("prefix") or "")
            if prefix:
                out.append({"cidr": prefix, "nome": asn, "evidencia": f"anunciado por {asn} (RIPEstat)"})
    return out


def ct_names(session: requests.Session, domain: str) -> list[str]:
    """Nomes vistos nos certificados emitidos para o domínio e subdomínios (crt.sh)."""
    body = _http(session, CRTSH, {"q": f"%.{domain}", "output": "json", "exclude": "expired"}, timeout=90) or []
    names: set[str] = set()
    for row in body:
        for n in str(row.get("name_value") or "").split("\n"):
            n = n.strip().lower().removeprefix("*.")
            if n and _DOMAIN.match(n):
                names.add(n)
        if len(names) >= MAX_CT_NAMES:
            break
    return sorted(names)


def rdap_ip(session: requests.Session, ip: str) -> dict[str, str] | None:
    body = _http(session, RDAP_IP + ip, timeout=20)
    if not body:
        return None
    start, end = body.get("startAddress"), body.get("endAddress")
    cidrs = range_to_cidrs(f"{start} - {end}") if start and end else []
    if not cidrs and body.get("handle"):
        cidrs = range_to_cidrs(str(body["handle"]))
    return {
        "cidr": cidrs[0] if len(cidrs) == 1 else "",
        "nome": str(body.get("name") or ""),
        "handle": str(body.get("handle") or ""),
        "pais": str(body.get("country") or ""),
    }


def _apex(name: str) -> str:
    """Aproximação ao domínio registável (dois rótulos; três em .com.pt, .co.uk e afins)."""
    parts = name.split(".")
    if len(parts) >= 3 and parts[-2] in ("com", "org", "gov", "edu", "net", "co", "ac", "gv"):
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def discover(
    store: JsonStore,
    settings: Settings,
    *,
    session: requests.Session | None = None,
    resolver: Resolver | None = None,
    sleep: Callable[[float], None] = time.sleep,
    gravar: bool = True,
) -> dict[str, Any]:
    """Corre as fontes, gera sugestões novas e reavalia a exposição. Nunca altera o perímetro.

    gravar=False: só lê (o n8n a sondar o que tem de ir buscar: nada fica guardado nem é avisado)."""
    session = session or requests.Session()
    session.headers.setdefault("User-Agent", "AdamastorSOC-Vigia/1 (perimetro)")
    resolver = resolver or default_resolver
    data = load(store)
    nets = _nets(data)
    known = {f"rede:{x['cidr']}" for x in data["redes"]} | {f"dominio:{x['nome']}" for x in data["dominios"]}
    skip = known | set(data["rejeitadas"]) | {f"{s['tipo']}:{s['valor']}" for s in data["sugestoes"]}
    novas: list[dict[str, Any]] = []
    erros: list[str] = []

    def suggest(tipo: str, valor: str, origem: str, evidencia: str, **kw: Any) -> None:
        key = f"{tipo}:{valor}"
        if key in skip:
            return
        if tipo == "rede":
            net = ipaddress.ip_network(valor)
            if any(net.version == n.version and net.subnet_of(n) for n, _ in nets):
                return
        skip.add(key)
        novas.append(
            {
                "id": new_id(),
                "tipo": tipo,
                "valor": valor,
                "origem": origem,
                "evidencia": evidencia[:500],
                "em": utcnow().isoformat(),
                **kw,
            }
        )

    ids = data["identificadores"]
    try:
        for n in ripe_networks(session, ids):
            suggest("rede", n["cidr"], "ripe", n["evidencia"], nome=n["nome"], tipo_rede="propria")
    except (requests.RequestException, ValueError) as exc:
        erros.append(f"RIPE Database: {exc}")
    try:
        for n in asn_prefixes(session, ids.get("asns", [])):
            suggest("rede", n["cidr"], "asn", n["evidencia"], nome=n["nome"], tipo_rede="propria")
    except (requests.RequestException, ValueError) as exc:
        erros.append(f"RIPEstat: {exc}")

    ct: list[tuple[str, str]] = []
    for d in data["dominios"]:
        try:
            names = ct_names(session, d["nome"])
        except (requests.RequestException, ValueError) as exc:
            erros.append(f"crt.sh ({d['nome']}): {exc}")
            continue
        for n in names:
            if domain_of(data, n):
                ct.append((n, "certificados"))
            else:  # outro apex no mesmo certificado: candidato a domínio da organização
                ap = _apex(n)
                if _DOMAIN.match(ap):
                    suggest("dominio", ap, "ct", f"aparece em certificados de {d['nome']} (ex.: {n})")
        sleep(1)  # crt.sh é um serviço comunitário

    exposure = evaluate_exposure(store, data, ct, resolver)
    rdap_done = 0
    ips_fora = sorted({a["ip"] for e in exposure for a in e["ips"] if not a["tipo"]})
    for ip in ips_fora:
        if rdap_done >= MAX_RDAP:
            break
        rdap_done += 1
        try:
            info = rdap_ip(session, ip)
        except (requests.RequestException, ValueError) as exc:
            erros.append(f"RDAP {ip}: {exc}")
            continue
        if info and info["cidr"]:
            nomes = sorted({e["nome"] for e in exposure if any(a["ip"] == ip for a in e["ips"])})[:3]
            suggest(
                "rede",
                info["cidr"],
                "rdap",
                f"bloco {info['handle'] or info['cidr']} · {info['nome'] or '?'} ({info['pais'] or '?'}) · "
                f"usado por {', '.join(nomes)}",
                nome=info["nome"],
                tipo_rede="terceiro",
            )
        sleep(0.2)

    fora = [e for e in exposure if e["problemas"]]
    resumo = {
        "em": utcnow().isoformat(),
        "sugestoes_novas": len(novas),
        "nomes_avaliados": len(exposure),
        "fora_do_perimetro": len(fora),
        "nomes_ct": len(ct),
        "erros": erros,
    }
    if not gravar:
        return resumo
    with store.locked():
        cur = load(store)
        cur["sugestoes"] = [*cur["sugestoes"], *novas][-1000:]
        cur["descoberta"] = resumo
        cur["exposicao"] = {"em": resumo["em"], "itens": exposure}
        _save(store, cur)
    if novas or fora:
        _alert(store, settings, novas, fora)
    return resumo


def refresh_exposure(store: JsonStore, resolver: Resolver | None = None) -> list[dict[str, Any]]:
    """Reavalia só a exposição (sem fontes externas): depois de mudar o perímetro ou o inventário."""
    data = load(store)
    ct = [(e["nome"], "certificados") for e in (data["exposicao"].get("itens") or []) if "certificados" in e["origens"]]
    exposure = evaluate_exposure(store, data, ct, resolver)
    with store.locked():
        cur = load(store)
        cur["exposicao"] = {"em": utcnow().isoformat(), "itens": exposure}
        _save(store, cur)
    return exposure


def _alert(store: JsonStore, settings: Settings, novas: list[dict], fora: list[dict]) -> None:
    for e in fora:
        key = f"perimetro:{e['nome']}:{'|'.join(sorted(e['problemas']))}"
        ev = events._event(
            "perimetro",
            "medium",
            f"{e['nome']}: {', '.join(e['problemas'])}",
            host=e["nome"],
            category="network",
            settings=settings,
            data={"vulnflux": {"ips": [a["ip"] for a in e["ips"]], "origens": e["origens"]}},
        )
        events.emit(store, settings, key, ev)
    if novas:
        ev = events._event(
            "perimetro",
            "low",
            f"Perímetro: {len(novas)} sugestões novas para rever (domínios e redes)",
            category="network",
            settings=settings,
        )
        events.emit(store, settings, f"perimetro:sugestoes:{utcnow().date().isoformat()}", ev)


def export_targets(data: dict[str, Any], tipo: str = "propria") -> str:
    """Lista para scanners (um CIDR ou domínio por linha). Só as redes próprias, por omissão."""
    lines = [x["cidr"] for x in data["redes"] if tipo == "todas" or x["tipo"] == tipo]
    lines += [x["nome"] for x in data["dominios"]]
    return "\n".join(lines) + ("\n" if lines else "")
