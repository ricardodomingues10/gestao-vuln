"""Os servidores registados em Hosts, lidos no Defender: a máquina, o software, as vulnerabilidades e as KB.

Por servidor:
    GET /api/machines?$filter=startswith(computerDnsName,'<nome curto>')   pelo nome (o Defender guarda o FQDN)
    GET /api/machines?$filter=computerDnsName eq '<nome>'                   se o tenant recusar o startswith (400)
    GET /api/machines?$filter=lastIpAddress eq '<ip>'                       hosts registados por IP, ou os IPs
                                                                            que a CMDB deu, quando o nome falha
Antes de tudo, GET /api/machines?$top=1 confirma a ligação (token e permissões).

Depois, por máquina encontrada (só leitura):
    GET /api/machines/{id}/software                                          software (sem versão: a API não a dá)
    GET /api/vulnerabilities/machinesVulnerabilities?$filter=machineId eq    CVE por software e versão, com a KB
    GET /api/machines/{id}/vulnerabilities                                   CVSS, exploit, EPSS de cada CVE
    GET /api/machines/{id}/getmissingkbs                                     atualizações de segurança em falta
A versão do software vulnerável (e a build completa do Windows, com o UBR) vem das vulnerabilidades por software.

Com o n8n, as chamadas passam pela ponte (tarefa "defender"): o n8n acrescenta o token da aplicação (credencial
OAuth2 do n8n) e o Vigia só diz o que ler e converte. O resultado fica em "defender.maquinas", por host.
"""

from __future__ import annotations

import ipaddress
import logging
from datetime import datetime, timedelta
from typing import Any

import requests

from vulnflux.config import Settings
from vulnflux.inventario.conectores.defender import plataforma
from vulnflux.models import Host, utcnow
from vulnflux.store import JsonStore

log = logging.getLogger(__name__)

MAQUINAS = "defender.maquinas"  # {host_id: registo}
EXECUCAO = "defender.execucao"  # a última leitura: quando, ligação, contagens
TIMEOUT = (10, 120)
MAX_PAGINAS = 5
MAX_PAGINAS_DETALHE = 20
MAX_VULNS = 3000
GRAVIDADE = {"critical": 4, "high": 3, "medium": 2, "low": 1}

ESTADOS = {
    "encontrado": "Encontrado",
    "ambiguo": "Várias máquinas ativas",
    "nao_encontrado": "Não está no Defender",
    "erro": "Erro na leitura",
}

PERMISSOES = "Machine.Read.All, Software.Read.All e Vulnerability.Read.All (WindowsDefenderATP, de aplicação)"


class SemLigacao(RuntimeError):
    pass


def configurado(settings: Settings) -> tuple[bool, str]:
    if not settings.defender_tenant_id or not settings.defender_client_id:
        return False, "Defina VF_DEFENDER_TENANT_ID e VF_DEFENDER_CLIENT_ID no .env."
    if settings.agendador != "n8n" and not settings.defender_client_secret.get_secret_value():
        return False, "Falta o segredo da aplicação (DEFENDER_CLIENT_SECRET no .env)."
    return True, f"servidores registados, em {base(settings)}"


def base(settings: Settings) -> str:
    return settings.defender_api.rstrip("/")


def _e_ip(v: str) -> bool:
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return False


def _texto(v: str) -> str:
    """Um valor dentro de aspas OData ('o''brien')."""
    return v.replace("'", "''")


def _data(v: Any) -> datetime | None:
    try:
        return datetime.fromisoformat(str(v).replace("Z", "+00:00")) if v else None
    except ValueError:
        return None


def explicar(estado: int, corpo: str = "") -> str:
    """O que um código da API quer dizer, em português, para quem configura."""
    if estado == 401:
        return "401: o token foi recusado (tenant, client ID ou segredo errados, ou o segredo expirou)"
    if estado == 403:
        return f"403: a aplicação não tem permissão (faltam {PERMISSOES}, ou o consentimento de administrador)"
    if estado == 429:
        return "429: limite de pedidos da API atingido; tenta mais tarde"
    if estado == 599:
        return "ainda por obter"
    if estado == 0:
        dica = (
            "; confirma no .env VF_DEFENDER_TENANT_ID, VF_DEFENDER_CLIENT_ID e DEFENDER_CLIENT_SECRET (e corre o"
            " instalar.sh), e que o servidor chega a login.microsoftonline.com e à API (proxy)"
        )
        return (f"sem resposta do Defender: {corpo}" if corpo else "sem resposta do Defender") + dica
    return f"HTTP {estado}{': ' + corpo[:160] if corpo else ''}"


def _get(sess: Any, url: str, params: dict[str, Any] | None = None) -> tuple[int, dict[str, Any]]:
    try:
        r = sess.get(url, params=params, timeout=TIMEOUT)
    except requests.RequestException as exc:
        log.info("defender: %s: %s", url, exc)
        return 0, {"erro_ligacao": str(exc)}
    try:
        dados = r.json() if r.content else {}
    except ValueError:
        dados = {}
    return r.status_code, dados if isinstance(dados, dict) else {}


def _paginas(
    sess: Any, url: str, params: dict[str, Any] | None, maximo: int = MAX_PAGINAS
) -> tuple[int, list[dict[str, Any]], str]:
    """Todas as páginas (@odata.nextLink). Devolve (estado, linhas, erro explicado ou "")."""
    proximo: str | None = url
    lista: list[dict[str, Any]] = []
    estado = 0
    for _ in range(maximo):
        if not proximo:
            break
        estado, dados = _get(sess, proximo, params)
        if estado != 200:
            erro = (dados.get("error") or {}) if isinstance(dados.get("error"), dict) else {}
            return estado, lista, explicar(estado, str(erro.get("message") or dados.get("erro_ligacao") or ""))
        lista += [m for m in dados.get("value") or [] if isinstance(m, dict)]
        proximo, params = dados.get("@odata.nextLink"), None
    return estado, lista, ""


def _maquinas(sess: Any, settings: Settings, filtro: str) -> tuple[int, list[dict[str, Any]]]:
    estado, lista, _ = _paginas(sess, f"{base(settings)}/api/machines", {"$filter": filtro})
    return estado, lista


def _ips_cmdb(store: JsonStore, host: Host) -> list[str]:
    """Os IPs que a CMDB deu para este servidor (para quando o nome não chega)."""
    res = store.get_state("inventario.resultado", {}) or {}
    ips: list[str] = []
    for a in res.get("ativos") or []:
        if a.get("host_id") != host.id:
            continue
        for fonte, f in (a.get("fontes") or {}).items():
            if fonte.startswith("ucmdb"):
                ips += [i for i in f.get("ips") or [] if isinstance(i, str) and _e_ip(i) and i not in ips]
    return ips[:5]


def _resumo_maquina(m: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": str(m.get("id") or ""),
        "fqdn": str(m.get("computerDnsName") or ""),
        "so": plataforma(str(m.get("osPlatform") or "")),
        "versao": str(m.get("version") or ""),
        "build": m.get("osBuild"),
        "arquitetura": str(m.get("osArchitecture") or m.get("osProcessor") or ""),
        "ultimo_contacto": str(m.get("lastSeen") or ""),
        "primeiro_contacto": str(m.get("firstSeen") or ""),
        "saude": str(m.get("healthStatus") or ""),
        "onboarding": str(m.get("onboardingStatus") or ""),
        "ip": str(m.get("lastIpAddress") or ""),
        "ip_externo": str(m.get("lastExternalIpAddress") or ""),
        "exposicao": str(m.get("exposureLevel") or ""),
        "risco": str(m.get("riskScore") or ""),
        "valor": str(m.get("deviceValue") or ""),
        "grupo": str(m.get("rbacGroupName") or ""),
        "etiquetas": [str(t) for t in m.get("machineTags") or []][:20],
    }


def _do_nome(m: dict[str, Any], nome: str) -> bool:
    """A máquina é este servidor? FQDN igual, ou o mesmo nome curto (o startswith também traz web01b…)."""
    dns = str(m.get("computerDnsName") or "").lower().rstrip(".")
    if not dns:
        return False
    return dns == nome or dns.split(".")[0] == nome.split(".")[0]


def _ordem(m: dict[str, Any]) -> tuple[int, int, str]:
    """A máquina mais provável primeiro: com o agente instalado, ativa, vista há menos tempo."""
    return (
        1 if str(m.get("onboardingStatus") or "").lower() == "onboarded" else 0,
        1 if str(m.get("healthStatus") or "").lower() == "active" else 0,
        str(m.get("lastSeen") or ""),
    )


def classificar(
    host: Host, candidatos: list[dict[str, Any]], como: str, settings: Settings, agora: datetime
) -> dict[str, Any]:
    """Uma máquina escolhida (ou nenhuma), as outras com o mesmo nome e os avisos."""
    reg: dict[str, Any] = {"host_id": host.id, "nome": host.name, "como": como, "em": agora.isoformat()}
    vistos: dict[str, dict[str, Any]] = {}
    for m in candidatos:
        vistos.setdefault(str(m.get("id") or ""), m)
    lista = sorted((m for k, m in vistos.items() if k), key=_ordem, reverse=True)
    if not lista:
        return reg | {"estado": "nao_encontrado", "avisos": []}
    escolhida, outras = lista[0], lista[1:]
    avisos: list[str] = []
    limite = agora - timedelta(days=30)
    ativas = [
        m
        for m in lista
        if str(m.get("healthStatus") or "").lower() == "active" and (_data(m.get("lastSeen")) or limite) > limite
    ]
    estado = "ambiguo" if len(ativas) > 1 else "encontrado"
    if estado == "ambiguo":
        avisos.append(f"{len(ativas)} máquinas ativas com este nome no Defender: escolhida a vista há menos tempo")
    visto = _data(escolhida.get("lastSeen"))
    if visto is None:
        avisos.append("o Defender não indica o último contacto")
    elif agora - visto > timedelta(days=settings.defender_contacto_dias):
        avisos.append(f"agente sem contacto há {(agora - visto).days} dias")
    saude = str(escolhida.get("healthStatus") or "")
    if saude and saude.lower() != "active":
        avisos.append(f"estado do agente: {saude}")
    onb = str(escolhida.get("onboardingStatus") or "")
    if onb and onb.lower() != "onboarded":
        avisos.append(f"onboarding: {onb}")
    return reg | {
        "estado": estado,
        "maquina": _resumo_maquina(escolhida),
        "outras": [_resumo_maquina(m) for m in outras[:5]],
        "avisos": avisos,
    }


def _exploit(d: dict[str, Any]) -> str:
    if d.get("exploitVerified"):
        return "verificado"
    if d.get("exploitInKit"):
        return "em kit"
    if d.get("publicExploit"):
        return "público"
    return ""


def _versao_num(v: str) -> tuple[int, ...]:
    try:
        return tuple(int(x) for x in v.split("."))
    except ValueError:
        return ()


def detalhe(sess: Any, settings: Settings, mid: str, agora: datetime) -> dict[str, Any]:
    """O software, as vulnerabilidades (por software e versão) e as KB em falta de uma máquina do Defender."""
    b = base(settings)
    erros: dict[str, str] = {}
    est, sw, erro = _paginas(sess, f"{b}/api/machines/{mid}/software", None, MAX_PAGINAS_DETALHE)
    if erro:
        erros["software"] = erro
    software = sorted(
        (
            {
                "id": str(x.get("id") or ""),
                "nome": str(x.get("name") or "").replace("_", " "),
                "fabricante": str(x.get("vendor") or ""),
                "fraquezas": int(x.get("weaknesses") or 0),
                "exploit_publico": bool(x.get("publicExploit")),
                "alerta": bool(x.get("activeAlert")),
            }
            for x in sw
        ),
        key=lambda x: (-x["fraquezas"], x["fabricante"], x["nome"]),
    )
    vulns: list[dict[str, Any]] = []
    build = ""
    if settings.defender_vulnerabilidades:
        _, por_sw, erro = _paginas(
            sess,
            f"{b}/api/vulnerabilities/machinesVulnerabilities",
            {"$filter": f"machineId eq '{_texto(mid)}'"},
            MAX_PAGINAS_DETALHE,
        )
        if erro:
            erros["vulnerabilidades por software"] = erro
        _, cves, erro = _paginas(sess, f"{b}/api/machines/{mid}/vulnerabilities", None, MAX_PAGINAS_DETALHE)
        if erro:
            erros["vulnerabilidades"] = erro
        info = {str(d.get("id") or "").upper(): d for d in cves}
        vistos: set[tuple[str, str, str]] = set()
        for r in por_sw:
            cve = str(r.get("cveId") or "").upper()
            produto, versao = str(r.get("productName") or ""), str(r.get("productVersion") or "")
            chave = (cve, produto, versao)
            if not cve or chave in vistos:
                continue
            vistos.add(chave)
            d = info.get(cve) or {}
            vulns.append(
                {
                    "cve": cve,
                    "produto": produto.replace("_", " "),
                    "fabricante": str(r.get("productVendor") or ""),
                    "versao": versao,
                    "kb": str(r.get("fixingKbId") or ""),
                    "gravidade": str(r.get("severity") or d.get("severity") or ""),
                    "cvss": d.get("cvssV3"),
                    "epss": d.get("epss"),
                    "exploit": _exploit(d),
                    "publicada": str(d.get("publishedOn") or "")[:10],
                }
            )
            e_so = produto.lower().startswith("windows") and len(_versao_num(versao)) == 4
            if e_so and (not build or _versao_num(versao) > _versao_num(build)):
                build = versao
        com_sw = {v["cve"] for v in vulns}
        for cve, d in info.items():  # CVE que o Defender dá sem dizer de que software (raro)
            if cve and cve not in com_sw:
                vulns.append(
                    {
                        "cve": cve,
                        "produto": "",
                        "fabricante": "",
                        "versao": "",
                        "kb": "",
                        "gravidade": str(d.get("severity") or ""),
                        "cvss": d.get("cvssV3"),
                        "epss": d.get("epss"),
                        "exploit": _exploit(d),
                        "publicada": str(d.get("publishedOn") or "")[:10],
                    }
                )
        vulns.sort(key=lambda v: (-GRAVIDADE.get(v["gravidade"].lower(), 0), -(v["cvss"] or 0), v["produto"], v["cve"]))
    _, kbs, erro = _paginas(sess, f"{b}/api/machines/{mid}/getmissingkbs", None, MAX_PAGINAS_DETALHE)
    if erro:
        erros["KB em falta"] = erro
    kb_falta = [
        {
            "id": str(k.get("id") or ""),
            "nome": str(k.get("name") or ""),
            "build": k.get("osBuild"),
            "produtos": [str(x) for x in k.get("productsNames") or []][:10],
            "cves": int(k.get("cveAddressed") or 0),
            "url": str(k.get("url") or ""),
            "em_falta_em": int(k.get("machineMissedOn") or 0),
        }
        for k in kbs
    ]
    kb_falta.sort(key=lambda k: -k["cves"])
    return {
        "software": software[:2000],
        "vulnerabilidades": vulns[:MAX_VULNS],
        "vulnerabilidades_total": len(vulns),
        "kbs_em_falta": kb_falta[:300],
        "build_completa": build,
        "detalhe_em": agora.isoformat(),
        "erros_detalhe": erros,
    }


def alvos(store: JsonStore) -> list[Host]:
    """Só os servidores registados em Hosts (ativos)."""
    return sorted((h for h in store.list_hosts() if h.enabled), key=lambda h: h.name.lower())


def _procurar_host(sess: Any, settings: Settings, store: JsonStore, host: Host, agora: datetime) -> dict[str, Any]:
    nome = host.name.strip().lower().rstrip(".")
    if _e_ip(nome):
        estado, lista = _maquinas(sess, settings, f"lastIpAddress eq '{_texto(nome)}'")
        if estado != 200:
            return _erro(host, estado, agora)
        return classificar(host, lista, "ip", settings, agora)
    curto = nome.split(".")[0]
    estado, lista = _maquinas(sess, settings, f"startswith(computerDnsName,'{_texto(curto)}')")
    if estado == 400:  # o tenant não aceita o startswith: o nome exato (FQDN, se o registo o tiver)
        estado, lista = _maquinas(sess, settings, f"computerDnsName eq '{_texto(nome)}'")
    if estado != 200:
        return _erro(host, estado, agora)
    candidatos = [m for m in lista if _do_nome(m, nome)]
    if candidatos:
        return classificar(host, candidatos, "nome", settings, agora)
    por_ip: list[dict[str, Any]] = []
    ips = _ips_cmdb(store, host)
    for ip in ips:
        estado, lista = _maquinas(sess, settings, f"lastIpAddress eq '{_texto(ip)}'")
        if estado == 200:
            por_ip += lista
    if por_ip:
        return classificar(host, por_ip, "ip da CMDB", settings, agora)
    procurado = "nome e IPs da CMDB" if ips else "nome (a CMDB não tem IPs dele)"
    return classificar(host, [], procurado, settings, agora)


def _erro(host: Host, estado: int, agora: datetime) -> dict[str, Any]:
    return {
        "host_id": host.id,
        "nome": host.name,
        "estado": "erro",
        "erro": explicar(estado),
        "codigo": estado,
        "avisos": [],
        "em": agora.isoformat(),
    }


def ligacao(sess: Any, settings: Settings) -> None:
    """GET /api/machines?$top=1: o token e as permissões servem? (levanta SemLigacao com a explicação)"""
    estado, dados = _get(sess, f"{base(settings)}/api/machines", {"$top": 1})
    if estado == 599:  # com o n8n, na sonda: ainda não chegou (segue para pedir o resto na mesma ronda)
        return
    if estado != 200:
        erro = (dados.get("error") or {}) if isinstance(dados.get("error"), dict) else {}
        raise SemLigacao(explicar(estado, str(erro.get("message") or dados.get("erro_ligacao") or "")))


def procurar(store: JsonStore, settings: Settings, sess: Any, *, guardar: bool = True) -> dict[str, Any]:
    """Procura cada servidor registado no Defender. Com `guardar`, substitui o que havia (e regista a execução);
    se a ligação falhar, o que havia fica e só a execução regista o erro."""
    agora = utcnow()
    ok, texto = configurado(settings)
    if not ok:
        return {"ok": False, "erro": texto}
    try:
        ligacao(sess, settings)
    except SemLigacao as exc:
        res = {"ok": False, "erro": f"Defender: {exc}", "em": agora.isoformat(), "api": base(settings)}
        if guardar:
            store.set_state(EXECUCAO, res)
        return res
    hosts = alvos(store)
    registos: dict[str, dict[str, Any]] = {}
    anteriores = store.get_state(MAQUINAS, {}) or {}
    for h in hosts:
        try:
            reg = _procurar_host(sess, settings, store, h, agora)
            mid = (reg.get("maquina") or {}).get("id")
            if mid:
                det = detalhe(sess, settings, mid, agora)
                ant = anteriores.get(h.id) or {}
                if det["erros_detalhe"] and (ant.get("maquina") or {}).get("id") == mid:
                    # uma parte falhou (ex.: limite da API): fica o que se tinha lido dessa parte da última vez
                    for campo, parte in (
                        ("software", "software"),
                        ("vulnerabilidades", "vulnerabilidades por software"),
                        ("kbs_em_falta", "KB em falta"),
                    ):
                        if parte in det["erros_detalhe"] and ant.get(campo):
                            det[campo] = ant[campo]
                reg |= det
            registos[h.id] = reg
        except Exception as exc:  # um servidor com dados inesperados não para os outros
            log.exception("defender: %s", h.name)
            registos[h.id] = _erro(h, -1, agora) | {"erro": f"erro interno: {exc}"}
    contagem = {e: 0 for e in ESTADOS}
    for r in registos.values():
        contagem[r["estado"]] = contagem.get(r["estado"], 0) + 1
    avisos = sum(1 for r in registos.values() if r.get("avisos"))
    com_erro_detalhe = sum(1 for r in registos.values() if r.get("erros_detalhe"))
    vulns = sum(int(r.get("vulnerabilidades_total") or 0) for r in registos.values())
    kbs = sum(len(r.get("kbs_em_falta") or []) for r in registos.values())
    res = {
        "ok": contagem["erro"] < len(hosts) or not hosts,
        "em": agora.isoformat(),
        "api": base(settings),
        "servidores": len(hosts),
        "contagem": contagem,
        "com_avisos": avisos,
        "com_erro_no_detalhe": com_erro_detalhe,
        "vulnerabilidades": vulns,
        "kbs_em_falta": kbs,
    }
    if not res["ok"]:
        res["erro"] = "nenhum servidor foi lido: " + next(iter(registos.values()))["erro"]
    if guardar:
        if res["ok"]:
            store.set_state(MAQUINAS, registos)
        store.set_state(EXECUCAO, res)
    return res


def sessao_direta(settings: Settings) -> requests.Session:
    """Sem o n8n: o Vigia pede o token ao Entra ID (client credentials) com o segredo que tem."""
    from vulnflux.inventario.conectores.defender import Defender

    c = Defender(settings)
    s = requests.Session()
    s.headers["Authorization"] = f"Bearer {c.token()}"
    return s


def contagens(r: dict[str, Any]) -> dict[str, int]:
    """Para a lista: quantas vulnerabilidades por gravidade, com exploit, KB em falta e software."""
    c = {"critical": 0, "high": 0, "medium": 0, "low": 0, "exploit": 0}
    for v in r.get("vulnerabilidades") or []:
        g = str(v.get("gravidade") or "").lower()
        if g in c:
            c[g] += 1
        if v.get("exploit"):
            c["exploit"] += 1
    c["total"] = int(r.get("vulnerabilidades_total") or len(r.get("vulnerabilidades") or []))
    c["kbs"] = len(r.get("kbs_em_falta") or [])
    c["software"] = len(r.get("software") or [])
    return c


def por_componente(r: dict[str, Any]) -> list[dict[str, Any]]:
    """As vulnerabilidades agrupadas por software e versão (o SO primeiro), como na página do servidor."""
    grupos: dict[tuple[str, str, str], dict[str, Any]] = {}
    for v in r.get("vulnerabilidades") or []:
        k = (v.get("fabricante") or "", v.get("produto") or "", v.get("versao") or "")
        g = grupos.setdefault(
            k,
            {
                "fabricante": k[0],
                "produto": k[1] or "(o Defender não indica o software)",
                "versao": k[2],
                "so": k[1].lower().startswith("windows") or k[1].lower().startswith(("red hat", "linux")),
                "cves": [],
                "kbs": set(),
                "pior": 0,
                "exploit": 0,
            },
        )
        g["cves"].append(v)
        if v.get("kb"):
            g["kbs"].add(v["kb"])
        g["pior"] = max(g["pior"], GRAVIDADE.get(str(v.get("gravidade") or "").lower(), 0))
        g["exploit"] += 1 if v.get("exploit") else 0
    lista = sorted(grupos.values(), key=lambda g: (not g["so"], -g["pior"], -len(g["cves"]), g["produto"]))
    for g in lista:
        g["kbs"] = sorted(g["kbs"])
        g["pior_nome"] = {4: "Critical", 3: "High", 2: "Medium", 1: "Low"}.get(g["pior"], "")
    return lista


def vista(store: JsonStore, q: str = "", estado: str = "") -> dict[str, Any]:
    """Para a página: um registo por servidor registado (os que nunca foram lidos aparecem como tal)."""
    regs = store.get_state(MAQUINAS, {}) or {}
    linhas: list[dict[str, Any]] = []
    for h in alvos(store):
        r = dict(regs.get(h.id) or {"host_id": h.id, "nome": h.name, "estado": "por_ler", "avisos": []})
        r["nome"] = h.name
        r["exposicao"], r["criticidade"], r["ambiente"] = h.exposure, h.criticality, h.environment
        r["n"] = contagens(r)
        linhas.append(r)
    kpis = {"servidores": len(linhas), **{e: 0 for e in (*ESTADOS, "por_ler")}}
    for r in linhas:
        kpis[r["estado"]] = kpis.get(r["estado"], 0) + 1
    kpis["sem_contacto"] = sum(1 for r in linhas if any("sem contacto" in a for a in r.get("avisos") or []))
    kpis["com_criticas"] = sum(1 for r in linhas if r["n"]["critical"] or r["n"]["high"])
    kpis["vulnerabilidades"] = sum(r["n"]["total"] for r in linhas)
    kpis["kbs"] = sum(r["n"]["kbs"] for r in linhas)
    ql = q.strip().lower()
    if ql:
        linhas = [
            r
            for r in linhas
            if ql in r["nome"].lower()
            or ql in str((r.get("maquina") or {}).get("fqdn", "")).lower()
            or ql in str((r.get("maquina") or {}).get("ip", "")).lower()
            or ql in str((r.get("maquina") or {}).get("so", "")).lower()
        ]
    if estado == "criticas":
        linhas = [r for r in linhas if r["n"]["critical"] or r["n"]["high"]]
    elif estado == "avisos":
        linhas = [r for r in linhas if r.get("avisos")]
    elif estado:
        linhas = [r for r in linhas if r["estado"] == estado]
    return {"linhas": linhas, "kpis": kpis, "execucao": store.get_state(EXECUCAO, {}) or {}}


def servidor(store: JsonStore, host_id: str) -> dict[str, Any] | None:
    """Um servidor registado, com o que o Defender diz dele (para a página de detalhe)."""
    h = store.get_host(host_id)
    if h is None:
        return None
    r = dict((store.get_state(MAQUINAS, {}) or {}).get(h.id) or {"estado": "por_ler", "avisos": []})
    r["nome"], r["host"] = h.name, h
    r["n"] = contagens(r)
    r["componentes"] = por_componente(r)
    return r
