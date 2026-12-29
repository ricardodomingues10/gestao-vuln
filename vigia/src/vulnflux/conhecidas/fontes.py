"""Os pedidos às fontes, um por função. Todas recebem a sessão HTTP (requests, ou a sessão gravada da ponte do
n8n) e devolvem só o que interessa, já reduzido: o resto da resposta não se guarda.

    NVD           GET  {nvd}/cves/2.0?virtualMatchString=cpe:2.3:a:<fabricante>:<produto>&resultsPerPage=2000
    OSV           POST {osv}/querybatch   {"queries": [{"package": {"name", "ecosystem"}, "version"}]}
                  GET  {osv}/vulns/{RHSA-…}
    endoflife     GET  {eol}/products/{produto}
    KEV           GET  catálogo da CISA (o mesmo do radar, pedido condicional)
    CVE List      GET  registo CVE (versões afetadas declaradas pelo fabricante), para os candidatos do KEV
"""

from __future__ import annotations

import json
import re
import time
from typing import Any

import requests

from vulnflux.radar import versoes
from vulnflux.radar.fontes import UA, severidade
from vulnflux.risk.cvss import base_v3

TIMEOUT = (10, 120)


class ErroFonte(RuntimeError):
    pass


def _ok(r: requests.Response, o_que: str) -> requests.Response:
    if r.status_code == 599:  # a ponte ainda não trouxe esta resposta
        raise ErroFonte(f"{o_que}: ainda não obtido")
    if r.status_code != 200:
        raise ErroFonte(f"{o_que}: HTTP {r.status_code}")
    return r


def _get(http: Any, url: str, o_que: str, **kw: Any) -> requests.Response:
    try:
        r = http.get(url, timeout=TIMEOUT, headers={"User-Agent": UA, **kw.pop("headers", {})}, **kw)
    except requests.RequestException as exc:
        raise ErroFonte(f"{o_que}: {exc.__class__.__name__}") from exc
    return _ok(r, o_que)


# ---------------------------------------------------------------------------- NVD
def _cvss(metrics: dict[str, Any]) -> tuple[float | None, str]:
    for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for m in metrics.get(k) or []:
            d = m.get("cvssData") or {}
            if d.get("baseScore") is not None:
                return float(d["baseScore"]), str(d.get("baseSeverity") or m.get("baseSeverity") or "")
    return None, ""


_LINUX = re.compile(r"linux|ubuntu|debian|suse|fedora|centos|rhel|enterprise_linux|oracle:linux|rocky|alma")


def plataforma_cpe(criteria: str) -> str:
    """A plataforma que um CPE «corre em» representa: windows, linux, … ou o próprio CPE (outra aplicação)."""
    partes = criteria.split(":")
    if len(partes) < 5:
        return ""
    parte, fab, prod = partes[2], partes[3], partes[4]
    if parte == "o":
        if fab == "microsoft" and prod.startswith("windows"):
            return "windows"
        if _LINUX.search(f"{fab}:{prod}"):
            return "linux"
        if fab == "apple":
            return "apple"
        return f"o:{fab}:{prod}"
    return f"{parte}:{fab}:{prod}"


def plataforma_so(so: str) -> str:
    """O SO de um servidor (como a CMDB ou o Defender o escrevem) → windows / linux / "" (desconhecido)."""
    t = (so or "").lower()
    if "windows" in t:
        return "windows"
    if _LINUX.search(t.replace(" ", "")) or "red hat" in t or "linux" in t:
        return "linux"
    return ""


def nvd_reduzir(cve: dict[str, Any], vp: str) -> dict[str, Any]:
    """Um registo do NVD → o mínimo para avaliar as versões deste produto (fabricante:produto).

    As configurações em «E» (operator AND) dizem «afeta este produto quando corre em …»: os CPE não vulneráveis
    dos outros nós ficam em `requer` (ex.: ["windows"]), para não dar o CVE a um servidor de outra plataforma.
    Os nós negados (negate) não contam."""
    criterios = []
    for cfg in cve.get("configurations") or []:
        nodes = [n for n in cfg.get("nodes") or [] if not n.get("negate")]
        e = str(cfg.get("operator") or "").upper() == "AND" and len(nodes) > 1
        for i, node in enumerate(nodes):
            requer: set[str] = set()
            if e:
                for j, outro in enumerate(nodes):
                    if j == i:
                        continue
                    for m2 in outro.get("cpeMatch") or []:
                        if not m2.get("vulnerable"):
                            pl = plataforma_cpe(str(m2.get("criteria") or ""))
                            if pl:
                                requer.add(pl)
            for m in node.get("cpeMatch") or []:
                partes = str(m.get("criteria") or "").split(":")
                if not m.get("vulnerable") or len(partes) < 7 or f"{partes[3]}:{partes[4]}" != vp:
                    continue
                criterios.append(
                    {
                        "versao": partes[5],
                        "update": partes[6],
                        **({"requer": sorted(requer)} if requer else {}),
                        **{
                            k: m[k]
                            for k in (
                                "versionStartIncluding",
                                "versionStartExcluding",
                                "versionEndIncluding",
                                "versionEndExcluding",
                            )
                            if m.get(k)
                        },
                    }
                )
    cvss, sev = _cvss(cve.get("metrics") or {})
    desc = next((d.get("value") for d in cve.get("descriptions") or [] if d.get("lang") == "en"), "")
    return {
        "id": cve.get("id"),
        "publicado": str(cve.get("published") or "")[:10],
        "titulo": str(desc or "")[:240],
        "cvss": cvss,
        "severidade": severidade(cvss, sev),
        "kev": bool(cve.get("cisaExploitAdd")),
        "kev_prazo": str(cve.get("cisaActionDue") or ""),
        "criterios": criterios[:40],
    }


NVD_TENTATIVAS = 3


def _get_nvd(http: Any, url: str, vp: str, headers: dict[str, str], pausa: float) -> requests.Response:
    """O NVD responde 403/429/503 quando passa o limite ou está ocupado: repete com espera crescente (só a falar
    diretamente; pela ponte do n8n, a resposta gravada não muda ao repetir)."""
    for tentativa in range(1, NVD_TENTATIVAS + 1):
        try:
            return _get(http, url, f"NVD {vp}", headers=headers)
        except ErroFonte as exc:
            temporario = any(f"HTTP {c}" in str(exc) for c in (403, 429, 502, 503, 504))
            if not (pausa and temporario) or tentativa == NVD_TENTATIVAS:
                raise
            time.sleep(max(pausa, 6.0) * tentativa)
    raise ErroFonte(f"NVD {vp}: sem resposta")


def nvd_produto(http: Any, base: str, vp: str, chave: str = "", pausa: float = 0.0) -> list[dict[str, Any]]:
    """Todos os CVE do NVD para fabricante:produto (paginado de 2000 em 2000), reduzidos."""
    out: list[dict[str, Any]] = []
    inicio = 0
    headers = {"apiKey": chave} if chave else {}
    while True:
        url = f"{base.rstrip('/')}/cves/2.0?virtualMatchString=cpe:2.3:a:{vp}&resultsPerPage=2000&startIndex={inicio}"
        r = _get_nvd(http, url, vp, headers, pausa)
        try:
            d = r.json() or {}
        except ValueError as exc:
            raise ErroFonte(f"NVD {vp}: resposta inválida") from exc
        out += [nvd_reduzir(v.get("cve") or {}, vp) for v in d.get("vulnerabilities") or []]
        total = int(d.get("totalResults") or 0)
        inicio += int(d.get("resultsPerPage") or 2000)
        if inicio >= total or not d.get("vulnerabilities"):
            return out
        if pausa:
            time.sleep(pausa)  # 5 pedidos / 30 s sem chave, 50 com chave


_ANO = re.compile(r"^(19|20)\d\d")


def _comparaveis(a: str, b: str) -> bool:
    """'2019' (ano) e '15.0.2000' (build) não se comparam: daria um falso 'não afetado'."""
    return bool(_ANO.match(a)) == bool(_ANO.match(b))


def _criterio(k: dict[str, Any], v: str, versao: str) -> tuple[str, str, str]:
    """Um critério do NVD contra a versão instalada → (certeza, motivo, corrigido); certeza "" = não afeta."""
    ver = k["versao"]
    if ver not in ("*", "-", ""):
        alvo = ver + ("." + k["update"] if k.get("update") not in ("*", "-", "", None) else "")
        if not v:
            return "provavel", f"versão instalada desconhecida (afeta {alvo})", ""
        if not _comparaveis(v, ver):
            return "provavel", f"versão {versao} não comparável com {alvo}", ""
        if versoes.comparar(v, alvo) == 0 or versoes.comparar(v, ver) == 0:
            return "confirmado", f"versão {versao} listada como afetada", ""
        return "", "", ""
    iv: dict[str, str] = {}
    corrigido = ""
    if k.get("versionStartIncluding") or k.get("versionStartExcluding"):
        iv["desde"] = k.get("versionStartIncluding") or k.get("versionStartExcluding")
    if k.get("versionEndExcluding"):
        iv["ate"] = corrigido = k["versionEndExcluding"]
    elif k.get("versionEndIncluding"):
        iv["ate_incl"] = k["versionEndIncluding"]
    if not iv:
        return "provavel", "o NVD diz todas as versões", ""
    if not v:
        return "provavel", "versão instalada desconhecida", ""
    limite = iv.get("ate") or iv.get("ate_incl") or iv.get("desde") or ""
    if not _comparaveis(v, limite):
        return "provavel", f"versão {versao} não comparável com {limite}", ""
    r = versoes.no_intervalo(v, iv)
    if r is True:
        desc = " a ".join(x for x in (iv.get("desde", ""), iv.get("ate") or iv.get("ate_incl", "")) if x)
        return "confirmado", f"versão {versao} no intervalo afetado ({desc})", corrigido
    if r is None:
        return "provavel", f"versão {versao}: intervalo não comparável", ""
    return "", "", ""


def nvd_avaliar(registos: list[dict[str, Any]], versao: str) -> list[dict[str, Any]]:
    """Que CVE afetam esta versão. Confirmado: a versão está no intervalo; provável: não se consegue decidir.
    `requer`: as plataformas em que o produto tem de correr para ser afetado (vazio = qualquer uma)."""
    v = (versao or "").strip().lower().replace(" ", ".")
    out = []
    for c in registos:
        certeza, motivo, corrigido = "", "", ""
        requer: set[str] = set()
        sem_condicao = False
        for k in c["criterios"]:
            ct, mt, corr = _criterio(k, v, versao)
            if not ct:
                continue
            if k.get("requer"):
                requer.update(k["requer"])
            else:
                sem_condicao = True
            if ct == "confirmado":
                certeza, motivo, corrigido = ct, mt, corr
                break
            if not certeza:
                certeza, motivo = ct, mt
        if certeza:
            out.append(
                {
                    **{k: c[k] for k in c if k != "criterios"},
                    "certeza": certeza,
                    "motivo": motivo,
                    "corrigido": corrigido if certeza == "confirmado" else "",
                    "requer": [] if sem_condicao else sorted(requer),
                }
            )
    return out


# ---------------------------------------------------------------------------- OSV (Red Hat)
OSV_PAGINAS = 10


def osv_lote(http: Any, base: str, perguntas: list[tuple[str, str, str]]) -> list[list[tuple[str, str]]]:
    """[(ecossistema, pacote, versão)] → por pergunta, [(id do aviso, modified)].

    O querybatch pagina por pergunta (next_page_token): as que têm mais avisos voltam a ser pedidas com o token,
    até ao fim (sem isto, um pacote com muitos avisos ficava incompleto)."""
    out: list[list[tuple[str, str]]] = [[] for _ in perguntas]
    pendentes = {i: "" for i in range(len(perguntas))}
    for _ in range(OSV_PAGINAS):
        if not pendentes:
            break
        idx = list(pendentes)
        queries = []
        for i in idx:
            e, n, v = perguntas[i]
            q: dict[str, Any] = {"package": {"name": n, "ecosystem": e}, "version": v}
            if pendentes[i]:
                q["page_token"] = pendentes[i]
            queries.append(q)
        try:
            r = http.post(
                f"{base.rstrip('/')}/querybatch",
                data=json.dumps({"queries": queries}),
                headers={"Content-Type": "application/json", "User-Agent": UA},
                timeout=TIMEOUT,
            )
        except requests.RequestException as exc:
            raise ErroFonte(f"OSV querybatch: {exc.__class__.__name__}") from exc
        _ok(r, "OSV querybatch")
        res = (r.json() or {}).get("results") or []
        pendentes = {}
        for i, q in zip(idx, res, strict=False):
            out[i] += [(x["id"], x.get("modified") or "") for x in (q.get("vulns") or []) if x.get("id")]
            if q.get("next_page_token"):
                pendentes[i] = q["next_page_token"]
    return out


def _da_red_hat(eco: str) -> bool:
    return eco.startswith(("Red Hat:enterprise_linux:", "Red Hat:rhel_els:"))


def osv_aviso(http: Any, base: str, vid: str) -> dict[str, Any]:
    """Um aviso (RHSA) reduzido: CVE, gravidade e a versão corrigida de cada pacote, por ecossistema RHEL."""
    r = _get(http, f"{base.rstrip('/')}/vulns/{vid}", f"OSV {vid}")
    v = r.json() or {}
    corrigido: dict[str, dict[str, str]] = {}
    for af in v.get("affected") or []:
        pkg = af.get("package") or {}
        eco, nome = str(pkg.get("ecosystem") or ""), str(pkg.get("name") or "")
        if not _da_red_hat(eco) or not nome or nome.endswith(("-debuginfo", "-debugsource")):
            continue
        for rg in af.get("ranges") or []:
            for ev in rg.get("events") or []:
                if ev.get("fixed"):
                    corrigido.setdefault(eco, {})[nome] = str(ev["fixed"])
    cves = sorted(
        {
            a
            for a in (v.get("upstream") or []) + (v.get("aliases") or []) + (v.get("related") or [])
            if str(a).startswith("CVE-")
        }
    )
    cvss, texto = None, ""
    for s in v.get("severity") or []:
        if str(s.get("type", "")).startswith("CVSS_V3"):
            try:
                cvss = base_v3(str(s.get("score") or ""))
            except ValueError:
                cvss = None
    ds = v.get("database_specific") or {}
    texto = str(ds.get("severity") or "")
    if not texto:
        m = re.search(r"\b(Critical|Important|Moderate|Low)\b", str(v.get("summary") or v.get("details") or ""))
        texto = m.group(1) if m else ""
    return {
        "id": vid,
        "modified": v.get("modified") or "",
        "titulo": str(v.get("summary") or "")[:200],
        "publicado": str(v.get("published") or "")[:10],
        "cves": cves[:40],
        "cvss": cvss,
        "severidade": severidade(cvss, "high" if texto.lower() == "important" else texto),
        "corrigido": corrigido,
    }


def sem_epoca(v: str) -> str:
    return re.sub(r"^\d+:", "", v or "")


def rpm_afetado(instalada: str, corrigida: str) -> bool | None:
    """A versão instalada é anterior à corrigida? Sem época dos dois lados: a CMDB não a dá."""
    c = versoes.comparar(sem_epoca(instalada), sem_epoca(corrigida))
    return None if c is None else c < 0


# ---------------------------------------------------------------------------- endoflife.date
def eol_produto(http: Any, base: str, produto: str) -> list[dict[str, Any]]:
    r = _get(http, f"{base.rstrip('/')}/products/{produto}", f"endoflife.date {produto}")
    d = r.json() or {}
    rel = ((d.get("result") or {}).get("releases")) or []
    return [
        {
            "ciclo": str(x.get("name") or "").lower(),
            "rotulo": str(x.get("label") or x.get("name") or ""),
            "fim": str(x.get("eolFrom") or ""),
            "sem_suporte": bool(x.get("isEol")),
            "ultima": str((x.get("latest") or {}).get("name") or ""),
        }
        for x in rel
        if x.get("name")
    ]
