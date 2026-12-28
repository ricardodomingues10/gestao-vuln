"""Fontes do radar. Cada uma devolve avisos no mesmo formato (dict):

    id           CVE-AAAA-N quando existe (GHSA-/EUVD-/rss: só quando não há CVE)
    titulo, resumo, publicado, atualizado (ISO), aliases [..], fontes {nome: url}
    cvss, cvss_versao, severidade (critica|alta|media|baixa), cwe [..]
    explorada (bool) + explorada_fontes [..], ssvc {exploracao, automatizavel, impacto}
    afetados [{fabricante, produto, nome, intervalos [..], cpes [..], ecosistema, pacote}]
    palavras     texto para comparar com os produtos do inventário quando não há produtos estruturados

Fontes e porquê:
  CVE List (CVEProject/cvelistV5, deltaLog)  o registo oficial, com os produtos e versões que o fabricante
                                             declarou e o enriquecimento da CISA (Vulnrichment: SSVC, CVSS);
                                             não depende da NVD, que desde abril de 2026 só enriquece uma parte
  EUVD (ENISA)                               base europeia prevista na NIS2: exploradas segundo os CSIRT da UE
  GitHub Advisories                          bibliotecas e pacotes open source (com intervalos de versões)
  KEV (CISA)                                 o que está a ser explorado; uma entrada nova é sempre notícia
  RSS de fabricantes e CERTs                 Microsoft, Fortinet, Cisco, Palo Alto, CERT-EU, Ubuntu…: chegam
                                             muitas vezes antes do registo CVE ter os produtos preenchidos
"""

from __future__ import annotations

import hashlib
import logging
import re
from datetime import UTC, datetime
from typing import Any

import requests
from lxml import etree

from vulnflux.inventario.modelo import fabricante, produto
from vulnflux.radar import versoes

log = logging.getLogger(__name__)

TIMEOUT = (10, 60)
UA = "Adamastor-SOC-radar/1 (+https://github.com/ricardodomingues10/adamastor-soc)"
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
MAX_RESPOSTA = 60 * 1024 * 1024


class ErroFonte(RuntimeError):
    pass


def severidade(cvss: float | None, texto: str = "") -> str:
    t = (texto or "").lower()
    if t in ("critical", "critica", "crítica"):
        return "critica"
    if t in ("high", "alta", "important"):
        return "alta"
    if t in ("medium", "moderate", "media", "média"):
        return "media"
    if t in ("low", "baixa"):
        return "baixa"
    if cvss is None:
        return ""
    return "critica" if cvss >= 9 else "alta" if cvss >= 7 else "media" if cvss >= 4 else "baixa"


def data_iso(valor: Any) -> str:
    if not valor:
        return ""
    s = str(valor).strip()
    for fmt in (
        "%Y-%m-%dT%H:%M:%S.%fZ",
        "%Y-%m-%dT%H:%M:%SZ",
        "%Y-%m-%dT%H:%M:%S.%f",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d",
        "%b %d, %Y, %I:%M:%S %p",
        "%a, %d %b %Y %H:%M:%S %z",
        "%a, %d %b %Y %H:%M:%S %Z",
        "%Y-%m-%dT%H:%M:%S%z",
    ):
        try:
            d = datetime.strptime(s, fmt)
            return (d if d.tzinfo else d.replace(tzinfo=UTC)).astimezone(UTC).isoformat()
        except ValueError:
            continue
    try:
        d = datetime.fromisoformat(s.replace("Z", "+00:00"))
        return (d if d.tzinfo else d.replace(tzinfo=UTC)).astimezone(UTC).isoformat()
    except ValueError:
        return ""


def _get(http: requests.Session, url: str, **kw: Any) -> requests.Response:
    try:
        r = http.get(url, timeout=TIMEOUT, headers={"User-Agent": UA, **kw.pop("headers", {})}, **kw)
    except requests.RequestException as exc:
        raise ErroFonte(f"{url.split('/')[2]} inacessível: {exc.__class__.__name__}") from exc
    if r.status_code == 304:
        return r
    if r.status_code != 200:
        raise ErroFonte(f"{url.split('/')[2]}: HTTP {r.status_code}")
    if len(r.content) > MAX_RESPOSTA:
        raise ErroFonte(f"{url.split('/')[2]}: resposta demasiado grande")
    return r


def aviso_base(aid: str, **kw: Any) -> dict[str, Any]:
    a: dict[str, Any] = {
        "id": aid,
        "titulo": "",
        "resumo": "",
        "publicado": "",
        "atualizado": "",
        "aliases": [],
        "fontes": {},
        "cvss": None,
        "cvss_versao": "",
        "severidade": "",
        "cwe": [],
        "explorada": False,
        "explorada_fontes": [],
        "ssvc": {},
        "afetados": [],
        "palavras": "",
        "rejeitado": False,
    }
    a.update(kw)
    return a


# ---------------------------------------------------------------------------- CVE List (JSON 5)
def de_cve5(rec: dict[str, Any]) -> dict[str, Any] | None:
    meta = rec.get("cveMetadata") or {}
    cid = str(meta.get("cveId") or "").upper()
    if not CVE_RE.fullmatch(cid):
        return None
    cont = rec.get("containers") or {}
    cna = cont.get("cna") or {}
    adps = cont.get("adp") or []
    desc = next((d.get("value") for d in cna.get("descriptions") or [] if str(d.get("lang", "")).startswith("en")), "")
    desc = desc or next((d.get("value") for d in cna.get("descriptions") or []), "") or ""
    if meta.get("state") == "REJECTED":
        desc = next((d.get("value") for d in cna.get("rejectedReasons") or []), desc) or "Rejeitado"
    cvss, versao, sev = None, "", ""
    for m in [*(cna.get("metrics") or []), *[x for a in adps for x in (a.get("metrics") or [])]]:
        for k in ("cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0"):
            if k in m and isinstance(m[k], dict) and m[k].get("baseScore") is not None:
                try:
                    score = float(m[k]["baseScore"])
                except (TypeError, ValueError):
                    continue
                if cvss is None:
                    cvss, versao, sev = score, k.replace("cvssV", "").replace("_", "."), m[k].get("baseSeverity") or ""
    ssvc: dict[str, str] = {}
    for a in adps:
        for m in a.get("metrics") or []:
            other = m.get("other") or {}
            if other.get("type") == "ssvc":
                for opt in (other.get("content") or {}).get("options") or []:
                    for k, v in opt.items():
                        ssvc[
                            {
                                "Exploitation": "exploracao",
                                "Automatable": "automatizavel",
                                "Technical Impact": "impacto",
                            }.get(k, k)
                        ] = str(v).lower()
    afetados = []
    for src in [cna, *adps]:
        for af in src.get("affected") or []:
            ven, prod = str(af.get("vendor") or ""), str(af.get("product") or af.get("packageName") or "")
            if not prod or prod.lower() in ("n/a", "unknown"):
                continue
            ivs = versoes.de_cve5(af.get("versions") or [])
            todas = (af.get("defaultStatus") == "affected") and not ivs
            afetados.append(
                {
                    "fabricante": fabricante(ven),
                    "produto": produto(prod),
                    "nome": f"{ven} {prod}".strip(),
                    "intervalos": ivs,
                    "todas": todas,
                    "cpes": [str(c) for c in af.get("cpes") or []][:20],
                    "ecosistema": str(af.get("collectionURL") or ""),
                    "pacote": str(af.get("packageName") or ""),
                }
            )
    cwe = []
    for pt in cna.get("problemTypes") or []:
        for d in pt.get("descriptions") or []:
            if d.get("cweId") and d["cweId"] not in cwe:
                cwe.append(d["cweId"])
    return aviso_base(
        cid,
        titulo=str(cna.get("title") or "")[:300] or desc[:160],
        resumo=desc[:1200],
        publicado=data_iso(meta.get("datePublished")),
        atualizado=data_iso(meta.get("dateUpdated")),
        fontes={"CVE List": f"https://www.cve.org/CVERecord?id={cid}"},
        cvss=cvss,
        cvss_versao=versao,
        severidade=severidade(cvss, sev),
        cwe=cwe[:5],
        ssvc=ssvc,
        explorada=ssvc.get("exploracao") == "active",
        explorada_fontes=["CISA (SSVC)"] if ssvc.get("exploracao") == "active" else [],
        afetados=afetados[:60],
        rejeitado=meta.get("state") == "REJECTED",
        cna=str(meta.get("assignerShortName") or ""),
    )


def cvelist_delta(http: requests.Session, url: str, desde: str) -> tuple[list[str], str]:
    """deltaLog.json → (ids novos ou atualizados depois de `desde`, fetchTime mais recente)."""
    r = _get(http, url)
    try:
        log_ = r.json()
    except ValueError as exc:
        raise ErroFonte("deltaLog.json inválido") from exc
    ids: list[str] = []
    ultimo = desde
    for entrada in sorted(log_ if isinstance(log_, list) else [], key=lambda e: str(e.get("fetchTime") or "")):
        ft = str(entrada.get("fetchTime") or "")
        if desde and ft <= desde:
            continue
        ultimo = max(ultimo, ft)
        for k in ("new", "updated"):
            for item in entrada.get(k) or []:
                cid = str(item.get("cveId") or "").upper()
                if CVE_RE.fullmatch(cid) and cid not in ids:
                    ids.append(cid)
    return ids, ultimo


def url_registo(cid: str) -> str:
    """CVE-2026-12345 → caminho no repositório cvelistV5 (cves/2026/12xxx/CVE-2026-12345.json)."""
    _, ano, num = cid.split("-")
    grupo = f"{num[:-3]}xxx" if len(num) > 3 else "0xxx"
    return f"https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{ano}/{grupo}/{cid}.json"


def cve_registo(http: requests.Session, cid: str, api: str = "") -> dict[str, Any] | None:
    """Um registo CVE: primeiro a API do CVE (cveawg), depois o repositório no GitHub."""
    for url in ([f"{api.rstrip('/')}/{cid}"] if api else []) + [url_registo(cid)]:
        try:
            r = _get(http, url)
            return de_cve5(r.json())
        except (ErroFonte, ValueError):
            continue
    return None


# ---------------------------------------------------------------------------- EUVD (ENISA)
def _linhas(v: Any) -> list[str]:
    if isinstance(v, list):
        return [str(x).strip() for x in v if str(x).strip()]
    return [x.strip() for x in str(v or "").splitlines() if x.strip()]


def de_euvd(item: dict[str, Any], explorada: bool = False) -> dict[str, Any] | None:
    eid = str(item.get("id") or "")
    aliases = _linhas(item.get("aliases"))
    cve = next((a.upper() for a in aliases if CVE_RE.fullmatch(a.strip())), "")
    aid = cve or eid
    if not aid:
        return None
    try:
        cvss = float(item.get("baseScore")) if item.get("baseScore") not in (None, "", -1) else None
    except (TypeError, ValueError):
        cvss = None
    afetados = []
    vendors = [str((v.get("vendor") or {}).get("name") or "") for v in item.get("enisaIdVendor") or []]
    for p in item.get("enisaIdProduct") or []:
        nome = str((p.get("product") or {}).get("name") or "")
        if not nome:
            continue
        ver = str(p.get("product_version") or "")
        ivs = versoes.de_texto(ver) or ([{"igual": ver}] if versoes.chave(ver) else [])
        ven = vendors[0] if len(vendors) == 1 else ""
        afetados.append(
            {
                "fabricante": fabricante(ven),
                "produto": produto(nome),
                "nome": f"{ven} {nome}".strip(),
                "intervalos": ivs,
                "todas": not ivs,
                "cpes": [],
                "ecosistema": "",
                "pacote": "",
            }
        )
    exp = explorada or bool(item.get("exploitedSince"))
    return aviso_base(
        aid,
        titulo=str(item.get("description") or "")[:160],
        resumo=str(item.get("description") or "")[:1200],
        publicado=data_iso(item.get("datePublished")),
        atualizado=data_iso(item.get("dateUpdated")),
        aliases=[a for a in [eid, *aliases] if a and a.upper() != aid][:10],
        fontes={"EUVD": f"https://euvd.enisa.europa.eu/vulnerability/{eid}" if eid else "https://euvd.enisa.europa.eu"},
        cvss=cvss,
        cvss_versao=str(item.get("baseScoreVersion") or ""),
        severidade=severidade(cvss),
        explorada=exp,
        explorada_fontes=["EUVD (ENISA)"] if exp else [],
        afetados=afetados[:30],
        palavras=" ".join(vendors),
    )


def euvd(http: requests.Session, base: str, desde: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    base = base.rstrip("/")
    r = _get(http, f"{base}/exploitedvulnerabilities")
    for item in _itens(r):
        a = de_euvd(item, explorada=True)
        if a:
            out.append(a)
    data = (desde or datetime.now(UTC).isoformat())[:10]
    # A pesquisa chama-se /search na API atual e /vulnerabilities na primeira versão: tenta-se uma e, se falhar,
    # a outra (a ENISA mudou o nome sem aviso; uma só delas deixava a fonte a dar erro).
    caminho = ""
    for pagina in range(5):
        params = {"fromDate": data, "size": 100, "page": pagina}
        if not caminho:
            erros = []
            for c in ("search", "vulnerabilities"):
                try:
                    r = _get(http, f"{base}/{c}", params=params)
                    caminho = c
                    break
                except ErroFonte as exc:
                    erros.append(f"/{c}: {exc}")
            else:
                raise ErroFonte("EUVD sem pesquisa (" + "; ".join(erros) + ")")
        else:
            r = _get(http, f"{base}/{caminho}", params=params)
        itens = _itens(r)
        for item in itens:
            a = de_euvd(item)
            if a:
                out.append(a)
        if len(itens) < 100:
            break
    return out


def _itens(r: requests.Response) -> list[dict[str, Any]]:
    try:
        data = r.json()
    except ValueError as exc:
        raise ErroFonte("resposta EUVD inválida") from exc
    if isinstance(data, dict):
        data = data.get("items") or data.get("content") or []
    return [d for d in data if isinstance(d, dict)]


# ---------------------------------------------------------------------------- GitHub Advisories
def de_ghsa(item: dict[str, Any]) -> dict[str, Any] | None:
    gid = str(item.get("ghsa_id") or "")
    cve = str(item.get("cve_id") or "").upper()
    aid = cve if CVE_RE.fullmatch(cve) else gid
    if not aid or item.get("withdrawn_at"):
        return None
    cvss = None
    c = item.get("cvss") or {}
    if isinstance(c, dict) and c.get("score") is not None:
        try:
            cvss = float(c["score"])
        except (TypeError, ValueError):
            cvss = None
    afetados = []
    for v in item.get("vulnerabilities") or []:
        pkg = v.get("package") or {}
        nome = str(pkg.get("name") or "")
        if not nome:
            continue
        ivs = versoes.de_texto(str(v.get("vulnerable_version_range") or ""))
        afetados.append(
            {
                "fabricante": "",
                "produto": produto(nome.split("/")[-1].split(":")[-1]),
                "nome": nome,
                "intervalos": ivs,
                "todas": not ivs,
                "cpes": [],
                "ecosistema": str(pkg.get("ecosystem") or ""),
                "pacote": nome,
                "corrigido": str(v.get("first_patched_version") or ""),
            }
        )
    epss = item.get("epss") or []
    return aviso_base(
        aid,
        titulo=str(item.get("summary") or "")[:300],
        resumo=str(item.get("description") or item.get("summary") or "")[:1200],
        publicado=data_iso(item.get("published_at")),
        atualizado=data_iso(item.get("updated_at")),
        aliases=[gid] if gid and gid != aid else [],
        fontes={"GitHub": str(item.get("html_url") or f"https://github.com/advisories/{gid}")},
        cvss=cvss,
        severidade=severidade(cvss, str(item.get("severity") or "")),
        cwe=[str(w.get("cwe_id")) for w in item.get("cwes") or [] if w.get("cwe_id")][:5],
        afetados=afetados[:30],
        epss_github=(epss[0] if isinstance(epss, list) and epss else None),
    )


def github(http: requests.Session, url: str, desde: str, token: str = "") -> list[dict[str, Any]]:
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    params: dict[str, Any] = {"type": "reviewed", "per_page": 100, "sort": "updated", "direction": "desc"}
    if desde:
        params["updated"] = f">={desde[:19]}"
    out = []
    for _ in range(5):
        r = _get(http, url, params=params, headers=headers)
        itens = r.json() if isinstance(r.json(), list) else []
        out += [a for a in (de_ghsa(i) for i in itens) if a]
        nxt = re.search(r'<([^>]+)>;\s*rel="next"', r.headers.get("Link", ""))
        if not nxt or len(itens) < 100:
            break
        url, params = nxt.group(1), {}
    return out


# ---------------------------------------------------------------------------- KEV
def de_kev(v: dict[str, Any], url: str) -> dict[str, Any] | None:
    cid = str(v.get("cveID") or "").upper()
    if not CVE_RE.fullmatch(cid):
        return None
    ven, prod = str(v.get("vendorProject") or ""), str(v.get("product") or "")
    return aviso_base(
        cid,
        titulo=str(v.get("vulnerabilityName") or "")[:300],
        resumo=str(v.get("shortDescription") or "")[:1200],
        publicado=data_iso(v.get("dateAdded")),
        atualizado=data_iso(v.get("dateAdded")),
        fontes={"KEV (CISA)": url},
        explorada=True,
        explorada_fontes=["KEV (CISA)"],
        afetados=[
            {
                "fabricante": fabricante(ven),
                "produto": produto(prod),
                "nome": f"{ven} {prod}".strip(),
                "intervalos": [],
                "todas": True,
                "cpes": [],
                "ecosistema": "",
                "pacote": "",
            }
        ],
        kev_data=str(v.get("dateAdded") or ""),
        kev_prazo=str(v.get("dueDate") or ""),
        ransomware=str(v.get("knownRansomwareCampaignUse") or "").lower() == "known",
        acao=str(v.get("requiredAction") or "")[:300],
    )


def kev(http: requests.Session, url: str, desde: str, cache: dict[str, str] | None = None) -> list[dict[str, Any]]:
    """Catálogo KEV (pedido condicional: só se descarrega quando muda). `cache` guarda o ETag/Last-Modified."""
    cache = cache if cache is not None else {}
    headers = {}
    if cache.get("etag"):
        headers["If-None-Match"] = cache["etag"]
    if cache.get("modificado"):
        headers["If-Modified-Since"] = cache["modificado"]
    r = _get(http, url, headers=headers)
    if r.status_code == 304:
        return []
    cache["etag"] = r.headers.get("ETag", "")
    cache["modificado"] = r.headers.get("Last-Modified", "")
    try:
        data = r.json()
    except ValueError as exc:
        raise ErroFonte("catálogo KEV inválido") from exc
    limite = (desde or "")[:10]
    return [
        a
        for a in (de_kev(v, url) for v in data.get("vulnerabilities") or [] if str(v.get("dateAdded") or "") >= limite)
        if a
    ]


# ---------------------------------------------------------------------------- RSS / Atom
def rss_lista(valor: str) -> list[tuple[str, str]]:
    out = []
    for parte in re.split(r"[;\n]+", valor or ""):
        nome, sep, url = parte.partition("=")
        if sep and nome.strip() and url.strip().startswith("https://"):
            out.append((nome.strip()[:40], url.strip()))
    return out


def rss(http: requests.Session, nome: str, url: str, desde: str) -> list[dict[str, Any]]:
    r = _get(http, url)
    try:
        parser = etree.XMLParser(resolve_entities=False, no_network=True, huge_tree=False)
        root = etree.fromstring(r.content, parser=parser)
    except etree.XMLSyntaxError as exc:
        raise ErroFonte(f"{nome}: RSS inválido") from exc
    atom = "{http://www.w3.org/2005/Atom}"
    itens = root.findall(".//item") or root.findall(f".//{atom}entry")
    out = []
    for it in itens[:100]:

        def txt(*tags: str, it: Any = it) -> str:
            for t in tags:
                el = it.find(t)
                if el is not None:
                    if el.text and el.text.strip():
                        return el.text.strip()
                    if el.get("href"):
                        return el.get("href")
            return ""

        titulo = txt("title", f"{atom}title")
        link = txt("link", f"{atom}link", "guid")
        resumo = re.sub(r"<[^>]+>", " ", txt("description", f"{atom}summary", f"{atom}content"))
        resumo = re.sub(r"\s+", " ", resumo).strip()
        quando = data_iso(
            txt("pubDate", f"{atom}updated", f"{atom}published", "{http://purl.org/dc/elements/1.1/}date")
        )
        if desde and quando and quando < desde:
            continue
        cves = list(dict.fromkeys(c.upper() for c in CVE_RE.findall(f"{titulo} {resumo}")))
        base = {
            "titulo": titulo[:300],
            "resumo": resumo[:1200],
            "publicado": quando,
            "atualizado": quando,
            "fontes": {nome: link or url},
            "palavras": f"{nome} {titulo}",
            "fabricante_rss": fabricante(nome),
        }
        if cves:
            for c in cves[:20]:
                out.append(aviso_base(c, **base, so_referencia=True))
        else:
            hid = hashlib.sha1((link or titulo).encode(), usedforsecurity=False).hexdigest()[:12]
            out.append(aviso_base(f"rss:{hid}", **base))
    return out
