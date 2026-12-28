"""Risco de cada par aviso × ativo do radar, com o mesmo modelo das Prioridades (risk/score.py).

Antes, o radar ordenava por "afeta / explorada / confirmados / CVSS / EPSS" e ignorava o ativo: um CVE explorado num
servidor de testes isolado ficava à frente do mesmo CVE num servidor crítico na Internet. Agora cada par tem:

    ameaça      a do aviso (CVSS, EPSS, exploit, KEV), como nos findings
    contexto    exposição × criticidade do ativo
                exposição: a registada no ativo, ou "internet" quando o perímetro vê o nome a resolver para um IP
                           público (a maior das duas); sem nenhuma, "interno" (e o par fica marcado sem contexto)
                criticidade: a da CMDB reconciliada, normalizada ("1 - Critical", "Alta", "High" → crítico/alto…)
    certeza     confirmado 1,0 · provável 0,8 · a rever 0,5 (multiplica o número: uma suspeita pesa menos)
    prazo       descoberta + SLA da prioridade (VF_RISK_SLA_DAYS); o prazo da CISA (KEV) ganha se for antes

As regras do KEV (Internet → P1, DMZ → pelo menos P2) só valem quando a correspondência não é "a rever".
"""

from __future__ import annotations

import ipaddress
import re
from datetime import date, datetime
from typing import Any

from vulnflux.risk import score

FATOR_CERTEZA = {"confirmado": 1.0, "provavel": 0.8, "a_rever": 0.5}
SEVERIDADE = {"critica": "critical", "alta": "high", "media": "medium", "baixa": "low"}
_ORDEM_EXPOSICAO = {"isolado": 0, "interno": 1, "dmz": 2, "internet": 3}

_CRIT = (
    (re.compile(r"\b(critic|crític|critical|mission|vital|tier ?0|tier ?1|1\b)", re.I), "critico"),
    (re.compile(r"\b(high|alt[oa]|elevad|important|tier ?2|2\b)", re.I), "alto"),
    (re.compile(r"\b(medi|médi|moderad|normal|tier ?3|3\b)", re.I), "medio"),
    (re.compile(r"\b(low|baix|minor|tier ?4|4\b|5\b)", re.I), "baixo"),
)
_EXP = (
    (re.compile(r"internet|p[úu]blic|extern|exposed|expost", re.I), "internet"),
    (re.compile(r"dmz|parceir|partner|perimet", re.I), "dmz"),
    (re.compile(r"isolad|segment|air.?gap|offline", re.I), "isolado"),
    (re.compile(r"intern|interno|lan|privad|private", re.I), "interno"),
)


def criticidade(valor: str) -> str:
    """Texto da CMDB → critico | alto | medio | baixo ('' se não se percebe)."""
    v = (valor or "").strip().lower()
    if v in score.CRITICALITY_FACTOR:
        return v
    if re.search(r"\b(n[ãa]o|non|not)\b", v):
        return "baixo"
    for padrao, nome in _CRIT:
        if padrao.search(v):
            return nome
    return ""


def exposicao(valor: str) -> str:
    """Texto livre → internet | dmz | interno | isolado ('' se não se percebe)."""
    v = (valor or "").strip().lower()
    if v in score.EXPOSURE_FACTOR:
        return v
    for padrao, nome in _EXP:
        if padrao.search(v):
            return nome
    return ""


def exposicao_do_perimetro(itens: list[dict[str, Any]]) -> dict[str, str]:
    """Nomes que o perímetro vê a resolver para um IP público → 'internet'.

    A descoberta do perímetro resolve cada host do inventário; um IP público (da organização, de um terceiro ou
    fora das redes registadas) quer dizer que o nome se publica para fora, mesmo que o ativo diga "interno"."""
    out: dict[str, str] = {}
    for it in itens or []:
        for a in it.get("ips") or []:
            try:
                ip = ipaddress.ip_address(a.get("ip", ""))
            except ValueError:
                continue
            if ip.is_global and a.get("tipo") != "interno":
                out[(it.get("nome") or "").lower()] = "internet"
                break
    return out


def _intel(aviso: dict[str, Any]) -> score.Intel:
    prazo = None
    if aviso.get("kev_prazo"):
        try:
            prazo = date.fromisoformat(str(aviso["kev_prazo"])[:10])
        except ValueError:
            prazo = None
    ssvc = aviso.get("ssvc") or {}
    exploits = set(aviso.get("exploits") or [])
    if ssvc.get("exploracao") in ("active", "poc"):
        exploits.add("ssvc-" + ssvc["exploracao"])
    return score.Intel(
        epss=aviso.get("epss"),
        epss_percentile=aviso.get("epss_percentil"),
        kev=bool(aviso.get("kev")),
        kev_due=prazo,
        ransomware=bool(aviso.get("ransomware")),
        exploits=frozenset(exploits),
        automatizavel=ssvc.get("automatizavel", ""),
        impacto=ssvc.get("impacto", ""),
    )


def avaliar(
    aviso: dict[str, Any],
    m: dict[str, Any],
    perimetro: dict[str, str],
    sla: dict[str, int],
    descoberto: str,
) -> dict[str, Any]:
    """Os campos de risco de uma correspondência (para juntar ao dict `m` do radar)."""
    exp_ativo = exposicao(m.get("exposicao") or "")
    exp_per = perimetro.get((m.get("nome") or "").lower(), "")
    exp = max((exp_ativo, exp_per), key=lambda e: _ORDEM_EXPOSICAO.get(e, -1))
    sem_contexto = []
    if not exp:
        exp = "interno"
        sem_contexto.append("exposição")
    crit = criticidade(m.get("criticidade") or "")
    if not crit:
        crit = "medio"
        sem_contexto.append("criticidade")
    certeza = m.get("certeza") or "a_rever"
    intel = _intel(aviso)
    sev = SEVERIDADE.get(aviso.get("severidade") or "", "medium")
    a = score.assess(
        severity=sev,
        cvss=aviso.get("cvss"),
        has_cve=str(aviso.get("id", "")).startswith("CVE-")
        or any(str(x).startswith("CVE-") for x in aviso.get("aliases") or []),
        # uma suspeita ("a rever") não leva as regras do KEV nem da v2: só a ameaça do aviso, a pesar metade
        intel=intel if certeza != "a_rever" else score.Intel(epss=intel.epss, epss_percentile=intel.epss_percentile),
        exposure=exp,
        criticality=crit,
        data_class="",
    )
    if a is None:  # severidade "info"
        return {"risco": 0, "prioridade": "P4", "porque": [], "exposicao_efetiva": exp, "sem_contexto": sem_contexto}
    f = FATOR_CERTEZA.get(certeza, 0.5)
    risco = min(100, round(a.score * f))
    prioridade = score._priority(risco)
    regra = a.parts.get("regra")
    if regra and certeza != "a_rever":
        prioridade = min(prioridade, a.priority)  # "P1" < "P2": a regra do KEV só sobe
    porque = [r for r in a.reasons if not r.startswith("contexto")]
    porque.append(f"contexto {exp} × {crit} = {a.context:.2f}")
    if exp_per and exp_per != exp_ativo:
        porque.append("exposição: o perímetro vê este nome num IP público")
    if f < 1:
        porque.append(f"certeza {certeza.replace('_', ' ')} × {f}")
    try:
        d0 = datetime.fromisoformat(descoberto).date()
    except ValueError:
        d0 = date.today()
    prazo = score.remediation_date(d0, prioridade, sla, intel.kev_due if certeza != "a_rever" else None)
    return {
        "risco": risco,
        "prioridade": prioridade,
        "porque": porque,
        "exposicao_efetiva": exp,
        "criticidade_efetiva": crit,
        "sem_contexto": sem_contexto,
        "descoberto": descoberto,
        "prazo": prazo.isoformat(),
    }
