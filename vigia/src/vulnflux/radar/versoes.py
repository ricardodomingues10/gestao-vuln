"""Versões e intervalos de versões afetadas, tolerantes aos formatos de cada fabricante.

Compara por partes numéricas e alfanuméricas ("7.2.5" < "7.2.10"; "10.0.17763.1234"; "3.0.11-1~deb12u2";
"2:1.1.1w-0+deb11u1" com época). Não tenta ser exato em tudo: o que não se consegue comparar fica como
"não determinado" e a correspondência passa a "provável" em vez de "confirmado".
"""

from __future__ import annotations

import re
from typing import Any

_PARTES = re.compile(r"(\d+|[a-z]+)")
_VAZIOS = {"", "*", "-", "n/a", "unspecified", "all", "0"}


def chave(v: str) -> tuple[Any, ...] | None:
    s = (v or "").strip().lower()
    if not s or s in ("*", "-", "n/a", "unspecified", "all"):
        return None
    s = s.lstrip("v")
    epoca = 0
    m = re.match(r"^(\d+):(.+)$", s)
    if m:
        epoca, s = int(m.group(1)), m.group(2)
    partes = _PARTES.findall(s)
    if not partes or not partes[0].isdigit():
        return None
    out: list[Any] = [epoca]
    for p in partes:
        # números comparam como números; letras ficam abaixo dos números ("1.0rc1" < "1.0.1")
        out.append((1, int(p)) if p.isdigit() else (0, p))
    return tuple(out)


def comparar(a: str, b: str) -> int | None:
    ka, kb = chave(a), chave(b)
    if ka is None or kb is None:
        return None
    n = max(len(ka), len(kb))
    pa = ka + ((1, 0),) * (n - len(ka))
    pb = kb + ((1, 0),) * (n - len(kb))
    return (pa > pb) - (pa < pb)


def no_intervalo(versao: str, iv: dict[str, Any]) -> bool | None:
    """True/False, ou None quando não se consegue decidir.

    iv: {"igual": "1.2"} | {"desde": "1.0", "ate": "1.4"} (exclusivo) | {"desde": …, "ate_incl": "1.4"}
    """
    if chave(versao) is None:
        return None
    if iv.get("igual"):
        c = comparar(versao, iv["igual"])
        if c is None:
            return None
        return c == 0
    desde = iv.get("desde") or ""
    if desde and desde.strip().lower() not in _VAZIOS:
        c = comparar(versao, desde)
        if c is None:
            return None
        if c < 0:
            return False
    if iv.get("ate"):
        c = comparar(versao, iv["ate"])
        return None if c is None else c < 0
    if iv.get("ate_incl"):
        c = comparar(versao, iv["ate_incl"])
        return None if c is None else c <= 0
    return None if not desde else True


def afetada(versao: str, intervalos: list[dict[str, Any]]) -> bool | None:
    """Afetada por algum intervalo? None se nenhum decidir e algum ficar por decidir."""
    if not intervalos:
        return None
    indecisos = False
    for iv in intervalos:
        r = no_intervalo(versao, iv)
        if r is True:
            return True
        if r is None:
            indecisos = True
    return None if indecisos else False


def de_cve5(versions: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """affected[].versions do CVE JSON 5 → intervalos (só os 'affected')."""
    out = []
    for v in versions or []:
        if (v.get("status") or "affected") != "affected":
            continue
        base = str(v.get("version") or "").strip()
        if v.get("lessThan"):
            out.append({"desde": base, "ate": str(v["lessThan"]).strip()})
        elif v.get("lessThanOrEqual"):
            out.append({"desde": base, "ate_incl": str(v["lessThanOrEqual"]).strip()})
        elif base and base.lower() not in _VAZIOS:
            out.append({"igual": base})
    return out


def de_texto(intervalo: str) -> list[dict[str, Any]]:
    """'>= 1.0.0, < 1.4.2' · '< 2.3' · '= 1.0' · '<= 4.1' (GitHub, OSV) → um intervalo."""
    iv: dict[str, Any] = {}
    for parte in (intervalo or "").split(","):
        m = re.match(r"^\s*(>=|<=|>|<|=)\s*(\S+)\s*$", parte)
        if not m:
            continue
        op, v = m.groups()
        if op in (">=", ">"):
            iv["desde"] = v
        elif op == "<":
            iv["ate"] = v
        elif op == "<=":
            iv["ate_incl"] = v
        else:
            iv["igual"] = v
    return [iv] if iv else []
