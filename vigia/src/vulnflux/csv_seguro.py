"""CSV que se pode abrir no Excel sem correr fórmulas.

Os valores vêm de fontes que não controlamos (CMDB, AD, Defender, títulos dos scans): uma célula que comece por
=, +, -, @, tabulação ou CR é lida como fórmula pelo Excel e pelo LibreOffice («CSV injection»), e pode chamar
outros programas ou levar dados para fora. Essas células ganham um apóstrofo à frente (recomendação da OWASP).
"""

from __future__ import annotations

import csv
from typing import Any

_PERIGOSOS = ("=", "+", "-", "@", "\t", "\r")


def celula(v: Any) -> Any:
    if isinstance(v, str) and v.startswith(_PERIGOSOS):
        return "'" + v
    return v


class Escritor:
    """csv.writer com as células neutralizadas."""

    def __init__(self, f: Any, **kw: Any) -> None:
        self._w = csv.writer(f, **kw)

    def writerow(self, linha: list[Any]) -> Any:
        return self._w.writerow([celula(v) for v in linha])

    def writerows(self, linhas: list[list[Any]]) -> None:
        for linha in linhas:
            self.writerow(linha)


class EscritorDict:
    """csv.DictWriter com as células neutralizadas."""

    def __init__(self, f: Any, fieldnames: list[str], **kw: Any) -> None:
        self._w = csv.DictWriter(f, fieldnames=fieldnames, **kw)

    def writeheader(self) -> Any:
        return self._w.writeheader()

    def writerows(self, linhas: list[dict[str, Any]]) -> None:
        self._w.writerows([{k: celula(v) for k, v in r.items()} for r in linhas])
