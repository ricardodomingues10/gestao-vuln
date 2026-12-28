"""Radar de vulnerabilidades: o que sai todos os dias, de todas as fontes, e se toca no que temos.

fontes.py          CVE List oficial (deltaLog), EUVD (ENISA), GitHub Advisories, avisos RSS de fabricantes
                   e CERTs, catálogo KEV; tudo normalizado no mesmo formato de aviso
versoes.py         comparação de versões e intervalos (affected/lessThan/lessThanOrEqual, "< 1.2, >= 1.0")
correspondencia.py aviso × inventário → ativos afetados, com o grau de certeza
servico.py         ronda periódica, junção dos avisos, enriquecimento (EPSS, exploits), alertas, consulta
"""
