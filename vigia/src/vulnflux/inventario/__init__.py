"""Inventário: o que a organização tem, juntado de várias fontes.

Cada fonte (CMDB, Defender, vCenter, AD, ficheiros, o próprio Vigia) entrega observações; a reconciliação
junta as observações do mesmo equipamento num ativo, aponta as lacunas entre fontes (sem EDR, fora da CMDB,
na CMDB sem sinal técnico, sistema operativo desatualizado) e propõe as correções para a CMDB.

    modelo.py          Observação (o que uma fonte diz) e normalização de nomes, IPs, fabricantes
    conectores/        uma fonte por ficheiro; todas devolvem observações
    reconciliar.py     observações → ativos, lacunas e propostas
    candidatos.py      nomes dos certificados → alvos para o WPScan e o Greenbone
    servico.py         recolha (todas as fontes ou uma), guardar, ler, exportar
"""
