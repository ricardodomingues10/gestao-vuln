"""Microsoft Defender for Endpoint, lido só para os servidores registados em Hosts.

Os dados do Defender ficam à parte dos da CMDB (estado "defender.*"): nenhuma fonte escreve por cima da outra,
e a comparação entre as duas é calculada quando se mostra. Só leitura: a aplicação no Entra ID tem apenas
Machine.Read.All, Software.Read.All e Vulnerability.Read.All, e o Defender é lido na cloud da Microsoft, sem
nunca contactar os servidores.
"""
