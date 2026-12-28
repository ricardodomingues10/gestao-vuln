"""Servidores: saúde, hardening, pacotes (SBOM), Lynis e atualizações, pelo agente do Adamastor SOC.

O Vigia nunca entra nos servidores: o agente instalado em cada um liga ao Vigia por HTTPS, com um token
próprio, manda os relatórios e aplica as atualizações que o Vigia autorizar (e o servidor permitir).

agent.py      tokens, instalador do agente, receção de relatórios e de atualizações, agentes em silêncio
scripts/      agente.sh (o agente), collect.sh (só leitura) e patch.sh (aplicar atualizações)
checks.py     da saída da recolha ao relatório (saúde, hardening com pontuação, atualizações)
findings.py   relatório → findings do DefectDojo (hardening falhado e atualizações de segurança)
job.py        avaliação e importação no DefectDojo (execuções como as outras)
cycles.py     ciclos de atualização por anéis 0 → 3, com observação entre anéis e aprovação no 3
"""
