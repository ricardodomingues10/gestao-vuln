"""Vulnerabilidades já conhecidas do que temos (Radar → Já conhecidas).

O radar vê o que sai de novo (cursores por fonte). Isto vê o resto: o que já existia e afeta o software e os
sistemas do inventário. A pergunta é feita ao contrário, por produto e versão, e só se guarda o resultado:

    1. KEV (CISA)       o catálogo inteiro (pequeno, pedido condicional) contra todo o inventário; os
                        candidatos ganham as versões afetadas do registo CVE (CVE List) para confirmar
       Fim de suporte   endoflife.date, uma consulta por produto (Windows Server, RHEL, SQL Server, Tomcat…)
    2. NVD por CPE      software em execução fora dos pacotes da distribuição (IIS, SQL Server, Tomcat,
                        Oracle…): uma consulta por produto, as versões avaliadas aqui
    3. Red Hat (OSV)    pacotes RPM dos servidores RHEL: os avisos RHSA que a Red Hat publica no OSV, por
                        ecossistema (Red Hat:enterprise_linux:8::baseos…) e versão exata do pacote

    produtos.py   inventário → plano de pesquisas (produtos distintos, mapa nome → CPE / endoflife.date)
    fontes.py     um pedido por função, todos com a sessão HTTP recebida (requests ou a ponte do n8n)
    servico.py    corre os passos, guarda as correspondências e o estado que a página mostra

Para passar a correr pelo n8n: a sonda já está registada na ponte (tarefa "conhecidas"); falta o workflow
(como o do radar) e o automatismo que chama `servico.executar` com `ponte.processar_com`.
"""
