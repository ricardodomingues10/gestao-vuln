# gestao-vuln

Ambiente de **testes** de gestão de vulnerabilidades com três ferramentas:

| Ferramenta | Papel | Porta |
| --- | --- | --- |
| **Vigia** | inventário da CMDB, hosts, radar de avisos, prioridades; os botões pedem o trabalho ao n8n | 8080 |
| **n8n** | orquestra: agenda, lê a CMDB e os feeds, chama os scanners (WPScan, Greenbone) e devolve ao Vigia | 5678 |
| **DefectDojo** | onde o Vigia importa os findings | 8081 |

O **Greenbone não vem aqui**: usa-se o que já corre no servidor. O Vigia e os scanners falam com o gvmd pelo
socket, montando o volume do projeto do Greenbone (`GVMD_SOCKET_VOLUME`). O **WPScan** vem dentro da imagem do Vigia.

```
            botão / agenda                      CMDB (UCMDB), feeds, sites
 browser ──▶ Vigia ──webhook──▶ n8n ──────────────────────▶ Internet / rede
               ▲                 │ pede scans
               │ resultados      ▼
               └──────────── scanners ──socket──▶ gvmd (Greenbone do servidor)
               │                 └── WPScan
               └──import──▶ DefectDojo
```

> Sem cofre: os segredos (tokens entre o Vigia, o n8n e os scanners, passwords do DefectDojo) são ficheiros em
> `./segredos`, gerados na instalação, e as credenciais externas (Greenbone, UCMDB) ficam no `.env`. Nada disto
> vai para o git. Serve para testar; não é a forma de correr em produção.

## Instalar no servidor

Precisa de Docker com o plugin `compose`, e de o utilizador poder correr `docker` (grupo `docker`).

```bash
git clone git@github.com:ricardodomingues10/gestao-vuln.git
cd gestao-vuln
./scripts/instalar.sh            # na primeira vez cria o .env e pára
nano .env                        # SERVIDOR, Greenbone, UCMDB (ver abaixo)
./scripts/instalar.sh verificar  # Docker, .env e volume do Greenbone, sem mudar nada
./scripts/instalar.sh            # segredos, imagem, workflows, arranque
```

No fim mostra os endereços e onde estão as passwords:

```bash
cat segredos/vigia/vf_admin_password   # Vigia, utilizador admin
cat segredos/dd/dd_admin_password      # DefectDojo, utilizador admin
```

O n8n pede para criar a conta do dono na primeira visita.

Para **atualizar**: `git pull && ./scripts/instalar.sh`. Os segredos gerados mantêm-se e os workflows voltam a ser
gerados e publicados.

### O que preencher no `.env`

| Variável | O quê |
| --- | --- |
| `SERVIDOR` | nome ou IP com que se abre o servidor no browser (links e webhooks do n8n) |
| `DD_URL_PUBLICO` | o DefectDojo como o browser o abre, ex. `http://<servidor>:8081` |
| `GVMD_SOCKET_VOLUME` | volume do socket do gvmd: `docker volume ls \| grep gvmd_socket` |
| `GREENBONE_USER` / `GREENBONE_PASSWORD` | conta do Greenbone (GMP) |
| `VF_UCMDB_URL` | ex. `https://<ucmdb>:8443/ucmdb-server` |
| `UCMDB_USER` / `UCMDB_PASSWORD` | conta só de leitura da UCMDB (a mesma API que o Atalaia usa) |
| `VF_UCMDB_RELATORIOS` | `servidores=<nome da vista ou TQL>` |
| `VF_INVENTARIO_DOMINIO` | domínio para nomes curtos da CMDB (`srv01` → `srv01.<domínio>`) |
| `HTTP_PROXY` / `HTTPS_PROXY` | se o servidor só sai para a Internet por um proxy |

Portas ocupadas no servidor? Mude `VIGIA_PORTA`, `N8N_PORTA` ou `DD_PORTA`. Com `BIND_IP=127.0.0.1` só se chega
pelo próprio servidor (túnel SSH ou um proxy à frente).

## CMDB → hosts → scans

1. **Vigia → Inventário → Recolher**: o n8n entra na UCMDB e traz o relatório.
   - Numa vista organizada em pastas (ex. *Servidores por Ambiente*, com as pastas pelo rótulo de apresentação),
     as pastas não entram como ativos, a pasta de topo (DEV, PRD…) passa a ser o ambiente do servidor e o caminho
     completo aparece no ativo.
   - Se a UCMDB não aceitar o nome da vista pela API, crie um TQL com os mesmos servidores (com `ip_address` e,
     se quiser o cruzamento com avisos, `installed_software` ligados) e use o nome do TQL.
2. **Inventário → Servidores da CMDB → scans**: escolha os servidores e carregue em «Acrescentar aos scans».
   Entram como hosts com o Greenbone ligado e o IP da CMDB como alvo. O WPScan só se marcar a opção.
   Com `VF_INVENTARIO_SERVIDORES_AUTO=true`, entram sozinhos em cada recolha.
3. **Hosts → Greenbone / WPScan**: o botão pede ao n8n; o n8n chama os scanners; o resultado volta ao Vigia, que
   importa no DefectDojo.

## Comandos úteis

```bash
docker compose ps                 # estado
docker compose logs -f vulnflux   # Vigia
docker compose logs -f n8n        # n8n (importação e publicação dos workflows no arranque)
docker compose logs -f scanners   # scans
docker compose down               # parar (os dados ficam nos volumes)
```

## De onde vem o código

`vigia/` é uma cópia do Vigia do Adamastor SOC (o commit está em `vigia/ORIGEM`), com o mesmo Dockerfile.
O `n8n/arrancar.sh` e o `defectdojo/com-segredos.sh` também vêm de lá, sem alterações: leem os segredos de
ficheiros, e aqui esses ficheiros vêm de `./segredos` em vez do cofre.
