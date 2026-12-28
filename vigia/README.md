# Adamastor SOC

> *"Eu sou aquele oculto e grande Cabo / A quem chamais vós outros Tormentório"*: Os Lusíadas, Canto V.

O Adamastor é o gigante que guarda o Cabo das Tormentas; este SOC guarda a organização. Lista tudo,
liga as fontes e corre os testes sozinho. As pessoas veem os painéis e os indicadores e decidem.

| Componente | O que faz |
|---|---|
| **Portal SOC** (`portal/`) | estado de todos os serviços, mapa das funções SOC, automatismos, ligar um serviço com URL + chave |
| **VulnFlux** (este diretório) | WPScan e Greenbone → DefectDojo, prioridade por risco, servidores por agente sem SSH (saúde, hardening, SBOM, Lynis, atualizações por anéis) |
| **DefectDojo** | todos os findings, prazos e prioridades |
| **Greenbone** | scanner de rede, controlado pelo VulnFlux |
| **Atalaia Cert** ([certs-watch](https://github.com/ricardodomingues10/certs-watch)) | certificados, Certificate Transparency, pedidos no sistema de tickets do cliente |

A estrutura completa, o que corre sozinho e quando, como ligar coisas novas e o modelo de segurança
estão em **[docs/ARQUITETURA.md](docs/ARQUITETURA.md)**.

---

## VulnFlux

Orquestrador de scans de vulnerabilidades para os sites WordPress, hosts e servidores da organização.
Junta **WPScan** e **Greenbone/OpenVAS**, envia os resultados para o **DefectDojo** e mostra
numa única página web o que correu, o que falhou e porquê.

![Painel](docs/painel.png)

## O que faz

- **Gestão de hosts pela web**: adicionar, editar, desativar ou importar uma lista colada. Não há base de dados; o estado fica em ficheiros JSON.
- **WPScan diário com rotação de hosts e de chaves**: em cada lote analisa os N hosts com a tentativa mais antiga. Usa várias chaves da API, escolhe sempre a que tem mais pedidos restantes e, se uma esgotar a meio de um scan, repete com a seguinte.
- **Greenbone on-demand**: liga a stack, espera que os feeds estejam carregados, analisa e desliga.
- **Um product por host no DefectDojo**, com um test por fonte. Os findings do WPScan e do Greenbone ficam juntos sem se fecharem uns aos outros.
- **Nada é importado sem validação**: scans vazios, interrompidos, sem dados da API ou com uma queda abrupta de findings nunca fecham findings reais.
- **Visibilidade total**: matriz host × fonte, linha temporal de passos por execução, erros agrupados por causa e artefactos brutos para download.
- **Prioridade por risco sem o DefectDojo Pro**: todos os dias cruza cada CVE com o catálogo KEV da CISA, o EPSS e os exploits públicos (Exploit-DB, Metasploit, Nuclei), junta a exposição e a criticidade do host e escreve no DefectDojo uma prioridade P1–P4 com data de correção.
- **Portal SOC** (serviço à parte, em `portal/`): uma página com todos os serviços do SOC, as ligações entre eles, erros, versões desatualizadas e a idade de cada lista/feed.

## Arquitetura

```
                 ┌──────────────────────── VulnFlux (container) ────────────────────────┐
  Browser ──────▶│  Web (FastAPI + HTMX)   Motor (agendador + 2 filas)   Estado (JSON)    │
                 │        │                      │                                        │
                 │        ▼                      ▼                                        │
                 │  Hosts ──▶ Coletores ──▶ Validação ──▶ Normalização ──▶ Gate ──▶ Import ─┼──▶ DefectDojo
                 └───────────────┬───────────────┬────────────────────────────────────────┘
                                 │               │
                         WPScan CLI + API     GMP (socket) + gb-ctl (SSH restrito)
                                                 │
                                          Greenbone on-demand
```

| Componente | Ficheiro |
|---|---|
| Configuração (`VF_*`) | `src/vulnflux/config.py` |
| Armazenamento em ficheiros | `src/vulnflux/store.py` |
| Validação de hosts | `src/vulnflux/hosts.py` |
| WPScan (CLI, validação, quota) | `src/vulnflux/collectors/wpscan.py` |
| WPScan → Generic Findings | `src/vulnflux/converters/wpscan_generic.py` |
| Greenbone (GMP, prontidão, ciclo de vida) | `src/vulnflux/greenbone/` |
| Gates | `src/vulnflux/gates.py` |
| DefectDojo | `src/vulnflux/defectdojo.py` |
| Pipelines | `src/vulnflux/pipeline.py` |
| Agendamento e filas | `src/vulnflux/engine.py` |
| Interface web | `src/vulnflux/web/` |
| Prioridade por risco (feeds, modelo, DefectDojo) | `src/vulnflux/risk/` |
| Estado para o Portal SOC (`/api/status`) | `src/vulnflux/status.py` |
| Eventos para pessoas e SIEM, exposição (`/api/exposure`) | `src/vulnflux/events.py` |
| Descoberta de portas (sonda nmap) | `src/vulnflux/greenbone/discovery.py`, `deploy/sonda/` |
| Backups (cifrados com age em produção) | `deploy/backup/`, `./scripts/lab.sh backup` |
| Serviços do SOC (modo local, externo, desligado) | `deploy/servicos/`, `scripts/lib/servicos.sh` |
| Entrada única (Entra ID pela entrada) | `deploy/identidade/`, `src/vulnflux/web/identidade.py` |
| Instalação em produção | `scripts/lib/instalar.sh`, [docs/producao.md](docs/producao.md) |
| Inventário (UCMDB, Defender, vCenter, AD, ficheiros) e correções para a CMDB | `src/vulnflux/inventario/`, [docs/inventario-radar.md](docs/inventario-radar.md) |
| Radar de vulnerabilidades (CVE List, KEV, EUVD, GitHub, RSS) × inventário | `src/vulnflux/radar/` |
| Pacotes dos servidores × OSV | `src/vulnflux/servers/osv.py` |
| Automatismos: o n8n trabalha (ponte, saída pelo nginx, serviço de scanners), o Vigia guarda e importa | `src/vulnflux/{automatismos,n8n_workflows,ponte,scanners,saida}.py`, `deploy/n8n/`, `deploy/saida/`, [docs/automatismos.md](docs/automatismos.md) |
| Mapa da infraestrutura (gerado do compose) | `docs/infra/` |
| Portal SOC (serviço separado) | `portal/` |
| Greenbone sem UI + gb-ctl | `deploy/greenbone/` |

## Arranque rápido

```bash
git clone https://github.com/ricardodomingues10/adamastor-soc && cd adamastor-soc
cp .env.example .env && chmod 600 .env
# preencher no mínimo: VF_ADMIN_PASSWORD, VF_DD_URL, VF_DD_TOKEN, VF_WPSCAN_API_TOKENS
docker compose pull        # imagem pronta, publicada pelo CI em ghcr.io
docker compose up -d
```

Para construir localmente, usa `docker compose up -d --build`. O build precisa de acesso
ao apt do Debian, ao PyPI e ao RubyGems.

### Laboratório completo (WSL / portátil)

Um único comando constrói e arranca **VulnFlux + Greenbone + DefectDojo**. O token da API
do DefectDojo é obtido automaticamente e o utilizador GMP é criado no arranque do gvmd.

```bash
git clone https://github.com/ricardodomingues10/adamastor-soc && cd adamastor-soc
./scripts/lab.sh up        # 1.ª vez: cria o cofre de segredos, mostra a chave de abertura e arranca tudo
./scripts/lab.sh cofre definir vigia wpscan_api_tokens   # opcional: chaves da API WPScan
./scripts/lab.sh status    # serviços, URLs, progresso dos feeds
```

As passwords e tokens vivem num cofre (OpenBao) e chegam aos serviços em memória; o `.env.lab` só
tem configuração. Guarda a chave de abertura e a password do operador no teu gestor de passwords:
são pedidas quando o cofre arranca. Ver [docs/cofre.md](docs/cofre.md).

Todas as interfaces também têm nome e HTTPS pela entrada (nginx): `https://portal.soc.internal`,
`vigia.`, `dojo.`, `vault.`, `cofre.`, `atalaia.`, com o certificado no cofre e verificado pelo Atalaia.
Ver [docs/entrada.md](docs/entrada.md). O Vaultwarden do SOC guarda a password do operador, a chave do
cofre e os acessos (`./scripts/lab.sh vaultwarden conta`).

A base de conhecimento (BookStack, com a documentação operacional num repositório privado, e o site
MkDocs com a referência gerada pelo Adamastor) arranca com `./scripts/lab.sh biblioteca up`. Ver
[docs/biblioteca.md](docs/biblioteca.md).

Instalar em produção (pergunta que serviços montar e liga os que estão noutras máquinas):
[docs/producao.md](docs/producao.md). Login do Entra ID com MFA: [docs/identidade.md](docs/identidade.md).
O que cada comando do lab.sh faz por baixo: [docs/lab-sh.md](docs/lab-sh.md). Cada serviço tem um
manifesto em [deploy/servicos](deploy/servicos/README.md) e um modo: **local**,
**externo** (noutra máquina, o SOC só lhe fala por URL e token) ou **desligado**:

```bash
./scripts/lab.sh servicos                                    # modo, contentores a correr, endereço
./scripts/lab.sh servico defectdojo externo --url https://dojo.exemplo.pt   # pede o token, guarda-o no cofre
./scripts/lab.sh servico defectdojo ligar                    # volta a correr aqui
```

| Serviço | URL | Credenciais |
|---|---|---|
| Portal SOC | http://localhost:8090 | `./scripts/lab.sh creds --mostrar` |
| Vigia | http://localhost:8080 | `./scripts/lab.sh creds --mostrar` |
| DefectDojo | http://localhost:8081 | `./scripts/lab.sh creds --mostrar` |
| Greenbone | sem UI (GMP via socket) | utilizador `orchestrator` |

Requisitos:
- Docker, ou Podman 4.7+ (`VF_ENGINE=podman ./scripts/lab.sh up`; sem Docker instalado, o Podman é
  escolhido sozinho). Com Podman, o compose fala com a API compatível pelo socket
  (`systemctl --user enable --now podman.socket`, ou `sudo systemctl enable --now podman.socket` para rootful).
  O CI corre o laboratório nos dois motores.
- Docker Compose 2.24 ou superior (o `docker-compose` standalone também serve com Podman).
- Cerca de 12 GB de RAM para o WSL. Define em `%UserProfile%\.wslconfig` com `[wsl2] memory=12GB swap=8GB` e corre `wsl --shutdown`.
- Cerca de 25 GB de disco.

No primeiro arranque, o Greenbone demora 30 a 90 minutos a carregar os feeds. O Vigia espera
sozinho pelo gate de prontidão. `./scripts/lab.sh help` mostra todos os comandos agrupados por tarefa
(arrancar, serviços, acessos e segredos, dados, diagnóstico) e [docs/lab-sh.md](docs/lab-sh.md) diz o
que cada um faz por baixo. Os mais usados: `servicos` (o que corre, onde e em que modo), `servico NOME
ligar | desligar | externo`, `creds` (endereços; `--mostrar` com as passwords), `restart` (volta a
arrancar e reconstrói o que mudou no código), `update` (código e imagens; volta atrás sozinho se algo
não arrancar), `backup`, `logs <serviço>`, `gb` (diagnóstico do Greenbone) e `portal`. O Atalaia Cert
(`atalaia up`) é clonado ao lado e só muda de versão com `atalaia atualizar`, que mostra o que muda.
Num `.env.lab` antigo, os segredos passam sozinhos para o cofre no próximo `up` ou `restart`.

No laboratório, o Greenbone fica sempre ligado. O ciclo on-demand com gb-ctl/SSH é só para produção.

### Servidor atrás de proxy ou sem Internet

- **Com proxy:** define `HTTP_PROXY`, `HTTPS_PROXY` e `NO_PROXY` no `.env`. Servem para o build e
  para a execução. O WPScan precisa de chegar a `wpscan.com`, a `data.wpscan.org` e aos sites.
  O `NO_PROXY` tem de incluir o DefectDojo e os destinos internos.
- **Pull da imagem por proxy:** o daemon do Docker precisa do seu próprio proxy, em
  `/etc/systemd/system/docker.service.d/proxy.conf`.
- **Sem acesso ao registo de imagens:** descarrega o artefacto `vulnflux-image` da última
  execução do CI (Actions) noutra máquina e carrega-o no servidor com
  `gunzip -c vulnflux-image.tar.gz | docker load`.

A interface fica em `http://127.0.0.1:8080`. Para a expor, publica-a através do Nginx Proxy
Manager com HTTPS. O cookie de sessão só é enviado por HTTPS (`VF_COOKIE_SECURE=true`).

Com o Greenbone na mesma máquina, segue primeiro o `deploy/greenbone/README.md` e arranca com:

```bash
docker compose -f docker-compose.yml -f docker-compose.greenbone.yml up -d --build
```

## Como funciona

### Pipelines

Cada execução (um host × uma fonte) passa por passos registados com início, fim e detalhe:

| WPScan | Greenbone |
|---|---|
| Preparar (BD de metadados) | Preparar task (target/task `vulnflux:<host>`) |
| Scan (`--format json --no-update`) | Scan (estado e progresso a cada 30 s) |
| Validar | Recolher report (XML) |
| Converter (Generic Findings) | Validar |
| Gate | Gate |
| Importar no DefectDojo | Importar no DefectDojo |

### O que bloqueia um import

| Situação | Tipo de erro |
|---|---|
| WPScan sem JSON, exit code diferente de 0/5, `scan_aborted` | Dados / Permanente |
| API do WPScan com erro, sem resposta (429 silencioso) ou quota a 0 durante o scan | Quota / Dependência |
| Report do Greenbone diferente de `Done`, task interrompida ou parada | Dados |
| Greenbone sem hosts analisados (alvo inacessível) | Dados |
| Greenbone não pronto (feeds a sincronizar, VTs por carregar, scanner em baixo) | Dependência |

Uma **queda abrupta** (por omissão, mais de 50% face à última execução boa, com pelo menos 5
findings antes) não bloqueia o import. Importa sem `close_old_findings` e marca a execução
como *Com avisos*.

### Modelo no DefectDojo

```
Product type  = ambiente do host       (ex.: Sites_PRD)
Product       = nome canónico do host  (ex.: www.exemplo.pt)
Engagement    = VF_DD_ENGAGEMENT       (VulnFlux)
Test          = "WPScan" | "Greenbone"
```

O reimport usa sempre `auto_create_context=true`, `close_old_findings_product_scope=false`
e `do_not_reactivate=false`. Um finding que volte a aparecer é reaberto.

### O que o WPScan analisa e importa

O scan corre com `--enumerate vp,vt,tt,cb,dbe,bf,u1-10 --plugins-detection mixed`. É
configurável com `VF_WPSCAN_ENUMERATE` e `VF_WPSCAN_PLUGINS_DETECTION`. Sem `-e`, o WPScan
4.x não analisa plugins nem utilizadores. Tudo vai num único import (test "WPScan"):

| Resultado do WPScan | Finding no DefectDojo | Severidade |
|---|---|---|
| Vulnerabilidades do core, de plugins e de temas | um por vulnerabilidade e componente, com CVE, versão detetada e versão corrigida | pelo CVSS (Medium sem CVSS) |
| Timthumbs vulneráveis | um por vulnerabilidade e ficheiro | pelo CVSS |
| Backup do `wp-config` acessível (`cb`) | um por URL | High |
| Export da base de dados acessível (`dbe`) | um por URL | High |
| Pasta de backup acessível (`bf`) | um por URL, com o conteúdo listado | a indicada pelo WPScan |
| Utilizadores enumerados (`u`) | um por site, com a lista de usernames | Low (`VF_WPSCAN_INCLUDE_USERS`) |
| Interesting findings | um por item | Info (`VF_WPSCAN_INCLUDE_INTERESTING`) |

O JSON bruto de cada scan fica guardado como artefacto da execução.

### Chaves WPScan

`VF_WPSCAN_API_TOKENS` aceita várias chaves, separadas por vírgulas. O funcionamento é este:

1. No início de cada lote, consulta o estado de todas as chaves. O endpoint de status não gasta quota.
2. Para cada scan, escolhe a chave com mais pedidos restantes. As inválidas ou abaixo de `VF_WPSCAN_MIN_QUOTA` ficam de fora.
3. Depois do scan, atualiza a quota dessa chave com o valor que o próprio WPScan devolve.
4. Se a chave esgotar a meio do scan, marca-a como esgotada e repete o scan com a seguinte. O resultado parcial nunca é importado.
5. Quando todas esgotam, os hosts restantes do lote ficam como *Ignorado* (quota) e entram no lote seguinte.

O estado de cada chave (plano, pedidos restantes, scans feitos, última verificação) aparece
em **Definições**. As chaves nunca são gravadas em disco nem mostradas: o estado usa uma
impressão digital e os últimos 4 caracteres.

### WordPress: modo partilhado e vigilante

Com chaves gratuitas (25 pedidos/dia), o modo por defeito (`VF_WPSCAN_MODE=partilhado`) enumera
cada site sem chave e pede as vulnerabilidades à API **uma vez por plugin, tema ou versão do
WordPress**, em cache para todos os sites. Com uma chave paga, `por_site` faz o scan clássico.
O vigilante consulta o wordpress.org, o WPScan, a Wordfence, o GitHub e feeds RSS a cada 15 minutos
e alerta por email e ticket quando sai uma versão ou vulnerabilidade que afeta algum site.
Tudo em **WordPress** na interface e em [docs/wordpress.md](docs/wordpress.md).

### Prioridade por risco

O DefectDojo OSS já tem, em cada finding, os campos `epss_score`, `epss_percentile`,
`known_exploited`, `ransomware_used`, `kev_date` e `planned_remediation_date`. O Pro só
acrescenta quem os preenche. No VulnFlux esse papel é de um job diário (`VF_RISK_CRON`,
06:17) e de um recálculo do host no fim de cada import:

1. **Feeds** (cada um independente; se um falhar fica a cópia anterior e o erro aparece):
   catálogo KEV da CISA, EPSS do dia, índice do Exploit-DB, módulos do Metasploit e
   templates de CVE do Nuclei.
2. **Contexto do inventário**: cada host tem criticidade, exposição (internet, DMZ, interno,
   isolado) e dados tratados. Dados pessoais elevam a criticidade a pelo menos Alto e dados
   sensíveis (saúde, sociais) a Crítico.
3. **Modelo v1** (`src/vulnflux/risk/score.py`):

   ```
   ameaça   = 0,30·CVSS/10 + 0,30·EPSS percentil + 0,25·exploit + 0,15·KEV
   contexto = exposição × criticidade efetiva
   risco    = 100 × ameaça × contexto        P1 ≥ 70 · P2 ≥ 50 · P3 ≥ 30 · P4
   KEV exposto à Internet → P1 · KEV na DMZ → pelo menos P2
   (v2) Internet + crítico/alto + CVSS ≥ 9 → pelo menos P2
   (v2) Internet + SSVC automatizável com impacto total → pelo menos P2
   ```

   O SSVC da CISA (no registo CVE) também conta: exploração *active* = explorada, *poc* = exploit.
   O radar aplica o mesmo modelo a cada ativo afetado (exposição pelo perímetro, criticidade da CMDB,
   certeza da correspondência): ver [docs/inventario-radar.md](docs/inventario-radar.md).

   Sem CVE (backups expostos, utilizadores enumerados) conta a severidade do scanner.
   Info não é priorizado.
4. **DefectDojo**: tags `risk:p1`…`risk:p4`, `risk:kev`, `risk:ransomware`,
   `risk:exploit-<fonte>`, os campos EPSS/KEV e a data planeada de correção pelo SLA
   (`VF_RISK_SLA_DAYS`, por omissão 7/30/90/180 dias; o prazo da CISA ganha se for antes).
   No Product ficam `business_criticality` e `internet_accessible`.

Regras de convivência: a severidade do scanner nunca muda, as tags que não começam por
`risk:` ficam, uma data planeada alterada à mão no DefectDojo é respeitada, e só há PATCH
quando algo muda (duas passagens seguidas = zero escritas). Sem Internet, aponta os
`VF_RISK_*_URL` para um espelho interno ou para `file:///caminho`.

A página **Prioridades** mostra os findings mais urgentes com as razões da nota, o estado
de cada feed e as últimas execuções.

### Servidores: saúde, hardening e atualizações

Página **Servidores**: cada servidor com um agente local, com o estado de saúde, a pontuação de
hardening, as atualizações pendentes, o SBOM e os anéis de atualização.

**O Vigia nunca entra nos servidores.** Não há SSH, contas de serviço, chaves nem portas abertas: o
agente (um script de shell, instalado como root) liga ao Vigia por HTTPS, com um token próprio de cada
servidor, e só corre os scripts instalados localmente. Quem controlar o Vigia não consegue correr
comandos nos servidores; no máximo pede um relatório ou autoriza uma atualização que o servidor só
aplica se tiver sido instalado com `--permitir-atualizar`.

![Servidores](docs/servidores.png)

![Detalhe de um servidor](docs/servidor-detalhe.png)

**Ligar um servidor** (uma vez):

1. *Adicionar servidor* (ou, num host que já existe, ligar "Servidor (agente)").
2. Na página do servidor, *Gerar token do agente*. O token aparece uma só vez; o Vigia guarda só o
   hash (SHA-256). *Gerar token novo* invalida o anterior; *Revogar* corta o agente.
3. No servidor, como root: descarregar o instalador (`/servers/agente/instalar.sh`, tem o agente e os
   scripts de recolha e de atualização por inteiro, para ler antes) e correr
   `sh instalar.sh --url https://<vigia> [--lynis] [--permitir-atualizar]`. O token é pedido no
   terminal (ou `--token-stdin`). Instala um timer do systemd (ou cron) de 15 em 15 minutos e manda o
   primeiro relatório. `sh instalar.sh --remover` desinstala.

| Endpoint (só token, sem sessão) | Para quê |
|---|---|
| `GET /api/agente/politica` | o agente pergunta se há pedido de relatório ou atualização autorizada |
| `POST /api/agente/relatorio` | recolha, lista de pacotes, Lynis e, opcional, SBOM do Syft (multipart, até 25 MB) |
| `POST /api/agente/atualizacao/<execução>` | antes, saída do gestor de pacotes e depois de uma atualização |

O relatório chega a cada 6 h (`INTERVALO_H` no servidor) ou na consulta seguinte a *Pedir relatório*.
Um agente calado mais de `VF_SERVERS_AGENT_STALE_HOURS` (26 h) marca o servidor em falha, com alerta.
As recusas de token ficam no registo de auditoria.

**SBOM:** CycloneDX 1.5 feito pelo Vigia a partir dos pacotes do sistema (dpkg, rpm, apk, com purl),
guardado como artefacto de cada relatório (`sbom.cdx.json`). Com `SBOM_SYFT=1` e o `syft` instalado,
o agente manda também o SBOM do sistema de ficheiros.

**Lynis:** com `--lynis` (e o pacote `lynis` instalado) o agente corre `lynis audit system --quick` e
manda o `lynis-report.dat`: o índice vai para o painel e cada aviso do Lynis vira uma verificação
falhada (e um finding no DefectDojo, com a ligação para o controlo).

**O que é verificado** (em cada relatório do agente):

| Área | Verificações |
|---|---|
| Saúde | memória, swap, disco e inodes por partição, carga por CPU, serviços falhados, OOM nos últimos 7 dias, uptime |
| Hardening | configuração do SSH do servidor (`sshd -T`: root, palavra-passe, vazias, X11, tentativas), firewall (ufw, firewalld, nftables, iptables), SELinux/AppArmor, auditd, NTP, atualizações automáticas, contas UID 0, permissões de `/etc/shadow`, `passwd`, `sudoers`, sysctl do kernel (ASLR, redirects, syncookies, kptr/dmesg, symlinks) e o índice do Lynis, se estiver instalado |
| Atualizações | pendentes e de segurança (apt, dnf/yum, zypper), reinício pendente |

A pontuação pesa a gravidade (alta 3, média 2, baixa 1). Cada verificação que falha mostra o valor
encontrado, o esperado e o comando para corrigir. As verificações de hardening falhadas e as
atualizações de segurança vão para o DefectDojo (test "Servidor (hardening e atualizações)", no mesmo
product do host) e fecham sozinhas quando corrigidas. A saúde fica no painel. Os limiares estão em
`VF_SERVERS_MEM_PCT`, `_DISK_PCT`, `_SWAP_PCT` e `_LOAD_PER_CPU`.

**Atualizações por anéis** (`VF_PATCH_CRON`, terça às 03:41 por omissão):

| Anel | Para quem | Portão |
|---|---|---|
| 0 · Canário | laboratório e testes | começa logo |
| 1 · Piloto | uma amostra de cada tipo | anel 0 bem + `VF_PATCH_SOAK_HOURS` (24 h) |
| 2 · Geral | a maioria | anel 1 bem + observação |
| 3 · Críticos | produção crítica | anel 2 bem + observação + **aprovação** na página |

Em cada servidor a atualização faz (o Vigia autoriza, o agente aplica na consulta seguinte):

1. **Portão no Vigia:** o servidor ainda está num modo que atualiza e tem espaço livre em `/` e `/var`
   (`VF_PATCH_MIN_FREE_MB`) no último relatório.
2. **No servidor:** recolha antes, atualização só de segurança (`unattended-upgrade`, `--security`, ou os
   pacotes de segurança que a simulação do apt mostra) ou tudo, conforme o modo, e recolha depois.
   Um servidor instalado sem `--permitir-atualizar` recusa e a execução falha com essa razão.
3. **Reiniciar:** só se a atualização o pedir e "reiniciar sozinho" estiver ligado; o agente manda um
   relatório quando volta.
4. **Pós-verificação no Vigia:** um serviço que deixe de arrancar é uma falha. Um agente que não
   aplique em `VF_PATCH_AGENT_TIMEOUT_HOURS` (6 h) também.

Se um servidor falha, o ciclo para antes do anel seguinte. *Repetir o anel que falhou* retoma-o.
Servidores em "Só verificar" (o modo por omissão) nunca são alterados.

No laboratório, `./scripts/lab.sh servers demo` cria um servidor Debian de demonstração (sem SSH),
gera o token, instala o agente (com Lynis e atualizações permitidas) e espera pelo primeiro relatório.
`servers ligar` explica como ligar um servidor teu.

### Perímetro: que domínios e redes são da organização

Página **Perímetro**: o registo do que é nosso, cada entrada com a origem e a evidência (quem a
aceitou e quando fica no registo de auditoria). É a resposta a "este IP/domínio é nosso?" para os
scans, os alertas e a triagem.

| Registo | O que é | Exemplos de evidência |
|---|---|---|
| Domínios | apex e todos os subdomínios | titular no registo (.pt: DNS.PT), certificados, contrato |
| Redes próprias | blocos atribuídos à organização | `inetnum`/`inet6num` no RIPE, PA do operador |
| Redes de terceiros | cloud, CDN, alojamento contratado (não são nossas, mas estão autorizadas) | RDAP do bloco, consola da cloud, contrato |

**Como se descobre** (semanal, `VF_PERIMETRO_CRON`, ou *Descobrir agora*). Só fontes públicas e só
com o que a organização já declarou na página (identificadores do RIPE, ASN, domínios registados).
A descoberta **só sugere**: nada entra no perímetro sem alguém aceitar; uma sugestão rejeitada não volta.

1. **RIPE Database:** `inetnum`/`inet6num` com `org:` (handle `ORG-…-RIPE`) ou `mnt-by:` da organização.
2. **RIPEstat:** prefixos anunciados pelos ASN da organização.
3. **Certificate Transparency (crt.sh):** nomes nos certificados dos domínios registados; subdomínios
   para a exposição, e outros apex no mesmo certificado como candidatos a domínio da organização.
4. **DNS + RDAP:** cada nome do inventário do Vigia e da CT é resolvido; um IP fora das redes registadas
   é perguntado ao RDAP e o bloco aparece como sugestão (normalmente "de terceiros": cloud, CDN).

**Exposição:** um nome fora dos domínios registados, ou um IP fora das redes (próprias e de terceiros),
aparece em *Fora do perímetro* e gera um evento (uma vez por nome e problema; vai para o SIEM se
`VF_EVENTS_SYSLOG` estiver definido). Ou falta registar com a prova, ou alguém publicou um serviço fora
do perímetro conhecido: shadow IT, um fornecedor, um domínio esquecido.

*Alvos para scanners* (`/perimetro/alvos.txt`) exporta as redes próprias e os domínios, um por linha,
para o Greenbone, a sonda ou um serviço externo de superfície de ataque (Ethiack e afins). As redes
de terceiros ficam de fora por omissão (`?tipo=todas` inclui-as): só se testa o que o contrato permite.

### Tipos de erro

| Tipo | Significado | O que acontece |
|---|---|---|
| Transitório | timeout, 5xx, lock | entra no lote seguinte |
| Dependência em baixo | DefectDojo, gvmd ou API indisponíveis | o lote é ignorado sem gastar quota |
| Dados inválidos | resultado não passou a validação | não importa |
| Quota esgotada | token WPScan sem pedidos | o host entra no lote seguinte |
| Permanente | não é WordPress, redireciona, credenciais erradas | é preciso rever o host |
| Configuração | falta um token ou um URL | é preciso rever o `.env` |

## Interface

- **Painel**: KPIs das últimas 24 h, estado das dependências, últimos lotes e agenda, execuções em curso, matriz host × fonte (atualiza sozinha) e falhas recentes.
- **Hosts**: lista com filtro (tecla `/`), adicionar ou editar num modal, contexto de risco (criticidade, exposição, dados), importação em lote (`url ; ambiente ; etiquetas ; criticidade ; exposição ; dados`), exportação JSON, ativar/desativar e “Correr agora” por fonte.
- **Execuções**: filtros por fonte, estado, tipo de erro e host. O detalhe mostra os passos, o erro com o detalhe técnico, os avisos, as estatísticas do DefectDojo (novos/fechados/reabertos) e os artefactos.
- **Prioridades**: contagens P1–P4, findings mais urgentes com as razões e o link para o DefectDojo, feeds de ameaça e o modelo explicado.
- **Erros**: falhas agrupadas por causa, com contagem e hosts afetados.
- **Definições**: configuração efetiva (com os segredos ocultos), agenda e ações manuais.

## Configuração

Toda a configuração está no `.env.example`, comentado. Os valores mais importantes:

| Variável | Omissão | Notas |
|---|---|---|
| `VF_ADMIN_PASSWORD` | — | obrigatória |
| `VF_DD_URL` / `VF_DD_TOKEN` | — | token de um utilizador com permissão de import |
| `VF_DD_CA_BUNDLE` | — | CA interna, se o DefectDojo usar um certificado privado |
| `VF_WPSCAN_API_TOKENS` | — | uma ou várias chaves; sem nenhuma, os scans WPScan nem arrancam |
| `VF_WPSCAN_CRON` / `VF_WPSCAN_BATCH_SIZE` | `37 2 * * *` / `4` | plano free: 25 pedidos/dia |
| `VF_GREENBONE_ENABLED` | `false` | |
| `VF_GREENBONE_SSH_HOST` | — | vazio = Greenbone sempre ligado, sem start/stop |
| `VF_RISK_CRON` / `VF_RISK_SLA_DAYS` | `17 6 * * *` / `7,30,90,180` | prioridades: job diário e SLA de P1 a P4 |
| `VF_PERIMETRO_CRON` | `17 5 * * 1` | descoberta do perímetro (RIPE, ASN, CT, DNS, RDAP); vazio = só manual |
| `VF_SERVERS_AGENT_URL` | — | endereço do Vigia visto dos servidores (instalador do agente); vazio = o do browser |
| `VF_SERVERS_AGENT_STALE_HOURS` / `VF_PATCH_AGENT_TIMEOUT_HOURS` | `26` / `6` | agente calado = servidor em falha · prazo para o agente aplicar uma atualização |
| `VF_RISK_KEV_URL`, `VF_RISK_EPSS_URL`, … | fontes oficiais | vazio desliga a fonte; aceita `file://` |
| `VF_DD_PUBLIC_URL` | `VF_DD_URL` | URL do DefectDojo para os links no browser |
| `VF_STATUS_TOKEN` | — | ativa `/api/status` para o Portal SOC |
| `VF_EXPOSURE_TOKEN` | — | ativa `/api/exposure` e `/api/events` para o SIEM (tem de ser diferente do de estado) |
| `VF_FORWARDED_ALLOW_IPS` | `127.0.0.1` | IP do proxy reverso; sem ele, todos os pedidos parecem vir do proxy e o limite de tentativas de login fica partilhado |

Os segredos também podem vir de Docker secrets: `/run/secrets/vf_dd_token` preenche `VF_DD_TOKEN`.

## Ligar ao SIEM e alertas

O SIEM continua a ser o centro da deteção; o VulnFlux não lhe manda logs em bruto, manda
duas coisas já decididas.

**Eventos** (cada um uma só vez): finding novo em P1 ou na lista KEV, servidor que passa a
crítico ou deixa de responder, scan/import/verificação falhado. Mais de
`VF_EVENTS_MAX_PER_RUN` (20) de uma vez viram um só evento de resumo.

| Destino | Configuração | Para quê |
|---|---|---|
| Ficheiro `/data/eventos/eventos.jsonl` | sempre ligado | o agente do SIEM (AMA, Wazuh, WinCollect, Filebeat) lê o ficheiro |
| Syslog | `VF_EVENTS_SYSLOG=udp://siem:514` ou `tcp://…` | RFC 5424, mensagem JSON com campos ECS (`event.*`, `host.name`, `vulnerability.id`) |
| Webhook | `VF_EVENTS_WEBHOOK_URL=https://…` | Teams, Slack, Mattermost (campo `text`) |

**Lista de exposição**: `GET /api/exposure` (JSON) ou `/api/exposure?formato=csv`, com
`Authorization: Bearer <VF_EXPOSURE_TOKEN>`. Uma linha por host × CVE em P1, P2 ou KEV.
O token de estado do portal não abre esta lista: quem só vigia se o serviço está de pé não
fica a saber que vulnerabilidades exploráveis há em cada host.
Importada no SIEM como watchlist (Sentinel) ou reference set (QRadar), permite a regra que
mais vale: *uma tentativa de exploração do CVE X (WAF, IDS, EDR) contra um host que tem X por
corrigir é um incidente de alta gravidade*. Os últimos eventos e o estado da entrega estão em
`GET /api/events`.

## Portal SOC

Serviço próprio, em `portal/`, com imagem e compose separados
(`ghcr.io/ricardodomingues10/soc-portal`). Monitoriza por HTTP: não partilha rede, volumes
nem base de dados com ninguém, por isso corre em qualquer máquina e acompanha os serviços
quando estes passarem para máquinas dedicadas (DefectDojo, MISP, …). Os serviços são
descritos no `portal.yaml`; mudar um serviço de máquina é mudar um URL. Ver `portal/README.md`
e o contrato de estado em `docs/soc-status.md`.

Páginas:

- **Inventário** (página inicial): as aplicações ativas, a camada do SOC em que cada uma está (ver → saber →
  decidir → responder → sustentar) e as ligações entre elas, com o protocolo (API REST, socket GMP, SSH,
  soc-status…). Carregar numa aplicação abre o detalhe: estado, versão, ligações, verificações, listas e tarefas.
  As ligações descrevem-se em `links:` no `portal.yaml`.

  ![Inventário](docs/inventario.png)
- **Estado detalhado:** os serviços, o grafo das dependências, as listas e feeds e a sua idade, e os eventos.
- **Mapa:** as 15 funções de um SOC (ver → saber → decidir → responder → sustentar), os serviços que
  cobrem cada uma, o que falta ligar e os fluxos de informação entre elas.
- **Automatismos:** estão no n8n, um workflow por tarefa ([docs/automatismos.md](docs/automatismos.md));
  o portal mostra o n8n como serviço, com o estado e o link.
- **Ligar um serviço:** colar o URL e, se for preciso, a chave. O portal descobre o produto pelas
  impressões digitais (Vaultwarden, Grafana, Keycloak, Vault, MISP, TheHive, Cortex, DefectDojo,
  OpenSearch, Graylog, Wazuh, Zabbix, GLPI, n8n…), testa com a chave e grava. A chave não volta ao
  browser e fica num ficheiro de segredo 0600.
- **Catálogo:** modelos prontos para cada função, para afinar à mão.

## Dados e backups

Tudo vive no volume `/data`:

```
/data/hosts.json          hosts (exportável também pela interface)
/data/state.json          saúde, lotes, estado do Greenbone
/data/runs/<id>.json      uma execução por ficheiro
/data/artifacts/<id>/     JSON/XML brutos, ficheiro enviado e resposta do DefectDojo
/data/wpscan-home/        BD de metadados do WPScan
```

As escritas são atómicas (ficheiro temporário + `fsync` + `rename`). Execuções com mais de
`VF_RETENTION_DAYS` são apagadas todos os dias às 04:11. Para fazer backup, basta copiar o volume.

No laboratório há um backup automático por dia (`BACKUP_HORA`, guardado `BACKUP_DIAS`) em
`.lab/backups/`: `pg_dump` do DefectDojo e do Atalaia, o estado do VulnFlux e do portal, os
tokens, e um `MANIFESTO.txt` com os sha256. `./scripts/lab.sh backup` faz um já,
`backup lista` mostra-os e `backup restaurar AAAAMMDD-HHMM` repõe um (o CI testa o restauro).
Em produção, copia a pasta para armazenamento fora da máquina.

A aplicação corre num único processo, com o agendador e as filas lá dentro. Não a escales
para mais réplicas.

## Migrar do n8n

1. Importa a lista de sites em **Hosts → Importar lista**, com o mesmo ambiente que o `lista_sites` usava.
2. Confirma que os nomes canónicos são iguais aos `product_name` atuais no DefectDojo. Se forem, os findings continuam nos mesmos products.
3. Os tests passam a chamar-se "WPScan" e "Greenbone". Os antigos (`WPSCAN-CORE-ON-DEMAND`, `WPSCAN-ON-DEMAND`, "Greenbone scan") deixam de ser atualizados e podem ser fechados no DefectDojo depois do primeiro ciclo bom.
4. Desliga os workflows do n8n e os agendamentos `criar_tasks_usc.sh` / `correr_tasks_usc.sh`.

## Desenvolvimento

```bash
pip install -e ".[dev]"
pytest                       # VulnFlux
(cd portal && pip install -e ".[dev]" && pytest)   # Portal SOC
ruff check src tests scripts && ruff format --check src tests scripts
shellcheck deploy/greenbone/gb-ctl.sh

# Interface com dados de demonstração (sem scanners)
python scripts/seed_demo.py vf-demo-data
VF_DATA_DIR=vf-demo-data VF_ADMIN_PASSWORD=demo VF_COOKIE_SECURE=false python -m vulnflux
```

A interface não tem build: HTML (Jinja2) em `src/vulnflux/web/templates/`, uma folha de estilos
em `static/css/app.css` (cores em variáveis no topo, com modo escuro automático) e o HTMX
servido localmente. Não depende de nenhum CDN. A CSP é estrita: não há scripts nem estilos inline.

## Limitações conhecidas

- Se o VulnFlux reiniciar a meio de um lote do Greenbone, as execuções ficam como *Interrompido* e as tasks continuam a correr no gvmd. O lote seguinte deteta a task ativa e reporta *Transitório*.
- Há um único utilizador de administração, configurado por variável de ambiente.
- Não há envio de alertas por email. O painel é a fonte de verdade.
