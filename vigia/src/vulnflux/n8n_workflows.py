"""Os workflows do n8n, gerados a partir do registo dos automatismos (vulnflux/automatismos.py).

Cada workflow arranca de três maneiras — a Agenda, o botão no Vigia (webhook "Pedido do Vigia") ou à mão
(Executar agora) — e depois:

  trabalho do n8n     o que ele vai buscar ou fazer lá fora (feeds, fontes do radar…), entregue ao Vigia;
  processar no Vigia  o Vigia trata o que chegou (guarda, calcula, envia para o DefectDojo) e o workflow
                      espera que acabe;
  resultado           resumo, itens e o que foi enviado ao DefectDojo, ou Falhou (→ workflow de falhas).

Os ficheiros vão para deploy/n8n/workflows (python -m vulnflux.automatismos workflows deploy/n8n/workflows);
um teste confirma que os do repositório estão atualizados. Ids estáveis: reimportar substitui.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterable
from pathlib import Path
from typing import Any

CREDENCIAL_ID = "adamastorVigiaTok"
CREDENCIAL_NOME = "Vigia (automatismos)"
CREDENCIAL_PEDIDOS_ID = "adamastorPedidosV"
CREDENCIAL_PEDIDOS_NOME = "Pedidos do Vigia (webhooks)"
WORKFLOW_ERROS = "adamastorErros00"
# Credenciais das fontes do inventário (criadas no arranque a partir do cofre: deploy/n8n/arrancar.sh)
CRED_UCMDB = {"httpCustomAuth": {"id": "adamastorUcmdb00", "name": "UCMDB (inventário, só leitura)"}}
CRED_DEFENDER = {"oAuth2Api": {"id": "adamastorDefende", "name": "Defender (inventário, só leitura)"}}
CRED_VCENTER = {"httpBasicAuth": {"id": "adamastorVcenter0", "name": "vCenter (inventário, só leitura)"}}
CRED_AD = {"ldap": {"id": "adamastorAdLdap00", "name": "Active Directory (inventário, só leitura)"}}
AD_ATRIBUTOS = (
    "name,dNSHostName,operatingSystem,operatingSystemVersion,lastLogonTimestamp,whenCreated,description,"
    "managedBy,distinguishedName"
)
AD_FILTRO = "(&(objectCategory=computer)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))"
N8N_VIGIA_URL = "http://vulnflux:8080"
SCANNERS_URL = "http://scanners:8090"  # serviço de scanners (vulnflux/scanners.py): só o n8n lhe chega
CRED_SCANNERS = {"httpHeaderAuth": {"id": "adamastorScanner", "name": "Serviço de scanners"}}
CRED_WORDFENCE = {"httpHeaderAuth": {"id": "adamastorWordfenc", "name": "Wordfence (feed de vulnerabilidades)"}}
# Pedidos que precisam de uma credencial do n8n: um ciclo à parte, com um nó que a usa
GRUPOS_PONTE: dict[str, list[tuple[str, str, dict[str, Any]]]] = {
    "watch": [("wordfence", " (Wordfence)", CRED_WORDFENCE)],
    # todos os pedidos do Defender levam o token da aplicação (credencial OAuth2 do n8n, client credentials)
    "defender": [("defender", " (Defender)", CRED_DEFENDER)],
}
# ritmo dos pedidos lá fora por grupo: a API do Defender aceita 50 chamadas/minuto nas vulnerabilidades por
# máquina (1500/hora); um pedido a cada 1,3 s fica abaixo. Os outros grupos: 10 de cada vez.
LOTE_GRUPO: dict[str, dict[str, int]] = {"defender": {"batchSize": 1, "batchInterval": 1300}}
LOTE_PADRAO = {"batchSize": 10, "batchInterval": 200}
WEBHOOK_BASE = "adamastor"  # http://n8n:5678/webhook/adamastor/<automatismo>


# O Vigia refaz a tarefa com as respostas já recebidas para saber o que falta: com centenas de registos CVE (ou
# com o Vigia ocupado noutro trabalho) passa do minuto, e o n8n cortava a ligação ("The connection was aborted").
ESPERA_PONTE = {"timeout": 300000}


def _uuid(semente: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"adamastor:{semente}"))


def wid(aid: str) -> str:
    """Id estável do workflow (16 caracteres, como os do n8n): reimportar substitui em vez de duplicar."""
    return "vigia" + uuid.uuid5(uuid.NAMESPACE_URL, f"adamastor:workflow:{aid}").hex[:11]


def webhook_path(aid: str) -> str:
    return f"{WEBHOOK_BASE}/{aid}"


class WF:
    """Um workflow em construção: nós com nomes únicos e as ligações entre eles."""

    def __init__(self, aid: str) -> None:
        self.aid = aid
        self.nodes: list[dict[str, Any]] = []
        self.conns: dict[str, dict[str, list[list[dict[str, Any]]]]] = {}

    def no(self, nome: str, tipo: str, versao: float, params: dict[str, Any], pos: list[int], **extra: Any) -> str:
        if any(n["name"] == nome for n in self.nodes):
            raise ValueError(f"nó repetido: {nome}")
        self.nodes.append(
            {
                "id": _uuid(f"{self.aid}:{nome}"),
                "name": nome,
                "type": f"n8n-nodes-base.{tipo}",
                "typeVersion": versao,
                "position": pos,
                "parameters": params,
                **extra,
            }
        )
        return nome

    def liga(self, origem: str, destino: str, saida: int = 0) -> None:
        main = self.conns.setdefault(origem, {"main": []})["main"]
        while len(main) <= saida:
            main.append([])
        main[saida].append({"node": destino, "type": "main", "index": 0})

    # ---- nós comuns
    def http(
        self,
        nome: str,
        metodo: str,
        url: str,
        pos: list[int],
        *,
        corpo: str | None = None,
        cabecalhos: list[tuple[str, str]] | None = None,
        opcoes: dict[str, Any] | None = None,
        credencial: bool = True,
        **extra: Any,
    ) -> str:
        params: dict[str, Any] = {"method": metodo, "url": url}
        if credencial:
            params |= {"authentication": "genericCredentialType", "genericAuthType": "httpHeaderAuth"}
        cab = [("X-Automatismo-Por", "n8n")] if credencial else []
        cab += cabecalhos or []
        if cab:
            params |= {
                "sendHeaders": True,
                "headerParameters": {"parameters": [{"name": k, "value": v} for k, v in cab]},
            }
        if corpo is not None:
            params |= {"sendBody": True, "specifyBody": "json", "jsonBody": corpo}
        params["options"] = {"timeout": 60000, **(opcoes or {})}
        if credencial:
            extra.setdefault("credentials", {"httpHeaderAuth": {"id": CREDENCIAL_ID, "name": CREDENCIAL_NOME}})
        extra.setdefault("retryOnFail", True)
        extra.setdefault("maxTries", 3)
        extra.setdefault("waitBetweenTries", 5000)
        return self.no(nome, "httpRequest", 4.2, params, pos, **extra)

    def se(self, nome: str, expressao: str, pos: list[int]) -> str:
        """IF: saída 0 quando a expressão é verdadeira, saída 1 quando é falsa."""
        return self.no(
            nome,
            "if",
            2.2,
            {
                "conditions": {
                    "options": {"caseSensitive": True, "leftValue": "", "typeValidation": "loose", "version": 2},
                    "conditions": [
                        {
                            "id": _uuid(f"{self.aid}:{nome}:cond"),
                            "leftValue": f"={{{{ {expressao} }}}}",
                            "rightValue": "",
                            "operator": {"type": "boolean", "operation": "true", "singleValue": True},
                        }
                    ],
                    "combinator": "and",
                },
                "looseTypeValidation": True,
                "options": {},
            },
            pos,
        )

    def separar(self, nome: str, campo: str, pos: list[int]) -> str:
        return self.no(nome, "splitOut", 1, {"fieldToSplitOut": campo, "options": {}}, pos)

    def json(
        self, timezone: str, nome: str, meta: dict[str, Any], erros: bool = True, com_token: bool = False
    ) -> dict[str, Any]:
        settings: dict[str, Any] = {
            "executionOrder": "v1",
            "timezone": timezone,
            "saveDataErrorExecution": "all",
            # um workflow com um token nos dados dos nós (UCMDB) não guarda as execuções que correm bem: o token
            # não fica no histórico do n8n (as que falham ficam, para se ver o erro)
            "saveDataSuccessExecution": "none" if com_token else "all",
            "saveManualExecutions": not com_token,
        }
        if erros:
            settings["errorWorkflow"] = WORKFLOW_ERROS
        return {
            "id": wid(self.aid) if self.aid != "_falhas" else WORKFLOW_ERROS,
            "name": nome,
            "active": False,
            "isArchived": False,
            "nodes": self.nodes,
            "connections": self.conns,
            "settings": settings,
            "pinData": {},
            "meta": {"adamastor": meta},
        }


# ---------------------------------------------------------------------------- peças
def _gatilhos(wf: WF, a: Any) -> list[str]:
    agenda = wf.no(
        "Agenda",
        "scheduleTrigger",
        1.2,
        {"rule": {"interval": [{"field": "cronExpression", "expression": a.cron}]}},
        [0, 0],
    )
    pedido = wf.no(
        "Pedido do Vigia",
        "webhook",
        2,
        {
            "httpMethod": "POST",
            "path": webhook_path(a.id),
            "authentication": "headerAuth",
            "responseMode": "onReceived",
            "responseCode": 202,
            "options": {},
        },
        [0, 200],
        webhookId=_uuid(f"{a.id}:webhook"),
        credentials={"httpHeaderAuth": {"id": CREDENCIAL_PEDIDOS_ID, "name": CREDENCIAL_PEDIDOS_NOME}},
        notes="O botão no Vigia chama este webhook (POST /webhook/adamastor/<automatismo>, token do cofre).",
    )
    manual = wf.no("Executar agora", "manualTrigger", 1, {}, [0, 400])
    return [agenda, pedido, manual]


_CAB_SIMPLES = "={{ JSON.stringify($json.cabecalhos || {}) }}"
# Inventário: o pedido diz que credencial o acompanha (auth) e junta-se o token que o n8n obteve
_CAB_INVENTARIO = (
    "={{ JSON.stringify(Object.assign({}, $json.cabecalhos || {}, "
    "$json.auth === 'ucmdb' && $('UCMDB: entrar').isExecuted "
    "? { Authorization: 'Bearer ' + $('UCMDB: entrar').first().json.token } : {}, "
    "String($json.auth || '').startsWith('vcenter:') && $('vCenter: sessão').isExecuted "
    "? { 'vmware-api-session-id': (($('vCenter: sessão').all().find(i => 'vcenter:' + i.json.url === $json.auth) "
    "|| { json: {} }).json.sessao || '') } : {})) }}"
)


_JS_ERRO = (
    "// Um pedido que falhou no n8n (sem resposta HTTP) segue com a descrição do erro, para o Vigia a mostrar.\n"
    "return $input.all().map((item) => {\n"
    "  if (item.binary && item.binary.data) return item;\n"
    "  const e = item.json.error;\n"
    "  let msg = '';\n"
    "  if (typeof e === 'string') msg = e;\n"
    "  else if (e) msg = [e.message, e.description].filter(Boolean).join(': ') || JSON.stringify(e);\n"
    "  msg = (msg || 'o n8n não obteve resposta').slice(0, 500);\n"
    "  return { json: { statusCode: 0, headers: {}, erro_n8n: msg },\n"
    "    binary: { data: { data: Buffer.from(JSON.stringify({ erro: msg })).toString('base64'),\n"
    "      mimeType: 'application/json', fileName: 'erro.json' } } };\n"
    "});\n"
)


def _ponte(
    wf: WF,
    tarefa: str,
    x: int,
    cabecalhos: str = _CAB_SIMPLES,
    *,
    grupo: str = "",
    recomecar: bool = True,
    sufixo: str = "",
    y: int = 200,
    credencial_fora: dict[str, Any] | None = None,
) -> tuple[str, str]:
    """O n8n vai buscar lá fora o que o Vigia pedir, até o Vigia dizer que tem tudo.

    Devolve (primeiro nó, nó "Tem tudo?" cuja saída verdadeira segue para o processamento). Com `grupo`, só os
    pedidos desse grupo (o Defender vai por um nó com a credencial OAuth2 do n8n)."""
    base = f"{N8N_VIGIA_URL}/api/n8n/{tarefa}"
    s = sufixo
    pedido_ini = json.dumps({"recomecar": recomecar, **({"grupo": grupo} if grupo else {})})
    pedido_mais = json.dumps({"grupo": grupo} if grupo else {})
    lista = wf.http(
        f"Pedir a lista ao Vigia{s}", "POST", f"{base}/pedidos", [x, y], corpo=pedido_ini, opcoes=ESPERA_PONTE
    )
    pronto = wf.se(f"Tem tudo?{s}", "$json.pronto", [x + 240, y])
    um = wf.separar(f"Um pedido de cada vez{s}", "pedidos", [x + 480, y + 160])
    extra_fora: dict[str, Any] = {}
    if credencial_fora:
        extra_fora["credentials"] = credencial_fora
    buscar = wf.no(
        f"Ir buscar lá fora{s}",
        "httpRequest",
        4.2,
        {
            "method": "={{ $json.metodo }}",
            "url": "={{ $json.url }}",
            "sendHeaders": True,
            "specifyHeaders": "json",
            "jsonHeaders": cabecalhos,
            # o corpo do pedido, quando o tem (ex.: o nome do TQL na UCMDB); vazio nos GET
            "sendBody": True,
            "contentType": "raw",
            # o tipo do corpo é o que o Vigia pediu (JSON nas consultas ad hoc da UCMDB, texto no nome do TQL):
            # um tipo fixo sobrepunha-se ao cabeçalho e a UCMDB respondia 415 às consultas em JSON
            "rawContentType": "={{ ($json.cabecalhos || {})['Content-Type'] "
            "|| ($json.cabecalhos || {})['content-type'] || 'text/plain' }}",
            "body": "={{ $json.corpo }}",
            "options": {
                "timeout": 300000,
                # só os destinos internos com certificado próprio (UCMDB, vCenter com VERIFY_TLS=false)
                "allowUnauthorizedCerts": "={{ $json.inseguro === true }}",
                # dez de cada vez: as fontes (GitHub, CISA…) não gostam de centenas de pedidos em simultâneo
                "batching": {"batch": dict(LOTE_GRUPO.get(grupo, LOTE_PADRAO))},
                "response": {
                    "response": {
                        "fullResponse": True,
                        "neverError": True,
                        "responseFormat": "file",
                        "outputPropertyName": "data",
                    }
                },
            },
        },
        [x + 720, y + 160],
        onError="continueRegularOutput",
        notes="Sai pelo nginx de saída: só para os destinos autorizados. Um destino em baixo não para os outros.",
        **extra_fora,
    )
    if credencial_fora:
        tipo = next(iter(credencial_fora))
        wf.nodes[-1]["parameters"] |= {"authentication": "genericCredentialType", "genericAuthType": tipo}
    # o que falhou lá fora (token recusado, rede, proxy, certificado) não traz corpo: sem isto o "Entregar"
    # também falhava e o Vigia só sabia que "não conseguiu obter". Assim leva a descrição do erro do n8n.
    garantir = wf.no(
        f"Guardar o erro do n8n{s}",
        "code",
        2,
        {"mode": "runOnceForAllItems", "jsCode": _JS_ERRO},
        [x + 840, y + 320],
    )
    entregar = wf.http(
        f"Entregar ao Vigia{s}",
        "POST",
        f"{base}/respostas",
        [x + 960, y + 160],
        cabecalhos=[
            ("X-Ponte-Chave", f"={{{{ $('Um pedido de cada vez{s}').item.json.chave }}}}"),
            ("X-Ponte-Estado", "={{ $json.statusCode || 0 }}"),
            ("X-Ponte-Cabecalhos", "={{ encodeURIComponent(JSON.stringify($json.headers || {})) }}"),
            ("X-Ponte-Erro", "={{ encodeURIComponent($json.erro_n8n || '') }}"),
        ],
        opcoes={"timeout": 300000, "batching": {"batch": {"batchSize": 10, "batchInterval": 0}}},
        onError="continueRegularOutput",
        retryOnFail=False,
        notes="O que falhou lá fora não tem corpo e não é entregue: o Vigia conta-o como não obtido.",
    )
    wf.nodes[-1]["parameters"] |= {"sendBody": True, "contentType": "binaryData", "inputDataFieldName": "data"}
    juntar = wf.no(
        f"Juntar{s}",
        "aggregate",
        1,
        {"aggregate": "aggregateAllItemData", "destinationFieldName": "entregues", "options": {}},
        [x + 1200, y + 160],
    )
    mais = wf.http(
        f"Pedir mais ao Vigia{s}",
        "POST",
        f"{base}/pedidos",
        [x + 1440, y + 160],
        corpo=pedido_mais,
        opcoes=ESPERA_PONTE,
    )
    wf.liga(lista, pronto)
    wf.liga(pronto, um, 1)
    wf.liga(um, buscar)
    wf.liga(buscar, garantir)
    wf.liga(garantir, entregar)
    wf.liga(entregar, juntar)
    wf.liga(juntar, mais)
    wf.liga(mais, pronto)
    return lista, pronto


def _processar(wf: WF, a: Any, x: int, y: int = 0) -> str:
    """O Vigia processa (e envia para o DefectDojo); o workflow espera e mostra o resultado real."""
    base = f"{N8N_VIGIA_URL}/api/automatismos/{a.id}"
    arrancar = wf.http(f"Processar no Vigia: {a.nome}", "POST", base, [x, y])
    acabou = wf.se("Acabou?", "$json.terminou", [x + 240, y])
    esperar = wf.no(
        f"Esperar {a.espera} s",
        "wait",
        1.1,
        {"amount": a.espera, "unit": "seconds"},
        [x + 480, y + 160],
        webhookId=_uuid(f"{a.id}:esperar:webhook"),
    )
    ver = wf.http(
        "Perguntar ao Vigia se acabou", "GET", f"={base}/execucoes/{{{{ $json.execucao }}}}", [x + 720, y + 160]
    )
    correu = wf.se("Correu bem?", "$json.ok", [x + 480, y - 160])
    resumo = wf.no(
        f"Resumo: {a.nome}",
        "set",
        3.4,
        {
            "mode": "raw",
            "jsonOutput": "={{ JSON.stringify(Object.assign({ execucao: $json.estado, duracao_s: $json.duracao_s }, "
            "$json.resumo)) }}",
            "options": {},
        },
        [x + 760, y - 320],
    )
    itens = wf.separar(a.itens, "itens", [x + 760, y - 160])
    falhou = wf.no(
        "Falhou",
        "stopAndError",
        1,
        {"errorMessage": "={{ $json.erro || ('execução ' + $json.estado) }}"},
        [x + 760, y + 0],
    )
    wf.liga(arrancar, acabou)
    wf.liga(acabou, correu, 0)
    wf.liga(acabou, esperar, 1)  # ainda a correr: volta a esperar
    wf.liga(esperar, ver)
    wf.liga(ver, acabou)
    wf.liga(correu, resumo, 0)
    wf.liga(correu, itens, 0)
    if a.defectdojo:
        wf.liga(correu, wf.separar("Enviado ao DefectDojo", "defectdojo", [x + 760, y - 480]), 0)
    wf.liga(correu, falhou, 1)
    return arrancar


INVENTARIO_SESSOES = "inventario_sessoes"


def _inventario_sessoes(wf: WF, x: int, cfg: str) -> tuple[str, str]:
    """UCMDB e vCenter: autenticar (credenciais do cofre) e ir buscar o que o Vigia pedir, com o token/sessão em
    cada pedido. Corre num sub-workflow que não guarda execuções: os tokens não ficam no histórico do n8n."""
    # UCMDB: o token (POST /authenticate com a conta do cofre)
    se_u = wf.se("UCMDB ligada?", f"{cfg}.ucmdb", [x + 240, 200])
    u = wf.http(
        "UCMDB: entrar",
        "POST",
        f"={{{{ {cfg}.ucmdb_rest || ({cfg}.ucmdb_url + '/rest-api') }}}}/authenticate",
        [x + 480, 80],
        corpo=f"={{{{ JSON.stringify({{ clientContext: {cfg}.ucmdb_contexto }}) }}}}",
        credencial=False,
        onError="continueRegularOutput",
        credentials=CRED_UCMDB,
        notes="Conta só de leitura (cofre: vigia/ucmdb_user, ucmdb_password). Falhar aqui só desliga a UCMDB.",
        opcoes={"allowUnauthorizedCerts": f"={{{{ {cfg}.ucmdb_inseguro === true }}}}"},
    )
    wf.nodes[-1]["parameters"] |= {"authentication": "genericCredentialType", "genericAuthType": "httpCustomAuth"}
    # vCenter: uma sessão por vCenter
    se_v = wf.se("vCenter ligado?", f"{cfg}.vcenter.length > 0", [x + 1200, 200])
    lista_v = wf.no(
        "Lista de vCenters",
        "set",
        3.4,
        {
            "mode": "raw",
            "jsonOutput": f"={{{{ JSON.stringify({{ vcenter: {cfg}.vcenter.map(u => ({{ url: u }})) }}) }}}}",
            "options": {},
        },
        [x + 1440, 80],
    )
    um_v = wf.separar("Um vCenter de cada vez", "vcenter", [x + 1680, 80])
    sessao = wf.http(
        "vCenter: abrir sessão",
        "POST",
        "={{ $json.url }}/api/session",
        [x + 1920, 80],
        credencial=False,
        onError="continueRegularOutput",
        credentials=CRED_VCENTER,
        opcoes={
            "response": {"response": {"responseFormat": "text", "outputPropertyName": "data"}},
            "allowUnauthorizedCerts": f"={{{{ {cfg}.vcenter_inseguro === true }}}}",
        },
    )
    wf.nodes[-1]["parameters"] |= {"authentication": "genericCredentialType", "genericAuthType": "httpBasicAuth"}
    sess_v = wf.no(
        "vCenter: sessão",
        "set",
        3.4,
        {
            "mode": "raw",
            "jsonOutput": "={{ JSON.stringify({ url: $('Um vCenter de cada vez').item.json.url, "
            "sessao: String(typeof $json === 'string' ? $json : ($json.data ?? $json.value ?? ''))"
            ".replace(/\"/g, '') }) }}",
            "options": {},
        },
        [x + 2160, 80],
    )
    juntar_v = wf.no(
        "Sessões abertas",
        "aggregate",
        1,
        {"aggregate": "aggregateAllItemData", "destinationFieldName": "sessoes", "options": {}},
        [x + 2400, 80],
    )
    primeiro_p, pronto = _ponte(wf, "inventario", x + 2640, _CAB_INVENTARIO, grupo="geral")
    wf.liga(se_u, u, 0)
    wf.liga(se_u, se_v, 1)
    wf.liga(u, se_v)
    wf.liga(se_v, lista_v, 0)
    wf.liga(se_v, primeiro_p, 1)
    wf.liga(lista_v, um_v)
    wf.liga(um_v, sessao)
    wf.liga(sessao, sess_v)
    wf.liga(sess_v, juntar_v)
    wf.liga(juntar_v, primeiro_p)
    return se_u, pronto


def workflow_inventario_sessoes(timezone: str = "Europe/Lisbon") -> dict[str, Any]:
    wf = WF(INVENTARIO_SESSOES)
    gatilho = wf.no(
        "Pedido do inventário",
        "executeWorkflowTrigger",
        1.1,
        {"inputSource": "passthrough"},
        [0, 200],
        notes="Chamado pelo workflow Inventário com a configuração (o que ler). Não guarda execuções.",
    )
    primeiro, pronto = _inventario_sessoes(wf, 240, "$('Pedido do inventário').first().json")
    fim = wf.no(
        "Entregue ao Vigia",
        "set",
        3.4,
        {
            "mode": "raw",
            "jsonOutput": "={{ JSON.stringify({ ronda: $json.ronda, recebidas: $json.recebidas }) }}",
            "options": {},
        },
        [3200, 200],
    )
    wf.liga(gatilho, primeiro)
    wf.liga(pronto, fim, 0)
    out = wf.json(
        timezone,
        "Vigia · Inventário — sessões da UCMDB e do vCenter (sem registo)",
        {"automatismo": INVENTARIO_SESSOES, "descricao": "Sub-workflow do inventário: tokens fora do histórico"},
    )
    # nada desta execução fica guardado (nem quando falha): os tokens da UCMDB e do vCenter passam por aqui
    out["settings"] |= {
        "saveDataSuccessExecution": "none",
        "saveDataErrorExecution": "none",
        "saveManualExecutions": False,
        "saveExecutionProgress": False,
        "callerPolicy": "workflowsFromSameOwner",
    }
    return out


def _inventario(wf: WF, x: int) -> tuple[str, str, str]:
    """Ir buscar às fontes (UCMDB e vCenter num sub-workflow sem registo; o Defender com OAuth2; a AD por LDAP)."""
    cfg = "$('O que ler (Vigia)').first().json"
    ler = wf.http("O que ler (Vigia)", "GET", f"{N8N_VIGIA_URL}/api/n8n/inventario/config", [x, 200])
    sessoes = wf.no(
        "UCMDB e vCenter (sessões sem registo)",
        "executeWorkflow",
        1.2,
        {
            "source": "database",
            "workflowId": {"__rl": True, "value": wid(INVENTARIO_SESSOES), "mode": "id"},
            "mode": "once",
            "options": {"waitForSubWorkflow": True},
        },
        [x + 240, 200],
        notes="Os tokens da UCMDB e as sessões do vCenter ficam no sub-workflow, que não guarda execuções.",
    )
    wf.liga(ler, sessoes)
    x -= 2160  # (a parte da UCMDB e do vCenter saiu para o sub-workflow)
    # o Defender: o n8n obtém o token do Entra ID sozinho (credencial OAuth2, client credentials, do cofre)
    se_d = wf.se("Defender ligado?", f"{cfg}.defender", [x + 4400, 200])
    primeiro_d, pronto = _ponte(
        wf,
        "inventario",
        x + 4640,
        _CAB_SIMPLES,
        grupo="defender",
        recomecar=False,
        sufixo=" (Defender)",
        y=520,
        credencial_fora=CRED_DEFENDER,
    )
    wf.liga(sessoes, se_d)
    wf.liga(se_d, primeiro_d, 0)
    # depois de ter tudo das fontes HTTP: a AD (LDAP, só leitura), entregue ao Vigia
    se_ad = wf.se("AD ligada?", f"{cfg}.ad", [x + 6400, 0])
    pesquisa = wf.no(
        "AD: computadores",
        "ldap",
        1,
        {
            "operation": "search",
            "baseDN": f"={{{{ {cfg}.ad_base_dn }}}}",
            "searchFor": "custom",
            "customFilter": AD_FILTRO,
            "returnAll": True,
            "options": {"attributes": AD_ATRIBUTOS, "pageSize": 500, "scope": "sub"},
        },
        [x + 6640, -120],
        credentials=CRED_AD,
        notes="Pesquisa paginada, só leitura (cofre: vigia/ad_user, ad_password). Filtro: computadores ativos.",
    )
    juntar_ad = wf.no(
        "Juntar a AD",
        "aggregate",
        1,
        {"aggregate": "aggregateAllItemData", "destinationFieldName": "entradas", "options": {}},
        [x + 6880, -120],
    )
    entregar_ad = wf.http(
        "Entregar a AD ao Vigia",
        "POST",
        f"{N8N_VIGIA_URL}/api/n8n/inventario/ad",
        [x + 7120, -120],
        corpo="={{ JSON.stringify({ entradas: $json.entradas }) }}",
        opcoes={"timeout": 300000},
    )
    wf.liga(se_d, se_ad, 1)
    wf.liga(pronto, se_ad, 0)
    wf.liga(se_ad, pesquisa, 0)
    wf.liga(pesquisa, juntar_ad)
    wf.liga(juntar_ad, entregar_ad)
    return ler, se_ad, entregar_ad  # type: ignore[return-value]


_CAB_CMDB = (
    "={{ JSON.stringify(Object.assign({}, $json.cabecalhos || {}, "
    "$json.auth === 'ucmdb' && $('UCMDB: entrar').isExecuted "
    "? { Authorization: 'Bearer ' + $('UCMDB: entrar').first().json.token } : {})) }}"
)


def _cmdb(wf: WF, x: int) -> tuple[str, str, str]:
    """Só a UCMDB, à vista: o token, e depois o que o Vigia pedir (relatórios, IPs, software, blocos)."""
    cfg = "$('O que ler (Vigia)').first().json"
    ler = wf.http(
        "O que ler (Vigia)",
        "GET",
        f"{N8N_VIGIA_URL}/api/n8n/inventario/config",
        [x, 200],
        notes="Endereço da UCMDB e se o certificado se valida (sem segredos).",
    )
    se_u = wf.se("UCMDB ligada?", f"{cfg}.ucmdb", [x + 240, 200])
    wf.http(
        "UCMDB: entrar",
        "POST",
        f"={{{{ {cfg}.ucmdb_rest }}}}/authenticate",
        [x + 480, 80],
        corpo=f"={{{{ JSON.stringify({{ clientContext: {cfg}.ucmdb_contexto }}) }}}}",
        credencial=False,
        credentials=CRED_UCMDB,
        notes="POST /rest-api/authenticate com a conta só de leitura (credencial do n8n). Devolve o token.",
        opcoes={"allowUnauthorizedCerts": f"={{{{ {cfg}.ucmdb_inseguro === true }}}}"},
    )
    wf.nodes[-1]["parameters"] |= {"authentication": "genericCredentialType", "genericAuthType": "httpCustomAuth"}
    primeiro, pronto = _ponte(wf, "cmdb", x + 720, _CAB_CMDB, y=80)
    wf.liga(ler, se_u)
    wf.liga(se_u, "UCMDB: entrar", 0)
    wf.liga("UCMDB: entrar", primeiro)
    return ler, se_u, pronto


def _scanners(wf: WF, nome: str, metodo: str, caminho: str, pos: list[int], **kw: Any) -> str:
    """Um pedido ao serviço de scanners (token do cofre; os scans podem demorar)."""
    kw.setdefault("opcoes", {"timeout": 3600000})
    n = wf.http(nome, metodo, f"{SCANNERS_URL}{caminho}", pos, credencial=False, credentials=CRED_SCANNERS, **kw)
    wf.nodes[-1]["parameters"] |= {"authentication": "genericCredentialType", "genericAuthType": "httpHeaderAuth"}
    return n


_RESULTADO_SCAN = (
    "={{ JSON.stringify({ run_id: %s, run: $json.status ? $json : { status: 'failed', error_kind: 'dependency', "
    "error_message: 'serviço de scanners: ' + JSON.stringify($json.error || $json).slice(0, 240) } }) }}"
)


def _scan(wf: WF, fonte: str, x: int) -> tuple[str, list[str]]:
    """O n8n pede ao Vigia o plano, pede cada scan ao serviço de scanners e leva o resultado ao Vigia.

    Devolve (primeiro nó, nós que seguem para o processamento no Vigia)."""
    # pedido no Vigia para um host (botão no host): o webhook traz host_ids; a agenda e à mão, todos os elegíveis
    corpo_plano = "={{ JSON.stringify({ host_ids: ($json.body && $json.body.host_ids) || null }) }}"
    plano = wf.http(
        "Plano do Vigia", "POST", f"{N8N_VIGIA_URL}/api/n8n/scans/{fonte}/plano", [x, 200], corpo=corpo_plano
    )
    entregar_url = f"{N8N_VIGIA_URL}/api/n8n/scans/resultado"
    if fonte == "wp_detect":
        ver = _scanners(
            wf,
            "Verificar no serviço de scanners",
            "POST",
            "/wp-detect",
            [x + 240, 200],
            corpo="={{ JSON.stringify({ hosts: $json.hosts }) }}",
        )
        entregar = wf.http(
            "Entregar ao Vigia",
            "POST",
            f"{N8N_VIGIA_URL}/api/n8n/scans/wp_detect/resultado",
            [x + 480, 200],
            corpo="={{ JSON.stringify($json) }}",
        )
        wf.liga(plano, ver)
        wf.liga(ver, entregar)
        return plano, [entregar]
    ha = wf.se("Há hosts?", "$json.total > 0", [x + 240, 200])
    if fonte == "greenbone":
        iniciar = _scanners(
            wf,
            "Iniciar o lote no serviço de scanners",
            "POST",
            "/greenbone/lote",
            [x + 480, 80],
            corpo="={{ JSON.stringify({ runs: $json.runs }) }}",
            opcoes={"timeout": 120000},
        )
        esperar = wf.no(
            "Esperar 5 min",
            "wait",
            1.1,
            {"amount": 5, "unit": "minutes"},
            [x + 720, 80],
            webhookId=_uuid(f"{wf.aid}:gb:esperar"),
        )
        ver = _scanners(
            wf,
            "Perguntar como vai o lote",
            "GET",
            "/greenbone/lote/{{ $json.lote }}",
            [x + 960, 80],
            opcoes={"timeout": 120000},
        )
        wf.nodes[-1]["parameters"]["url"] = "=" + wf.nodes[-1]["parameters"]["url"]
        acabou = wf.se("O lote acabou?", "$json.terminou", [x + 1200, 80])
        um = wf.separar("Um host de cada vez", "runs", [x + 1440, 0])
        entregar = wf.http(
            "Entregar ao Vigia",
            "POST",
            entregar_url,
            [x + 1680, 0],
            corpo=_RESULTADO_SCAN % "$json.id",
            opcoes={"timeout": 600000},
            onError="continueRegularOutput",
        )
        wf.liga(plano, ha)
        wf.liga(ha, iniciar, 0)
        wf.liga(iniciar, esperar)
        wf.liga(esperar, ver)
        wf.liga(ver, acabou)
        wf.liga(acabou, esperar, 1)
        wf.liga(acabou, um, 0)
        wf.liga(um, entregar)
    else:
        # um site de cada vez, do princípio ao fim: o Vigia mostra cada um a correr e o resultado assim que chega
        sites = wf.separar("Sites do plano", "runs", [x + 480, 80])
        um = wf.no("Um site de cada vez", "splitInBatches", 3, {"batchSize": 1, "options": {}}, [x + 720, 80])
        comecar = wf.http(
            "Avisar o Vigia que começou",
            "POST",
            f"{N8N_VIGIA_URL}/api/n8n/scans/inicio",
            [x + 960, 200],
            corpo="={{ JSON.stringify({ run_id: $json.run_id }) }}",
        )
        analisar = _scanners(
            wf,
            "Analisar no serviço de scanners",
            "POST",
            "/wpscan",
            [x + 1200, 200],
            corpo="={{ JSON.stringify({ run_id: $('Um site de cada vez').item.json.run_id, "
            "host: $('Um site de cada vez').item.json.host, perfil: $('Um site de cada vez').item.json.perfil }) }}",
            onError="continueRegularOutput",
            retryOnFail=False,
            notes="WPScan do princípio ao fim: minutos por site (a primeira vez também descarrega a BD do WPScan).",
        )
        entregar = wf.http(
            "Entregar ao Vigia",
            "POST",
            entregar_url,
            [x + 1440, 200],
            corpo=_RESULTADO_SCAN % "$('Um site de cada vez').item.json.run_id",
            opcoes={"timeout": 600000},
            onError="continueRegularOutput",
        )
        wf.liga(plano, ha)
        wf.liga(ha, sites, 0)
        wf.liga(sites, um)
        wf.liga(um, comecar, 1)  # saída 1: o próximo site; saída 0: acabaram todos
        wf.liga(comecar, analisar)
        wf.liga(analisar, entregar)
        wf.liga(entregar, um)
        return plano, [um, ha]
    juntar = wf.no(
        "Juntar",
        "aggregate",
        1,
        {"aggregate": "aggregateAllItemData", "destinationFieldName": "entregues", "options": {}},
        [x + 1920, 0],
    )
    wf.liga(entregar, juntar)
    return plano, [juntar, ha]


# ---------------------------------------------------------------------------- workflows
def workflow(a: Any, timezone: str = "Europe/Lisbon") -> dict[str, Any]:
    wf = WF(a.id)
    gatilhos = _gatilhos(wf, a)
    trabalho = a.trabalho or ""
    if trabalho.startswith("ponte:"):
        tarefa = trabalho.split(":", 1)[1]
        extra = GRUPOS_PONTE.get(tarefa, [])
        primeiro, pronto = _ponte(wf, tarefa, 280, grupo="geral" if extra else "")
        x = 1760
        for i, (grupo, sufixo, cred) in enumerate(extra):
            ini, pronto_g = _ponte(
                wf, tarefa, x, grupo=grupo, recomecar=False, sufixo=sufixo, y=200 + 320 * (i + 1), credencial_fora=cred
            )
            wf.liga(pronto, ini, 0)
            pronto, x = pronto_g, x + 1760
        wf.liga(pronto, _processar(wf, a, x, 0), 0)
    elif trabalho.startswith("scan:"):
        primeiro, seguintes = _scan(wf, trabalho.split(":", 1)[1], 280)
        processar = _processar(wf, a, 2440, 0)
        for n in seguintes:
            wf.liga(n, processar, 1 if n == "Há hosts?" else 0)  # "Um site de cada vez": saída 0 = acabou
    elif trabalho == "cmdb":
        primeiro, se_u, pronto = _cmdb(wf, 280)
        processar = _processar(wf, a, 2720, 200)
        wf.liga(pronto, processar, 0)
        wf.liga(se_u, processar, 1)  # sem UCMDB configurada: o Vigia diz porquê
    elif trabalho == "inventario":
        primeiro, se_ad, entregar_ad = _inventario(wf, 280)
        processar = _processar(wf, a, 5520, 0)
        wf.liga(se_ad, processar, 1)
        wf.liga(entregar_ad, processar)
    else:
        primeiro = _processar(wf, a, 280, 200)
    for g in gatilhos:
        wf.liga(g, primeiro)
    return wf.json(
        timezone,
        f"{a.grupo} · {a.nome}",
        {
            "automatismo": a.id,
            "descricao": a.descricao,
            "agenda_inicial": a.cron,
            "trabalho": trabalho or "vigia",
            "espera_s": a.espera,
            "limite_min": a.limite,
            "webhook": webhook_path(a.id),
        },
        com_token=trabalho == "cmdb",
    )


def workflow_erros(timezone: str = "Europe/Lisbon") -> dict[str, Any]:
    wf = WF("_falhas")
    gatilho = wf.no("Falha num automatismo", "errorTrigger", 1, {}, [0, 0])
    corpo = (
        "={{ JSON.stringify({ workflow: $json.workflow.name, workflow_id: $json.workflow.id, "
        "execucao: $json.execution.id, url: $json.execution.url, "
        'erro: ($json.execution.error && $json.execution.error.message) || "", '
        "no: $json.execution.lastNodeExecuted }) }}"
    )
    aviso = wf.http("Avisar o Vigia", "POST", f"{N8N_VIGIA_URL}/api/automatismos/_falha", [280, 0], corpo=corpo)
    wf.liga(gatilho, aviso)
    return wf.json(
        timezone,
        "Adamastor · Falhas dos automatismos",
        {"automatismo": "_falha", "descricao": "Recebe as falhas de todos os workflows"},
        erros=False,
    )


def gerar(automatismos: Iterable[Any], destino: Path, timezone: str = "Europe/Lisbon") -> list[Path]:
    destino.mkdir(parents=True, exist_ok=True)
    escritos = []
    for a in automatismos:
        p = destino / f"{a.id}.json"
        p.write_text(json.dumps(workflow(a, timezone), ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        escritos.append(p)
    p = destino / f"{INVENTARIO_SESSOES}.json"
    p.write_text(
        json.dumps(workflow_inventario_sessoes(timezone), ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    escritos.append(p)
    p = destino / "_falhas.json"
    p.write_text(json.dumps(workflow_erros(timezone), ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    escritos.append(p)
    for velho in destino.glob("*.json"):
        if velho not in escritos:
            velho.unlink()
    return escritos
