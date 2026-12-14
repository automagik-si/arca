# Recursos da Arca

Contrato de integração para #572. O pacote produz arquivos estáticos e fala
com a aplicação autenticada. A aplicação serve as rotas e aplica as políticas.
O navegador nunca chama provedores, recebe chaves de nuvem, valida assinaturas
de planos ou executa operações de infraestrutura.

## Decisões de UX

- **Visão geral** responde quanto custa agora, quanto da capacidade dispensa
  aluguel e onde agir primeiro. A projeção de 30 dias e o desperdício mensal
  têm rótulos distintos. $0 indica custo marginal de locação.
- **Provedores** compara capacidade própria, nuvem, GPU e PaaS com as mesmas
  medidas. A pessoa filtra por finalidade sem aprender um console por fornecedor.
- **Malha de GPU** põe o corte de gasto ao alcance imediato. Separa as rotas
  em quarentena do catálogo utilizável e mantém os limites em um só formulário.
- **Absorção** guia o cliente do inventário à prova e à aprovação. Expõe
  dependências compartilhadas antes da escolha de desativação. O cliente
  pode migrar lado a lado e preservar a origem.

As abas aceitam setas, Home, End e os fragmentos `#overview`, `#providers`,
`#fabric` e `#absorb`. A URL não carrega dados do cliente. Só a preferência
de tema fica no armazenamento local. O relógio usa o fuso do navegador.

## Entrega

Execute `node scripts/build.mjs` em `packages/arca-ui`. Confira os bytes
e o manifesto SHA-256 ordenado com `node scripts/build.mjs --check`.

| Rota HTTPS | Arquivo |
| --- | --- |
| `GET /resources` | `dist/resources/index.html` |
| `GET /resources/app.js`, `GET /resources/app.css` | arquivos correspondentes em `dist/resources/` |
| `GET /shared/*` | ativos de `dist/shared/`, incluindo tokens, estilos, fontes e Arca Ark |

Use os tipos MIME correspondentes, HTML em UTF-8 e estes cabeçalhos.
A diretiva de enquadramento exige o cabeçalho HTTP.

```http
Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; object-src 'none'
Cache-Control: no-store
Referrer-Policy: no-referrer
X-Content-Type-Options: nosniff
```

## Sessão e protocolo

API JSON na mesma origem, sem redirecionamentos. Vincule cada leitura, alvo,
plano, proposta e decisão ao usuário, locatário e espaço autenticados. Autorize
inventário e planejamento apenas para operadores ou administradores. Omita
fontes e recursos restritos, forneça somente progresso sem dados sensíveis a observadores
e recuse operações sem permissão. Revalide a autorização em cada requisição.
Não aceite seleção de locatário pelo corpo ou pelo fragmento.

Use `application/json` em corpos e respostas. Em cada POST confira `Origin`
e exija `Idempotency-Key` UUID. Repetir a mesma chave, operação, usuário,
escopo e corpo devolve o mesmo resultado. Recuse troca de corpo e deduplique
a operação no diário mesmo entre chaves diferentes. Uma nova tentativa de proposta
no diálogo reutiliza a chave. O cliente encerra a espera após 15 s.

Sucesso retorna o objeto direto com HTTP 200. Falhas retornam
`{"error":{"code":"Forbidden"}}` ou código equivalente, sem segredos.
Use 400 para formato, 401 para sessão, 403 para autorização, 404 para alvo
ausente, 409 para conflito ou plano obsoleto, 422 para violação de política
e 503 para dependência indisponível. A interface mostra mensagens locais.
Textos são literais em PT-BR. IDs opacos seguem o [Canvas](CANVAS_CONTRACT.md)
e as datas usam RFC 3339. Contagens são inteiros seguros não negativos.
Valores USD são números decimais com até duas casas, calculados no servidor
em unidades inteiras. Valores monetários desconhecidos usam `null` e aparecem
como traço. Não envie HTML, credenciais, endereços de controle ou logs brutos.

## GET /v1/resources/overview

Uma fotografia consistente por espaço, com listas em ordem de exibição.
A página consulta ao abrir, ao atualizar e a cada 60 s quando visível.
Pausa a substituição de controles em foco e de diálogos. Mantém o formulário
editado e o inventário em andamento até revisão. Falhas de atualização
sinalizam dados antigos. Um novo escopo exige recarregar a página.

```json
{
  "tenant": "Varejo", "workspace": "Produção", "asOf": "2026-06-10T16:20:00Z",
  "hourlyUsd": 0.5, "projected30dUsd": 360, "wasteMonthlyUsd": 12,
  "capacity": { "owned": 6, "free": 2, "paid": 2 },
  "findings": [
    { "id": "disco", "title": "Disco parado", "detail": "Sem uso há 12 dias", "monthlyUsd": 12, "action": "DestroyStoppedDisk" }
  ],
  "events": [{ "summary": "Limite aprovado", "occurredAt": "2026-06-10T16:12:00Z" }],
  "providerTypes": [{ "id": "gcp", "name": "Google Cloud" }],
  "providers": [
    { "id": "nuvem-gcp-sp", "group": "cloud", "name": "Google Cloud", "residency": "BR", "region": "São Paulo",
      "substrate": "Cloud Run CPU/GPU com mínimo zero", "nativeMicroVm": true,
      "healthy": true, "federated": true, "workloads": 2, "monthlyUsd": 360 }
  ],
  "fabric": {
    "id": "malha",
    "tiers": [
      { "level": 0, "name": "GPU própria", "state": "Pronto", "ready": true, "hourlyUsd": 0, "streams": 2, "warmSlots": 1 }
    ],
    "models": [
      { "name": "voz-pt", "tier": 0, "healthy": true, "rttMs": 18 },
      { "name": "texto", "tier": 1, "healthy": false, "reason": "Sem resposta" }
    ],
    "guardrails": {
      "dailyBudgetUsd": 0, "weeklyBudgetUsd": 0, "brMaxPremiumPct": 15,
      "idleStopS": 300, "stoppedDiskTtlS": 7200, "leaseTtlS": 21600
    }
  },
  "absorption": {
    "sources": [{ "id": "nuvem-gcp-sp", "name": "Google Cloud · São Paulo" }],
    "pipelines": [{ "name": "Serviço de voz", "status": "Em validação" }]
  }
}
```

- `capacity` usa uma unidade comum de capacidade ativa, com classes disjuntas.
  Cobertura é (próprio + gratuito) / total, indefinida sem capacidade.
  O servidor deduplica desperdício, ordena achados por impacto e eventos
  auditados do mais recente ao mais antigo.
- `providerTypes` contém adaptadores autorizados. Grupos de `providers` são
  `owned` (Firecracker próprio), `cloud` (Cloud Run, Lambda, Fargate Spot,
  âncoras ARM sem virtualização aninhada), `gpu` (Colab, Verda, Vast)
  e `paas` (Railway, Vercel ou extensões). Só declare identidade federada
  verificada. A sondagem de saúde tem limite de 2 s.
- Ordene camadas de GPU por preferência econômica, de -1 (gratuita) a
  0 (própria), 0.5 (base consolidada) e 1 (burst pago desligado por padrão).
  `deadline` opcional marca o fim da ociosidade (`idle: true`) ou da locação.
  O contador não executa ações. Só anuncie em `/v1/models` as rotas saudáveis
  no teste sintético de 60 s. Isole as demais com o motivo sem dados sensíveis.
- `pipelines` projeta o progresso de `absorb_status`. Listas vazias são válidas.

## Propostas com Passkey

Os três POSTs abaixo apenas criam uma proposta pendente. A resposta é a
[ApprovalCard](CANVAS_CONTRACT.md#get-v1approvalsid) com `stepUpRequired: true`,
ao menos uma mudança antes/depois, escopo explícito no resumo e
`approvalUrl` exatamente igual a `/ap/{id}`. Por exemplo, para o ID
`proposta-demo` envie `/ap/proposta-demo`. A página confere o ID e a origem
HTTPS com `trusted-url.js`, sem parâmetros, fragmentos ou outros destinos.
A [aprovação focada](AP_CONTRACT.md) cuida da decisão. Fechar a revisão
não aprova nem cancela. O servidor revalida prazo, titularidade, preço,
reserva, prova e política antes de aplicar uma única vez, conforme #568.

| POST | Corpo e regras |
| --- | --- |
| `/v1/resources/providers/connect` | `{"kind":"ProviderConnect","type":"gcp","residency":"BR","region":"southamerica-east1","issuer":"https://emissor.example","role":"operador"}`. Valide região e residência BR, EU ou US, emissor HTTPS permitido e função federada OIDC/WIF. Recuse chaves estáticas, inclusive JSON ou PEM, também no servidor. |
| `/v1/resources/fabric/guardrails` | Objeto completo de `guardrails` acima. Proponha a diferença contra o estado atual da malha autenticada. |
| `/v1/resources/actions/propose` | `{"kind":"DestroyStoppedDisk","targetId":"disco"}`. Aceite `DestroyStoppedDisk`, `DisarmAutoWake` e `Reconcile` para achados, `Reconcile` ou `ProviderDisconnect` para provedores, `CutPaidBurst` para a malha e `AbsorbCutover` para o plano assinado. |

Ambos os orçamentos começam em zero. Zero em qualquer limite bloqueia
gasto. Os prazos são segundos inteiros positivos. A parada por ociosidade
começa em 300 s, a destruição do disco parado em 2 h e a locação tem teto
obrigatório de 6 h. O adicional BR-First começa em 15% e aceita 0 a 100%.
A preferência regional não altera os limites obrigatórios antes do boot, com
disco até $0,05/h, download até $0,005/GB, banda de pelo menos 500 Mbps
e confiabilidade de pelo menos 98%.

## Absorção

As duas consultas POST projetam as leituras de #562 e #566. Não alocam
recursos nem desligam serviços.

### POST /v1/resources/absorb/discover

Envie `{"source":"nuvem-gcp-sp"}`. A resposta de `absorb_discover` identifica
uma versão imutável do inventário. Agrupe por função e liste as arestas
com nomes legíveis em `dependsOn`.

```json
{
  "id": "inventario",
  "resources": [
    { "id": "app", "role": "Computação", "name": "servico-voz", "dependsOn": ["banco-compartilhado"], "shared": false, "canRetire": true },
    { "id": "banco", "role": "Banco de dados", "name": "banco-compartilhado", "dependsOn": [], "shared": true, "canRetire": false,
      "reason": "A instância atende dois serviços.", "dependents": ["servico-voz", "servico-pedidos"] }
  ]
}
```

Somente `shared: false` e `canRetire: true` juntos permitem marcar um alvo.
Nenhum começa marcado. Exija motivo e dependentes para cada recurso
compartilhado. Recuse desativação compartilhada no planejamento e na execução.

### POST /v1/resources/absorb/plan

Envie `{"inventoryId":"inventario","retireIds":["app"]}`. Combine
`provider_quote` e `absorb_plan` na resposta. O cliente exige a mesma versão
e o mesmo conjunto de alvos. O servidor vincula o ID do plano ao conteúdo
canônico, à prova de eficiência, à assinatura destacada e à cotação.

```json
{
  "id": "plano", "inventoryId": "inventario", "retireIds": ["app"],
  "source": "Google Cloud · São Paulo", "recommendation": "Firecracker em metal próprio",
  "currentUsd": 220, "targetUsd": 85.50, "billing": "CompareOnly", "quote": "Fresh",
  "energy": "Unmeasured", "energyErrorPct": null, "digest": "prova-demo",
  "signatureVerified": true, "zeroLoss": true, "sharedExcluded": true, "rollback": true
}
```

- Compare custos mensais equivalentes. A diferença é destino menos origem.
  Sem rateio completo entre pagadores use `CompareOnly` (Apenas comparação).
  Somente `Allocated` indica rateio concluído. A diferença nunca prova
  economia realizada.
- `StaleQuote` (Preço expirado) exige novo plano. Só `Fresh` permite propor
  corte. Exija todas as quatro verificações booleanas positivas. Assinaturas
  de teste não autorizam execução.
- `Unmeasured` (Energia não medida) permanece até `Measured` com divergência
  absoluta entre PDU e fatura de no máximo 2%. Ausência de telemetria ou
  rateio restringe alegações, sem impedir uma migração segura.
