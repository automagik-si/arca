# Transparência, Sala de investidores e circuito

Sirva o bundle na mesma origem HTTPS do Admin. Todos os textos da interface estão em PT-BR.

| Método e rota | Resposta |
| --- | --- |
| `GET /open` | `200` com `dist/open/index.html`. A página é pública e funciona sem cookies ou sessão. |
| `GET /open.json` | `200` com o objeto público descrito abaixo, sem envelope. Use o literal JSON `null` se ainda não houver dados. |
| `GET /ir/{token}` | `200` com a mesma página para um link válido. Use `403` com a mesma página estática se o link expirou, foi revogado ou é inválido. |
| `GET /ir/{token}/data.json` | `200` com `{"data":{"public":…,"finance":…}}` após validar o link. Use o erro JSON `403 Forbidden` para os três motivos de recusa. |

Sirva `dist/open/app.{js,css}` em `/open/app.{js,css}` e `dist/shared/*` em `/shared/*`.
Use `Content-Type: text/html; charset=utf-8` para páginas e `application/json` para a API.
Sirva as páginas e APIs desta especificação com `Cache-Control: no-store` e
`Referrer-Policy: no-referrer`. Nas páginas use também
`Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`
e `X-Content-Type-Options: nosniff`. Em todas as respostas sob `/ir/` use
`X-Robots-Tag: noindex, nofollow`. A interface carrega código, estilos, fontes
e ativos Arca Ark da própria origem, sem terceiros. As leituras de
`/open.json` e dos dados da sala omitem credenciais, recusam redirecionamentos
e suprimem o referrer. O navegador pode guardar a preferência visual localmente.

## Indicadores públicos

O objeto abaixo é a lista completa de campos autorizados. O servidor monta um
tipo de resposta dedicado a partir de dados reais agregados, inclusive em cada
objeto aninhado. Contagens são inteiros seguros não negativos.
`breakEvenPercent` é a porcentagem não negativa dos custos coberta pela receita
e pode superar 100. `capacity.vcpu` é a capacidade provisionada total, que inclui
a capacidade dos parceiros. `circuit.partnerNodes` integra a contagem total de nós.

```json
{
  "nodes": { "online": 8, "total": 10 },
  "capacity": { "vcpu": 256 },
  "sustainability": { "breakEvenPercent": 74.5 },
  "circuit": { "partnerNodes": 3, "partnerVcpu": 96 }
}
```

A resposta pública tem zero PII. Nomes, e-mails, endereços IP, identificadores
de contas, nós ou clientes, saldos individuais, segredos e valores privados de
receita e custos ficam fora da resposta. Os valores públicos são exclusivamente
numéricos. A página e a prévia administrativa selecionam e validam os mesmos
campos no cliente. O servidor é responsável pela lista de campos na resposta
de rede e pela privacidade dos agregados.

## Sala de investidores

`data.public` contém um objeto público completo. `data.finance` tem
`{currency, opexMinor, arrMinor}`. `currency` é `BRL` ou `USD`.
`opexMinor` é o custo operacional real dos últimos 30 dias. `arrMinor` é a
receita recorrente anual. Use inteiros seguros não negativos em unidades
monetárias menores. O navegador valida as duas partes antes de exibir
qualquer métrica. Em caso de `403`, a página exibe **Acesso negado** e oferece
a página pública por navegação explícita.

O link funciona como credencial. O servidor verifica assinatura Ed25519,
expiração e revogação nas duas rotas da sala, em cada solicitação. O segmento
opaco tem até 2.048 caracteres ASCII, com um ou mais grupos de letras,
dígitos, hífens ou sublinhados separados por pontos. Na rota de página o servidor
envia apenas o HTML estático. O cliente usa o segmento apenas para solicitar os
dados associados e ignora a consulta e o fragmento. Exclua o token de
mensagens de erro, HTML, logs, telemetria e URLs de redirecionamento.
O token faz parte do endereço aberto pelo investidor.

## Admin

As rotas administrativas seguem o [contrato de sessão e mutações do Admin](ADMIN_CONTRACT.md#session-errors-and-writes).
Autentique e confira o papel de proprietário em cada rota. Para `POST` e
`DELETE` exija `Origin` da própria origem, `Content-Type: application/json`
e `Idempotency-Key` UUID. Vincule a repetição ao proprietário, à operação e ao
corpo. Uma repetição da mesma operação com a mesma chave recebe o recibo
original. Rejeite reutilização com outro corpo.

### `GET /admin/api/economy/circuit`

Retorne `{"data":null}` antes da primeira leitura ou um objeto no envelope
`{"data":…}` com a forma abaixo. Preencha a partir do cálculo do servidor.
O navegador lê ao abrir a aba, ao solicitar **Atualizar** e a cada 15 segundos
enquanto a aba do circuito estiver aberta. Uma falha temporária de atualização
mantém a última leitura e sinaliza a falha.

```json
{
  "currency": "BRL",
  "costPerVcpuMinor": 320,
  "partnerNodes": 3,
  "partnerVcpu": 96,
  "partnerCostDeltaMinor": -85,
  "breakEvenPercent": 74.5,
  "revenueSplit": {
    "cloudCredit": { "amountMinor": 17400, "percent": 17.4 },
    "payout": { "amountMinor": 10600, "percent": 10.6 },
    "expansionFund": { "amountMinor": 8000, "percent": 8 }
  }
}
```

`currency` é `BRL` ou `USD`. Os valores monetários são inteiros seguros em
unidades menores. `costPerVcpuMinor` é o custo mensal por vCPU. Use um valor
negativo em `partnerCostDeltaMinor` quando a participação dos parceiros
reduzir esse custo e positivo quando o aumentar. Cada alocação tem um valor
não negativo e uma porcentagem de 0 a 100 sobre a receita do período.

### `/admin/api/investor-links`

| Método | Corpo e sucesso |
| --- | --- |
| `GET` | `200 {"data":{"items":[…]}}`. Sem registros, use uma lista vazia. |
| `POST` | `{"expiresInHours":24}`. Aceita 1, 24 ou 168 horas. Retorne `201 {"data":{…}}` com o registro emitido, incluindo `url`. |
| `DELETE` | `{"id":"link-demo"}`. Retorne `200 {"data":{"revoked":true}}` após efetivar a revogação. Repita o recibo quando o mesmo link já tiver sido revogado. |

Cada registro tem `id`, `expiresAt` (RFC 3339 em UTC com sufixo `Z`) e
`status` (`active`, `expired` ou `revoked`). O ID administrativo é opaco,
distinto do token, e usa de 1 a 128 letras ASCII, dígitos, hífens ou
sublinhados, com letra ou dígito inicial. Leituras podem incluir `url` para
registros ativos. Omita URLs após expiração ou revogação.

A cópia aceita somente uma URL absoluta e canônica da própria origem HTTPS,
com caminho exatamente `/ir/{token}`. O formato rejeita credenciais na URL,
origens ou portas diferentes, caminhos extras, pontos de navegação, espaços,
caracteres de controle, barras invertidas, codificação percentual, consulta e
fragmento. A cópia fica disponível somente enquanto o registro está ativo.
A interface entrega a URL validada à área de transferência por ação explícita
e oferece seleção manual se a área de transferência estiver indisponível.
A revogação exige confirmação e envia apenas o ID administrativo.

### Resumo semanal

O botão **Gerar resumo semanal** abre Doctor e envia
`POST /admin/api/chief-of-staff/chat` com
`{"action":"build_in_public_summary"}`. Essa chamada usa o mecanismo de sessão
e idempotência do [Chief of Staff](CHIEF_OF_STAFF_CONTRACT.md#chief-of-staff-api).
O servidor lê exclusivamente os agregados públicos e os marcos da semana
liberados para publicação. A resposta segue o envelope de chat e inclui
uma proposta `kind: "build_in_public_summary"`, `state: "read_only"`, com
`spec` do catálogo `ChiefOfStaffProposalCard`. A interface exibe somente
o cartão do resumo, sem controles de assinatura, execução ou publicação.

### Erros

Use `{"error":{"code":"Forbidden","message":"Acesso negado."}}` na recusa da
sala, sem campo `data`, com o mesmo código e mensagem para todos os motivos.
O navegador usa texto local fixo para os erros da sala. Para as APIs do Admin,
use `401 Unauthenticated` para sessão ausente ou vencida e `403 Forbidden`
para proprietário não autorizado. Use `404 NotFound` para um ID inexistente,
`409 Conflict` para conflito de estado ou idempotência, `422 ValidationError`
para entrada inválida, `429 RateLimited` e `5xx Unavailable` para falhas de
serviço. Nunca inclua dados parciais, tokens, outros segredos ou detalhes de
infraestrutura nos erros. O cliente insere conteúdo textual exclusivamente
como texto e usa apenas URLs de navegação previstas pelo código ou validadas.
