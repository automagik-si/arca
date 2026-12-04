# Transparência e Sala de investidores

Sirva o bundle em HTTPS. Todos os textos da interface estão em PT-BR.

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
numéricos. A página seleciona e valida esses campos no cliente. O servidor é
responsável pela lista de campos na resposta de rede e pela privacidade dos
agregados.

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

## Erros

Use `{"error":{"code":"Forbidden","message":"Acesso negado."}}` na recusa da
sala, sem campo `data`, com o mesmo código e mensagem para todos os motivos.
O navegador usa texto local fixo para os erros da sala. Nunca inclua dados
parciais, tokens, outros segredos ou detalhes de infraestrutura nos erros.
O cliente insere conteúdo textual exclusivamente como texto e usa apenas
URLs de navegação previstas pelo código ou validadas.
