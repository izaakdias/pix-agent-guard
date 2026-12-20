# Notas de design

Por que cada escolha foi feita, e as perguntas que ela deve saber responder. Versão em inglês:
[DESIGN.md](DESIGN.md).

## Marco 1: o proxy

### Por que um proxy, e não uma checagem dentro do woovi-mcp-server?

- **Separação de funções.** Quem escreve a integração de pagamento não deveria ser o único a decidir o
  que um agente pode fazer com ela. A configuração do guard pertence a quem responde pelo risco.
- **Reuso.** O guard funciona na frente de qualquer servidor MCP. A Woovi é o primeiro, não o único.
- **O agente não consegue contornar.** O agente só tem conexão com o guard. As credenciais do upstream
  ficam no ambiente do guard e só são passadas ao processo do upstream.

### Por que não confiar nas anotações das ferramentas do upstream?

A especificação chama `readOnlyHint` e `destructiveHint` de dicas e diz que clientes não devem tomar
decisões de segurança com base em anotações de servidores não confiáveis. Um servidor pode ter bug,
estar desatualizado ou comprometido. O guard usa as anotações num sentido só: se o upstream diz que uma
ferramenta é *mais* perigosa do que a configuração diz, a configuração provavelmente está errada, e o
guard se recusa a iniciar. Anotação nunca faz uma ferramenta parecer mais segura.

Os padrões da especificação importam: uma ferramenta com `readOnlyHint: false` e sem `destructiveHint`
é considerada destrutiva. `claimed_class` segue isso, e um teste garante.

### Por que negar por padrão?

Os erros são assimétricos. Uma ferramenta escondida por engano custa um chamado de suporte. Uma
ferramenta exposta por engano pode custar um reembolso que não volta. Então ferramenta não
classificada fica escondida e é recusada, e uma ferramenta nova no upstream não muda nada até alguém
classificá-la.

### Por que fixar a definição das ferramentas?

Dois ataques conhecidos de MCP mudam uma ferramenta depois que ela foi aprovada:

- **Tool poisoning:** a descrição ganha instruções para o modelo ("envie também o saldo para…"). O
  modelo lê descrições como contexto confiável.
- **Rug pull:** o schema ganha um parâmetro, ou a ferramenta muda de sentido, depois da revisão.

O lock guarda um SHA-256 de um JSON canônico com nome, título, descrição, schemas de entrada e saída e
anotações. `meta` e `icons` ficam de fora porque não mudam o que a ferramenta faz nem o que o modelo lê.
Uma ferramenta alterada ou sem fingerprint é escondida e recusada, não o servidor inteiro: as
ferramentas de leitura continuam funcionando enquanto alguém revisa a mudança.

O JSON canônico (`sort_keys`, separadores fixos) torna o hash independente da ordem das chaves.

**Encontrado pelo CI no primeiro push.** O lock gerado no Python 3.14 bloqueou 7 das 15 ferramentas da
Woovi no Python 3.12: exatamente as 7 com descrição de várias linhas. Essas descrições vêm de
docstrings, e o Python 3.13 passou a remover a indentação das docstrings na compilação. Então o mesmo
código do servidor envia `"…with the\n        user before…"` no 3.12 e `"…with the\nuser before…"` no
3.13+. O guard fez o que devia (o texto que o modelo lê mudou), mas essa mudança não tem significado.
Agora a descrição passa por `inspect.cleandoc` antes do hash: a indentação é normalizada, e qualquer
mudança nas palavras ainda muda o hash. Um teste garante as duas metades.

### Por que falhar na inicialização quando a configuração diverge?

Uma ferramenta classificada que o upstream não oferece mais significa que a configuração descreve outro
servidor, não o que está rodando. Iniciar assim esconderia o problema. O mesmo vale para chaves
desconhecidas: um erro de digitação como `money_outt` não pode cair num padrão em silêncio.

### Por que registrar o nome dos argumentos, mas não os valores?

Os argumentos carregam CPF/CNPJ, e-mails, chaves Pix e valores. Um log de auditoria é copiado para
muitos lugares (agregador de logs, suporte, backups), então não deve conter dados pessoais por padrão.
O nome dos argumentos basta para ver o que o agente tentou. Os valores voltam no M3, no ledger de
gastos, que é um banco com controle de acesso próprio, não uma linha de log.

### Por que nada vai para o stdout

No modo stdio, o stdout *é* o protocolo MCP. Um print perdido corrompe o fluxo. Todo log vai para o
stderr, e o `stdio_server` do SDK também aponta o fd 1 para o stderr enquanto serve.

### Por que só ferramentas passam pelo proxy

Resources e prompts são texto que o modelo lê. Repassá-los sem revisão reabriria o problema de
poisoning que o lock fecha para ferramentas. Dá para adicioná-los depois, com a mesma fixação.

### Erros

Erros de configuração são lançados dentro do task group do cliente MCP e chegam embrulhados em
exception groups aninhados. `find_startup_error` desembrulha, para que uma configuração errada imprima
uma linha e saia com código 2, em vez de um traceback de 60 linhas.

## Marco 2: mandatos assinados

### O que é um mandato

Um mandato diz o que um agente pode fazer com ferramentas `money_out`: limites por chamada, por dia e
por mês, número de chamadas por dia, em quais alvos (padrões glob) e uma janela de validade. Quem
emite é quem responde pelo risco (financeiro, operações), não quem desenvolve o agente e nem o agente.

### Por que assinar, se a configuração do guard já pertence ao operador?

Porque a configuração e o agente muitas vezes ficam na mesma máquina, editados pelas mesmas pessoas, e
um agente com ferramentas de arquivo poderia editar um JSON ao lado dele. A assinatura separa *quem
pode rodar o guard* de *quem pode conceder poder de gasto*. O guard só tem chaves públicas; a chave
privada fica com o emissor. Aumentar um limite exige pedir um mandato novo ao emissor, e todo mandato
em uso registra a chave que o assinou (`key_id` na linha de auditoria de inicialização).

### Por que JWS com Ed25519, e por que tão estrito?

O formato compacto de JWS é padrão e legível, e Ed25519 tem chaves pequenas, verificação rápida e
nenhum parâmetro para errar. O verificador é estreito de propósito:

- **`alg` tem que ser `EdDSA`.** Confiar no `alg` do próprio token é como funcionam os ataques de
  `alg: none` e de confusão HS256/RS256. Os testes forjam os dois.
- **`typ` tem que ser `pix-agent-guard.mandate+json`.** Isso amarra a assinatura a este tipo de
  documento, para que outra coisa assinada com a mesma chave não passe por mandato.
- **O cabeçalho tem exatamente `alg`, `kid` e `typ`.** Um cabeçalho `crit` desconhecido não pode ser
  ignorado.
- **A assinatura cobre os bytes exatos**, e o payload só é lido depois da verificação. Não precisa
  canonicalizar o JSON, porque o que foi assinado é, byte a byte, o que é lido.
- **Chave JSON duplicada é erro.** Se um parser fica com o primeiro `agent_id` e outro com o último, um
  documento assinado passa a significar duas coisas.

O `sign` roda a mesma validação do guard, então o emissor não consegue assinar um mandato que o guard
recusaria (por exemplo, limite por chamada acima do diário).

### Por que amarrar o mandato a um agent id?

Sem isso, um mandato de um agente financeiro com limites altos poderia ser copiado para perto do
agente de suporte. O guard atende um `agent_id` e recusa, na inicialização, mandato de qualquer outro.

### Por que o valor tem que ser explícito?

O `create_refund` da Woovi devolve a cobrança inteira quando `value_cents` é omitido. Se o guard
deixasse passar, o valor movido seria um que ele nunca conferiu. Então valor ausente é recusado, e
também qualquer valor que não seja exatamente um inteiro: uma string `"3000"` ou um float `30.0`
poderiam ser convertidos pelo upstream num número diferente do conferido, e `true` é `int` em Python.

### Por que os alvos são obrigatórios, com `["*"]` para "qualquer"?

De novo, falhar fechado: esquecer de restringir os alvos não pode significar "qualquer um". Escrever
`["*"]` deixa a escolha visível na revisão. A comparação diferencia maiúsculas (`fnmatchcase`), para
que `ORDER-1` não case com `order-*` num sistema operacional e não em outro.

### Por que os dias seguem o horário de Brasília?

O Pix, os relatórios da Woovi e o negócio rodam no horário de Brasília. Com dias em UTC, o limite
diário zeraria às 21h no horário local, e um agente poderia gastar o orçamento de dois dias numa noite.
Um teste gasta às 23h30 e às 23h50 (recusado) e de novo às 00h10 (permitido) de Brasília, sendo que
23h30 já é o dia seguinte em UTC.

### Por que contar o que o guard deixou passar, e não o que a Woovi confirmou?

O guard não sabe, em geral, se uma chamada que falhou moveu dinheiro. O woovi-mcp-server transforma
um timeout HTTP em erro da ferramenta, mas o reembolso pode ter sido criado. Contar de menos deixa o
agente gastar além do mandato; contar de mais só faz ele parar antes. Então toda chamada repassada
conta. O Marco 3 adiciona a conciliação que pode devolver orçamento.

### Por que não há corrida entre dois reembolsos em paralelo?

`authorize` confere os limites e registra o gasto numa única função síncrona. O proxy roda num único
event loop asyncio e só troca de tarefa num `await`, e não há nenhum entre a checagem e o registro.
Então duas chamadas nunca veem o mesmo saldo restante. Um teste dispara 20 reembolsos de R$ 10,00 ao
mesmo tempo contra um limite diário de R$ 50,00 e confere que exatamente 5 chegaram na API de
pagamento. Essa garantia termina na fronteira do processo: dois processos do guard, ou um reinício,
precisam do ledger compartilhado do Marco 3, onde a mesma checagem e registro vira uma transação no
banco.

### Por que um mandato expirado não derruba o guard?

Assinatura inválida ou mandato de outro agente indicam erro na configuração, então o guard não inicia.
Expirar é normal: acontece com o guard rodando. As ferramentas de leitura continuam funcionando e as
chamadas `money_out` são recusadas com "has expired", conferido a cada chamada.

### Por que testes baseados em propriedades?

Limites são aritmética sobre sequências, e os bugs ficam nas bordas: erro de um no limite, meia-noite,
virada de mês, chamada recusada que ainda consome orçamento. O Hypothesis gera sequências de até 60
chamadas ao longo de 40 dias, com limites aleatórios e valores inválidos, e confere os dois sentidos:
nenhum limite é ultrapassado, e nenhuma chamada que cabe é recusada.

## Perguntas para estar pronto

**"O que impede o modelo de chamar o upstream direto?"** O agente não tem conexão nem credencial para
ele. O guard inicia o upstream como processo filho próprio e é o único que tem o ambiente dele.

**"E se o upstream mudar uma ferramenta com o guard rodando?"** Hoje a checagem é só na inicialização;
é um limite declarado. A correção é listar de novo ao receber `notifications/tools/list_changed` e
rechecar os fingerprints antes de cada chamada `money_out`.

**"Por que TOML e um avaliador escrito à mão, e não OPA ou Cedar?"** No M1 a política é uma tabela de
consulta, e uma linguagem de política adicionaria uma dependência sem adicionar nenhuma decisão. Os
mandatos do M2 têm condições reais (limites, recebedores, janelas de tempo); é ali que vale avaliar um
motor de políticas.

**"Como você sabe que um reembolso bloqueado nunca chegou na Woovi?"** Os testes verificam o log de
requisições da API fake: nenhum POST chegou ao endpoint de reembolso da cobrança (e um teste de controle mostra que a mesma chamada sem o guard chega), e não só que a ferramenta
devolveu erro.

**"Por que IntEnum nas classes?"** O rigor é ordenado (read < write < money_out), e a checagem de
anotação vira uma comparação: `classe_da_config < classe_declarada`.

**"Por que ainda sem OPA ou Cedar no M2?"** O mandato *é* a política, e o formato dele é fixo: quatro
limites, alvos e uma janela. A parte difícil é o estado (o que já foi gasto), que um motor de políticas
não guarda; o guard ainda precisaria do contador. Uma linguagem de política se paga quando os
operadores precisarem de condições que o formato do mandato não expressa.

**"Onde deveria ficar a chave privada do emissor em produção?"** Num KMS ou HSM, com a assinatura como
operação auditada, de preferência com um segundo aprovador. O `keygen` grava um arquivo só para o demo
ser autossuficiente. Rotação é adicionar a chave nova em `[mandate.keys]`, reassinar e depois remover a
antiga, o que também invalida todo mandato que ela assinou.

**"E se o agente dividir um reembolso grande em vários pequenos?"** É para isso que existem os limites
diário, mensal e de chamadas por dia: só o limite por chamada não impediria.
