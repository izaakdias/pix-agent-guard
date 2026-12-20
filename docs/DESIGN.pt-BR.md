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
