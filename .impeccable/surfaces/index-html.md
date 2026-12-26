---
version: 1
slug: "index-html"
primary_target: "index.html"
related_targets: ["css/trama.css","src/app.js","src/login.js"]
---

# Superfície: o console da Trama (index.html)

Escopo: a aplicação inteira — tela de entrada, estado vazio e o console de análise.
Modo do visitante: **Operate**. O analista veio completar uma tarefa: descobrir se
aquele log tem um ataque e qual foi a sequência.

Público e tarefa: analista de SOC/infra triando um `auth.log` ou `access.log` real,
com o relógio correndo. Secundário: quem avalia o projeto pela demo, que chega com a
amostra já carregada e precisa entender sozinho.

Ação: ler a conclusão, descer até a prova, exportar o relatório.
Prova e conteúdo: 14 regras, 11 técnicas ATT&CK, as amostras determinísticas, e as
linhas de log citadas na íntegra.
Restrições: zero dependência de runtime, sem build, sem rede, ES modules nativos,
`textContent` para todo dado de log, `prefers-reduced-motion` respeitado, pt-BR.

Alvo de craft nomeado pelo usuário: vocabulário de Splunk/Sentinel/CrowdStrike,
densidade de Grafana/Datadog/Kibana, acabamento de Linear/Vercel/Sentry.

Momento memorável: a síntese de causa provável escrita em prosa a partir dos dados
reais, com cada afirmação carregando a citação que a sustenta.

## Direction contract

**THESIS:** A tela é o relatório de resposta a incidente que o analista teria que
escrever no fim do dia, já escrito. Recusa a arrumação padrão da categoria — faixa de
KPIs, barra temporal, lista de alertas em cartões arredondados — porque aquilo entrega
números sem conclusão e obriga o analista a montar a história de cabeça. Aqui a
conclusão vem primeiro e a prova vem numerada embaixo dela.

**OWN-WORLD:** Papel de dossiê `#f4f2ec` e grafite `#16171a` como os dois estados do
mesmo documento, nunca branco puro nem preto puro. Tinta `#1a1a18` / `#e8e6e0`. Óxido
`#9a2b24` como a cor própria do documento: numeração de seção, carimbo, marca de
citação. Severidade é a única outra cor, numa rampa de classificação impressa e
calibrada — crítico `#a81f2d`, alto `#b4541a`, médio `#8a6d1f`, baixo `#3f5e76` — tinta,
não neon. Fios de 1px desenhados em toda parte: a armação é visível, não subentendida.
Nada de sombra, gradiente ou canto maior que 2px; profundidade por fio e recuo. Public
Sans para rótulo e cifra, Source Serif 4 para a prosa do relatório, Spline Sans Mono
para tudo que é citado da máquina. Componentes: linha de tabela regrada, número de
seção pendurado na margem, folha de anexo, carimbo, ficha de citação, bloco de cadeia
de custódia.

**STORY:** O analista entende que a Trama já chegou a uma conclusão e a escreveu;
acredita nela porque cada afirmação da síntese carrega a citação que a sustenta, até a
linha de log; e age abrindo o anexo, confirmando a prova e exportando o relatório.

**FIRST VIEWPORT:** Três colunas sem cartão nenhum. À esquerda, o sumário numerado do
relatório com contagem viva por seção, e no rodapé o bloco de cadeia de custódia:
arquivos carregados, linhas lidas, hora da análise. No centro, a seção 1, SÍNTESE: um
parágrafo de causa provável em prosa serifada, em medida de leitura real, gerado dos
dados — quem, quando, por quais táticas, o que caiu — com cada afirmação levando sua
citação viva; abaixo dele, as cifras em contraste de escala apenas, a cifra enorme
contra o rótulo minúsculo em mono, sem tamanhos intermediários. À direita, a folha de
anexo aberta: número permanente, regra, técnicas e as linhas de log citadas com arquivo
e número de linha. A ação primária, carregar logs, fica no alto da coluna esquerda.

**FORM:** Dossiê de Caso — dossiê forense e relatório de resposta a incidente.
Candidato 2 da lista fundamentada re-rolada, escolhido pelo usuário no registro
`safer`, onde a designação do sorteio ficou suspensa. Seed key 732cfe49. Interação
assinatura: **a citação resolve**. Todo número do relatório é uma citação viva —
`§3.4`, `A-07`, um IP, uma hora — e clicar abre o anexo correspondente com as linhas de
origem destacadas; passar o ponteiro mostra a prévia na margem. Nenhuma cifra sem a
prova a um clique. Gramática de movimento: estrutura não desliza nem desvanece, assenta
em dois quadros, como carimbo; só o conteúdo do anexo tem transição suave; filtrar não
remove, risca e mantém contado.

**FINISH:** unreviewed and undocumented is unfinished; this build ends with the finish
review, the verdict, DESIGN.md, and every shipping raster carrying its provenance
