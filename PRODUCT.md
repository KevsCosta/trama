# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

**Primário: o analista triando logs.** Pessoa de SOC, infra ou segurança ofensiva que
acabou de puxar um `auth.log` ou `access.log` de um servidor e precisa saber, em
segundos, se ali dentro tem um ataque e qual foi a sequência. Conhece syslog, conhece
o formato combined, conhece MITRE ATT&CK. Não precisa que a tela explique o que é
força bruta; precisa que a tela não esconda o que importa.

**Secundário: quem avalia o projeto.** Recrutador, tech lead ou banca abrindo a demo
em `kevscosta.github.io/trama/?amostra` sem nunca ter visto a ferramenta. Essa pessoa
chega pela URL com a amostra já carregada.

A ordem é essa e importa: o desenho se decide pelo analista. O que o avaliador ganha é
que a primeira tela e a amostra carregada contam a história sozinhas, sem tutorial e
sem modo de demonstração separado.

## Stack

Existente e confirmado pelo repositório: HTML, CSS e JavaScript puros, ES modules
nativos, **zero dependências de runtime**, sem passo de build. Publicado como site
estático no GitHub Pages. Testes em `node:test` sem instalar nada. Fontes servidas
localmente em woff2, nunca de CDN.

Esse conjunto é uma afirmação do produto, não um acidente: "sem servidor, sem upload e
sem dependência nenhuma" é o que o Trama vende. Nenhum trabalho futuro pode introduzir
framework, bundler, dependência de runtime ou chamada de rede para terceiros.

## Product Purpose

Um mini SIEM que roda inteiro no navegador. Recebe arquivos de log, normaliza cada
linha em evento, aplica 14 regras de detecção, atribui alertas sem IP ao responsável
provável e correlaciona o que sobrou em incidentes mapeados no MITRE ATT&CK.

Sucesso é o analista bater o olho e entender a cadeia do ataque — não ver uma lista de
alertas. A correlação é o produto; os alertas isolados são matéria-prima.

## Positioning

Um SIEM de verdade (Splunk, Wazuh, Elastic) exige servidor, ingestão e configuração.
Um `grep` não correlaciona. O Trama faz o ciclo completo — parse, regra, atribuição,
correlação — em escala de bolso, numa aba do navegador, sem nada sair da máquina.

O mecanismo que um concorrente próximo não copiaria de graça: **atribuição por último
login**. Alertas de `sudo` e `useradd` não trazem IP. O Trama procura o último login
bem-sucedido daquele usuário e liga o alerta ao IP de origem. É isso que costura 7
alertas de dois arquivos diferentes no mesmo incidente.

## Operating Context

- Entrada por arrastar-e-soltar ou seletor de arquivos; vários arquivos de uma vez, e a
  correlação funciona entre eles.
- A sessão inteira é uma aba. Não há conta, servidor nem persistência; a tela de entrada
  é de demonstração (`analista` / `trama`) e diz isso ao usuário na própria tela.
- Saída de trabalho: export JSON com o relatório completo, incluindo todas as linhas de
  evidência (a tela mostra um recorte; o export leva tudo).
- Análise é síncrona e local, na casa de dezenas de milissegundos para milhares de
  linhas. Não há estado de carregamento longo a projetar, mas há um estado "analisando".
- Tema claro e escuro, seguindo o sistema na primeira visita e lembrando a escolha.
- Idioma da interface: português do Brasil. Termos técnicos e IDs do ATT&CK em inglês.

## Capabilities and Constraints

**Faz:** parse de `auth.log`/`secure` (syslog clássico e RFC 3339; sshd, sudo, useradd) e
de `access.log` combined (Nginx e Apache); 14 regras com janela deslizante e padrões de
payload; decodificação dupla de URL antes de aplicar regras; severidade sensível ao
status HTTP; atribuição por último login; correlação em incidentes quando o mesmo IP
cobre 2+ táticas ou gera um crítico; ranking de origens com risco de 0 a 100; matriz
ATT&CK com 11 técnicas em 6 táticas; export JSON.

**Não faz, e não deve parecer que faz:** não é coletor nem escuta em tempo real — é
analisador de arquivo. Não enriquece IP (sem ASN, sem país, sem geolocalização). Não lê
EVTX nem regras Sigma. Não tem conta, servidor, multi-usuário, histórico entre sessões
nem alerta por e-mail.

**Restrição de segurança que governa todo o front:** log é entrada hostil. As linhas de
evidência mostradas na tela contêm os próprios payloads de XSS do ataque. Todo dado
vindo de log entra no DOM por `textContent`, nunca por `innerHTML`. Qualquer componente
novo herda essa regra sem exceção.

**Acessibilidade e movimento:** `prefers-reduced-motion` desliga animação e o fundo
animado. Tudo que é informação de cor tem rótulo em texto.

## Brand Commitments

- **Nome:** Trama. Da acepção dupla — os fios cruzados que formam o tecido, e a
  conspiração. A frase que carrega isso: "os fios soltos dos seus logs, ligados".
- **Marca:** o escudo com olho de pupila em fenda. Confirmado como permanente. Pisca de
  vez em quando e quando uma análise termina.
- **Voz:** direta, técnica, sem marketing, em português do Brasil. O README assume os
  limites da ferramenta em voz alta ("Limites honestos"). A interface faz o mesmo: a
  tela de entrada avisa que o login não protege nada.
- **Aberto a substituição, confirmado pelo usuário:** a família tipográfica (hoje IBM
  Plex Sans e Mono — pode trocar desde que continue local em woff2), a paleta (hoje
  turquesa `#2cc5d8` — a cor inteira está em aberto) e o fundo animado em canvas (o
  usuário gosta do atual e está aberto a alternativas).
- **Arquitetura de tela pedida pelo usuário:** console de três colunas — navegação à
  esquerda, lista no meio, painel de detalhe fixo à direita para o alerta ou incidente
  selecionado. Mais denso, mais detalhado, mais perto de um SIEM operacional.

## Evidence on Hand

- `samples/auth.log` e `samples/access.log`: amostras determinísticas geradas por
  `tools/gerar-amostras.mjs`. Reconstroem um ataque completo de 01:40 a 03:13 —
  varredura, força bruta, login aceito, sudo para root, conta de persistência criada.
  Rendem 5.468 eventos, 18 alertas, 4 incidentes, 393 origens.
- IPs das amostras são das faixas de documentação (RFC 5737) e CGNAT (RFC 6598).
  Nenhum é real. Não inventar IPs fora dessas faixas.
- 25 testes em `test/` cobrindo parsers, os limites de cada regra e o cenário completo.
- Capturas em `docs/painel.png`, `docs/login.png`, `docs/evidencia.png` — registram o
  visual **anterior** ao redesign v2 e valem como anti-referência, não como alvo.
- Não existem: clientes, depoimentos, números de adoção, benchmark contra SIEM
  comercial, licença paga. Nada disso pode ser fabricado em tela ou em copy.

## Product Principles

1. **A correlação é o produto.** Alerta solto é matéria-prima. A tela existe para
   mostrar a cadeia; o que não ajuda a ver a cadeia é ruído.
2. **Severidade é hierarquia, não decoração.** Crítico tem que ganhar a tela sem que o
   analista procure. Quatro níveis de cor existem para separar, não para colorir.
3. **Honestidade sobre o limite.** A ferramenta diz o que não pega. Nenhuma tela pode
   sugerir coleta em tempo real, inteligência de ameaça ou cobertura que não existe.
4. **O log é hostil.** Nenhum dado de log chega ao DOM por `innerHTML`, em nenhum
   componente, em nenhuma circunstância.
5. **Nada sai da máquina.** Zero dependência, zero rede, zero upload — e a interface
   afirma isso onde o usuário decide confiar.

## Accessibility & Inclusion

- Toda informação codificada em cor (severidade, cadeia de táticas, risco) tem
  equivalente em texto ou `aria-label`.
- `prefers-reduced-motion: reduce` desliga animações e o fundo em canvas.
- Navegação por teclado em todos os controles; a evidência é uma região focável.
- Alvos de toque e leitura confortáveis até 560px de largura.
- Não há requisito formal de conformidade (WCAG AA ou outro) estabelecido pelo usuário.
