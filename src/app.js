// Interface da Trama. Regra de ouro: log é entrada hostil (traz <script>, aspas,
// payloads). Nada aqui usa innerHTML com dado de log: todo texto entra via
// textContent, através de h() e document.createTextNode.
//
// Mundo visual: dossiê de caso. A tela é o relatório que o analista teria que
// escrever — a conclusão primeiro, a prova numerada embaixo, e toda cifra
// citável resolve no anexo que a sustenta.
import { analyze } from './engine.js';
import { RULES, SEVERITIES, SEVERITY_LABEL } from './rules.js';
import { TACTICS, TECHNIQUES, techniqueUrl } from './mitre.js';
import { criarCampo } from './campo.js';
import { abrirEntrada, logado, piscar, sair } from './login.js';

const $ = (sel) => document.querySelector(sel);
const SVG_NS = 'http://www.w3.org/2000/svg';

/** Cria elemento. Strings e números viram nós de texto (seguro para log). */
function h(tag, attrs = {}, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v == null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k === 'style') el.style.cssText = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const c of children.flat(Infinity)) {
    if (c == null || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

function s(tag, attrs = {}, text) {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
  if (text != null) el.textContent = text;
  return el;
}

const ico = (d) => {
  const svg = s('svg', { class: 'ico', viewBox: '0 0 24 24', 'aria-hidden': 'true' });
  for (const p of [].concat(d)) svg.append(s('path', { d: p }));
  return svg;
};

const fmtN = (n) => n.toLocaleString('pt-BR');
const fmtHora = (ts) => new Date(ts).toLocaleTimeString('pt-BR', { hour: '2-digit', minute: '2-digit', second: '2-digit' });
const fmtHM = (ts) => new Date(ts).toLocaleTimeString('pt-BR', { hour: '2-digit', minute: '2-digit' });
const fmtData = (ts) => new Date(ts).toLocaleDateString('pt-BR', { day: '2-digit', month: '2-digit', year: 'numeric' });
const tatica = (id) => TACTICS.find((t) => t.id === id)?.pt ?? id;
const sevNome = (sev) => SEVERITY_LABEL[sev].charAt(0) + SEVERITY_LABEL[sev].slice(1).toLowerCase();
const sevCodigo = (sev) => SEVERITY_LABEL[sev].charAt(0);
const plural = (n, um, varios) => (n === 1 ? um : varios);

/** Célula de classificação: código impresso numa célula regrada, nunca borda colorida. */
const classif = (sev) => h('span', { class: `classif sev-${sev}`, title: sevNome(sev), 'aria-label': sevNome(sev) }, sevCodigo(sev));

// ------------------------------------------------------------------ estado
const state = {
  result: null,
  secao: 'sintese',
  anexo: null,      // { tipo, chave }
  filtro: 'all',
  busca: '',
  fontes: [],       // [{ nome, de, ate }] em linhas físicas do material carregado
};
let campo = null;

const SECOES = [
  { id: 'sintese', n: 1, titulo: 'Síntese', dica: 'conclusão primeiro, prova depois' },
  { id: 'incidentes', n: 2, titulo: 'Incidentes', dica: 'alertas do mesmo IP em 2+ táticas, ou críticos' },
  { id: 'alertas', n: 3, titulo: 'Alertas', dica: 'clique na referência para abrir o anexo' },
  { id: 'origens', n: 4, titulo: 'Origens', dica: 'risco de 0 a 100' },
  { id: 'matriz', n: 5, titulo: 'Matriz ATT&CK', dica: 'técnicas cobertas pelas regras' },
  { id: 'regras', n: 6, titulo: 'Regras', dica: 'os limiares que produziram os alertas' },
];

/** Referência permanente de um alerta: A-01, A-02… na ordem do relatório. */
const refAlerta = (i) => `A-${String(i + 1).padStart(2, '0')}`;
const indiceAlerta = (r, a) => r.alerts.indexOf(a);

/** Linha citável: mapeia a linha física do material de volta para arquivo:linha. */
function citarLinha(ev) {
  const n = ev.lineNo;
  if (!n) return null;
  const f = state.fontes.find((x) => n >= x.de && n <= x.ate);
  return f ? { arquivo: f.nome, linha: n - f.de + 1 } : { arquivo: 'material', linha: n };
}

// ------------------------------------------------------------------ estado da barra
function setEstado(rotulo, texto, modo = '') {
  const el = $('#estado');
  el.className = `estado ${modo}`;
  el.replaceChildren(h('span', { class: 'marca-estado' }), h('b', {}, rotulo), h('span', { class: 'txt' }, texto));
  document.body.classList.toggle('ocupado', modo === 'ocupado');
  campo?.intensidade(modo === 'ocupado');
}

// ------------------------------------------------------------------ entrada de material
function registrarFontes(textos, nomes) {
  let cursor = 1;
  state.fontes = textos.map((t, i) => {
    const linhas = t.split(/\r?\n/).length;
    const de = cursor;
    cursor += linhas;
    return { nome: nomes[i], de, ate: de + linhas - 1, linhas };
  });
}

async function lerArquivos(fileList) {
  const files = [...fileList];
  if (!files.length) return;
  setEstado('lendo', `${files.length} ${plural(files.length, 'arquivo', 'arquivos')}`, 'ocupado');
  const textos = await Promise.all(files.map((f) => f.text()));
  rodar(textos, files.map((f) => f.name));
}

async function carregarAmostra() {
  setEstado('lendo', 'amostra de registro', 'ocupado');
  try {
    const caminhos = ['samples/auth.log', 'samples/access.log'];
    const textos = await Promise.all(caminhos.map(async (p) => {
      const r = await fetch(p);
      if (!r.ok) throw new Error(`${p}: HTTP ${r.status}`);
      return r.text();
    }));
    rodar(textos, ['auth.log (amostra)', 'access.log (amostra)']);
  } catch (err) {
    setEstado('erro', 'não consegui ler a amostra; abra pelo servidor (npm run dev)', 'erro');
    console.error(err);
  }
}

function rodar(textos, nomes) {
  setEstado('analisando', 'aplicando as 14 regras', 'ocupado');
  // setTimeout (e não rAF) para pintar o estado antes, e funcionar em aba de fundo
  setTimeout(() => {
    const texto = textos.join('\n');
    const r = analyze(texto);
    registrarFontes(textos, nomes);
    state.result = r;
    state.filtro = 'all';
    state.busca = '';
    state.anexo = null;
    state.secao = 'sintese';
    state.analisadoEm = Date.now();

    if (!r.events.length) {
      setEstado('erro', `nenhuma linha reconhecida em ${fmtN(r.lines)}; formatos: auth.log e access.log (combined)`, 'erro');
      return;
    }
    const ms = r.stats.ms < 1 ? '<1' : r.stats.ms.toFixed(0);
    setEstado('caso aberto', `${fmtN(r.stats.events)} eventos · ${r.alerts.length} alertas · ${ms} ms`, 'vivo');
    $('#topo-ref').textContent = `${nomes.length} ${plural(nomes.length, 'arquivo', 'arquivos')} · ${fmtN(r.lines)} linhas · ${fmtData(r.stats.first)}`;
    document.body.classList.remove('sem-caso');
    $('#bt-export').disabled = false;
    $('#bt-limpar').disabled = false;
    const marcas = new Map();
    for (const a of r.alerts) {
      for (const ev of a.events) {
        if (!ev.lineNo) continue;
        const atual = marcas.get(ev.lineNo);
        if (!atual || SEVERITIES.indexOf(a.severity) < SEVERITIES.indexOf(atual)) marcas.set(ev.lineNo, a.severity);
      }
    }
    campo?.material(texto, marcas);
    campo?.pulso();
    piscar(document.querySelector('.brand-mark'));
    pintarIndice();
    pintarCustodia();
    irPara('sintese', r.incidents.length ? { anexo: { tipo: 'incidente', chave: r.incidents[0].id } } : undefined);
  }, 30);
}

// ------------------------------------------------------------------ sumário
function pintarIndice() {
  const r = state.result;
  const lista = $('#indice');
  if (!r) { lista.replaceChildren(); return; }
  const contagens = {
    sintese: '',
    incidentes: r.incidents.length,
    alertas: r.alerts.length,
    origens: r.topIps.length,
    matriz: `${Object.keys(r.techniques).length}/${Object.keys(TECHNIQUES).length}`,
    regras: RULES.length,
  };
  const critico = r.incidents.some((i) => i.severity === 'critical');
  lista.replaceChildren(...SECOES.map((sec) => h('li', {},
    h('button', {
      type: 'button',
      class: sec.id === 'incidentes' && critico ? 'ix-perigo' : '',
      'aria-current': state.secao === sec.id ? 'page' : null,
      onclick: () => irPara(sec.id),
    },
      h('span', { class: 'ix-n' }, `§${sec.n}`),
      h('span', {}, sec.titulo),
      h('span', { class: 'ix-c' }, String(contagens[sec.id] ?? ''))))));
}

function pintarCustodia() {
  const r = state.result;
  const dl = $('#custodia-dl');
  const linhas = [
    ['Arquivos', state.fontes.map((f) => f.nome).join(', ')],
    ['Linhas', `${fmtN(r.lines)} lidas · ${fmtN(r.unparsed)} não reconhecidas`],
    ['Eventos', `${fmtN(r.stats.auth)} auth · ${fmtN(r.stats.web)} web`],
    ['Análise', `${fmtData(state.analisadoEm)} ${fmtHora(state.analisadoEm)}`],
    ['Motor', `${RULES.length} regras · local, sem rede`],
  ];
  dl.replaceChildren(...linhas.flatMap(([k, v]) => [h('dt', {}, k), h('dd', {}, v)]));
  $('#custodia').hidden = false;
}

// ------------------------------------------------------------------ navegação
function irPara(secaoId, { anexo } = {}) {
  state.secao = secaoId;
  const sec = SECOES.find((x) => x.id === secaoId);
  $('#folha-n').textContent = `§${sec.n}`;
  $('#folha-tit').textContent = sec.titulo;
  $('#folha-dica').textContent = sec.dica;
  $('#corpo').replaceChildren(SECAO[secaoId](state.result));
  pintarIndice();
  if (anexo) abrirAnexo(anexo.tipo, anexo.chave);
  $('#folha').scrollTop = 0;
  // o momento autoral: a seção assenta como carimbo, em dois quadros
  document.body.classList.remove('assentando');
  void document.body.offsetWidth;
  document.body.classList.add('assentando');
}

// ------------------------------------------------------------------ citação
/** Toda cifra citável do relatório resolve no anexo que a sustenta. */
function cit(rotulo, tipo, chave, { rotuloAcessivel } = {}) {
  const ativo = state.anexo && state.anexo.tipo === tipo && state.anexo.chave === chave;
  return h('button', {
    type: 'button', class: 'cit',
    'aria-current': ativo ? 'true' : null,
    'aria-label': rotuloAcessivel ?? `Abrir o anexo ${rotulo}`,
    onclick: () => abrirAnexo(tipo, chave),
  }, rotulo);
}

const citAlerta = (r, a) => cit(refAlerta(indiceAlerta(r, a)), 'alerta', a.id, { rotuloAcessivel: `Abrir o anexo do alerta ${a.rule.title}` });
const citIncidente = (inc) => cit(inc.id, 'incidente', inc.id, { rotuloAcessivel: `Abrir o anexo do incidente ${inc.id}` });
const citOrigem = (ip) => cit(ip, 'origem', ip, { rotuloAcessivel: `Abrir o anexo da origem ${ip}` });

// ============================================================ §1 SÍNTESE
/**
 * A conclusão, escrita em prosa a partir dos dados reais. Nenhuma frase aqui
 * afirma nada que o motor não tenha produzido: cada número vem do resultado.
 */
function sintese(r) {
  const st = r.stats;
  const p = [];
  const mesmoDia = fmtData(st.first) === fmtData(st.last);

  // escopo do material
  p.push(h('p', { class: 'sintese' },
    'O material entregue soma ', h('strong', {}, fmtN(st.events)), ' eventos reconhecidos em ',
    `${state.fontes.length} ${plural(state.fontes.length, 'arquivo', 'arquivos')}`,
    ', entre ', fmtHM(st.first), ' e ', fmtHM(st.last),
    mesmoDia ? ` de ${fmtData(st.first)}` : ` (${fmtData(st.first)} a ${fmtData(st.last)})`,
    '. A aplicação das ', String(RULES.length), ' regras produziu ',
    h('strong', {}, `${r.alerts.length} ${plural(r.alerts.length, 'alerta', 'alertas')}`),
    st.bySeverity.critical
      ? [', ', h('strong', { class: 'classif-txt sev-critical' }, `${st.bySeverity.critical} ${plural(st.bySeverity.critical, 'crítico', 'críticos')}`)]
      : ', nenhum deles crítico',
    `, em ${r.topIps.length} das ${fmtN(st.ips)} origens observadas.`));

  // a conclusão
  if (r.incidents.length) {
    const lead = r.incidents[0];
    const nt = lead.tactics.length;
    const virada = lead.steps.find((a) => a.severity === 'critical') ?? lead.steps.at(-1);
    p.push(h('p', { class: 'sintese' },
      h('strong', {}, `${r.incidents.length} ${plural(r.incidents.length, 'cadeia foi correlacionada', 'cadeias foram correlacionadas')}`),
      '. A mais extensa, ', citIncidente(lead), ', parte de ', citOrigem(lead.ip),
      ` e atravessa ${nt} ${plural(nt, 'tática', 'táticas')} do ATT&CK, de `,
      tatica(lead.tactics[0]).toLowerCase(), ' a ', tatica(lead.tactics.at(-1)).toLowerCase(),
      `, entre ${fmtHM(lead.first)} e ${fmtHM(lead.last)}. `,
      virada ? ['O ponto de virada é ', citAlerta(r, virada), ', às ', fmtHM(virada.first), ': ',
        h('em', {}, virada.rule.title.toLowerCase()), '. ', virada.details] : null));
  } else {
    p.push(h('p', { class: 'sintese sintese-vazia' },
      'Nenhuma cadeia foi correlacionada: nenhum endereço cobriu duas táticas nem gerou alerta crítico. ',
      r.alerts.length ? 'Os alertas isolados estão em §3.' : 'Nenhuma regra disparou neste material.'));
  }

  // o mecanismo: atribuição por último login
  const atribuidos = r.alerts.filter((a) => a.attributedVia);
  if (atribuidos.length) {
    p.push(h('p', { class: 'sintese' },
      `${atribuidos.length} ${plural(atribuidos.length, 'alerta não trazia', 'alertas não traziam')} endereço de origem `,
      '— é o caso de ', h('em', {}, 'sudo'), ' e ', h('em', {}, 'useradd'), ', que registram o usuário e não o IP. ',
      plural(atribuidos.length, 'Ele foi ligado', 'Eles foram ligados'),
      ' à origem pelo último login bem-sucedido daquele usuário. É essa costura que junta eventos de ',
      h('em', {}, 'auth.log'), ' e ', h('em', {}, 'access.log'), ' num mesmo incidente.'));
  }

  // limite honesto
  p.push(h('p', { class: 'sintese' },
    'A Trama analisa o arquivo entregue e nada além dele: não coleta em tempo real, não enriquece endereço e não vê o que ficou abaixo dos limiares das regras, listados em §6.'));

  return h('div', {}, ...p);
}

/**
 * Cartaz da §1: todas as chegadas de alerta sobre uma única régua de tempo,
 * com o volume de eventos por baixo e a janela do incidente principal marcada.
 * É a mesma ideia de uma carta de investigação: gravadores distintos, um relógio só.
 */
function cartazCadeia(r) {
  const st = r.stats;
  const W = 1200, H = 260;
  const yTopo = 34, yBase = 196, yEixo = 216;
  const span = Math.max(1, st.last - st.first);
  const x = (ts) => ((ts - st.first) / span) * W;
  const svg = s('svg', {
    viewBox: `0 0 ${W} ${H}`, role: 'img',
    'aria-label': `Linha do tempo do caso: ${r.alerts.length} alertas entre ${fmtHM(st.first)} e ${fmtHM(st.last)}.`,
  });

  // janela do incidente principal
  const lead = r.incidents[0];
  if (lead) {
    const x0 = x(lead.first), x1 = Math.max(x(lead.last), x0 + 2);
    svg.append(s('rect', { class: 'janela', x: x0, y: yTopo - 12, width: x1 - x0, height: yBase - yTopo + 12 }));
  }

  // volume de eventos: o corpo da figura
  const { buckets } = r.timeline;
  const max = Math.max(...buckets.map((b) => b.events), 1);
  const bw = W / buckets.length;
  buckets.forEach((b, i) => {
    if (!b.events) return;
    const alt = Math.max((b.events / max) * (yBase - yTopo - 6), 1.5);
    svg.append(s('rect', { class: 'volume', x: i * bw + bw * 0.12, y: yBase - alt, width: Math.max(bw * 0.76, 0.8), height: alt, style: `--i:${i}` }));
  });

  svg.append(s('line', { class: 'eixo', x1: 0, y1: yBase, x2: W, y2: yBase }));

  // chegadas: uma régua vertical por alerta, na cor da classificação
  const ordem = [...r.alerts].sort((a, b) => a.first - b.first);
  ordem.forEach((a, i) => {
    const px = x(a.first);
    const g = s('g');
    g.append(s('title', {}, `${fmtHM(a.first)} · ${a.rule.title} · ${sevNome(a.severity)}`));
    g.append(s('line', {
      class: `chegada${a.severity === 'critical' ? ' cr' : ''}`, x1: px, y1: yTopo, x2: px, y2: yBase,
      stroke: `var(--${a.severity})`, style: `--i:${i}`,
    }));
    svg.append(g);
  });

  // só o crítico ganha etiqueta: é o que decide a próxima ação
  const criticos = ordem.filter((a) => a.severity === 'critical');
  const ocupado = [];  // evita etiquetas sobrepostas: desce de faixa quando colide
  criticos.forEach((a) => {
    const px = Math.min(Math.max(x(a.first), 18), W - 18);
    let faixa = 0;
    while (ocupado.some((o) => o.faixa === faixa && Math.abs(o.px - px) < 34)) faixa++;
    ocupado.push({ px, faixa });
    svg.append(s('text', {
      class: 'refT', x: px, y: 12 + faixa * 12, 'text-anchor': 'middle', fill: 'var(--critical)',
    }, refAlerta(indiceAlerta(r, a))));
  });

  // régua de tempo
  const marcas = 8;
  for (let i = 0; i <= marcas; i++) {
    const px = (i / marcas) * W;
    const ts = st.first + (i / marcas) * span;
    svg.append(s('line', { class: 'eixo', x1: px, y1: yBase, x2: px, y2: yBase + 5 }));
    svg.append(s('text', {
      class: 'marcaT', x: Math.min(Math.max(px, 18), W - 18), y: yEixo, 'text-anchor': i === 0 ? 'start' : i === marcas ? 'end' : 'middle',
    }, fmtHM(ts)));
  }

  return h('div', { class: 'cartaz' },
    h('div', { class: 'cartaz-rot' },
      h('span', { class: 'rotulo' }, lead ? `Figura 1 · a cadeia de ${lead.ip}` : 'Figura 1 · chegadas no tempo'),
      h('span', { class: 'ap' }, `${r.alerts.length} chegadas · faixa marcada = janela de ${lead ? lead.id : 'nenhum incidente'}`)),
    svg);
}

function dadosDoCaso(r) {
  const st = r.stats;
  const mesmoDia = fmtData(st.first) === fmtData(st.last);
  const linha = (rot, conteudo, apoio) => h('tr', {},
    h('th', { scope: 'row' }, rot),
    h('td', {}, conteudo, apoio && h('span', { class: 'ap' }, `  ${apoio}`)));
  return h('table', { class: 'dados' }, h('tbody', {},
    linha('Eventos', h('b', {}, fmtN(st.events)), `${fmtN(st.auth)} auth · ${fmtN(st.web)} web`),
    linha('Alertas', h('b', {}, fmtN(r.alerts.length)),
      SEVERITIES.filter((sv) => st.bySeverity[sv]).map((sv) => `${st.bySeverity[sv]} ${sevNome(sv).toLowerCase()}`).join(' · ') || 'nenhum'),
    linha('Incidentes', h('b', {}, fmtN(r.incidents.length)), r.incidents.length ? 'cadeias correlacionadas' : 'nenhuma cadeia'),
    linha('Origens', h('b', {}, fmtN(st.ips)), `${r.topIps.length} com alerta`),
    linha('Período', h('b', {}, `${fmtHM(st.first)}–${fmtHM(st.last)}`), mesmoDia ? fmtData(st.first) : `${fmtData(st.first)} a ${fmtData(st.last)}`),
    linha('Técnicas', h('b', {}, `${Object.keys(r.techniques).length}/${Object.keys(TECHNIQUES).length}`), 'do recorte ATT&CK usado'),
  ));
}

function figuraTempo(r) {
  const { buckets, bucketMs } = r.timeline;
  const W = 1200, H = 118, topo = 4, base = 1;
  const max = Math.max(...buckets.map((b) => b.events), 1);
  const bw = W / buckets.length;
  const svg = s('svg', {
    viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: 'none', role: 'img',
    'aria-label': `Distribuição dos eventos no tempo, em blocos de ${bucketMs / 60000} minutos. Pico de ${fmtN(max)} eventos.`,
  });
  svg.append(s('line', { x1: 0, y1: H - base, x2: W, y2: H - base, stroke: 'var(--fio-forte)', 'stroke-width': 1 }));
  buckets.forEach((b, i) => {
    if (!b.events) return;
    const alt = Math.max((b.events / max) * (H - topo - base), 1.5);
    const g = s('g');
    g.append(s('title', {}, `${fmtHM(b.ts)} · ${fmtN(b.events)} eventos${b.alerts ? ` · ${b.alerts} em alertas` : ''}`));
    g.append(s('rect', {
      class: 'barra', x: i * bw + bw * 0.1, y: H - base - alt, width: Math.max(bw * 0.8, 1), height: alt,
      fill: b.worst ? `var(--${b.worst})` : 'var(--fio-forte)', style: `--i:${i}`,
    }));
    svg.append(g);
  });
  const marcas = 6;
  const eixo = h('div', { class: 'fig-eixo', 'aria-hidden': 'true' },
    Array.from({ length: marcas + 1 }, (_, i) => buckets[Math.round((i / marcas) * (buckets.length - 1))])
      .map((b) => h('span', {}, b ? fmtHM(b.ts) : '')));
  const presentes = SEVERITIES.filter((sv) => buckets.some((b) => b.worst === sv));
  const legenda = h('div', { class: 'fig-legenda', 'aria-hidden': 'true' },
    h('span', {}, h('i'), 'sem alerta'),
    presentes.map((sv) => h('span', { class: `sev-${sv}` }, h('i'), sevNome(sv))));
  return h('div', { class: 'figura' }, svg, eixo, legenda,
    h('p', { class: 'fig-nota' }, `Blocos de ${bucketMs / 60000} min. A cor do bloco é o pior alerta registrado dentro dele.`));
}

// ========================================================= §2 INCIDENTES
function incidentes(r) {
  if (!r.incidents.length) {
    return h('div', { class: 'bloco' },
      h('p', { class: 'nenhum' }, 'Nenhuma cadeia de ataque foi correlacionada. Os alertas isolados estão em §3.'));
  }
  return h('div', { class: 'bloco' }, r.incidents.map((inc) => h('article', { class: `inc sev-${inc.severity}` },
    h('header', { class: 'inc-topo' },
      h('span', { class: 'inc-id' }, inc.id),
      classif(inc.severity),
      h('span', { class: 'classif-txt' }, sevNome(inc.severity)),
      h('button', { class: 'inc-ip', type: 'button', onclick: () => abrirAnexo('origem', inc.ip), title: 'Abrir o anexo desta origem' }, inc.ip),
      h('time', { class: 'inc-h' }, `${fmtHora(inc.first)} → ${fmtHora(inc.last)}`)),
    h('div', { class: 'cadeia', role: 'img', 'aria-label': `Táticas cobertas: ${inc.tactics.map(tatica).join(', ')}` },
      TACTICS.map((t, i) => h('span', { class: inc.tactics.includes(t.id) ? 'hit' : '', style: `--i:${i}` }))),
    h('div', { class: 'cadeia-nomes', 'aria-hidden': 'true' },
      TACTICS.map((t) => h('span', { class: inc.tactics.includes(t.id) ? 'hit' : '' }, t.pt))),
    h('ol', { class: 'passos' }, inc.steps.map((a) => h('li', {},
      h('time', {}, fmtHM(a.first)),
      citAlerta(r, a),
      h('span', { class: `p-tit sev-${a.severity}` }, a.rule.title),
      h('span', { class: 'p-det' }, a.attributedVia ? `${a.details} (via ${a.attributedVia})` : a.details)))))));
}

// ============================================================ §3 ALERTAS
function alertasVisiveis(r) {
  const q = state.busca.trim().toLowerCase();
  return r.alerts.filter((a) => (state.filtro === 'all' || a.severity === state.filtro)
    && (!q || [a.subject, a.ip, a.user, a.rule.title, a.rule.id, ...a.rule.mitre].some((v) => v?.toLowerCase().includes(q))));
}

function alertas(r) {
  const contagens = Object.fromEntries(SEVERITIES.map((sv) => [sv, r.alerts.filter((a) => a.severity === sv).length]));
  const chips = [['all', 'Todos', r.alerts.length], ...SEVERITIES.filter((sv) => contagens[sv]).map((sv) => [sv, sevNome(sv), contagens[sv]])];
  const filtros = h('div', { class: 'filtros', role: 'group', 'aria-label': 'Filtrar por classificação' },
    chips.map(([chave, rot, n]) => h('button', {
      type: 'button', class: `fchip${chave === 'all' ? '' : ` sev-${chave}`}`,
      'aria-pressed': String(state.filtro === chave), 'data-f': chave,
      onclick: () => { state.filtro = chave; sincronizar(); },
    }, chave !== 'all' && h('i'), rot, h('b', {}, String(n)))),
    h('input', {
      class: 'busca', id: 'busca', type: 'search', placeholder: 'IP, usuário, regra, técnica…',
      'aria-label': 'Buscar nos alertas', value: state.busca,
      oninput: (e) => { state.busca = e.target.value; sincronizar(); },
    }),
    h('p', { class: 'contagem', id: 'contagem' }));
  const tabela = h('table', { class: 'reg' },
    h('thead', {}, h('tr', {},
      h('th', {}, 'Ref.'), h('th', { class: 'c-cl' }, 'Cl.'), h('th', {}, 'Hora'),
      h('th', {}, 'Regra e origem'), h('th', { class: 'c-num' }, 'Ocorr.'))),
    h('tbody', { id: 'corpo-alertas' }));
  queueMicrotask(sincronizar);
  return h('div', { class: 'bloco' }, filtros, tabela);
}

function linhaAlerta(r, a) {
  const ref = refAlerta(indiceAlerta(r, a));
  const aberto = state.anexo?.tipo === 'alerta' && state.anexo.chave === a.id;
  const origem = [a.subject, a.ip && a.ip !== a.subject ? `→ ${a.ip}` : null].filter(Boolean).join('  ');
  return h('tr', {
    'aria-selected': String(aberto),
    onclick: (e) => { if (!(e.target instanceof HTMLButtonElement)) abrirAnexo('alerta', a.id); },
  },
    h('td', { class: 'c-n' }, h('div', { class: 'cel' },
      h('button', {
        type: 'button', class: 'cit', 'aria-current': aberto ? 'true' : null,
        'aria-label': `Abrir o anexo ${ref}: ${a.rule.title}`,
        onclick: () => abrirAnexo('alerta', a.id),
      }, ref))),
    h('td', { class: 'c-cl' }, h('div', { class: 'cel' }, classif(a.severity))),
    h('td', { class: 'c-h' }, h('div', { class: 'cel' }, fmtHora(a.first))),
    h('td', {}, h('div', { class: 'cel' },
      h('div', { class: 'c-tit' }, a.rule.title),
      h('div', { class: 'c-sub' }, origem))),
    h('td', { class: 'c-num' }, h('div', { class: 'cel' }, `×${fmtN(a.count)}`)));
}

/** Nada desaparece, cancela: o que o filtro esconde continua contado na tela. */
function sincronizar() {
  const r = state.result;
  const corpo = document.querySelector('#corpo-alertas');
  if (!r || !corpo) return;
  const vistos = alertasVisiveis(r);
  corpo.replaceChildren(...(vistos.length
    ? vistos.map((a) => linhaAlerta(r, a))
    : [h('tr', {}, h('td', { colspan: '5' }, h('p', { class: 'nenhum' }, 'Nenhum alerta corresponde a este filtro.')))]));
  const ocultos = r.alerts.length - vistos.length;
  const cont = document.querySelector('#contagem');
  if (cont) {
    cont.replaceChildren(...[
      `${fmtN(r.alerts.length)} ${plural(r.alerts.length, 'alerta', 'alertas')} no caso`,
      ocultos ? ' · ' : null,
      ocultos ? h('s', {}, `${fmtN(ocultos)} ${plural(ocultos, 'oculto', 'ocultos')} pelo filtro`) : null,
    ].filter(Boolean));
  }
  document.querySelectorAll('.fchip[data-f]').forEach((c) => c.setAttribute('aria-pressed', String(c.dataset.f === state.filtro)));
  const busca = document.querySelector('#busca');
  if (busca && busca.value !== state.busca) busca.value = state.busca;
}

// ============================================================ §4 ORIGENS
function origens(r) {
  if (!r.topIps.length) return h('div', { class: 'bloco' }, h('p', { class: 'nenhum' }, 'Nenhuma origem com alerta.'));
  const linhas = r.topIps.slice(0, 40).map((o) => {
    const sev = o.score >= 60 ? 'critical' : o.score >= 30 ? 'high' : o.score >= 10 ? 'medium' : 'low';
    const aberto = state.anexo?.tipo === 'origem' && state.anexo.chave === o.ip;
    return h('tr', {
      'aria-selected': String(aberto),
      onclick: (e) => { if (!(e.target instanceof HTMLButtonElement)) abrirAnexo('origem', o.ip); },
    },
      h('td', { class: 'c-n' }, h('div', { class: 'cel' },
        h('button', {
          type: 'button', class: 'cit', 'aria-current': aberto ? 'true' : null,
          'aria-label': `Abrir o anexo da origem ${o.ip}`,
          onclick: () => abrirAnexo('origem', o.ip),
        }, o.ip))),
      h('td', { class: 'c-num' }, h('div', { class: 'cel' }, fmtN(o.events))),
      h('td', { class: 'c-num' }, h('div', { class: 'cel' }, String(o.alerts))),
      h('td', { class: 'c-num' }, h('div', { class: 'cel' },
        h('span', { class: `risco sev-${sev}` },
          h('i', { role: 'img', 'aria-label': `risco ${o.score} de 100` }, h('b', { style: `width:${o.score}%` })),
          String(o.score)))));
  });
  return h('div', { class: 'bloco' }, h('table', { class: 'reg' },
    h('thead', {}, h('tr', {},
      h('th', {}, 'Endereço'), h('th', { class: 'c-num' }, 'Eventos'),
      h('th', { class: 'c-num' }, 'Alertas'), h('th', { class: 'c-num' }, 'Risco'))),
    h('tbody', {}, linhas)));
}

// ============================================================= §5 MATRIZ
function matriz(r) {
  return h('div', { class: 'bloco' }, h('div', { class: 'matriz' }, TACTICS.map((t) => {
    const tecs = Object.entries(TECHNIQUES).filter(([, v]) => v.tactic === t.id);
    const alguma = tecs.some(([id]) => r.techniques[id]);
    return h('section', { class: 'tatica' },
      h('h3', { class: alguma ? 'hit' : '' }, h('span', { class: 'tn' }, t.id), '  ', t.pt),
      tecs.map(([id, v]) => h('a', {
        class: `tec${r.techniques[id] ? ' hit' : ''}`, href: techniqueUrl(id),
        target: '_blank', rel: 'noopener', title: v.name,
      },
        h('span', { class: 'tid' }, id),
        h('span', { class: 'tnome' }, v.name.split(': ').at(-1)),
        h('span', { class: 'tct' }, r.techniques[id] ? `×${r.techniques[id]}` : '—'))));
  })));
}

// ============================================================= §6 REGRAS
function regras() {
  return h('div', { class: 'bloco' }, h('ol', { class: 'regras' }, RULES.map((rr, i) => h('li', {},
    h('span', { class: 'r-n' }, `6.${i + 1}`),
    h('strong', {}, rr.title),
    h('span', { class: `classif-txt sev-${rr.severity}` }, sevNome(rr.severity)),
    h('p', {}, rr.description),
    h('span', { class: 'r-ids' }, rr.mitre.join('  ·  '))))));
}

const SECAO = {
  sintese: (r) => h('div', {},
    cartazCadeia(r),
    h('div', { class: 'bloco' }, h('h3', { class: 'bloco-tit' }, h('span', { class: 'bn' }, '1.1'), 'Conclusão'), sintese(r)),
    h('div', { class: 'bloco' }, h('h3', { class: 'bloco-tit' }, h('span', { class: 'bn' }, '1.2'), 'Dados do caso'), dadosDoCaso(r)),
    h('div', { class: 'bloco' }, h('h3', { class: 'bloco-tit' }, h('span', { class: 'bn' }, '1.3'), 'Figura 1 · Distribuição no tempo'), figuraTempo(r))),
  incidentes,
  alertas,
  origens,
  matriz,
  regras,
};

// ============================================================== ANEXO
function abrirAnexo(tipo, chave) {
  const r = state.result;
  if (!r) return;
  state.anexo = { tipo, chave };
  document.body.classList.remove('sem-anexo');
  $('#anexo').hidden = false;
  const montar = { alerta: anexoAlerta, incidente: anexoIncidente, origem: anexoOrigem }[tipo];
  const dados = montar(r, chave);
  if (!dados) return;
  $('#anexo-n').textContent = dados.ref;
  $('#anexo-rot').textContent = dados.rotulo;
  $('#anexo-corpo').replaceChildren(dados.corpo);
  $('#anexo-corpo').scrollTop = 0;
  // marca a citação ativa onde ela aparecer
  document.querySelectorAll('.cit[aria-current]').forEach((c) => c.removeAttribute('aria-current'));
  sincronizarSelecao();
}

function sincronizarSelecao() {
  const corpo = document.querySelector('#corpo-alertas');
  if (corpo && state.result) sincronizar();
  if (state.secao === 'origens') irParaMesmaSecao();
}

function irParaMesmaSecao() {
  // repinta a seção corrente sem mexer no anexo nem reanimar
  const r = state.result;
  if (!r) return;
  $('#corpo').replaceChildren(SECAO[state.secao](r));
}

function fecharAnexo() {
  state.anexo = null;
  $('#anexo').hidden = true;
  document.body.classList.add('sem-anexo');
  document.querySelectorAll('.cit[aria-current]').forEach((c) => c.removeAttribute('aria-current'));
  sincronizarSelecao();
}

function secaoAnexo(rotulo, ...conteudo) {
  return h('section', { class: 'anexo-sec' }, h('span', { class: 'rotulo' }, rotulo), ...conteudo);
}

function listaTecnicas(mitre) {
  return h('div', { class: 'tecs' }, mitre.map((t) => h('a', {
    href: techniqueUrl(t), target: '_blank', rel: 'noopener',
  }, h('span', { class: 'tid' }, t), h('span', {}, TECHNIQUES[t]?.name ?? ''))));
}

/** A prova: linhas de log com arquivo e número de linha no gutter. */
function provaDe(a) {
  const linhas = a.evidence.map((ev) => {
    const c = citarLinha(ev);
    return h('div', { class: 'prova-linha' },
      h('span', { class: 'prova-ref' }, c ? `${c.arquivo} · linha ${c.linha}` : 'linha não localizada'),
      h('span', { class: 'prova-txt' }, ev.raw));
  });
  const resto = a.events.length - a.evidence.length;
  return h('div', { class: 'prova' }, linhas,
    resto > 0 && h('p', { class: 'prova-mais' }, `+ ${fmtN(resto)} ${plural(resto, 'linha', 'linhas')} no export JSON.`));
}

function anexoAlerta(r, id) {
  const a = r.alerts.find((x) => x.id === id);
  if (!a) return null;
  const ref = refAlerta(indiceAlerta(r, a));
  const inc = r.incidents.find((i) => i.steps.includes(a));
  const dl = [
    ['Classificação', sevNome(a.severity)],
    ['Origem', a.subject],
    a.ip && a.ip !== a.subject ? ['Endereço', a.ip] : null,
    a.user ? ['Usuário', a.user] : null,
    ['Ocorrências', fmtN(a.count)],
    ['Janela', a.first === a.last ? fmtHora(a.first) : `${fmtHora(a.first)} → ${fmtHora(a.last)}`],
    ['Regra', a.rule.id],
    a.attributedVia ? ['Atribuição', a.attributedVia] : null,
  ].filter(Boolean);
  return {
    ref, rotulo: 'Anexo · alerta',
    corpo: h('div', {},
      h('div', {}, classif(a.severity), ' ', h('span', { class: 'classif-txt' }, sevNome(a.severity))),
      h('h3', { class: 'anexo-tit' }, a.rule.title),
      h('p', { class: 'anexo-sub' }, a.rule.description),
      h('p', { class: 'anexo-txt' }, a.details),
      inc ? h('p', { class: 'anexo-txt' }, 'Este alerta integra a cadeia ', citIncidente(inc), '.') : null,
      secaoAnexo('Ficha', h('dl', { class: 'anexo-dl' }, dl.flatMap(([k, v]) => [h('dt', {}, k), h('dd', {}, v)]))),
      secaoAnexo('Técnicas ATT&CK', listaTecnicas(a.rule.mitre)),
      secaoAnexo(`Prova · ${fmtN(a.evidence.length)} de ${fmtN(a.events.length)} ${plural(a.events.length, 'linha', 'linhas')}`, provaDe(a))),
  };
}

function anexoIncidente(r, id) {
  const inc = r.incidents.find((x) => x.id === id);
  if (!inc) return null;
  const faltam = TACTICS.filter((t) => !inc.tactics.includes(t.id));
  return {
    ref: inc.id, rotulo: 'Anexo · incidente',
    corpo: h('div', {},
      h('div', {}, classif(inc.severity), ' ', h('span', { class: 'classif-txt' }, sevNome(inc.severity))),
      h('h3', { class: 'anexo-tit' }, inc.ip),
      h('p', { class: 'anexo-sub' }, `${fmtHora(inc.first)} → ${fmtHora(inc.last)}`),
      h('p', { class: 'anexo-txt' },
        `A cadeia reúne ${inc.steps.length} ${plural(inc.steps.length, 'alerta', 'alertas')} do mesmo endereço, cobrindo `,
        `${inc.tactics.length} de ${TACTICS.length} táticas do recorte usado.`),
      secaoAnexo('Táticas cobertas', h('dl', { class: 'anexo-dl' },
        inc.tactics.flatMap((t) => [h('dt', {}, t), h('dd', {}, tatica(t))]))),
      faltam.length ? secaoAnexo('Táticas não observadas', h('p', { class: 'anexo-sub' }, faltam.map((t) => t.pt).join(' · '))) : null,
      secaoAnexo('Passos', h('ol', { class: 'passos' }, inc.steps.map((a) => h('li', {},
        h('time', {}, fmtHM(a.first)),
        citAlerta(r, a),
        h('span', { class: `p-tit sev-${a.severity}` }, a.rule.title)))))),
  };
}

function anexoOrigem(r, ip) {
  const o = r.topIps.find((x) => x.ip === ip);
  const daOrigem = r.alerts.filter((a) => a.ip === ip);
  const inc = r.incidents.find((i) => i.ip === ip);
  const sev = o ? (o.score >= 60 ? 'critical' : o.score >= 30 ? 'high' : o.score >= 10 ? 'medium' : 'low') : 'low';
  return {
    ref: ip, rotulo: 'Anexo · origem',
    corpo: h('div', {},
      o ? h('div', {}, classif(sev), ' ', h('span', { class: 'classif-txt' }, `risco ${o.score} de 100`)) : null,
      h('h3', { class: 'anexo-tit' }, ip),
      h('p', { class: 'anexo-sub' }, o ? `${fmtN(o.events)} eventos · ${o.alerts} alertas · ${[...o.sources].join(', ')}` : 'sem eventos atribuídos'),
      inc ? h('p', { class: 'anexo-txt' }, 'Esta origem responde pela cadeia ', citIncidente(inc), '.') : null,
      daOrigem.length
        ? secaoAnexo(`Alertas desta origem · ${daOrigem.length}`, h('ol', { class: 'passos' }, daOrigem.map((a) => h('li', {},
          h('time', {}, fmtHM(a.first)),
          citAlerta(r, a),
          h('span', { class: `p-tit sev-${a.severity}` }, a.rule.title)))))
        : h('p', { class: 'anexo-txt' }, 'Nenhum alerta foi atribuído a esta origem.')),
  };
}

// ------------------------------------------------------------- export / fechar
function exportarJson() {
  const r = state.result;
  if (!r) return;
  const iso = (ts) => new Date(ts).toISOString();
  const alerta = (a, i) => ({
    ref: refAlerta(i), id: a.id, regra: a.rule.id, titulo: a.rule.title, severidade: a.severity,
    mitre: a.rule.mitre, origem: a.subject, ip: a.ip, usuario: a.user,
    atribuicao: a.attributedVia ?? null, quantidade: a.count,
    inicio: iso(a.first), fim: iso(a.last), detalhes: a.details,
    evidencias: a.events.map((ev) => {
      const c = citarLinha(ev);
      return { arquivo: c?.arquivo ?? null, linha: c?.linha ?? null, texto: ev.raw };
    }),
  });
  const relatorio = {
    gerado_em: new Date().toISOString(),
    ferramenta: 'Trama 2.0',
    arquivos: state.fontes.map((f) => ({ nome: f.nome, linhas: f.linhas })),
    resumo: {
      linhas: r.lines, nao_reconhecidas: r.unparsed, eventos: r.stats.events,
      origens: r.stats.ips, por_severidade: r.stats.bySeverity,
    },
    incidentes: r.incidents.map((i) => ({
      id: i.id, ip: i.ip, severidade: i.severity,
      taticas: i.tactics.map((t) => ({ id: t, nome: tatica(t) })),
      inicio: iso(i.first), fim: iso(i.last),
      passos: i.steps.map((a) => refAlerta(indiceAlerta(r, a))),
    })),
    alertas: r.alerts.map(alerta),
  };
  const blob = new Blob([JSON.stringify(relatorio, null, 2)], { type: 'application/json' });
  const a = h('a', { href: URL.createObjectURL(blob), download: `trama-relatorio-${new Date().toISOString().slice(0, 16).replace(/[:T]/g, '')}.json` });
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

function fecharCaso() {
  document.body.classList.add('sem-caso');
  state.result = null;
  state.fontes = [];
  state.anexo = null;
  state.secao = 'sintese';
  fecharAnexo();
  $('#indice').replaceChildren();
  $('#custodia').hidden = true;
  $('#folha-n').textContent = '§0';
  $('#folha-tit').textContent = 'Entrada do material';
  $('#folha-dica').textContent = '';
  $('#topo-ref').textContent = 'sem caso aberto';
  $('#corpo').replaceChildren(VAZIO.cloneNode(true));
  ligarVazio();
  $('#bt-export').disabled = true;
  $('#bt-limpar').disabled = true;
  $('#file-input').value = '';
  campo?.material(null);
  setEstado('pronto', 'motor carregado');
}

// ------------------------------------------------------------------- tema
const ICONES = {
  // no escuro mostra o sol (vai para o claro); no claro, a lua
  dark: ['M12 7.2a4.8 4.8 0 1 0 0 9.6 4.8 4.8 0 0 0 0-9.6Z', 'M12 2.4v2M12 19.6v2M4.6 4.6l1.4 1.4M18 18l1.4 1.4M2.4 12h2M19.6 12h2M4.6 19.4 6 18M18 6l1.4-1.4'],
  light: ['M20 14.6A8.2 8.2 0 0 1 9.4 4 8.2 8.2 0 1 0 20 14.6Z'],
};

function pintarBotaoTema() {
  const tema = document.documentElement.dataset.theme === 'light' ? 'light' : 'dark';
  $('#bt-tema').replaceChildren(ico(ICONES[tema]));
}

function trocarTema() {
  const novo = document.documentElement.dataset.theme === 'light' ? 'dark' : 'light';
  document.documentElement.dataset.theme = novo;
  try { localStorage.setItem('trama-tema', novo); } catch { /* modo privado: só não lembra */ }
  pintarBotaoTema();
  campo?.tema();
}

// ------------------------------------------------------------------ início
let VAZIO = null;

function ligarVazio() {
  const escolher = document.querySelector('#bt-escolher');
  const amostra2 = document.querySelector('#bt-amostra-2');
  escolher?.addEventListener('click', () => $('#file-input').click());
  amostra2?.addEventListener('click', carregarAmostra);
}

function init() {
  document.body.classList.add('sem-caso');
  VAZIO = $('#vazio').cloneNode(true);
  ligarVazio();

  campo = criarCampo($('#campo'));
  pintarBotaoTema();
  $('#bt-tema').addEventListener('click', trocarTema);

  $('#file-input').addEventListener('change', (e) => lerArquivos(e.target.files));
  $('#bt-amostra').addEventListener('click', carregarAmostra);
  $('#bt-export').addEventListener('click', exportarJson);
  $('#bt-limpar').addEventListener('click', fecharCaso);
  $('#bt-fechar-anexo').addEventListener('click', fecharAnexo);

  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && state.anexo) { fecharAnexo(); return; }
    // §1…§6 por número, quando não estiver digitando
    if (/^[1-6]$/.test(e.key) && !e.metaKey && !e.ctrlKey && !e.altKey
      && !(e.target instanceof HTMLInputElement) && state.result) {
      irPara(SECOES[Number(e.key) - 1].id);
    }
  });

  let prof = 0;
  window.addEventListener('dragenter', (e) => { e.preventDefault(); if (++prof === 1) document.body.classList.add('arrastando'); });
  window.addEventListener('dragleave', () => { if (--prof === 0) document.body.classList.remove('arrastando'); });
  window.addEventListener('dragover', (e) => e.preventDefault());
  window.addEventListener('drop', (e) => {
    e.preventDefault();
    prof = 0;
    document.body.classList.remove('arrastando');
    lerArquivos(e.dataTransfer.files);
  });

  const comAmostra = new URLSearchParams(location.search).has('amostra');
  const aoEntrar = () => { if (comAmostra && !state.result) carregarAmostra(); };
  $('#bt-sair').addEventListener('click', () => {
    sair();
    fecharCaso();
    abrirEntrada({ tela: $('#entrada'), campo, aoEntrar });
  });
  if (logado()) { document.body.classList.remove('trancado'); aoEntrar(); }
  else abrirEntrada({ tela: $('#entrada'), campo, aoEntrar });
}

init();
