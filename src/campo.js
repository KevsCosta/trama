// Fundo vivo: o material bruto sob o dossiê.
//
// Em vez de um campo de caracteres decorativo, o fundo mostra as linhas de log
// de verdade, correndo devagar. Antes do caso abrir, é o material entregue
// esperando leitura; depois que abre, o material passa a estar dentro do
// relatório, citado como prova, e o campo para.
//
// Log é entrada hostil: aqui ele só vira pixel via fillText, nunca DOM.

const ESPACO = 15;        // altura de linha em px lógicos
const VEL_BASE = 7;       // px por segundo
const VEL_OCUPADO = 46;
const MAX_LINHAS = 420;
const LIMITE_COL = 220;   // corta linha muito longa antes de medir

export function criarCampo(canvas) {
  const ctx = canvas?.getContext?.('2d', { alpha: true });
  if (!ctx) return { intensidade() {}, tema() {}, material() {}, parar() {} };

  const reduz = matchMedia('(prefers-reduced-motion: reduce)');
  let linhas = [];
  let larg = 0, alt = 0, dpr = 1;
  let desloc = 0;
  let vel = VEL_BASE;
  let rodando = false;
  let ultimo = 0;
  let tinta = 'rgba(255,255,255,0.055)';
  let quadro = 0;

  function lerTinta() {
    const claro = document.documentElement.dataset.theme === 'light';
    tinta = claro ? 'rgba(26,26,24,0.072)' : 'rgba(232,230,224,0.058)';
  }

  function medir() {
    dpr = Math.min(devicePixelRatio || 1, 2);
    larg = canvas.clientWidth;
    alt = canvas.clientHeight;
    canvas.width = Math.max(1, Math.round(larg * dpr));
    canvas.height = Math.max(1, Math.round(alt * dpr));
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.font = '12px "Spline Mono", ui-monospace, Consolas, monospace';
    ctx.textBaseline = 'top';
  }

  function pintar() {
    ctx.clearRect(0, 0, larg, alt);
    if (!linhas.length) return;
    lerTinta();
    ctx.fillStyle = tinta;
    const n = Math.ceil(alt / ESPACO) + 2;
    const base = Math.floor(desloc / ESPACO);
    for (let i = 0; i < n; i++) {
      const y = i * ESPACO - (desloc % ESPACO);
      const linha = linhas[(base + i) % linhas.length];
      if (linha) ctx.fillText(linha, 14, y);
    }
  }

  function passo(agora) {
    if (!rodando) return;
    const dt = ultimo ? Math.min((agora - ultimo) / 1000, 0.1) : 0;
    ultimo = agora;
    desloc += vel * dt;
    if (desloc > linhas.length * ESPACO) desloc -= linhas.length * ESPACO;
    pintar();
    quadro = requestAnimationFrame(passo);
  }

  function comecar() {
    if (rodando || reduz.matches || document.hidden || !linhas.length) { pintar(); return; }
    rodando = true;
    ultimo = 0;
    quadro = requestAnimationFrame(passo);
  }

  function parar() {
    rodando = false;
    cancelAnimationFrame(quadro);
  }

  /** Define o material mostrado. null volta para a amostra de referência. */
  function material(texto) {
    if (texto == null) { carregarAmostra(); return; }
    linhas = texto.split(/\r?\n/)
      .map((l) => l.trimEnd().slice(0, LIMITE_COL))
      .filter(Boolean)
      .slice(0, MAX_LINHAS);
    desloc = 0;
    pintar();
  }

  let amostraPedida = false;
  async function carregarAmostra() {
    if (amostraPedida) return;
    amostraPedida = true;
    try {
      const r = await fetch('samples/auth.log');
      if (!r.ok) return;
      material(await r.text());
      comecar();
    } catch { /* sem material de fundo: fica só o papel */ }
  }

  medir();
  lerTinta();
  carregarAmostra();

  addEventListener('resize', () => { medir(); pintar(); }, { passive: true });
  document.addEventListener('visibilitychange', () => (document.hidden ? parar() : comecar()));
  reduz.addEventListener?.('change', () => (reduz.matches ? parar() : comecar()));

  return {
    /** Durante a análise o material corre mais rápido: está sendo lido. */
    intensidade(ocupado) { vel = ocupado ? VEL_OCUPADO : VEL_BASE; },
    tema() { lerTinta(); pintar(); },
    material,
    comecar,
    parar,
  };
}
