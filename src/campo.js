// Fundo vivo: o material bruto correndo sob o dossiê.
//
// Não é enfeite e não é ruído aleatório: são as linhas de log de verdade,
// subindo devagar. As linhas que produziram alerta acendem na cor da própria
// classificação — então o ataque é visível escorrendo por baixo do relatório,
// antes mesmo de você abrir a seção que fala dele.
//
// Log é entrada hostil: aqui ele só vira pixel via fillText, nunca DOM.

const ESPACO = 16;
const VEL_BASE = 11;
const VEL_OCUPADO = 150;
const MAX_LINHAS = 900;
const LIMITE_COL = 260;

const COR_SEV = { critical: '--critical', high: '--high', medium: '--medium', low: '--low' };

export function criarCampo(canvas) {
  const ctx = canvas?.getContext?.('2d', { alpha: true });
  if (!ctx) return { intensidade() {}, tema() {}, material() {}, comecar() {}, parar() {}, pulso() {} };

  const reduz = matchMedia('(prefers-reduced-motion: reduce)');
  let linhas = [];          // { txt, sev }
  let larg = 0, alt = 0;
  let desloc = 0;
  let vel = VEL_BASE;
  let alvoVel = VEL_BASE;
  let rodando = false;
  let ultimo = 0;
  let quadro = 0;
  let brilho = 0;           // onda que atravessa quando a análise termina
  let paleta = {};

  function lerPaleta() {
    const cs = getComputedStyle(document.documentElement);
    const claro = document.documentElement.dataset.theme === 'light';
    paleta = {
      base: claro ? 'rgba(26,26,24,0.17)' : 'rgba(232,230,224,0.13)',
      forte: claro ? 'rgba(26,26,24,0.30)' : 'rgba(232,230,224,0.24)',
      sev: Object.fromEntries(Object.entries(COR_SEV).map(([k, v]) => [k, cs.getPropertyValue(v).trim()])),
      alfaSev: claro ? 0.5 : 0.46,
    };
  }

  function medir() {
    const dpr = Math.min(devicePixelRatio || 1, 2);
    larg = canvas.clientWidth;
    alt = canvas.clientHeight;
    canvas.width = Math.max(1, Math.round(larg * dpr));
    canvas.height = Math.max(1, Math.round(alt * dpr));
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.textBaseline = 'top';
  }

  function pintar() {
    ctx.clearRect(0, 0, larg, alt);
    if (!linhas.length) return;
    ctx.font = '12.5px "Spline Mono", ui-monospace, Consolas, monospace';
    const n = Math.ceil(alt / ESPACO) + 2;
    const base = Math.floor(desloc / ESPACO);
    for (let i = 0; i < n; i++) {
      const y = i * ESPACO - (desloc % ESPACO);
      const l = linhas[((base + i) % linhas.length + linhas.length) % linhas.length];
      if (!l) continue;
      if (l.sev) {
        ctx.globalAlpha = paleta.alfaSev;
        ctx.fillStyle = paleta.sev[l.sev] || paleta.forte;
      } else {
        ctx.globalAlpha = 1;
        ctx.fillStyle = paleta.base;
      }
      ctx.fillText(l.txt, 18, y);
    }
    ctx.globalAlpha = 1;
    // a onda: uma faixa de luz que desce uma vez quando a análise fecha
    if (brilho > 0) {
      const y = (1 - brilho) * (alt + 160) - 80;
      const g = ctx.createLinearGradient(0, y - 70, 0, y + 70);
      const c = document.documentElement.dataset.theme === 'light' ? '154,43,36' : '224,113,103';
      g.addColorStop(0, `rgba(${c},0)`);
      g.addColorStop(0.5, `rgba(${c},${0.16 * brilho})`);
      g.addColorStop(1, `rgba(${c},0)`);
      ctx.fillStyle = g;
      ctx.fillRect(0, y - 70, larg, 140);
    }
  }

  function passo(agora) {
    if (!rodando) return;
    const dt = ultimo ? Math.min((agora - ultimo) / 1000, 0.1) : 0;
    ultimo = agora;
    vel += (alvoVel - vel) * Math.min(1, dt * 3.2);
    desloc += vel * dt;
    const ciclo = linhas.length * ESPACO;
    if (ciclo && desloc > ciclo) desloc -= ciclo;
    if (brilho > 0) brilho = Math.max(0, brilho - dt / 1.5);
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

  /**
   * Define o material mostrado.
   * @param {string|null} texto conteúdo bruto; null volta para a amostra
   * @param {Map<number,string>} [marcas] linha física → severidade do alerta
   */
  function material(texto, marcas) {
    if (texto == null) { amostraPedida = false; carregarAmostra(); return; }
    const todas = texto.split(/\r?\n/);
    const recorte = [];
    for (let i = 0; i < todas.length && recorte.length < MAX_LINHAS; i++) {
      const t = todas[i].trimEnd();
      if (!t) continue;
      recorte.push({ txt: t.slice(0, LIMITE_COL), sev: marcas?.get(i + 1) ?? null });
    }
    // garante que as linhas marcadas apareçam mesmo num arquivo gigante
    if (marcas?.size && recorte.length >= MAX_LINHAS) {
      for (const [n, sev] of marcas) {
        const t = todas[n - 1]?.trimEnd();
        if (t && !recorte.some((l) => l.txt === t.slice(0, LIMITE_COL))) {
          recorte[Math.floor(Math.random() * recorte.length)] = { txt: t.slice(0, LIMITE_COL), sev };
        }
      }
    }
    linhas = recorte;
    pintar();
    comecar();
  }

  let amostraPedida = false;
  async function carregarAmostra() {
    if (amostraPedida) return;
    amostraPedida = true;
    try {
      const r = await fetch('samples/auth.log');
      if (!r.ok) return;
      material(await r.text());
    } catch { /* sem material: fica só o papel */ }
  }

  medir();
  lerPaleta();
  carregarAmostra();

  addEventListener('resize', () => { medir(); pintar(); }, { passive: true });
  document.addEventListener('visibilitychange', () => (document.hidden ? parar() : comecar()));
  reduz.addEventListener?.('change', () => (reduz.matches ? parar() : comecar()));

  return {
    /** Enquanto a análise roda, o material é varrido depressa. */
    intensidade(ocupado) { alvoVel = ocupado ? VEL_OCUPADO : VEL_BASE; if (ocupado) comecar(); },
    /** Uma onda desce o campo quando o caso fecha de ler. */
    pulso() { brilho = 1; comecar(); },
    tema() { lerPaleta(); pintar(); },
    material,
    comecar,
    parar,
  };
}
