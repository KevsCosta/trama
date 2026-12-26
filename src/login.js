// Tela de entrada: a capa do dossiê.
//
// Não existe servidor nem conta — a própria tela diz isso. O acesso é de
// demonstração e só abre a sessão desta aba. Mantido porque é a capa do caso:
// o analista se identifica antes de abrir o material, como em qualquer
// registro com cadeia de custódia.

const CHAVE = 'trama-sessao';
const USUARIO = 'analista';
const SENHA = 'trama';

export const logado = () => {
  try { return sessionStorage.getItem(CHAVE) === '1'; } catch { return false; }
};

const entrar = () => { try { sessionStorage.setItem(CHAVE, '1'); } catch { /* modo privado */ } };

export const sair = () => {
  try { sessionStorage.removeItem(CHAVE); } catch { /* modo privado */ }
};

/** Pisca o olho da marca. Usado quando uma análise termina. */
export function piscar(svg) {
  if (!svg || matchMedia('(prefers-reduced-motion: reduce)').matches) return;
  svg.classList.remove('pisca');
  void svg.offsetWidth;
  svg.classList.add('pisca');
  setTimeout(() => svg.classList.remove('pisca'), 400);
}

export function abrirEntrada({ tela, campo, aoEntrar }) {
  const form = tela.querySelector('.entrada-form');
  const erro = tela.querySelector('.entrada-erro');
  const capa = tela.querySelector('.capa');
  const usuario = form.querySelector('[name="usuario"]');
  const senha = form.querySelector('[name="senha"]');

  document.body.classList.add('trancado');
  tela.hidden = false;
  tela.classList.remove('saindo');
  erro.hidden = true;
  form.reset();
  campo?.comecar?.();

  // só foca no teclado se não for toque: num celular o teclado subiria sozinho
  if (matchMedia('(pointer: fine)').matches) setTimeout(() => usuario.focus(), 60);

  function concluir() {
    entrar();
    const fim = () => {
      tela.hidden = true;
      tela.classList.remove('saindo');
      document.body.classList.remove('trancado');
      campo?.parar?.();
      aoEntrar?.();
    };
    if (matchMedia('(prefers-reduced-motion: reduce)').matches) { fim(); return; }
    tela.classList.add('saindo');
    capa.addEventListener('animationend', fim, { once: true });
    setTimeout(fim, 400); // rede de segurança se o evento não vier
  }

  function recusar() {
    erro.hidden = false;
    capa.classList.remove('treme');
    void capa.offsetWidth;
    capa.classList.add('treme');
    setTimeout(() => capa.classList.remove('treme'), 340);
    senha.value = '';
    senha.focus();
  }

  form.onsubmit = (e) => {
    e.preventDefault();
    const u = usuario.value.trim().toLowerCase();
    if (u === USUARIO && senha.value === SENHA) concluir();
    else recusar();
  };

  tela.querySelector('#bt-demo').onclick = () => {
    usuario.value = USUARIO;
    senha.value = SENHA;
    concluir();
  };
}
