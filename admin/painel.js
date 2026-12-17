const ANON = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImJxYmlqcmNkYmhnYmR6bmxxZGx1Iiwicm9sZSI6ImFub24iLCJpYXQiOjE3NzU0MzU1NzgsImV4cCI6MjA5MTAxMTU3OH0.WVn_DcR7RcBZiwITo_JJpqdyQ5iKeBKomn65nzqC3Yg';
const API = 'https://bqbijrcdbhgbdznlqdlu.supabase.co/functions/v1';
const SITE = 'https://links.grupodeltai.com.br/';

// Os blocos na ordem da página: o data-b do index.html e o nome que aparece aqui. O terceiro valor diz se há botão nele.
const BLOCOS = [
  ['topo', 'Topo', 1], ['intro', 'Apresentação'], ['atalhos', 'Atalhos', 1], ['ia', 'IA no WhatsApp', 1], ['clientes', 'Clientes'],
  ['fync', 'Fync', 1], ['langlead', 'LangLead', 1], ['rotinus', 'Rotinus'], ['p3s', 'Protocolo 3S', 1], ['deltai', 'Site da deltAI', 1],
  ['ferramentas', 'Ferramentas', 1], ['sobre', 'Sobre mim', 1], ['experiencia', 'Experiência'], ['formacao', 'Formação'],
  ['habilidades', 'Habilidades'], ['comunidade', 'Comunidade', 1], ['rodape', 'Rodapé', 1]
];
// Os botões: o data-c do index.html
const BOTOES = {
  idioma: 'Trocar idioma', tema: 'Claro ou escuro', instagram: 'Instagram', linkedin: 'LinkedIn', github: 'GitHub',
  'ir-projetos': 'Atalho Projetos', 'ir-ferramentas': 'Atalho Ferramentas', 'ir-sobre-mim': 'Atalho Sobre mim',
  'ia-testar': 'Testar a IA no WhatsApp', fync: 'Cartão do Fync', langlead: 'Cartão do LangLead', p3s: 'Cartão do Protocolo 3S',
  'site-deltai': 'Conhecer o site da deltAI', ferramentas: 'Cartão Ferramentas', 'sobre-ler': 'Ler mais', privacidade: 'Privacidade',
  'comunidade-enviar': 'Entrar na comunidade', 'comunidade-grupo': 'Abrir o grupo no WhatsApp'
};
const ORIGENS = {
  direto: 'Direto, sem origem', instagram: 'Instagram', facebook: 'Facebook', youtube: 'YouTube', tiktok: 'TikTok', linkedin: 'LinkedIn',
  whatsapp: 'WhatsApp', x: 'X', threads: 'Threads', google: 'Google', bing: 'Bing', chatgpt: 'ChatGPT'
};
const FONTES = { comunidade: 'Comunidade', ferramentas: 'Ferramentas', 'the-claw': 'The Claw', prompts: 'Prompts' };
const PERIODO_ANTES = { hoje: 'ontem até esta hora', 7: 'os 7 dias anteriores', 30: 'os 30 dias anteriores', 90: 'os 90 dias anteriores' };

// ---------- ajudantes ----------
const $ = s => document.querySelector(s);
const ler = k => { try { return localStorage.getItem(k); } catch { return null; } };
const gravar = (k, v) => { try { v === null ? localStorage.removeItem(k) : localStorage.setItem(k, v); } catch {} };

// Monta elementos sempre como texto: nada do que vem da coleta vira HTML
function monta(el, props, filhos) {
  for (const [k, v] of Object.entries(props || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? '' : v);
  }
  el.append(...filhos.flat(Infinity).filter(f => f !== null && f !== undefined && f !== false));
  return el;
}
const h = (tag, props, ...filhos) => monta(document.createElement(tag), props, filhos);
const s = (tag, props, ...filhos) => monta(document.createElementNS('http://www.w3.org/2000/svg', tag), props, filhos);

const n = v => Number(v || 0).toLocaleString('pt-BR');
const parte = (a, b) => b ? Math.min(100, a / b * 100) : 0;
const pc = v => (v > 0 && v < 1 ? '<1' : Math.round(v)) + '%';
const tempo = v => v < 60 ? `${v} s` : `${Math.floor(v / 60)} min${v % 60 ? ` ${v % 60} s` : ''}`;
const plural = (v, um, varios) => `${n(v)} ${v === 1 ? um : varios}`;
const nomeBloco = k => (BLOCOS.find(b => b[0] === k) || [0, k])[1];
const nomeBotao = k => BOTOES[k] || k;
const nomeOrigem = k => ORIGENS[k] || k;
const nomeVideo = k => (videos.find(v => v.slug === k) || {}).titulo || k;
const destino = d => !d ? 'fica na página' : d.startsWith('#') ? 'desce na própria página' : d;
const data = (iso, op) => new Intl.DateTimeFormat('pt-BR', { timeZone: 'America/Sao_Paulo', ...op }).format(new Date(iso));
const quando = iso => data(iso, { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' }).replace(',', ' às');
const barra = (v, classe) => h('div', { class: 'trilho' }, h('i', { class: classe, style: `width:${v}%` }));

// Botão que pede um segundo toque antes de apagar
function botaoApagar(acao) {
  let volta;
  return h('button', { class: 'bt', type: 'button', onclick: async e => {
    const b = e.currentTarget;
    if (!b.classList.contains('bt--aviso')) {
      b.classList.add('bt--aviso'); b.textContent = 'Confirmar';
      volta = setTimeout(() => { b.classList.remove('bt--aviso'); b.textContent = 'Apagar'; }, 4000);
      return;
    }
    clearTimeout(volta); b.disabled = true;
    try { await acao(); } catch (erro) { b.disabled = false; b.textContent = erro.message; }
  } }, 'Apagar');
}

// ---------- servidor ----------
async function pedir(caminho, opcoes = {}) {
  let r;
  try {
    r = await fetch(`${API}/${caminho}`, {
      ...opcoes,
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${ANON}`, 'X-Admin-Token': ler('admin_token') || '' }
    });
  } catch { throw new Error('Sem conexão com o servidor. Confere a internet e tenta de novo.'); }
  if (r.status === 401) { gravar('admin_token', null); mostrarEntrada('Teu acesso venceu. Entra de novo.'); throw new Error('Acesso vencido'); }
  const corpo = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(corpo.error || 'O servidor não respondeu. Tenta de novo.');
  return corpo;
}

// ---------- estado ----------
let videos = [], vez = 0, aba = 'resumo';
const filtro = { periodo: '7', aparelho: '', origem: '' };
const comFiltro = ['resumo', 'calor', 'visitas'];
const aparelhoAtual = () => aba === 'calor' ? filtro.aparelho || 'celular' : filtro.aparelho;
const consulta = (tela, mais = {}) => 'admin-dados?' + new URLSearchParams({ tela, ...filtro, aparelho: aparelhoAtual(), ...mais });

function pintarFiltros() {
  $('#filtros').hidden = !comFiltro.includes(aba);
  document.querySelectorAll('#f-periodo button').forEach(b => b.setAttribute('aria-pressed', b.value === filtro.periodo));
  document.querySelectorAll('#f-aparelho button').forEach(b => {
    b.setAttribute('aria-pressed', b.value === aparelhoAtual());
    // celular e computador têm desenhos diferentes: no mapa de calor não dá para somar os dois
    if (!b.value) b.hidden = aba === 'calor';
  });
}

let origensVistas = [];
function pintarOrigens(novas) {
  if (novas) origensVistas = novas;
  const op = (v, t) => h('option', { value: v, selected: v === filtro.origem }, t);
  const lista = [...origensVistas];
  if (filtro.origem && !filtro.origem.startsWith('v:') && !lista.includes(filtro.origem)) lista.push(filtro.origem);
  $('#f-origem').replaceChildren(op('', 'Todas as origens'),
    ...(lista.length ? [h('optgroup', { label: 'Origem' }, lista.map(o => op(o, nomeOrigem(o))))] : []),
    ...(videos.length ? [h('optgroup', { label: 'Vídeo' }, videos.map(v => op('v:' + v.slug, v.titulo || v.slug)))] : []));
}

const TELAS = { resumo: telaResumo, calor: telaCalor, visitas: telaVisitas, videos: telaVideos, contatos: telaContatos, ferramentas: telaFerramentas };

async function abrir() {
  const pedida = location.hash.slice(1), trocou = pedida !== aba;
  aba = TELAS[pedida] ? pedida : 'resumo';
  document.querySelectorAll('#abas a').forEach(a => a.hash === '#' + aba ? a.setAttribute('aria-current', 'page') : a.removeAttribute('aria-current'));
  if (trocou) document.querySelector('#abas [aria-current]').scrollIntoView({ block: 'nearest', inline: 'nearest' });
  pintarFiltros();
  const minha = ++vez, tela = $('#tela');
  tela.setAttribute('aria-busy', 'true');
  try {
    const pronto = await TELAS[aba]();
    if (minha !== vez) return;
    if (pronto) tela.replaceChildren(...[pronto].flat());
    if (tela.depois) { const f = tela.depois; tela.depois = null; f(); }
  } catch (erro) {
    if (minha !== vez) return;
    tela.replaceChildren(h('div', { class: 'vazio' }, h('p', { role: 'alert' }, erro.message), h('button', { class: 'bt', type: 'button', onclick: abrir }, 'Tentar de novo')));
  } finally { if (minha === vez) tela.removeAttribute('aria-busy'); }
}

const semVisitas = () => h('div', { class: 'vazio' }, h('p', {}, 'Ainda sem visitas nesse período.'));

// ---------- resumo ----------
async function telaResumo() {
  const d = await pedir(consulta('resumo')), t = d.totais, a = d.antes && d.antes.visitas ? d.antes : null;
  pintarOrigens(d.todasOrigens);
  if (!t.visitas) return semVisitas();
  // dia anterior ao começo da medição não é dia com zero visitas
  const comeco = new Date(d.desde).toLocaleDateString('sv-SE', { timeZone: 'America/Sao_Paulo' });
  d.serie = d.serie.filter(p => p.t.slice(0, 10) >= comeco);

  const mudou = (agora, antes, pontos) => {
    if (!a) return null;
    const v = pontos ? Math.round(agora - antes) : antes ? Math.round((agora - antes) / antes * 100) : null;
    if (v === null) return null;
    return h('span', { class: 'mudou' }, v === 0 ? 'igual a antes' : `${n(Math.abs(v))}${pontos ? (Math.abs(v) === 1 ? ' ponto' : ' pontos') : '%'} a ${v > 0 ? 'mais' : 'menos'}`);
  };
  const numero = (nome, valor, dif) => h('div', {}, h('dt', {}, nome), h('dd', {}, valor, dif));
  const taxa = x => parte(x.sairam, x.visitas);

  const numeros = h('dl', { class: 'numeros' },
    numero('Visitas', n(t.visitas), mudou(t.visitas, a && a.visitas)),
    numero('Cliques em botões', n(t.cliques), mudou(t.cliques, a && a.cliques)),
    numero('Foram para um link', pc(taxa(t)), mudou(taxa(t), a && taxa(a), true)),
    numero('Tempo médio', tempo(t.segundos), mudou(t.segundos, a && a.segundos)));

  const area = h('div', { class: 'graf' });
  const chart = h('section', { class: 'cartao' },
    h('h2', {}, d.passo === 'hour' ? 'Visitas por hora' : 'Visitas por dia'),
    h('p', { class: 'fraco' }, a ? `Os números acima estão comparados com ${PERIODO_ANTES[filtro.periodo]}.` : `Medindo desde ${data(d.desde, { day: 'numeric', month: 'long' })}.${filtro.periodo === 'tudo' ? '' : ' A comparação aparece quando houver um período anterior completo.'}`),
    h('div', { class: 'legenda' }, h('span', {}, h('i', { style: 'background:var(--visita)' }), 'Visitas'), h('span', {}, h('i', { style: 'background:var(--clique)' }), 'Foram para um link')),
    area,
    h('details', { class: 'tabela' }, h('summary', {}, 'Ver em tabela'), h('table', {},
      h('thead', {}, h('tr', {}, h('th', {}, d.passo === 'hour' ? 'Hora' : 'Dia'), h('th', {}, 'Visitas'), h('th', {}, 'Foram para um link'))),
      h('tbody', {}, d.serie.map(p => h('tr', {}, h('td', {}, rotulo(p.t, d.passo)), h('td', {}, n(p.visitas)), h('td', {}, n(p.sairam))))))));

  const chegou = i => parte(d.rolagem[i], t.visitas);
  const rolagem = h('section', { class: 'cartao' },
    h('h2', {}, 'Até onde rolam'),
    h('p', { class: 'fraco' }, 'De cada 100 visitas, quantas chegam a cada altura da página.'),
    h('dl', { class: 'marcos' },
      [['Topo', 100], ['Meio', chegou(5)], ['Fim', chegou(10)]].map(([nome, v]) => h('div', {}, h('dt', {}, nome), h('dd', {}, pc(v))))),
    h('ol', { class: 'silhueta', 'aria-label': 'Visitas que chegam a cada 10% da página' },
      d.rolagem.slice(1).map((_, i) => h('li', { title: `${n(d.rolagem[i + 1])} visitas chegaram a ${(i + 1) * 10}% da página` },
        h('i', { style: `width:${chegou(i + 1)}%` }), h('span', { class: 'num' }, pc(chegou(i + 1)))))));

  const conhecidos = BLOCOS.map(b => b[0]);
  const ordem = [...conhecidos, ...Object.keys(d.blocos).filter(k => !conhecidos.includes(k))];
  const blocos = h('section', { class: 'cartao' },
    h('h2', {}, 'Blocos da página'),
    h('p', { class: 'fraco' }, 'Na ordem em que aparecem. "Viram" é a parte das visitas que parou com o bloco na tela. "Clicaram" é a parte de quem viu que tocou num botão dele.'),
    h('ol', { class: 'blocos' }, ordem.map(k => {
      const b = d.blocos[k] || { viram: 0, segundos: 0, cliques: 0, clicaram: 0, vazios: 0 };
      // quem clicou viu, mesmo que tenha sido rápido demais para contar um segundo
      const viram = Math.max(b.viram, b.clicaram), temBotao = (BLOCOS.find(x => x[0] === k) || [0, 0, 1])[2];
      const medida = (nome, v, c) => h('div', { class: 'medida' }, h('span', {}, nome), barra(v, c), h('b', {}, pc(v)));
      return h('li', {},
        h('strong', {}, nomeBloco(k)),
        h('span', { class: 'lado num' }, b.segundos ? `${tempo(b.segundos)} em média` : ''),
        h('div', { class: 'medidas' }, medida('Viram', parte(viram, t.visitas)), temBotao && medida('Clicaram', parte(b.clicaram, viram), 'c'),
          !temBotao && b.vazios > 0 && h('span', { class: 'fraco', style: 'font-size:14px' }, `Sem botão aqui, mas ${b.vazios === 1 ? 'houve 1 toque' : `houve ${n(b.vazios)} toques`}`)));
    })));

  const botoes = h('section', { class: 'cartao' }, h('h2', {}, 'Botões e para onde vão'),
    h('p', { class: 'fraco' }, 'A porcentagem é a parte de todos os cliques.'),
    d.botoes.length ? h('ol', { class: 'lista' }, d.botoes.map(b => h('li', {},
      h('span', {}, nomeBotao(b.alvo)), h('span', { class: 'dir' }, n(b.cliques), h('span', { class: 'fraco pct' }, pc(parte(b.cliques, t.cliques)))),
      h('small', {}, destino(b.destino)), barra(parte(b.cliques, t.cliques), 'c')))) : h('p', { class: 'fraco' }, 'Nenhum clique nesse período.'));

  const lista = (titulo, itens, nome, explica) => h('section', { class: 'cartao' }, h('h2', {}, titulo), h('p', { class: 'fraco' }, explica),
    h('ol', { class: 'lista' }, itens.slice(0, 10).map(o => h('li', {}, h('span', {}, nome(o.nome)),
      h('span', { class: 'dir' }, n(o.visitas), h('span', { class: 'fraco pct' }, pc(parte(o.visitas, t.visitas)))),
      h('small', {}, `${pc(taxa(o))} foram para um link`), barra(parte(o.visitas, t.visitas))))));

  $('#tela').depois = () => desenharGrafico(area, d.serie, d.passo);
  return [numeros, chart, h('div', { class: 'grade grade--rolagem' }, rolagem, blocos),
    h('div', { class: 'grade grade--tres' }, botoes, lista('De onde vêm', d.origens, nomeOrigem, 'Visitas por origem.'), lista('Aparelhos', d.aparelhos, x => x, 'Visitas por sistema e navegador.'))];
}

function rotulo(t, passo) {
  const [dia, hora] = t.split('T'), [, m, d] = dia.split('-');
  return passo === 'hour' ? `${+hora.slice(0, 2)}h` : `${d}/${m}`;
}

let graficoVivo = null;
function desenharGrafico(caixa, serie, passo) {
  graficoVivo = () => caixa.isConnected && desenharGrafico(caixa, serie, passo);
  const L = Math.max(280, caixa.clientWidth), A = 230, esq = 34, dir = 10, cima = 10, baixo = 26;
  const maior = Math.max(1, ...serie.map(p => p.visitas));
  const base = 10 ** Math.floor(Math.log10(maior / 4 || 1)), passoY = Math.max(1, [1, 2, 5, 10].map(k => k * base).find(k => maior / k <= 4) || maior);
  const teto = Math.ceil(maior / passoY) * passoY;
  const x = i => serie.length === 1 ? (esq + L - dir) / 2 : esq + i * (L - esq - dir) / (serie.length - 1);
  const y = v => cima + (A - cima - baixo) * (1 - v / teto);
  const linha = k => serie.map((p, i) => `${i ? 'L' : 'M'}${x(i).toFixed(1)} ${y(p[k]).toFixed(1)}`).join('');
  const svg = s('svg', { viewBox: `0 0 ${L} ${A}`, height: A, tabindex: 0, role: 'img', 'aria-label': `Gráfico de visitas, com máximo de ${n(maior)}. Os valores estão na tabela abaixo.` });
  for (let v = 0; v <= teto; v += passoY) svg.append(s('line', { x1: esq, x2: L - dir, y1: y(v), y2: y(v), stroke: 'var(--line)' }), s('text', { x: esq - 8, y: y(v) + 4, 'text-anchor': 'end' }, n(v)));
  const pulo = Math.ceil(serie.length / Math.max(2, Math.floor((L - esq) / 64)));
  serie.forEach((p, i) => { if (i % pulo === 0) svg.append(s('text', { x: x(i), y: A - 6, 'text-anchor': i === 0 && serie.length > 1 ? 'start' : x(i) > L - 24 ? 'end' : 'middle' }, rotulo(p.t, passo))); });
  svg.append(s('path', { d: `${linha('visitas')}L${x(serie.length - 1)} ${y(0)}L${x(0)} ${y(0)}Z`, fill: 'var(--visita)', opacity: .1 }));
  for (const [k, cor] of [['visitas', 'var(--visita)'], ['sairam', 'var(--clique)']]) {
    svg.append(s('path', { d: linha(k), fill: 'none', stroke: cor, 'stroke-width': 2, 'stroke-linejoin': 'round', 'stroke-linecap': 'round' }));
    if (serie.length === 1) svg.append(s('circle', { cx: x(0), cy: y(serie[0][k]), r: 4.5, fill: cor, stroke: 'var(--card)', 'stroke-width': 2 }));
  }
  const mira = s('g', { visibility: 'hidden' }, s('line', { y1: cima, y2: A - baixo, stroke: 'var(--muted)' }),
    s('circle', { r: 4.5, fill: 'var(--visita)', stroke: 'var(--card)', 'stroke-width': 2 }), s('circle', { r: 4.5, fill: 'var(--clique)', stroke: 'var(--card)', 'stroke-width': 2 }));
  svg.append(mira);
  const dica = h('div', { class: 'dica', hidden: true });
  let atual = serie.length - 1;
  const apontar = i => {
    atual = Math.max(0, Math.min(serie.length - 1, i));
    const p = serie[atual], [l, c1, c2] = mira.children;
    l.setAttribute('x1', x(atual)); l.setAttribute('x2', x(atual));
    c1.setAttribute('cx', x(atual)); c1.setAttribute('cy', y(p.visitas)); c2.setAttribute('cx', x(atual)); c2.setAttribute('cy', y(p.sairam));
    mira.setAttribute('visibility', 'visible'); dica.hidden = false;
    dica.replaceChildren(rotulo(p.t, passo), h('br'), h('b', {}, n(p.visitas)), p.visitas === 1 ? ' visita' : ' visitas', h('br'), h('b', {}, n(p.sairam)), p.sairam === 1 ? ' foi para um link' : ' foram para um link');
    const px = x(atual) / L * caixa.clientWidth, w = dica.offsetWidth;
    dica.style.transform = `translateX(${px + w + 16 > caixa.clientWidth ? Math.max(0, px - w - 12) : px + 12}px)`;
  };
  const sumir = () => { mira.setAttribute('visibility', 'hidden'); dica.hidden = true; };
  const noPonto = e => { const r = svg.getBoundingClientRect(); apontar(Math.round(((e.clientX - r.left) / r.width * L - esq) / ((L - esq - dir) / Math.max(1, serie.length - 1)))); };
  svg.addEventListener('pointermove', noPonto); svg.addEventListener('pointerdown', noPonto); svg.addEventListener('pointerleave', sumir);
  svg.addEventListener('focus', () => svg.matches(':focus-visible') && apontar(atual)); svg.addEventListener('blur', sumir);
  svg.addEventListener('keydown', e => { if (e.key === 'ArrowLeft' || e.key === 'ArrowRight') { e.preventDefault(); apontar(atual + (e.key === 'ArrowLeft' ? -1 : 1)); } });
  caixa.replaceChildren(svg, dica);
}

// ---------- mapa de calor ----------
const calor = { modo: 'toques', aparelho: null, dados: null, total: 0, quadro: null, iframe: null, pronto: false };
const TAMANHO = { celular: [390, 760], computador: [1280, 800] };

async function telaCalor() {
  const ap = aparelhoAtual(), d = await pedir(consulta('calor'));
  calor.dados = d; calor.total = d.rolagem[0];
  if (calor.aparelho === ap && calor.quadro && calor.quadro.isConnected) { pintarCalor(); return null; }
  calor.aparelho = ap; calor.pronto = false;
  const [L, A] = TAMANHO[ap];
  calor.iframe = h('iframe', { src: '/', title: 'A página de links com o mapa por cima', width: L, height: A });
  calor.quadro = h('div', { class: 'quadro' }, calor.iframe);
  calor.iframe.addEventListener('load', () => {
    const doc = calor.iframe.contentDocument;
    // dentro do painel, tocar num link da página não leva a lugar nenhum
    ['click', 'auxclick'].forEach(t => doc.addEventListener(t, e => { e.preventDefault(); e.stopImmediatePropagation(); }, true));
    calor.pronto = true;
    new ResizeObserver(() => pintarCalor()).observe(doc.body);
    doc.fonts.ready.then(() => pintarCalor());
  });
  $('#tela').depois = () => { ajustarQuadro(); pintarCalor(); };
  const modos = [['toques', 'Toques'], ['botoes', 'Botões'], ['rolagem', 'Rolagem']];
  return h('div', { class: 'calor' },
    h('section', {},
      h('div', { class: 'calor__topo' },
        h('div', { class: 'seg', role: 'group', 'aria-label': 'O que ver no mapa' }, modos.map(([v, t]) => h('button', { type: 'button', value: v, 'aria-pressed': String(calor.modo === v), onclick: e => {
          calor.modo = v;
          e.currentTarget.parentNode.querySelectorAll('button').forEach(b => b.setAttribute('aria-pressed', b.value === v));
          pintarCalor();
        } }, t))),
        h('div', { class: 'rampa', id: 'rampa' }, 'Menos', h('i'), 'Mais')),
      h('p', { class: 'fraco', id: 'calor-frase', style: 'margin-bottom:14px', 'aria-live': 'polite' }),
      calor.quadro),
    h('section', { class: 'cartao' }, h('h2', {}, 'Ir para o bloco'), h('p', { class: 'fraco' }, 'Toques em cada um, com ou sem botão.'), h('ol', { class: 'pulos', id: 'pulos' })));
}

function ajustarQuadro() {
  if (!calor.quadro || !calor.quadro.isConnected) return;
  const [L, A] = TAMANHO[calor.aparelho], z = Math.min(1, calor.quadro.parentNode.clientWidth / L);
  calor.quadro.style.width = L * z + 'px'; calor.quadro.style.height = A * z + 'px';
  calor.iframe.style.transform = `scale(${z})`;
}

// Cor do calor: um tom só, do laranja escuro ao quase branco
const RAMPA = [[122, 49, 16], [224, 112, 31], [243, 186, 60], [255, 244, 214]];
function corDoCalor(v) {
  const p = Math.min(.9999, v) * (RAMPA.length - 1), i = Math.floor(p), f = p - i;
  return RAMPA[i].map((c, k) => c + (RAMPA[i + 1][k] - c) * f);
}

function pintarCalor() {
  const d = calor.dados;
  if (!d || !calor.quadro || !calor.quadro.isConnected) return;
  const toques = {};
  d.pontos.forEach(p => { toques[p[0]] = (toques[p[0]] || 0) + 1; });
  $('#pulos').replaceChildren(...BLOCOS.map(([k, nome]) => h('li', {}, h('button', { type: 'button', onclick: () => irPara(k) },
    h('span', {}, nome), h('span', { class: 'num' }, n(toques[k]), h('span', { class: 'pct' }, pc(parte(toques[k] || 0, d.pontos.length))))))));
  $('#rampa').style.visibility = calor.modo === 'toques' ? '' : 'hidden';
  $('#calor-frase').textContent = !calor.total ? 'Ainda sem visitas nesse período.'
    : calor.modo === 'toques' ? `${plural(d.pontos.length, 'toque', 'toques')} em ${plural(calor.total, 'visita', 'visitas')}. Rola a página aqui dentro para ver tudo.`
    : calor.modo === 'botoes' ? 'Cliques em cada botão e a parte das visitas que clicou nele.'
    : 'Parte das visitas que chegou a cada altura da página.';
  if (!calor.pronto) return;

  const jan = calor.iframe.contentWindow, doc = jan.document;
  let capa = doc.getElementById('painel-capa');
  if (!capa) { capa = doc.createElement('div'); capa.id = 'painel-capa'; doc.body.append(capa); }
  capa.replaceChildren();
  // a capa fica fora do fluxo e não muda a altura da página
  const L = doc.documentElement.clientWidth, A = doc.documentElement.scrollHeight;
  capa.style.cssText = `position:absolute;top:0;left:0;width:${L}px;height:${A}px;z-index:2147483000;pointer-events:none;overflow:hidden;background:rgba(15,12,10,${calor.modo === 'toques' ? .62 : .4});font:600 13px/1.2 'Funnel Sans',system-ui,sans-serif`;
  // o topo fica preso na janela, então a posição dele não depende da rolagem
  const lugar = el => { const r = el.getBoundingClientRect(), y = el.closest('[data-b="topo"]') ? 0 : jan.scrollY; return { x: r.left, y: r.top + y, w: r.width, h: r.height }; };
  const cx = (estilo, texto) => { const e = doc.createElement('div'); e.style.cssText = estilo; e.textContent = texto; capa.append(e); return e; };

  if (calor.modo === 'toques') {
    const z = 4, gl = Math.ceil(L / z), ga = Math.ceil(A / z), malha = new Float32Array(gl * ga), raio = calor.aparelho === 'celular' ? 7 : 9;
    const caixas = {};
    for (const [bloco, p, x, y] of d.pontos) {
      const chave = bloco + p;
      if (!(chave in caixas)) { const el = doc.querySelectorAll(`[data-b="${CSS.escape(bloco)}"]`)[p]; caixas[chave] = el ? lugar(el) : null; }
      const c = caixas[chave];
      if (!c) continue;
      const px = (c.x + x * c.w) / z, py = (c.y + y * c.h) / z;
      for (let j = Math.max(0, Math.floor(py - raio)); j <= Math.min(ga - 1, py + raio); j++)
        for (let i = Math.max(0, Math.floor(px - raio)); i <= Math.min(gl - 1, px + raio); i++) {
          const q = ((i - px) ** 2 + (j - py) ** 2) / raio ** 2;
          if (q < 1) malha[j * gl + i] += (1 - q) ** 2;
        }
    }
    let pico = 0;
    for (const v of malha) if (v > pico) pico = v;
    if (!pico) return;
    const tela = doc.createElement('canvas'), ctx = tela.getContext('2d'), img = ctx.createImageData(gl, ga);
    tela.width = gl; tela.height = ga; tela.style.cssText = `position:absolute;inset:0;width:${L}px;height:${A}px`;
    for (let i = 0; i < malha.length; i++) {
      if (!malha[i]) continue;
      // a raiz faz aparecer também o ponto com poucos toques
      const v = Math.sqrt(malha[i] / pico), c = corDoCalor(v);
      img.data.set([c[0], c[1], c[2], Math.min(205, v * 380)], i * 4);
    }
    ctx.putImageData(img, 0, 0);
    capa.append(tela);
  } else if (calor.modo === 'botoes') {
    doc.querySelectorAll('[data-c]').forEach(el => {
      const r = lugar(el), b = d.botoes.filter(x => x.alvo === el.dataset.c).reduce((a, x) => ({ cliques: a.cliques + x.cliques, visitas: a.visitas + x.visitas }), { cliques: 0, visitas: 0 });
      if (!r.w) return;
      const pequeno = r.w < 90, curto = r.w < 230;
      cx(`position:absolute;left:${r.x}px;top:${r.y}px;width:${r.w}px;height:${r.h}px;border-radius:14px;box-shadow:inset 0 0 0 2px ${b.cliques ? '#F3BA3C' : 'rgba(255,255,255,.35)'}`, '');
      // sem cliques, ou em botão estreito com nome, a etiqueta vai para o canto e o nome continua legível
      const [lx, ly, dx, dy] = pequeno ? [r.x + r.w / 2, r.y + r.h + 4, -50, 0] : curto || !b.cliques ? [r.x + r.w - 6, r.y, -100, -50] : [r.x + r.w / 2, r.y + r.h / 2, -50, -50];
      cx(`position:absolute;left:${lx}px;top:${ly}px;transform:translate(${dx}%,${dy}%);padding:${pequeno || curto || !b.cliques ? '2px 7px' : '6px 11px'};border-radius:99px;white-space:nowrap;background:${b.cliques ? '#F3BA3C' : '#3A332C'};color:${b.cliques ? '#191613' : '#F5EEE2'}`,
        pequeno || !b.cliques ? n(b.cliques) : curto ? `${n(b.cliques)}, ${pc(parte(b.visitas, calor.total))}` : `${plural(b.cliques, 'clique', 'cliques')}, ${pc(parte(b.visitas, calor.total))} das visitas`);
    });
  } else if (calor.total) {
    for (let i = 0; i < 10; i++) {
      const v = parte(d.rolagem[i + 1], calor.total);
      cx(`position:absolute;left:0;top:${i * 10}%;width:100%;height:10%;background:rgba(224,112,31,${(v / 100 * .5).toFixed(3)});border-bottom:1px solid rgba(255,244,214,.7)`, '');
      cx(`position:absolute;right:10px;top:${(i + 1) * 10}%;transform:translateY(-100%);margin-top:-6px;padding:5px 10px;border-radius:99px;background:#191613;color:#F5EEE2`, `${pc(v)} ${i === 9 ? 'foi até o fim' : 'chegou aqui'}`);
    }
  }
}

function irPara(bloco) {
  if (!calor.pronto) return;
  const jan = calor.iframe.contentWindow, el = jan.document.querySelector(`[data-b="${bloco}"]`);
  if (!el) return;
  const suave = matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth';
  jan.scrollTo({ top: bloco === 'topo' ? 0 : el.getBoundingClientRect().top + jan.scrollY - 40, behavior: suave });
  if (calor.quadro.getBoundingClientRect().top < 0) calor.quadro.scrollIntoView({ behavior: suave, block: 'start' });
}

// ---------- visitas ----------
function umaVisita(v) {
  const reais = v.cliques.filter(c => c.alvo), tempos = Object.entries(v.blocos).sort((a, b) => b[1] - a[1]).slice(0, 6);
  return h('details', { class: 'visita' },
    h('summary', {},
      h('span', { class: 'forte' }, h('strong', {}, v.video ? nomeVideo(v.video) : nomeOrigem(v.origem))),
      h('span', { class: 'forte num' }, tempo(v.segundos)),
      h('span', {}, `${quando(v.criada_em)}, ${v.sistema}, ${v.app}`),
      h('span', { class: 'num' }, `${v.rolagem}% da página, ${plural(reais.length, 'clique', 'cliques')}`)),
    h('div', { class: 'passos' },
      h('div', {}, h('h3', {}, 'Onde tocou'), v.cliques.length ? h('ol', {}, v.cliques.map(c => h('li', {}, h('span', {}, `aos ${tempo(c.s)}`),
        h('span', {}, c.alvo ? nomeBotao(c.alvo) : `${nomeBloco(c.bloco)}, fora de botão`, c.alvo && h('span', { class: 'fraco' }, `, ${c.destino && !c.destino.startsWith('#') ? 'foi para ' : ''}${destino(c.destino)}`))))) : h('p', { class: 'fraco' }, 'Não tocou em nada.')),
      h('div', {}, h('h3', {}, 'Tempo com cada bloco na tela'), tempos.length ? h('ol', {}, tempos.map(([k, t]) => h('li', {}, h('span', {}, tempo(t)), h('span', {}, nomeBloco(k))))) : h('p', { class: 'fraco' }, 'Saiu antes de 1 segundo.')),
      v.video && h('p', { class: 'fraco' }, `Origem: ${nomeOrigem(v.origem)}`)));
}

// Lista que cresce com "Mostrar mais"
function listaLonga(primeira, buscar, desenhar) {
  const caixa = h('div', {}, primeira.itens.map(desenhar)), pe = h('div', { class: 'mais' });
  const pe_ = () => pe.replaceChildren(...(caixa.children.length < primeira.total ? [h('button', { class: 'bt', type: 'button', onclick: async e => {
    e.currentTarget.disabled = true;
    try { const r = await buscar(caixa.children.length); caixa.append(...r.itens.map(desenhar)); primeira.total = r.itens.length ? r.total : caixa.children.length; pe_(); }
    catch (erro) { pe.replaceChildren(h('p', { class: 'erro', role: 'alert' }, erro.message)); }
  } }, 'Mostrar mais')] : []));
  pe_();
  return [caixa, pe];
}

async function telaVisitas() {
  const d = await pedir(consulta('visitas'));
  if (!d.total) return semVisitas();
  return h('section', { class: 'cartao' }, h('h2', {}, plural(d.total, 'visita', 'visitas')),
    h('p', { class: 'fraco' }, 'A mais recente primeiro. Toca numa visita para ver o caminho dela.'),
    listaLonga(d, pular => pedir(consulta('visitas', { pular })), umaVisita));
}

// ---------- vídeos ----------
const paraLink = t => t.normalize('NFD').replace(/[̀-ͯ]/g, '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 40).replace(/-+$/, '');

async function copiar(texto, botao) {
  try { await navigator.clipboard.writeText(texto); botao.textContent = 'Copiado'; }
  catch { botao.textContent = 'Não deu para copiar'; }
  setTimeout(() => { botao.textContent = 'Copiar link'; }, 2000);
}

async function telaVideos() {
  videos = await pedir('admin-dados?tela=videos');
  pintarOrigens();
  let mexeu = false;
  const titulo = h('input', { name: 'titulo', required: true, maxlength: 120, placeholder: 'Reel sobre IA no atendimento', oninput: () => { if (!mexeu) final.value = paraLink(titulo.value); mostra(); } });
  const final = h('input', { name: 'slug', required: true, maxlength: 40, autocapitalize: 'none', spellcheck: 'false', oninput: () => { mexeu = !!final.value; mostra(); }, onblur: () => { final.value = paraLink(final.value); mostra(); } });
  const previa = h('p', { class: 'fraco', style: 'margin-top:12px;overflow-wrap:anywhere' }), erro = h('p', { class: 'erro', role: 'alert' });
  const mostra = () => { previa.textContent = final.value ? `O link fica assim: ${SITE}?v=${paraLink(final.value)}` : ''; };
  const form = h('form', { onsubmit: async e => {
    e.preventDefault(); erro.textContent = '';
    const b = form.querySelector('button'); b.disabled = true;
    try { await pedir('admin-dados?tela=videos', { method: 'POST', body: JSON.stringify({ titulo: titulo.value, slug: paraLink(final.value) }) }); await abrir(); }
    catch (x) { erro.textContent = x.message; b.disabled = false; }
  } }, h('div', { class: 'linha-form' }, h('label', {}, 'Nome do vídeo', titulo), h('label', {}, 'Final do link', final), h('button', { class: 'bt bt--cheio' }, 'Criar link')), previa, erro);

  return [h('section', { class: 'cartao' }, h('h2', {}, 'Link para um vídeo'),
    h('p', { class: 'fraco' }, 'Cada vídeo com o seu link mostra quantas visitas trouxe. Serve para story, direct e descrição. Na bio cabe um link só, então troca por este quando quiser medir um vídeo específico.'), form),
  h('section', { class: 'cartao', style: 'margin-top:16px' }, h('h2', {}, 'Vídeos'),
    videos.length ? h('ol', { style: 'margin-top:8px' }, videos.map(v => h('li', { class: 'item' },
      h('div', {}, h('h3', {}, v.titulo || v.slug), h('p', {}, `${SITE}?v=${v.slug}`),
        h('p', { class: 'num' }, v.visitas ? `${plural(v.visitas, 'visita', 'visitas')}, ${pc(parte(v.sairam, v.visitas))} foram para um link, ${tempo(v.segundos)} em média, rolam ${v.rolagem}% da página` : 'Ainda sem visitas')),
      h('div', { class: 'item__acoes' },
        h('button', { class: 'bt', type: 'button', onclick: e => copiar(`${SITE}?v=${v.slug}`, e.currentTarget) }, 'Copiar link'),
        v.visitas > 0 && h('button', { class: 'bt', type: 'button', onclick: () => { filtro.origem = 'v:' + v.slug; filtro.periodo = 'tudo'; pintarOrigens(); location.hash = '#resumo'; } }, 'Ver números'),
        v.titulo && botaoApagar(async () => { await pedir(`admin-dados?tela=videos&slug=${encodeURIComponent(v.slug)}`, { method: 'DELETE' }); await abrir(); })))))
      : h('p', { class: 'fraco', style: 'margin-top:8px' }, 'Nenhum link criado ainda.'))];
}

// ---------- contatos ----------
const DDDS = {
  SP: '11 12 13 14 15 16 17 18 19', RJ: '21 22 24', ES: '27 28', MG: '31 32 33 34 35 37 38', PR: '41 42 43 44 45 46', SC: '47 48 49', RS: '51 53 54 55',
  DF: '61', GO: '62 64', TO: '63', MT: '65 66', MS: '67', AC: '68', RO: '69', BA: '71 73 74 75 77', SE: '79', PE: '81 87', AL: '82', PB: '83', RN: '84',
  CE: '85 88', PI: '86 89', PA: '91 93 94', AM: '92 97', RR: '95', AP: '96', MA: '98 99'
};
const UF = Object.fromEntries(Object.entries(DDDS).flatMap(([uf, l]) => l.split(' ').map(d => [d, uf])));
const FORA = 'Fora do Brasil';
const EMAIL_GRATIS = /@(gmail|googlemail|hotmail|outlook|live|msn|icloud|me|mac|yahoo|ymail|bol|uol|terra|ig|globo|proton|protonmail|aol|gmx|mail|zoho|tuta|teste|test|exemplo|example)\./;
const EMAIL_RUIM = /\.(con|comm|cim|vom|xom)$|@(teste|test|exemplo|example)\.|@(gmial|gmai|gamil|gmal|hotmial|hotmal|outlok)\./;

// Os cadastros antigos têm telefone escrito de vários jeitos. Sai sempre com o código do país, ou marcado para conferir.
function lerTelefone(cru) {
  let d = (cru || '').replace(/\D/g, '');
  const mais = (cru || '').trim().startsWith('+');
  if (!d) return { texto: '', bom: false, uf: '' };
  const ruim = { texto: cru.trim(), bom: false, uf: '', chave: '' };
  if (/(\d)\1{7}/.test(d)) return ruim;
  if (!mais && (d.length === 10 || d.length === 11)) d = '55' + d;
  if (d.startsWith('55')) {
    let r = d.slice(2);
    if (r.length > 11 && r.startsWith('55')) r = r.slice(2);
    r = r.replace(/^0+/, '');
    if (/^\d\d[6-9]\d{7}$/.test(r)) r = r.slice(0, 2) + '9' + r.slice(2); // celular antigo, sem o nono dígito
    if (!UF[r.slice(0, 2)] || !/^\d\d(9\d{8}|[2-5]\d{7})$/.test(r)) return ruim;
    return { texto: r.replace(/^(\d\d)(\d+)(\d{4})$/, '($1) $2-$3'), bom: true, uf: UF[r.slice(0, 2)], chave: '55' + r };
  }
  return d.length >= 10 && d.length <= 15 ? { texto: '+' + d, bom: true, uf: FORA, chave: d } : ruim;
}

// Mesmo e-mail ou mesmo telefone é a mesma pessoa: vira uma linha só, com todos os cadastros dela
function juntarPessoas(cadastros) {
  const pai = cadastros.map((_, i) => i), visto = new Map();
  const raiz = i => { while (pai[i] !== i) i = pai[i] = pai[pai[i]]; return i; };
  const lidos = cadastros.map((c, i) => {
    const email = c.email.trim().toLowerCase(), tel = lerTelefone(c.whatsapp);
    for (const k of [email && !EMAIL_RUIM.test(email) && 'e' + email, tel.bom && 't' + tel.chave]) {
      if (!k) continue;
      if (visto.has(k)) pai[raiz(i)] = raiz(visto.get(k)); else visto.set(k, i);
    }
    return { nome: c.name.trim().replace(/\s+/g, ' '), email, tel, fonte: c.source, data: c.created_at };
  });
  const grupos = new Map();
  lidos.forEach((c, i) => { const r = raiz(i); grupos.has(r) ? grupos.get(r).push(c) : grupos.set(r, [c]); });
  return [...grupos.values()].map(g => {
    g.sort((a, b) => b.data.localeCompare(a.data));
    const emails = [...new Set(g.map(c => c.email))].sort((a, b) => EMAIL_RUIM.test(a) - EMAIL_RUIM.test(b));
    const tels = [...new Map(g.map(c => [c.tel.chave || c.tel.texto, c.tel])).values()].sort((a, b) => b.bom - a.bom);
    const nome = g.map(c => c.nome).reduce((a, b) => b.split(' ').length > a.split(' ').length ? b : a);
    const p = { nome, emails, tels, uf: tels[0].uf, fontes: [...new Set(g.map(c => c.fonte))], data: g[0].data };
    p.conferir = !tels[0].bom || EMAIL_RUIM.test(emails[0]);
    p.empresa = !EMAIL_GRATIS.test(emails[0]) && !EMAIL_RUIM.test(emails[0]);
    p.procura = semAcento([...g.map(c => c.nome), ...emails, ...tels.map(x => x.texto)].join(' '));
    p.numeros = tels.map(x => x.chave || x.texto.replace(/\D/g, '')).join(' ');
    return p;
  });
}
const semAcento = v => v.normalize('NFD').replace(/[̀-ͯ]/g, '').toLowerCase();
const mesDe = iso => data(iso, { year: 'numeric', month: '2-digit' }).split('/').reverse().join('-');
const nomeMes = m => data(m + '-15T12:00:00Z', { month: 'long', year: 'numeric' });

function baixarPlanilha(pessoas) {
  // texto que começa com sinal de conta viraria fórmula no Excel
  const cel = v => `"${String(v).replace(/^[=+\-@\t\r]/, "'$&").replace(/"/g, '""')}"`;
  const linhas = [['Nome', 'E-mail', 'Telefone', 'Estado', 'Cadastro', 'Data', 'Outros contatos'], ...pessoas.map(p => [
    p.nome, p.emails[0], p.tels[0].bom ? p.tels[0].chave.replace(/^55(\d\d)(\d+)(\d{4})$/, '55 $1 $2-$3') : p.tels[0].texto, p.uf,
    p.fontes.map(f => FONTES[f] || f).join(', '), data(p.data, { day: '2-digit', month: '2-digit', year: 'numeric' }),
    [...p.emails.slice(1), ...p.tels.slice(1).map(x => x.texto)].join(', ')])];
  const url = URL.createObjectURL(new Blob(['﻿' + linhas.map(l => l.map(cel).join(';')).join('\r\n')], { type: 'text/csv;charset=utf-8' }));
  h('a', { href: url, download: `contatos-${new Date().toLocaleDateString('sv-SE')}.csv` }).click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

const contato = { busca: '', fonte: '', uf: '', mes: '', tipo: '', ordem: 'data', desce: true };
const TIPOS = {
  zap: ['Com WhatsApp certo', p => p.tels[0].bom], empresa: ['E-mail de empresa', p => p.empresa],
  varios: ['Mais de um cadastro', p => p.fontes.length > 1], conferir: ['Para conferir', p => p.conferir]
};
const COLUNAS = [['nome', 'Nome', p => semAcento(p.nome)], ['email', 'E-mail', p => p.emails[0]], ['tel', 'Telefone', p => (p.tels[0].bom ? '0' : '1') + (p.tels[0].chave || p.tels[0].texto)],
  ['uf', 'Estado', p => p.uf || 'zz'], ['fonte', 'Cadastro', p => p.fontes.map(f => FONTES[f] || f).sort().join()], ['data', 'Data', p => p.data]];

async function telaContatos() {
  const d = await pedir('admin-dados?tela=contatos');
  const pessoas = juntarPessoas(d.itens);
  if (!pessoas.length) return h('p', { class: 'vazio' }, 'Ainda sem contatos.');
  const conta = lista => [...lista.reduce((m, k) => m.set(k, (m.get(k) || 0) + 1), new Map())];
  const porQtd = (a, b) => b[1] - a[1];
  const escolha = (k, rotulo, todos, ops) => h('label', {}, rotulo, h('select', { 'data-k': k, onchange: e => { contato[k] = e.target.value; pintar(); } },
    h('option', { value: '' }, todos), ops.map(([v, nome, q]) => h('option', { value: v, selected: v === contato[k] }, `${nome} (${n(q)})`))));

  const corpo = h('tbody'), resumo = h('p', { role: 'status' }), limpar = h('button', { class: 'bt', type: 'button', onclick: () => {
    Object.assign(contato, { busca: '', fonte: '', uf: '', mes: '', tipo: '' });
    filtros.querySelectorAll('input, select').forEach(c => { c.value = ''; });
    pintar();
  } }, 'Limpar filtros');
  const baixar = h('button', { class: 'bt bt--cheio', type: 'button', onclick: () => baixarPlanilha(vistas) }, 'Baixar planilha');
  const cabeca = COLUNAS.map(([k, nome]) => h('th', { scope: 'col', 'data-k': k }, h('button', { type: 'button', onclick: () => {
    contato.desce = contato.ordem === k ? !contato.desce : k === 'data'; contato.ordem = k; pintar();
  } }, nome)));
  let vistas = [], prontas = 0;

  const linha = p => h('tr', {},
    h('th', { scope: 'row' }, p.nome),
    h('td', {}, p.emails.map(e => h('div', {}, h('a', { href: 'mailto:' + e, class: EMAIL_RUIM.test(e) && 'duvida' }, e)))),
    h('td', { class: 'num' }, p.tels.map(x => h('div', {}, x.bom ? h('a', { href: 'https://wa.me/' + x.chave, target: '_blank', rel: 'noopener' }, x.texto) : h('span', { class: 'duvida' }, x.texto || 'Sem telefone')))),
    h('td', {}, p.uf),
    h('td', {}, p.fontes.map(f => h('span', { class: 'marca' }, FONTES[f] || f))),
    h('td', { class: 'num' }, data(p.data, { day: '2-digit', month: '2-digit', year: 'numeric' })));
  // desenha aos poucos, conforme a planilha rola
  const mais = () => { corpo.append(...vistas.slice(prontas, prontas + 120).map(linha)); prontas = Math.min(prontas + 120, vistas.length); };

  function pintar() {
    const busca = semAcento(contato.busca.trim()), num = /^[\d\s()+-]{3,}$/.test(busca) && busca.replace(/\D/g, '');
    vistas = pessoas.filter(p => (!busca || p.procura.includes(busca) || (num && p.numeros.includes(num))) && (!contato.fonte || p.fontes.includes(contato.fonte)) &&
      (!contato.uf || p.uf === contato.uf) && (!contato.mes || mesDe(p.data) === contato.mes) && (!contato.tipo || TIPOS[contato.tipo][1](p)));
    const valor = COLUNAS.find(c => c[0] === contato.ordem)[2], lado = contato.desce ? -1 : 1;
    vistas = vistas.map(p => [valor(p), p]).sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0) * lado).map(x => x[1]);
    cabeca.forEach(th => th.dataset.k === contato.ordem ? th.setAttribute('aria-sort', contato.desce ? 'descending' : 'ascending') : th.removeAttribute('aria-sort'));
    corpo.replaceChildren(); prontas = 0; mais(); caixa.scrollTop = 0;
    if (!vistas.length) corpo.append(h('tr', {}, h('td', { colspan: COLUNAS.length, class: 'planilha__nada' }, 'Nenhum contato com esses filtros.')));
    const filtrado = vistas.length !== pessoas.length;
    resumo.replaceChildren(h('b', {}, plural(vistas.length, 'pessoa', 'pessoas')), filtrado ? ` de ${n(pessoas.length)}` : `, de ${plural(d.total, 'cadastro', 'cadastros')}`);
    limpar.hidden = !(contato.busca || contato.fonte || contato.uf || contato.mes || contato.tipo);
    baixar.disabled = !vistas.length;
  }

  let espera;
  const filtros = h('div', { class: 'peneira' },
    h('label', { class: 'peneira__busca' }, 'Buscar', h('input', { type: 'search', value: contato.busca, placeholder: 'Nome, e-mail ou telefone', oninput: e => { contato.busca = e.target.value; clearTimeout(espera); espera = setTimeout(pintar, 120); } })),
    escolha('fonte', 'Cadastro', 'Todos', conta(pessoas.flatMap(p => p.fontes)).sort(porQtd).map(([k, q]) => [k, FONTES[k] || k, q])),
    escolha('uf', 'Estado', 'Todos', conta(pessoas.map(p => p.uf).filter(Boolean)).sort(porQtd).map(([k, q]) => [k, k, q])),
    escolha('mes', 'Data', 'Qualquer data', conta(pessoas.map(p => mesDe(p.data))).sort((a, b) => b[0].localeCompare(a[0])).map(([k, q]) => [k, nomeMes(k), q])),
    escolha('tipo', 'Mostrar', 'Todo mundo', Object.entries(TIPOS).map(([k, [nome, f]]) => [k, nome, pessoas.filter(f).length])));
  const caixa = h('div', { class: 'planilha', tabindex: '0', role: 'region', 'aria-label': 'Planilha de contatos', onscroll: () => {
    if (prontas < vistas.length && caixa.scrollTop + caixa.clientHeight > caixa.scrollHeight - 900) mais();
  } }, h('table', {}, h('thead', {}, h('tr', {}, cabeca)), corpo));
  pintar();
  return h('section', {}, filtros, h('div', { class: 'planilha__topo' }, resumo, h('div', { class: 'item__acoes' }, limpar, baixar)), caixa,
    h('p', { class: 'fraco planilha__nota' }, 'Quem se cadastrou mais de uma vez com o mesmo e-mail ou telefone aparece numa linha só. O estado vem do DDD.'));
}

// ---------- ferramentas ----------
async function telaFerramentas() {
  const cartoes = await pedir('admin-cards?page=ferramentas');
  const estados = { active: 'ativo', soon: 'em breve', beta: 'beta' };
  return h('section', { class: 'cartao' },
    h('div', { class: 'topo-lista' }, h('h2', {}, plural(cartoes.length, 'ferramenta', 'ferramentas')), h('button', { class: 'bt bt--cheio', type: 'button', onclick: () => editarCartao(null, cartoes) }, 'Adicionar')),
    h('ol', {}, cartoes.map(c => h('li', { class: 'item' + (c.visible ? '' : ' item--oculto') },
      h('div', {}, h('h3', {}, c.icon ? c.icon + ' ' : '', c.title, !c.visible && h('span', { class: 'selo' }, 'oculta'), c.status && h('span', { class: 'selo' }, estados[c.status] || c.status), c.highlight && h('span', { class: 'selo' }, 'destaque'), c.link_type === 'gated' && h('span', { class: 'selo' }, 'pede cadastro')), h('p', {}, c.description || '')),
      h('div', { class: 'item__acoes' }, h('button', { class: 'bt', type: 'button', onclick: () => editarCartao(c, cartoes) }, 'Editar'),
        botaoApagar(async () => { await pedir('admin-cards', { method: 'DELETE', body: JSON.stringify({ id: c.id }) }); await abrir(); }))))));
}

function editarCartao(c, todos) {
  const novo = !c;
  c = c || { link_type: 'external', visible: true, sort_order: Math.max(0, ...todos.map(x => x.sort_order || 0)) + 1 };
  const campo = (rotuloCampo, nome, extra = {}) => h('label', {}, rotuloCampo, h('input', { name: nome, value: c[nome] ?? '', ...extra }));
  const lista = (rotuloCampo, nome, opcoes, extra) => h('label', extra, rotuloCampo, h('select', { name: nome }, opcoes.map(([v, t]) => h('option', { value: v, selected: v === (c[nome] || '') }, t))));
  const cadastro = lista('Qual cadastro', 'gate_source', [['', 'Nenhum'], ['prompts', 'Prompts'], ['ferramentas', 'Ferramentas']]);
  const tipo = lista('O link abre', 'link_type', [['external', 'Outro site'], ['internal', 'Página daqui'], ['gated', 'Depois do cadastro']]);
  const vis = h('input', { type: 'checkbox', name: 'visible' }); vis.checked = c.visible !== false;
  const texto = h('textarea', { name: 'description' }); texto.value = c.description || '';
  const ver = () => { cadastro.hidden = tipo.querySelector('select').value !== 'gated'; };
  tipo.addEventListener('change', ver); ver();
  const erro = h('p', { class: 'erro', role: 'alert' }), janela = $('#janela');
  janela.replaceChildren(h('form', { onsubmit: async e => {
    e.preventDefault(); erro.textContent = '';
    const f = Object.fromEntries(new FormData(e.currentTarget)), b = e.currentTarget.querySelector('.bt--cheio');
    const corpo = { page: 'ferramentas', icon: f.icon, title: f.title, description: f.description, url: f.url, link_type: f.link_type,
      gate_source: f.gate_source || null, status: f.status || null, highlight: f.highlight || null, sort_order: parseInt(f.sort_order) || 0, visible: vis.checked };
    if (!novo) corpo.id = c.id;
    b.disabled = true;
    try { await pedir('admin-cards', { method: novo ? 'POST' : 'PUT', body: JSON.stringify(corpo) }); janela.close(); await abrir(); }
    catch (x) { erro.textContent = x.message; b.disabled = false; }
  } }, h('h2', {}, novo ? 'Nova ferramenta' : 'Editar ferramenta'),
    h('div', { class: 'dupla dupla--icone' }, campo('Ícone', 'icon', { maxlength: 4 }), campo('Nome', 'title', { required: true })),
    h('label', {}, 'Descrição', texto), campo('Link', 'url', { placeholder: 'https://', autocapitalize: 'none' }),
    h('div', { class: 'dupla' }, tipo, lista('Situação', 'status', [['', 'Nenhuma'], ['active', 'Ativo'], ['soon', 'Em breve'], ['beta', 'Beta']])), cadastro,
    h('div', { class: 'dupla' }, lista('Destaque', 'highlight', [['', 'Nenhum'], ['orange', 'Laranja']]), campo('Posição na lista', 'sort_order', { type: 'number', min: 0 })),
    h('label', { class: 'marcar' }, vis, 'Aparece na página'), erro,
    h('div', { class: 'fim-form' }, h('button', { class: 'bt', type: 'button', onclick: () => janela.close() }, 'Cancelar'), h('button', { class: 'bt bt--cheio' }, 'Salvar'))));
  janela.showModal();
}

// ---------- entrada ----------
function mostrarEntrada(aviso) {
  $('#painel').hidden = true; $('#entrar').hidden = false;
  if ($('#janela').open) $('#janela').close();
  $('#form-entrar .erro').textContent = aviso || '';
}

async function mostrarPainel() {
  // quem usa o painel não entra na conta das visitas neste navegador
  gravar('linkbio_fora', '1');
  $('#entrar').hidden = true; $('#painel').hidden = false;
  pedir('admin-dados?tela=videos').then(v => { videos = v; pintarOrigens(); }).catch(() => {});
  await abrir();
}

$('#form-entrar').addEventListener('submit', async e => {
  e.preventDefault();
  const f = e.currentTarget, b = f.querySelector('button'), erro = f.querySelector('.erro');
  b.disabled = true; erro.textContent = '';
  try {
    const r = await fetch(`${API}/admin-login`, { method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${ANON}` }, body: JSON.stringify(Object.fromEntries(new FormData(f))) });
    const d = await r.json().catch(() => ({}));
    if (!r.ok || !d.token) { erro.textContent = d.error || 'O servidor não respondeu. Tenta de novo.'; return; }
    gravar('admin_token', d.token); f.reset();
    mostrarPainel();
  } catch { erro.textContent = 'Sem conexão com o servidor. Confere a internet e tenta de novo.'; }
  finally { b.disabled = false; }
});
$('#sair').addEventListener('click', () => { gravar('admin_token', null); $('#tela').replaceChildren(); mostrarEntrada(); });
for (const k of ['periodo', 'aparelho']) $('#f-' + k).addEventListener('click', e => { const b = e.target.closest('button'); if (b) { filtro[k] = b.value; abrir(); } });
$('#f-origem').addEventListener('change', e => { filtro.origem = e.target.value; abrir(); });
addEventListener('hashchange', () => { if (!$('#painel').hidden) abrir(); });
let redesenho;
addEventListener('resize', () => { clearTimeout(redesenho); redesenho = setTimeout(() => { graficoVivo && graficoVivo(); ajustarQuadro(); }, 120); });

if (ler('admin_token')) mostrarPainel(); else mostrarEntrada();
