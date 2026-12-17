// Medição própria da página: visitas, toques, tempo e rolagem, sem cookie e sem identificar a pessoa.
// Cada bloco tem data-b e cada botão tem data-c no HTML; os nomes deles aparecem em /admin.
(function () {
  var d = document, w = window, raiz = d.documentElement, fora;
  try { fora = localStorage.getItem('linkbio_fora'); } catch (e) {}
  // não conta: o painel (que abre a página num quadro), quem pediu para ficar de fora, robô e endereço de teste
  if (fora || w.top !== w || navigator.webdriver || location.hostname !== 'links.grupodeltai.com.br') return;

  var id = w.crypto && crypto.randomUUID ? crypto.randomUUID() : 'xxxxxxxx-xxxx-4xxx-8xxx-xxxxxxxxxxxx'.replace(/x/g, function () {
    return (Math.random() * 16 | 0).toString(16);
  });
  var q = new URLSearchParams(location.search), ref = '';
  try { ref = new URL(d.referrer).hostname; } catch (e) {}

  var segundos = 0, rolagem = 0, vistos = {}, cliques = [], naTela = {}, ultimoGesto = Date.now(), ultimoEnvio = '', toque = null;

  function medirRolagem() {
    rolagem = Math.max(rolagem, Math.min(100, Math.round((w.scrollY + w.innerHeight) / raiz.scrollHeight * 100)));
  }

  function enviar() {
    medirRolagem();
    var corpo = JSON.stringify({
      id: id, v: q.get('v'), o: q.get('utm_source'), k: q.get('utm_campaign'), r: ref, l: raiz.lang,
      w: w.innerWidth, h: w.innerHeight, s: rolagem, t: segundos, b: vistos, c: cliques
    });
    if (corpo === ultimoEnvio) return;
    ultimoEnvio = corpo;
    var opcoes = { method: 'POST', body: corpo, keepalive: true };
    fetch('/registro', opcoes).catch(function () { ultimoEnvio = ''; });
  }

  function anotar(e, botao) {
    var bloco = e.target.closest && e.target.closest('[data-b]');
    if (!bloco || cliques.length >= 100) return;
    var nome = bloco.dataset.b, r = bloco.getBoundingClientRect(), dedo = e.clientX || e.clientY;
    var destino = null;
    if (botao && botao.href) {
      destino = botao.host !== location.host ? (botao.host + botao.pathname).replace(/\/$/, '')
        : botao.hash && botao.pathname === location.pathname ? botao.hash : botao.pathname;
    }
    cliques.push([
      segundos, nome, [].indexOf.call(d.querySelectorAll('[data-b="' + nome + '"]'), bloco),
      dedo ? +((e.clientX - r.left) / r.width).toFixed(3) : null,
      dedo ? +((e.clientY - r.top) / r.height).toFixed(3) : null,
      botao ? botao.dataset.c || 'sem-nome' : null, destino
    ]);
    enviar();
  }

  function gesto() { ultimoGesto = Date.now(); }

  function comecar() {
    // toque em botão ou link
    ['click', 'auxclick'].forEach(function (tipo) {
      d.addEventListener(tipo, function (e) {
        var botao = e.target.closest && e.target.closest('a,button');
        if (botao && e.button < 2) anotar(e, botao);
      }, true);
    });
    // toque onde não há botão: o iPhone não avisa com "click", então vale o dedo que desce e sobe no mesmo lugar
    d.addEventListener('pointerdown', function (e) { gesto(); toque = [e.clientX, e.clientY, Date.now()]; }, { capture: true, passive: true });
    d.addEventListener('pointerup', function (e) {
      if (toque && !e.button && Date.now() - toque[2] < 600 && Math.abs(e.clientX - toque[0]) + Math.abs(e.clientY - toque[1]) < 12 &&
          e.target.closest && !e.target.closest('a,button')) anotar(e, null);
      toque = null;
    }, { capture: true, passive: true });
    w.addEventListener('scroll', function () { gesto(); medirRolagem(); }, { passive: true });
    d.addEventListener('pointermove', gesto, { passive: true });
    d.addEventListener('keydown', gesto);

    // bloco visto: metade dele na tela, ou ele ocupando metade da tela
    if (w.IntersectionObserver) {
      var io = new IntersectionObserver(function (itens) {
        itens.forEach(function (i) {
          naTela[i.target.dataset.b] = i.intersectionRatio >= 0.5 || i.intersectionRect.height >= w.innerHeight / 2;
        });
      }, { threshold: [0, 0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 1] });
      // quando o bloco tem título e conteúdo separados, vale o conteúdo, que é o último
      var ultimo = {};
      d.querySelectorAll('[data-b]').forEach(function (el) { ultimo[el.dataset.b] = el; });
      for (var nome in ultimo) io.observe(ultimo[nome]);
    }

    // tempo: só com a página aberta na tela e algum gesto nos últimos 30 segundos
    var batidas = 0;
    setInterval(function () {
      if (d.visibilityState !== 'visible' || Date.now() - ultimoGesto > 30000) return;
      segundos++; batidas++;
      // o topo fica parado atrás da folha: depois de rolar meia altura dele, já está coberto
      var topo = d.querySelector('[data-b="topo"]');
      if (topo) naTela.topo = w.scrollY < topo.offsetHeight / 2;
      for (var b in naTela) if (naTela[b]) vistos[b] = (vistos[b] || 0) + 1;
      if (batidas === 5 || batidas % 15 === 0) enviar();
    }, 1000);

    d.addEventListener('visibilitychange', function () { if (d.visibilityState === 'hidden') enviar(); else gesto(); });
    w.addEventListener('pagehide', enviar);
    enviar();
  }

  // página aberta de antemão pelo navegador só conta quando a pessoa a vê
  if (d.visibilityState === 'visible') comecar();
  else d.addEventListener('visibilitychange', function espera() {
    if (d.visibilityState !== 'visible') return;
    d.removeEventListener('visibilitychange', espera);
    gesto(); comecar();
  });
})();
