// Google Tag Manager. O Analytics entra por dentro dele, no painel do Google.
// Vazio = desligado. Para ligar, colocar aqui o código do contêiner (GTM-XXXXXXX).
(function () {
  var GTM = '';
  var d = document, w = window, fora;
  try { fora = localStorage.getItem('linkbio_fora'); } catch (e) {}
  // mesmas regras do resto: só no domínio oficial, fora do quadro do painel e sem quem pediu para não ser contado
  if (!GTM || fora || w.top !== w || location.hostname !== 'links.grupodeltai.com.br') return;

  var dl = w.dataLayer = w.dataLayer || [];
  // cada botão com data-c avisa o Tag Manager: evento clique_botao, com botao, bloco e destino
  d.addEventListener('click', function (e) {
    var b = e.target.closest && e.target.closest('[data-c]');
    if (!b) return;
    var bloco = b.closest('[data-b]');
    dl.push({ event: 'clique_botao', botao: b.dataset.c, bloco: bloco ? bloco.dataset.b : '', destino: b.href || '' });
  }, true);

  function ligar() {
    dl.push({ 'gtm.start': Date.now(), event: 'gtm.js' });
    var s = d.createElement('script');
    s.async = true;
    s.src = 'https://www.googletagmanager.com/gtm.js?id=' + GTM;
    d.head.appendChild(s);
  }
  // depois que a página carregou, para não atrasar a abertura
  if (d.readyState === 'complete') ligar(); else w.addEventListener('load', ligar);
})();
