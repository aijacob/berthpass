/* Settings screen: ON/OFF label, colour picker sync and the live email preview. */
(function () {
  'use strict';
  var $ = function (s) { return document.querySelector(s); };

  var sw = $('[data-zstate]');
  if (sw) sw.addEventListener('change', function () { var b = $('.zstate'); b.textContent = sw.checked ? 'ON' : 'OFF'; b.classList.toggle('on', sw.checked); });

  var form = $('#zemail'), frame = $('#zmail');
  if (!form || !frame || !window.BERTHPASS_ADMIN) return;
  var pick = $('#z-color-pick'), hex = $('#z-color');
  pick.addEventListener('input', function () { hex.value = pick.value; draw(); });
  hex.addEventListener('input', function () { if (/^#[0-9a-f]{6}$/i.test(hex.value)) { pick.value = hex.value; draw(); } });

  var timer;
  function draw() {
    clearTimeout(timer);
    timer = setTimeout(function () {
      var body = new URLSearchParams(new FormData(form));
      body.set('action', 'berthpass_wc_preview'); body.set('nonce', BERTHPASS_ADMIN.nonce);
      fetch(BERTHPASS_ADMIN.ajax, { method: 'POST', credentials: 'same-origin', body: body }).then(function (r) { return r.json(); }).then(function (r) {
        if (!r.success) return;
        frame.srcdoc = r.data.html;
        $('#zsubj').textContent = r.data.subject;
        if (r.data.from) { $('#zfrom-name').textContent = r.data.from.name; $('#zfrom-mail').textContent = '<' + r.data.from.email + '>'; }
        $('#zwhen').textContent = new Date().toLocaleString(undefined, { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' }) + ' (now)';
      });
    }, 200);
  }
  frame.addEventListener('load', function () { try { frame.style.height = (frame.contentDocument.documentElement.scrollHeight + 4) + 'px'; } catch (e) {} });
  form.addEventListener('input', draw);
  form.addEventListener('change', draw);
  draw();
})();
