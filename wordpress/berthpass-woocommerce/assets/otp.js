/* berthpass OTP step for WooCommerce and WordPress sign-up forms. No dependencies. */
(function () {
  'use strict';
  var C = window.BERTHPASS_OTP;
  if (!C) return;
  var T = C.i18n;

  function el(tag, cls, text) { var e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; }
  function post(action, data) {
    var body = new URLSearchParams();
    body.set('action', action); body.set('nonce', C.nonce);
    Object.keys(data).forEach(function (k) { body.set(k, data[k]); });
    return fetch(C.ajax, { method: 'POST', credentials: 'same-origin', body: body }).then(function (r) {
      return r.json().catch(function () { return { success: false, data: { message: 'Something went wrong. Try again.' } }; });
    });
  }
  var ICON_MAIL = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect width="20" height="16" x="2" y="4" rx="2"/><path d="m22 7-8.97 5.7a1.94 1.94 0 0 1-2.06 0L2 7"/></svg>';
  var ICON_OK = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 6 9 17l-5-5"/></svg>';

  function mount(box) {
    var email = document.querySelector(box.getAttribute('data-bpass-email'));
    if (!email) return;
    var form = email.form;
    var row = email.closest('.form-row, .woocommerce-form-row, p') || email;
    row.parentNode.insertBefore(box, row.nextSibling);

    var st = { phase: 'idle', email: '', len: C.codeLength || 6, timer: null };

    function render() {
      box.innerHTML = '';
      box.setAttribute('data-phase', st.phase);
      if (st.phase === 'verified') {
        var ok = el('div', 'bpass-ok'); ok.innerHTML = ICON_OK;
        ok.appendChild(el('span', null, T.verified));
        var change = el('button', 'bpass-link', T.change); change.type = 'button';
        change.addEventListener('click', function () { email.readOnly = false; st.phase = 'idle'; render(); email.focus(); });
        ok.appendChild(change);
        box.appendChild(ok);
        return;
      }
      var head = el('div', 'bpass-head');
      var ic = el('span', 'bpass-icon'); ic.innerHTML = ICON_MAIL; head.appendChild(ic);
      head.appendChild(el('span', 'bpass-text', st.phase === 'code' ? T.sent.replace('%s', st.sentTo) : T.intro));
      box.appendChild(head);

      if (st.phase === 'code') {
        var line = el('div', 'bpass-line');
        var input = el('input', 'bpass-code input-text');
        input.type = 'text'; input.inputMode = 'numeric'; input.autocomplete = 'one-time-code'; input.maxLength = st.len;
        input.placeholder = new Array(st.len + 1).join('•'); input.setAttribute('aria-label', T.codeLabel);
        var verify = el('button', 'bpass-btn button', T.verify); verify.type = 'button';
        line.appendChild(input); line.appendChild(verify); box.appendChild(line);
        input.addEventListener('input', function () { input.value = input.value.replace(/\D/g, '').slice(0, st.len); if (input.value.length === st.len) doCheck(input, verify); });
        input.addEventListener('keydown', function (e) { if (e.key === 'Enter') { e.preventDefault(); doCheck(input, verify); } });
        verify.addEventListener('click', function () { doCheck(input, verify); });
        var foot = el('div', 'bpass-foot');
        var resend = el('button', 'bpass-link', T.resend); resend.type = 'button';
        resend.addEventListener('click', function () { send(resend); });
        foot.appendChild(resend); box.appendChild(foot);
        tick(resend);
        setTimeout(function () { input.focus(); }, 30);
      } else {
        var b = el('button', 'bpass-btn button', T.send); b.type = 'button';
        b.addEventListener('click', function () { send(b); });
        box.appendChild(b);
      }
      var err = el('p', 'bpass-err', st.notice || ''); err.setAttribute('role', 'alert'); box.appendChild(err);
      st.notice = '';
    }
    function error(msg) { var e = box.querySelector('.bpass-err'); if (e) e.textContent = msg || ''; }
    function tick(btn) {
      clearInterval(st.timer);
      var left = Math.max(0, Math.ceil((st.resendAt - Date.now()) / 1000));
      var draw = function () {
        left = Math.max(0, Math.ceil((st.resendAt - Date.now()) / 1000));
        btn.disabled = left > 0;
        btn.textContent = left > 0 ? T.resendIn.replace('%s', left) : T.resend;
        if (!left) clearInterval(st.timer);
      };
      draw(); if (left) st.timer = setInterval(draw, 1000);
    }
    function send(btn) {
      var v = email.value.trim();
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v)) { error(T.needEmail); email.focus(); return; }
      btn.disabled = true; if (st.phase === 'idle') btn.textContent = T.sending;
      post('berthpass_wc_send', { email: v }).then(function (r) {
        if (!r.success) { btn.disabled = false; if (st.phase === 'idle') btn.textContent = T.send; error(r.data && r.data.message); return; }
        st.email = v.toLowerCase(); st.sentTo = r.data.sentTo; st.len = r.data.codeLength || st.len;
        st.resendAt = Date.now() + (r.data.resendIn || 30) * 1000; st.phase = 'code'; render();
      });
    }
    function doCheck(input, btn) {
      if (input.value.length < st.len || btn.disabled) return;
      btn.disabled = true; error('');
      post('berthpass_wc_check', { code: input.value }).then(function (r) {
        btn.disabled = false;
        if (r.success) { st.phase = 'verified'; email.readOnly = true; render(); return; }
        error(r.data && r.data.message);
        input.select();
        var reason = r.data && r.data.reason;
        if (reason === 'blocked' || reason === 'locked' || reason === 'expired' || reason === 'canceled') { st.phase = 'idle'; st.notice = r.data.message; render(); }
      });
    }
    email.addEventListener('input', function () {
      if (st.phase !== 'idle' && email.value.trim().toLowerCase() !== st.email) { st.phase = 'idle'; render(); }
    });
    if (form) {
      form.addEventListener('submit', function (e) {
        if (st.phase === 'verified') return;
        e.preventDefault();
        e.stopImmediatePropagation();
        st.notice = T.needCode;
        error(T.needCode);
        if (st.phase === 'idle') { var b = box.querySelector('.bpass-btn'); if (b) send(b); }
        box.scrollIntoView({ block: 'center', behavior: 'smooth' });
      }, true);
    }
    render();
  }

  function start() { Array.prototype.forEach.call(document.querySelectorAll('.bpass-step'), mount); }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start); else start();
})();
