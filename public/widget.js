/*! berthpass widget v1.2.1 | MIT | Vanilla JS, no dependencies, safe to paste into an Elementor HTML block.
 *
 * <div data-berthpass data-public-key="pk_..."></div>
 * <script src="https://YOUR-BERTHPASS-HOST/widget.js" async></script>
 *
 * The look comes from the app's Appearance settings in the dashboard.
 * Any of these attributes override it for one page:
 *   data-channels="whatsapp,email,sms"   order and subset of methods
 *   data-title / data-subtitle / data-button
 *   data-theme="auto|light|dark"   data-accent="#0f7b4f"
 *   data-radius="sharp|soft|round"  data-surface="card|flat|elevated"
 *   data-align="left|center"        data-density="comfortable|compact"
 *   data-font="inherit|system|serif"
 *   data-collect-name="true"             ask for a name
 *   data-consent="false|optional|required"  marketing opt-in checkbox (default optional)
 *   data-target-form="#lead-form"        add hidden berthpass_* fields to this form
 *   data-gate-form="true"                block that form's submit until verified
 *   data-fill-field="#email"             put the verified email or number into this field and lock it
 *   data-redirect="/thank-you"           go here after verification
 *   data-base="https://otp.example.com"  only if the script is served from elsewhere
 *
 * Events (bubble from the div): berthpass:ready, berthpass:started, berthpass:verified, berthpass:error
 */
(function () {
  'use strict';
  if (window.berthpass && window.berthpass.__loaded) return;

  var script = document.currentScript || (function () {
    var s = document.querySelectorAll('script[src*="widget.js"]');
    return s[s.length - 1];
  })();
  var DEFAULT_BASE = script && script.src ? new URL(script.src).origin : '';
  var instanceCount = 0;
  var E = 'cubic-bezier(0.22,1,0.36,1)';

  // Icons follow lucide (24 grid, 1.5 stroke) so they sit with any body font.
  function icon(paths, size) {
    return '<svg viewBox="0 0 24 24" width="' + (size || 16) + '" height="' + (size || 16) + '" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + paths + '</svg>';
  }
  var ICONS = {
    email: icon('<rect width="20" height="16" x="2" y="4" rx="2"/><path d="m22 7-8.97 5.7a1.94 1.94 0 0 1-2.06 0L2 7"/>'),
    whatsapp: icon('<path d="M7.9 20A9 9 0 1 0 4 16.1L2 22Z"/>'),
    sms: icon('<path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/><path d="M13 8H7"/><path d="M17 12H7"/>'),
    check: icon('<path d="M20 6 9 17l-5-5"/>', 20),
    copy: icon('<rect width="14" height="14" x="8" y="8" rx="2" ry="2"/><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"/>')
  };
  var LABELS = { email: 'Email', whatsapp: 'WhatsApp', sms: 'SMS' };
  var DEFAULT_APPEARANCE = {
    theme: 'auto', accent: '#4f46e5', radius: 'soft', font: 'inherit', surface: 'card', align: 'left', density: 'comfortable',
    title: 'Confirm your contact', subtitle: 'Choose where we can reach you', button: '', logo: '', consentText: 'Keep me posted with offers and updates'
  };

  function injectBaseStyles() {
    if (document.getElementById('bpass-base-style')) return;
    /* Palette (cool neutral, no CSS variables so the block survives any theme)
       light  card #ffffff  raised #f2f4f7  line #d0d5dd  text #101828  secondary #475467  muted #667085
       dark   card #13161f  raised #1b1f2a  field #0c0e14  line #313848  text #f5f5f6  secondary #b4b8c3  muted #8a8f9c
       state  error #dc2626 / #e5484d   success #16a34a / #4cc38a   accent comes from the app
       scale  spacing 4 8 12 16 20 24   type 12 13 14 15 20   motion 120ms cubic-bezier(0.22, 1, 0.36, 1) */
    var rules = [
      '.bpass-root{box-sizing:border-box;font-family:inherit;max-width:420px;width:100%;margin:0 auto;text-align:left;line-height:1.45}',
      '.bpass-root *{box-sizing:border-box}',
      // Resets so theme and page-builder styles (Elementor kits etc.) do not leak in.
      '.bpass-root.bpass-root p{margin:0;padding:0;color:inherit;font-size:inherit;line-height:1.45;text-transform:none;letter-spacing:normal}',
      '.bpass-root.bpass-root button{text-transform:none;letter-spacing:normal;box-shadow:none;line-height:1.2;min-height:0;height:auto;margin:0}',
      '.bpass-root.bpass-root input{min-height:0;height:auto;box-shadow:none;margin:0;max-width:100%}',
      '.bpass-root.bpass-root a{text-decoration:none}',
      '.bpass-root.bpass-root svg{display:block;flex:none}',
      '.bpass-root.bpass-root img{max-width:100%;height:auto;border:0}',
      '.bpass-card{background:#ffffff;color:#101828;border:1px solid #e4e7ec;border-radius:16px;padding:24px;transition:background-color 200ms ' + E + ',border-color 200ms ' + E + '}',
      '.bpass-dark .bpass-card{background:#13161f;color:#f5f5f6;border-color:#232837}',
      '.bpass-logo{display:block;height:28px;width:auto;max-width:160px;margin:0 0 16px 0;object-fit:contain}',
      '.bpass-title{font-size:20px;line-height:28px;font-weight:600;margin:0 0 4px 0;color:#101828 !important}',
      '.bpass-dark .bpass-title{color:#f5f5f6 !important}',
      '.bpass-sub{font-size:14px;line-height:20px;color:#475467 !important;margin:0 0 20px 0}',
      '.bpass-dark .bpass-sub{color:#b4b8c3 !important}',
      '.bpass-sub strong{font-weight:500;color:#101828}',
      '.bpass-dark .bpass-sub strong{color:#f5f5f6}',
      '.bpass-tabs{display:flex;gap:4px;padding:4px;background:#f2f4f7;border-radius:10px;margin:0 0 20px 0}',
      '.bpass-dark .bpass-tabs{background:#1b1f2a}',
      '.bpass-tab{flex:1;display:flex;align-items:center;justify-content:center;gap:8px;height:36px;border:0;background:transparent;color:#475467;font:inherit;font-size:14px;font-weight:500;padding:0 8px;border-radius:6px;cursor:pointer;transition:background-color 120ms ' + E + ',color 120ms ' + E + '}',
      '.bpass-dark .bpass-tab{color:#b4b8c3}',
      '.bpass-tab:hover,.bpass-tab:focus{background:rgba(16,24,40,0.05);color:#101828}',
      '.bpass-dark .bpass-tab:hover,.bpass-dark .bpass-tab:focus{background:rgba(239,233,222,0.06);color:#f5f5f6}',
      '.bpass-tab[aria-selected="true"],.bpass-tab[aria-selected="true"]:hover{background:#ffffff;color:#101828;box-shadow:0 1px 2px rgba(16,24,40,0.08)}',
      '.bpass-dark .bpass-tab[aria-selected="true"],.bpass-dark .bpass-tab[aria-selected="true"]:hover{background:#313848;color:#f5f5f6;box-shadow:none}',
      '.bpass-field{margin:0 0 16px 0}',
      '.bpass-label{display:block;font-size:13px;line-height:20px;font-weight:500;margin:0 0 8px 0}',
      '.bpass-input{width:100%;height:44px;font:inherit;font-size:16px;padding:0 12px;border:1px solid #d0d5dd;border-radius:10px;background:#ffffff;color:#101828;outline:none;transition:border-color 120ms ' + E + ',box-shadow 120ms ' + E + '}',
      '.bpass-input::placeholder{color:#667085;opacity:1}',
      '.bpass-dark .bpass-input{background:#0c0e14;color:#f5f5f6;border-color:#313848}',
      '.bpass-dark .bpass-input::placeholder{color:#8a8f9c}',
      '.bpass-hint{font-size:12px;line-height:16px;color:#667085;margin:8px 0 0 0}',
      '.bpass-dark .bpass-hint{color:#8a8f9c}',
      '.bpass-code-input{height:52px;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:24px;letter-spacing:0.4em;text-indent:0.4em;text-align:center}',
      '.bpass-check{display:flex;gap:8px;align-items:flex-start;font-size:13px;line-height:20px;color:#475467;margin:0 0 20px 0;cursor:pointer}',
      '.bpass-dark .bpass-check{color:#b4b8c3}',
      '.bpass-check input{margin:2px 0 0 0;width:16px;height:16px;flex:none}',
      '.bpass-btn{width:100%;height:44px;display:flex;align-items:center;justify-content:center;gap:8px;border:0;border-radius:10px;font:inherit;font-size:15px;font-weight:600;padding:0 16px;cursor:pointer;text-decoration:none;transition:opacity 120ms ' + E + ',transform 120ms ' + E + '}',
      '.bpass-btn:active{transform:scale(0.96)}',
      '.bpass-btn[disabled]{opacity:.55;cursor:default;transform:none}',
      '.bpass-btn:focus-visible,.bpass-tab:focus-visible,.bpass-link:focus-visible,.bpass-copy:focus-visible{outline:2px solid currentColor;outline-offset:2px}',
      '.bpass-link{background:none;border:0;padding:0;font:inherit;font-size:13px;font-weight:500;cursor:pointer;text-decoration:underline;text-underline-offset:3px}',
      '.bpass-link:hover,.bpass-link:focus{background:none}',
      '.bpass-row{display:flex;justify-content:space-between;align-items:center;gap:12px;margin:16px 0 0 0;font-size:13px;color:#667085}',
      '.bpass-dark .bpass-row{color:#8a8f9c}',
      '.bpass-msg{font-size:13px;line-height:20px;margin:12px 0 0 0;min-height:20px}',
      '.bpass-msg:empty{margin:0;min-height:0}',
      '.bpass-msg-err{color:#dc2626 !important}',
      '.bpass-msg-ok{color:#16a34a !important}',
      '.bpass-dark .bpass-msg-err{color:#e5484d !important}',
      '.bpass-dark .bpass-msg-ok{color:#4cc38a !important}',
      // Signature: the code reads like a ticket, one cell per character.
      '.bpass-ticket{display:flex;align-items:center;gap:6px;margin:0 0 16px 0}',
      '.bpass-cell{flex:1 1 0;min-width:0;height:52px;display:flex;align-items:center;justify-content:center;border-radius:8px;background:#f2f4f7;color:#101828;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:22px;font-weight:600}',
      '.bpass-dark .bpass-cell{background:#1b1f2a;color:#f5f5f6}',
      '.bpass-copy{flex:none;width:44px;height:44px;display:flex;align-items:center;justify-content:center;border:0;background:transparent;color:#667085;cursor:pointer;border-radius:8px;transition:background-color 120ms ' + E + ',color 120ms ' + E + '}',
      '.bpass-copy:hover,.bpass-copy:focus{background:#f2f4f7;color:#101828}',
      '.bpass-dark .bpass-copy{color:#8a8f9c}',
      '.bpass-dark .bpass-copy:hover,.bpass-dark .bpass-copy:focus{background:#1b1f2a;color:#f5f5f6}',
      '.bpass-wait{display:flex;align-items:center;gap:8px;font-size:13px;color:#475467;margin:16px 0 0 0}',
      '.bpass-dark .bpass-wait{color:#b4b8c3}',
      '.bpass-dot{width:8px;height:8px;border-radius:50%;flex:none;animation:bpass-pulse 1.6s ease-in-out infinite}',
      '@keyframes bpass-pulse{0%,100%{opacity:.3}50%{opacity:1}}',
      '@media (prefers-reduced-motion:reduce){.bpass-root .bpass-dot{animation:none}.bpass-root .bpass-btn,.bpass-root .bpass-tab,.bpass-root .bpass-input,.bpass-root .bpass-copy,.bpass-root .bpass-card{transition:none}.bpass-root .bpass-btn:active{transform:none}}',
      '.bpass-done{display:flex;gap:12px;align-items:flex-start}',
      '.bpass-done-icon{width:40px;height:40px;border-radius:50%;display:flex;align-items:center;justify-content:center;flex:none}',
      '.bpass-done .bpass-sub{margin:0}',
      '.bpass-steps{margin:0 0 20px 0;padding:0 0 0 20px;font-size:14px;line-height:20px;color:#475467}',
      '.bpass-dark .bpass-steps{color:#b4b8c3}',
      '.bpass-steps li{margin:0 0 4px 0;padding:0 0 0 4px}',
      '.bpass-root.bpass-root ol.bpass-steps,.bpass-root.bpass-root .bpass-steps li{list-style:decimal}',
      '.bpass-hp{position:absolute;left:-9999px;width:1px;height:1px;overflow:hidden}'
    ];
    // Scope every rule under .bpass-root so it outranks page-level element styles.
    var css = rules.map(function (rule) {
      if (rule.charAt(0) === '@') return rule;
      var i = rule.indexOf('{');
      return rule.slice(0, i).split(',').map(function (s) {
        s = s.trim();
        if (s.indexOf('.bpass-root') === 0) return s;
        // Doubled class keeps component rules above the element resets (0,2,1).
        if (s.indexOf('.bpass-dark') === 0) return '.bpass-root.bpass-root' + s;
        return '.bpass-root.bpass-root ' + s;
      }).join(',') + rule.slice(i);
    }).join('');
    var st = document.createElement('style');
    st.id = 'bpass-base-style';
    st.textContent = css;
    document.head.appendChild(st);
  }

  function hexRgb(h) { h = h.replace('#', ''); return [parseInt(h.substr(0, 2), 16), parseInt(h.substr(2, 2), 16), parseInt(h.substr(4, 2), 16)]; }
  function hexA(h, a) { var c = hexRgb(h); return 'rgba(' + c[0] + ',' + c[1] + ',' + c[2] + ',' + a + ')'; }
  function readableOn(h) { var c = hexRgb(h); return (c[0] * 299 + c[1] * 587 + c[2] * 114) / 1000 > 150 ? '#111111' : '#ffffff'; }
  function lighten(h) { var c = hexRgb(h); return 'rgb(' + c.map(function (v) { return Math.min(255, v + 90); }).join(',') + ')'; }
  function isDarkHex(h) { var c = hexRgb(h); return (c[0] * 299 + c[1] * 587 + c[2] * 114) / 1000 < 60; }

  var RADII = {
    sharp: { card: 4, ctrl: 4, tabs: 4, tab: 2, cell: 4, copy: 4 },
    soft: { card: 16, ctrl: 10, tabs: 10, tab: 6, cell: 8, copy: 8 },
    round: { card: 24, ctrl: 22, tabs: 22, tab: 18, cell: 12, copy: 22 }
  };
  var FONTS = {
    system: '-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif',
    serif: '"Iowan Old Style","Palatino Linotype",Palatino,Georgia,"Times New Roman",serif'
  };

  // Per-instance look from the app's appearance. Selectors carry the instance
  // class four times deep so they outrank the base rules above.
  function instanceCss(cls, a) {
    var s = '.bpass-root.bpass-root.' + cls;
    var r = RADII[a.radius] || RADII.soft;
    var compact = a.density === 'compact';
    var accent = /^#[0-9a-f]{6}$/i.test(a.accent || '') ? a.accent : '#101828';
    var on = readableOn(accent);
    var darkAccent = isDarkHex(accent) ? '#f5f5f6' : lighten(accent);
    var css = '';
    css += s + ' .bpass-card{border-radius:' + r.card + 'px;padding:' + (compact ? 20 : 24) + 'px}';
    css += s + ' .bpass-input,' + s + ' .bpass-btn{border-radius:' + r.ctrl + 'px;height:' + (compact ? 40 : 44) + 'px}';
    css += s + ' .bpass-code-input{height:' + (compact ? 48 : 52) + 'px}';
    css += s + ' .bpass-tabs{border-radius:' + r.tabs + 'px}' + s + ' .bpass-tab{border-radius:' + r.tab + 'px;height:' + (compact ? 32 : 36) + 'px}';
    css += s + ' .bpass-cell{border-radius:' + r.cell + 'px;height:' + (compact ? 48 : 52) + 'px}' + s + ' .bpass-copy{border-radius:' + r.copy + 'px}';
    if (compact) css += s + ' .bpass-title{font-size:18px;line-height:24px}' + s + ' .bpass-sub{margin-bottom:16px}' + s + ' .bpass-tabs{margin-bottom:16px}';
    if (a.font === 'system') css += s + '{font-family:' + FONTS.system + '}';
    if (a.font === 'serif') css += s + ' .bpass-title{font-family:' + FONTS.serif + ';font-weight:500;font-size:' + (compact ? 22 : 24) + 'px;line-height:' + (compact ? 28 : 32) + 'px}';
    if (a.surface === 'flat') css += s + ' .bpass-card{background:transparent;border-color:transparent;padding:0}' + s + '.bpass-dark .bpass-card{background:transparent;border-color:transparent}';
    if (a.surface === 'elevated') css += s + ' .bpass-card{border-color:transparent;box-shadow:0 1px 2px rgba(16,24,40,0.06),0 12px 32px rgba(16,24,40,0.08)}' + s + '.bpass-dark .bpass-card{border-color:#232837;box-shadow:0 12px 32px rgba(0,0,0,0.35)}';
    if (a.align === 'center') css += s + ' .bpass-title,' + s + ' .bpass-sub{text-align:center}' + s + ' .bpass-logo{margin-left:auto;margin-right:auto}' + s + ' .bpass-done{flex-direction:column;align-items:center;text-align:center}' + s + ' .bpass-row{justify-content:center;flex-direction:column}';
    // Accent
    css += s + ' .bpass-btn-primary,' + s + ' .bpass-btn-primary:hover,' + s + ' .bpass-btn-primary:focus,' + s + ' .bpass-btn-primary:visited{background:' + accent + ';color:' + on + ';border:0}';
    css += s + ' .bpass-btn-primary:hover{opacity:.9}';
    css += s + ' .bpass-input:focus{border-color:' + accent + ';box-shadow:0 0 0 3px ' + hexA(accent, 0.16) + '}';
    css += s + ' .bpass-link{color:' + accent + '}' + s + ' .bpass-dot{background:' + accent + '}';
    css += s + ' .bpass-done-icon{background:' + accent + ';color:' + on + '}' + s + ' .bpass-check input{accent-color:' + accent + '}';
    // In dark mode an ink-dark accent would vanish, so buttons flip to the light text tone.
    if (isDarkHex(accent)) css += s + '.bpass-dark .bpass-btn-primary,' + s + '.bpass-dark .bpass-btn-primary:hover,' + s + '.bpass-dark .bpass-btn-primary:focus{background:#f5f5f6;color:#13161f}' + s + '.bpass-dark .bpass-done-icon{background:#f5f5f6;color:#13161f}';
    css += s + '.bpass-dark .bpass-link{color:' + darkAccent + '}' + s + '.bpass-dark .bpass-dot{background:' + darkAccent + '}';
    css += s + '.bpass-dark .bpass-input:focus{border-color:' + darkAccent + '}';
    return css;
  }

  function el(tag, attrs, html) {
    var n = document.createElement(tag);
    if (attrs) for (var k in attrs) if (attrs[k] !== undefined && attrs[k] !== null) n.setAttribute(k, attrs[k]);
    if (html !== undefined) n.innerHTML = html;
    return n;
  }
  function esc(s) { return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]; }); }

  function utm() {
    var q = new URLSearchParams(location.search);
    var out = {};
    ['source', 'medium', 'campaign', 'term', 'content'].forEach(function (k) {
      var v = q.get('utm_' + k);
      try {
        if (v) sessionStorage.setItem('bpass_utm_' + k, v);
        else v = sessionStorage.getItem('bpass_utm_' + k);
      } catch (e) { /* storage blocked */ }
      if (v) out[k] = v;
    });
    if (!out.source && q.get('gclid')) out.source = 'google';
    if (!out.source && q.get('fbclid')) out.source = 'facebook';
    return out;
  }

  function Widget(root, opts) {
    this.root = root;
    this.o = opts;
    this.base = (opts.base || DEFAULT_BASE).replace(/\/+$/, '');
    this.cls = 'bpass-i' + (++instanceCount);
    this.state = { channel: null, req: null, timers: [], view: 'start' };
    this.styleEl = document.createElement('style');
    document.head.appendChild(this.styleEl);
    root.classList.add('bpass-root', this.cls);
    injectBaseStyles();
    if (opts.preview) { this.applyConfig(opts.preview); this.renderPreview(opts.previewState || 'start'); }
    else this.load();
  }

  // Appearance = app settings, then data-* overrides from the page.
  Widget.prototype.appearance = function () {
    var a = {};
    var src = (this.cfg && this.cfg.appearance) || {};
    for (var k in DEFAULT_APPEARANCE) a[k] = src[k] !== undefined && src[k] !== '' ? src[k] : DEFAULT_APPEARANCE[k];
    var o = this.o.overrides || {};
    for (var j in o) if (o[j]) a[j] = o[j];
    return a;
  };

  Widget.prototype.applyConfig = function (cfg) {
    var self = this;
    this.cfg = cfg;
    this.a = this.appearance();
    this.styleEl.textContent = instanceCss(this.cls, this.a);
    this.applyTheme();
    var want = this.o.channels ? this.o.channels.split(',').map(function (s) { return s.trim(); }) : null;
    var avail = cfg.channels || [];
    if (want) avail = want.map(function (id) { return cfg.channels.filter(function (c) { return c.id === id; })[0]; }).filter(Boolean);
    this.channels = avail;
    if (!this.state.channel || !avail.some(function (c) { return c.id === self.state.channel.id; })) this.state.channel = avail[0];
  };

  Widget.prototype.applyTheme = function () {
    var self = this;
    var t = this.a.theme;
    if (this.mql && this.mqlHandler) { try { this.mql.removeEventListener('change', this.mqlHandler); } catch (e) { /* old Safari */ } }
    var set = function (dark) { self.root.classList.toggle('bpass-dark', !!dark); };
    if (t === 'dark') return set(true);
    if (t === 'light' || !window.matchMedia) return set(false);
    this.mql = window.matchMedia('(prefers-color-scheme: dark)');
    this.mqlHandler = function (e) { set(e.matches); };
    set(this.mql.matches);
    try { this.mql.addEventListener('change', this.mqlHandler); } catch (e) { /* old Safari */ }
  };

  Widget.prototype.api = function (method, path, body) {
    var url = this.base + path + (path.indexOf('?') === -1 ? '?' : '&') + 'siteKey=' + encodeURIComponent(this.o.siteKey);
    var init = { method: method, headers: {}, credentials: 'omit' };
    if (body) {
      init.headers['Content-Type'] = 'application/json';
      body.siteKey = this.o.siteKey;
      init.body = JSON.stringify(body);
    }
    return fetch(url, init).then(function (r) {
      return r.json().catch(function () { return {}; }).then(function (j) {
        if (!r.ok) { var e = new Error(j.error || 'Something went wrong. Try again.'); e.data = j; e.status = r.status; throw e; }
        return j;
      });
    }, function () { throw new Error('Network error. Check your connection and try again.'); });
  };

  Widget.prototype.emit = function (name, detail) {
    if (this.o.preview) return;
    var ev;
    try { ev = new CustomEvent(name, { bubbles: true, detail: detail }); } catch (e) { ev = document.createEvent('CustomEvent'); ev.initCustomEvent(name, true, false, detail); }
    this.root.dispatchEvent(ev);
  };

  Widget.prototype.load = function () {
    var self = this;
    this.root.innerHTML = '<div class="bpass-card"><p class="bpass-sub" style="margin:0">Loading</p></div>';
    this.api('GET', '/api/v1/config').then(function (cfg) {
      self.applyConfig(cfg);
      if (!self.channels.length) { self.fatal('Verification is not set up yet.'); return; }
      self.renderStart();
      self.emit('berthpass:ready', { channels: self.channels.map(function (c) { return c.id; }) });
    }).catch(function (e) { self.fatal(e.message); });
  };

  // Live updates from the dashboard's appearance editor.
  Widget.prototype.update = function (cfg, state) {
    this.applyConfig(cfg);
    this.renderPreview(state || this.state.view);
  };

  Widget.prototype.renderPreview = function (state) {
    var ch = this.state.channel || { id: 'email', mode: 'send' };
    var n = this.cfg.codeLength || 6;
    if (state === 'code') return this.renderCode({ channel: 'email', sentTo: 'yo***@example.com', codeLength: n, resendIn: 30 });
    if (state === 'inbound') {
      var wa = { id: 'whatsapp', mode: 'inbound' };
      this.state.channel = this.channels.filter(function (c) { return c.id === 'whatsapp'; })[0] || wa;
      return this.renderInbound({ channel: 'whatsapp', code: 'K7Q3PX', number: '+971 50 000 0000', link: '#', message: 'Verify my number: K7Q3PX', expiresAt: Date.now() + 600000, preview: true });
    }
    if (state === 'done') return this.done({ identity: ch.id === 'email' ? 'you@example.com' : '971501234567', channel: ch.id, token: 'preview' });
    return this.renderStart();
  };

  Widget.prototype.fatal = function (msg) {
    this.root.innerHTML = '<div class="bpass-card"><p class="bpass-msg bpass-msg-err" role="alert" style="margin:0">' + esc(msg) + '</p></div>';
  };

  Widget.prototype.clearTimers = function () {
    this.state.timers.forEach(function (t) { clearInterval(t); clearTimeout(t); });
    this.state.timers = [];
  };

  Widget.prototype.header = function (title, sub) {
    var logo = this.a.logo && /^https:\/\//.test(this.a.logo)
      ? '<img class="bpass-logo" src="' + esc(this.a.logo) + '" alt="' + esc(this.cfg.name || '') + '" referrerpolicy="no-referrer">' : '';
    return logo + '<p class="bpass-title">' + esc(title) + '</p>' + (sub ? '<p class="bpass-sub">' + sub + '</p>' : '');
  };

  Widget.prototype.renderStart = function (prefill) {
    var self = this;
    this.clearTimers();
    this.state.view = 'start';
    var ch = this.state.channel;
    var o = this.o;
    var a = this.a;
    var inbound = ch.mode === 'inbound';
    var card = el('div', { class: 'bpass-card' });
    var html = this.header(a.title, esc(a.subtitle));

    if (this.channels.length > 1) {
      html += '<div class="bpass-tabs" role="tablist" aria-label="Verification method">';
      this.channels.forEach(function (c) {
        html += '<button type="button" class="bpass-tab" role="tab" data-ch="' + c.id + '" aria-selected="' + (c.id === ch.id) + '">' + ICONS[c.id] + LABELS[c.id] + '</button>';
      });
      html += '</div>';
    }

    html += '<form novalidate>';
    if (o.collectName) {
      html += '<div class="bpass-field"><label class="bpass-label" for="' + this.cls + '-name">Your name</label>' +
        '<input class="bpass-input" id="' + this.cls + '-name" name="name" autocomplete="name" maxlength="120" required></div>';
    }
    if (ch.id === 'email') {
      html += '<div class="bpass-field"><label class="bpass-label" for="' + this.cls + '-to">Email address</label>' +
        '<input class="bpass-input" id="' + this.cls + '-to" name="to" type="email" inputmode="email" autocomplete="email" placeholder="you@example.com" required></div>';
    } else if (!inbound) {
      html += '<div class="bpass-field"><label class="bpass-label" for="' + this.cls + '-to">Mobile number</label>' +
        '<input class="bpass-input" id="' + this.cls + '-to" name="to" type="tel" inputmode="tel" autocomplete="tel" placeholder="+' + esc(this.cfg.defaultCountry || '971') + ' 50 123 4567" required>' +
        '<p class="bpass-hint">Include the country code</p></div>';
    } else {
      html += '<ol class="bpass-steps"><li>Get your code</li><li>Send the prefilled message from ' + (ch.id === 'whatsapp' ? 'WhatsApp' : 'your phone') + '</li><li>This page confirms you on its own</li></ol>';
    }
    html += '<div class="bpass-hp" aria-hidden="true"><input tabindex="-1" autocomplete="off" name="website"></div>';
    if (o.consent !== 'false') {
      html += '<label class="bpass-check"><input type="checkbox" name="consent"' + (o.consent === 'required' ? ' required' : '') + '><span>' + esc(a.consentText) + '</span></label>';
    }
    if (this.cfg.turnstileSiteKey && !o.preview) html += '<div class="bpass-ts" style="margin:0 0 12px 0"></div>';
    var btn = a.button || (inbound ? 'Get my code' : 'Send code');
    html += '<button class="bpass-btn bpass-btn-primary" type="submit">' + esc(btn) + '</button>';
    html += '<p class="bpass-msg" role="alert" aria-live="polite"></p></form>';
    card.innerHTML = html;
    this.root.innerHTML = '';
    this.root.appendChild(card);

    var form = card.querySelector('form');
    if (prefill && form.elements.namedItem('to')) form.elements.namedItem('to').value = prefill;
    card.querySelectorAll('.bpass-tab').forEach(function (b) {
      b.addEventListener('click', function () {
        self.state.channel = self.channels.filter(function (c) { return c.id === b.getAttribute('data-ch'); })[0];
        self.renderStart();
      });
    });
    if (this.cfg.turnstileSiteKey && !o.preview) this.mountTurnstile(card.querySelector('.bpass-ts'));
    form.addEventListener('submit', function (e) { e.preventDefault(); self.submitStart(form); });
  };

  Widget.prototype.mountTurnstile = function (slot) {
    var self = this;
    function render() {
      self.tsId = window.turnstile.render(slot, { sitekey: self.cfg.turnstileSiteKey, theme: self.root.classList.contains('bpass-dark') ? 'dark' : 'light', callback: function (t) { self.tsToken = t; } });
    }
    if (window.turnstile) return render();
    var cbName = 'bpassTs' + instanceCount;
    window[cbName] = render;
    if (!document.getElementById('bpass-ts-script')) {
      document.head.appendChild(el('script', { id: 'bpass-ts-script', src: 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit&onload=' + cbName, async: '', defer: '' }));
    } else {
      var wait = setInterval(function () { if (window.turnstile) { clearInterval(wait); render(); } }, 200);
    }
  };

  Widget.prototype.message = function (scope, text, kind) {
    var m = scope.querySelector('.bpass-msg');
    if (!m) return;
    m.className = 'bpass-msg' + (kind ? ' bpass-msg-' + kind : '');
    m.textContent = text || '';
  };

  Widget.prototype.busy = function (btn, on, label) {
    btn.disabled = on;
    if (label) btn.textContent = label;
  };

  Widget.prototype.submitStart = function (form) {
    var self = this;
    var ch = this.state.channel;
    var btn = form.querySelector('button[type=submit]');
    var label = btn.textContent;
    var nameInput = form.elements.namedItem('name');
    var toInput = form.elements.namedItem('to');
    var consent = form.elements.namedItem('consent');
    var name = nameInput ? nameInput.value.trim() : '';
    if (this.o.preview) return this.renderPreview(ch.mode === 'inbound' ? 'inbound' : 'code');
    if (this.o.collectName && !name) return this.message(form, 'Please enter your name.', 'err');
    if (toInput && !toInput.value.trim()) return this.message(form, ch.id === 'email' ? 'Enter your email address.' : 'Enter your mobile number.', 'err');
    if (consent && consent.required && !consent.checked) return this.message(form, 'Please tick the box to continue.', 'err');
    if (this.cfg.turnstileSiteKey && !this.tsToken) return this.message(form, 'Please complete the human check.', 'err');
    this.message(form, '');
    this.busy(btn, true, ch.mode === 'inbound' ? 'Preparing' : 'Sending');
    var payload = {
      channel: ch.id,
      to: toInput ? toInput.value.trim() : undefined,
      name: name || undefined,
      consent: consent ? consent.checked : false,
      website: form.elements.namedItem('website').value,
      utm: utm(),
      page: location.href,
      referrer: document.referrer || undefined,
      turnstileToken: this.tsToken
    };
    this.state.lastTo = payload.to;
    this.api('POST', '/api/v1/otp/start', payload).then(function (res) {
      self.state.req = res;
      self.emit('berthpass:started', { channel: res.channel, mode: res.mode });
      if (res.mode === 'inbound') self.renderInbound(res); else self.renderCode(res);
    }).catch(function (e) {
      self.busy(btn, false, label);
      self.message(form, e.message, 'err');
      if (self.tsId !== undefined && window.turnstile) { window.turnstile.reset(self.tsId); self.tsToken = null; }
      self.emit('berthpass:error', { stage: 'start', message: e.message });
    });
  };

  Widget.prototype.renderCode = function (res) {
    var self = this;
    this.clearTimers();
    this.state.view = 'code';
    var n = res.codeLength || this.cfg.codeLength || 6;
    var where = res.channel === 'email' ? 'email' : res.channel === 'whatsapp' ? 'WhatsApp' : 'SMS';
    var card = el('div', { class: 'bpass-card' });
    card.innerHTML = this.header('Enter your code', 'We sent a ' + n + '-digit code by ' + where + ' to <strong>' + esc(res.sentTo) + '</strong>.') +
      '<form novalidate><div class="bpass-field"><label class="bpass-label" for="' + this.cls + '-code">Verification code</label>' +
      '<input class="bpass-input bpass-code-input" id="' + this.cls + '-code" name="code" inputmode="numeric" pattern="[0-9]*" autocomplete="one-time-code" maxlength="' + n + '" required></div>' +
      '<button class="bpass-btn bpass-btn-primary" type="submit">Verify</button>' +
      '<p class="bpass-msg" role="alert" aria-live="polite"></p>' +
      '<div class="bpass-row"><button type="button" class="bpass-link" data-act="back">Change details</button><span data-resend></span></div></form>';
    this.root.innerHTML = '';
    this.root.appendChild(card);
    var form = card.querySelector('form');
    var input = form.elements.namedItem('code');
    if (!this.o.preview) input.focus();

    input.addEventListener('input', function () {
      input.value = input.value.replace(/\D/g, '').slice(0, n);
      if (input.value.length === n) self.submitCode(form);
    });
    form.addEventListener('submit', function (e) { e.preventDefault(); self.submitCode(form); });
    card.querySelector('[data-act=back]').addEventListener('click', function () { self.renderStart(self.state.lastTo); });
    this.resendTimer(card.querySelector('[data-resend]'), res.resendIn || 30);

    // Android Chrome one-tap autofill for SMS codes.
    if (res.channel === 'sms' && 'OTPCredential' in window && !this.o.preview) {
      var ac = new AbortController();
      this.state.ac = ac;
      navigator.credentials.get({ otp: { transport: ['sms'] }, signal: ac.signal }).then(function (otp) {
        if (otp && otp.code) { input.value = otp.code; self.submitCode(form); }
      }).catch(function () { /* dismissed */ });
    }
  };

  Widget.prototype.resendTimer = function (slot, secs) {
    var self = this;
    var left = secs;
    function draw() {
      if (left > 0) { slot.textContent = 'Resend in ' + left + 's'; return; }
      slot.innerHTML = '<button type="button" class="bpass-link">Resend code</button>';
      slot.querySelector('button').addEventListener('click', function () { self.resend(slot); });
    }
    draw();
    var t = setInterval(function () { left--; draw(); if (left <= 0) clearInterval(t); }, 1000);
    this.state.timers.push(t);
  };

  Widget.prototype.resend = function (slot) {
    var self = this;
    var form = slot.closest('form');
    if (this.o.preview) return this.resendTimer(slot, 30);
    slot.textContent = 'Sending';
    this.api('POST', '/api/v1/otp/resend', { requestId: this.state.req.requestId }).then(function (r) {
      self.message(form, 'New code sent to ' + r.sentTo + '.', 'ok');
      self.resendTimer(slot, r.resendIn || 30);
    }).catch(function (e) {
      self.message(form, e.message, 'err');
      self.resendTimer(slot, (e.data && e.data.retryAfter) || 30);
    });
  };

  Widget.prototype.submitCode = function (form) {
    var self = this;
    if (this.state.verifying) return;
    var codeInput = form.elements.namedItem('code');
    var code = codeInput.value.trim();
    var n = this.cfg.codeLength || 6;
    if (code.length !== n) return this.message(form, 'Enter all ' + n + ' digits.', 'err');
    if (this.o.preview) return this.renderPreview('done');
    var btn = form.querySelector('button[type=submit]');
    this.state.verifying = true;
    this.busy(btn, true, 'Checking');
    this.message(form, '');
    this.api('POST', '/api/v1/otp/verify', { requestId: this.state.req.requestId, code: code }).then(function (r) {
      self.state.verifying = false;
      self.done(r);
    }).catch(function (e) {
      self.state.verifying = false;
      self.busy(btn, false, 'Verify');
      codeInput.value = '';
      codeInput.focus();
      self.message(form, e.message, 'err');
      self.emit('berthpass:error', { stage: 'verify', message: e.message });
      if (e.status === 410) setTimeout(function () { self.renderStart(self.state.lastTo); }, 2200);
    });
  };

  Widget.prototype.renderInbound = function (res) {
    var self = this;
    this.clearTimers();
    this.state.view = 'inbound';
    var isWa = res.channel === 'whatsapp';
    var card = el('div', { class: 'bpass-card' });
    card.innerHTML = this.header(isWa ? 'Send this code on WhatsApp' : 'Text this code to us',
      'Send the message below to <strong>' + esc(res.number) + '</strong> from the number you want to verify.') +
      '<div class="bpass-ticket" aria-label="Code ' + esc(res.code.split('').join(' ')) + '">' + res.code.split('').map(function (c) { return '<span class="bpass-cell" aria-hidden="true">' + esc(c) + '</span>'; }).join('') +
      '<button type="button" class="bpass-copy" title="Copy message" aria-label="Copy message">' + ICONS.copy + '</button></div>' +
      '<a class="bpass-btn bpass-btn-primary" href="' + esc(res.link) + '" target="_blank" rel="noopener">' + ICONS[res.channel] + (isWa ? 'Open WhatsApp' : 'Open Messages') + '</a>' +
      '<div class="bpass-wait"><span class="bpass-dot"></span><span data-wait>Waiting for your message</span></div>' +
      '<p class="bpass-msg" role="alert" aria-live="polite"></p>' +
      '<div class="bpass-row"><button type="button" class="bpass-link" data-act="back">Use another method</button><span data-exp></span></div>';
    this.root.innerHTML = '';
    this.root.appendChild(card);

    card.querySelector('.bpass-copy').addEventListener('click', function () {
      var done = function () { self.message(card, 'Message copied, paste it into ' + (isWa ? 'WhatsApp' : 'your messages app'), 'ok'); };
      if (navigator.clipboard) navigator.clipboard.writeText(res.message).then(done, done); else done();
    });
    card.querySelector('[data-act=back]').addEventListener('click', function () { self.renderStart(); });
    if (res.preview) { card.querySelector('a.bpass-btn').addEventListener('click', function (e) { e.preventDefault(); self.renderPreview('done'); }); }

    var expSlot = card.querySelector('[data-exp]');
    var drawExp = function () {
      var s = Math.max(0, Math.round((res.expiresAt - Date.now()) / 1000));
      expSlot.textContent = 'Expires in ' + Math.floor(s / 60) + ':' + ('0' + (s % 60)).slice(-2);
      return s;
    };
    drawExp();
    var tick = setInterval(function () {
      if (drawExp() <= 0) {
        self.clearTimers();
        card.querySelector('[data-wait]').textContent = 'This code expired';
        self.message(card, 'Get a new code to try again.', 'err');
        setTimeout(function () { self.renderStart(); }, 2500);
      }
    }, 1000);
    this.state.timers.push(tick);
    if (res.preview) return;

    var polling = false;
    var poll = setInterval(function () {
      if (polling || document.hidden) return;
      polling = true;
      self.api('GET', '/api/v1/otp/status?requestId=' + encodeURIComponent(res.requestId)).then(function (r) {
        polling = false;
        if (r.status === 'verified') self.done(r);
        else if (r.status !== 'pending') { self.clearTimers(); self.message(card, 'This code is no longer active. Start again.', 'err'); }
      }).catch(function () { polling = false; });
    }, res.pollEvery || 2500);
    this.state.timers.push(poll);
  };

  Widget.prototype.done = function (r) {
    this.clearTimers();
    this.state.view = 'done';
    if (this.state.ac) try { this.state.ac.abort(); } catch (e) { /* noop */ }
    var o = this.o;
    var shown = r.identity.indexOf('@') === -1 ? '+' + r.identity : r.identity;
    var card = el('div', { class: 'bpass-card' });
    card.innerHTML = '<div class="bpass-done" role="status"><div class="bpass-done-icon">' + ICONS.check + '</div><div>' +
      '<p class="bpass-title">You are verified</p>' +
      '<p class="bpass-sub">' + esc(shown) + '</p></div></div>';
    this.root.innerHTML = '';
    this.root.appendChild(card);
    if (o.preview) return;

    if (o.targetForm) {
      var f = document.querySelector(o.targetForm);
      if (f) {
        [['berthpass_token', r.token], ['berthpass_identity', shown], ['berthpass_channel', r.channel]].forEach(function (pair) {
          var inp = f.querySelector('input[name="' + pair[0] + '"]');
          if (!inp) { inp = el('input', { type: 'hidden', name: pair[0] }); f.appendChild(inp); }
          inp.value = pair[1];
        });
        f.setAttribute('data-berthpass-verified', 'true');
      }
    }
    if (o.fillField) {
      var ff = document.querySelector(o.fillField);
      if (ff) { ff.value = r.identity.indexOf('@') === -1 ? shown : r.identity; ff.readOnly = true; ff.dispatchEvent(new Event('input', { bubbles: true })); ff.dispatchEvent(new Event('change', { bubbles: true })); }
    }
    this.emit('berthpass:verified', { token: r.token, channel: r.channel, identity: shown });
    if (o.redirect && /^(\/(?!\/)|https:\/\/)/.test(o.redirect)) {
      var sep = o.redirect.indexOf('?') === -1 ? '?' : '&';
      setTimeout(function () { location.href = o.redirect + (o.redirectToken ? sep + 'berthpass_token=' + encodeURIComponent(r.token) : ''); }, 900);
    }
  };

  function optsFrom(node) {
    var d = node.dataset;
    var pickOne = function (v, list) { return list.indexOf(v) !== -1 ? v : undefined; };
    return {
      siteKey: d.publicKey || d.siteKey,
      base: d.base,
      channels: d.channels,
      collectName: d.collectName === 'true',
      consent: d.consent || 'optional',
      targetForm: d.targetForm,
      gateForm: d.gateForm === 'true',
      fillField: d.fillField,
      redirect: d.redirect,
      redirectToken: d.redirectToken === 'true',
      overrides: {
        title: d.title, subtitle: d.subtitle, button: d.button,
        accent: /^#[0-9a-f]{6}$/i.test(d.accent || '') ? d.accent : undefined,
        theme: pickOne(d.theme, ['auto', 'light', 'dark']),
        radius: pickOne(d.radius, ['sharp', 'soft', 'round']),
        surface: pickOne(d.surface, ['card', 'flat', 'elevated']),
        align: pickOne(d.align, ['left', 'center']),
        density: pickOne(d.density, ['comfortable', 'compact']),
        font: pickOne(d.font, ['inherit', 'system', 'serif'])
      }
    };
  }

  function gate(o) {
    if (!o.gateForm || !o.targetForm) return;
    var f = document.querySelector(o.targetForm);
    if (!f || f.__bpassGated) return;
    f.__bpassGated = true;
    f.addEventListener('submit', function (e) {
      if (f.getAttribute('data-berthpass-verified') !== 'true') {
        e.preventDefault();
        e.stopImmediatePropagation();
        var w = document.querySelector('[data-berthpass]');
        if (w) w.scrollIntoView({ behavior: 'smooth', block: 'center' });
      }
    }, true);
  }

  function mount(node, extra) {
    if (!node || node.__bpass) return node && node.__bpass;
    var o = node.hasAttribute('data-berthpass') ? optsFrom(node) : { overrides: {}, consent: 'optional' };
    if (extra) for (var k in extra) o[k] = extra[k];
    if (!o.siteKey && !o.preview) { node.textContent = 'berthpass: missing data-public-key'; return null; }
    gate(o);
    node.__bpass = new Widget(node, o);
    return node.__bpass;
  }

  function mountAll() {
    document.querySelectorAll('[data-berthpass]').forEach(function (n) { mount(n); });
  }

  window.berthpass = {
    __loaded: true,
    version: '1.1.0',
    mount: mount,
    mountAll: mountAll,
    reset: function (node) { if (node && node.__bpass) node.__bpass.renderStart(); }
  };

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', mountAll);
  else mountAll();
  // Page builders (Elementor popups, tabs) can add the block later.
  if (window.MutationObserver) {
    new MutationObserver(function (list) {
      for (var i = 0; i < list.length; i++) if (list[i].addedNodes.length) { mountAll(); break; }
    }).observe(document.documentElement, { childList: true, subtree: true });
  }
})();
