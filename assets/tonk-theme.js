/* TONK theme: Match system, Dark, Light, High contrast (the TONK Field Notes set).
   Load in <head> so a page never flashes the wrong theme. Sets data-theme on <html>.

   One choice for the whole family: on *.6b74.dev it is kept in a cookie scoped to
   .6b74.dev, so hunt, intel, purple and detect follow it; localStorage (tonk_theme)
   is the fallback off that domain (localhost, file copies).

   TonkTheme.mount(el) draws the picker into el; any element with data-tonk-theme
   gets one automatically. Identical copy in every TONK repo: assets/tonk-theme.js
   (hunt-reference also ships it as net/js/theme.js and host/js/theme.js). */
(function () {
  var KEY = 'tonk_theme';
  var LIST = [['system', 'Match system'], ['dark', 'Dark'], ['light', 'Light'], ['contrast', 'High contrast']];
  var mq = window.matchMedia ? window.matchMedia('(prefers-color-scheme: light)') : null;
  var shared = /(^|\.)6b74\.dev$/.test(location.hostname);
  function valid(t) { return LIST.some(function (x) { return x[0] === t; }); }
  function cookie() { var m = document.cookie.match(/(?:^|;\s*)tonk_theme=([a-z]+)/); return m && m[1]; }
  function get() {
    var t = shared ? cookie() : null;
    if (!valid(t)) { try { t = localStorage.getItem(KEY); } catch (e) { t = null; } }
    return valid(t) ? t : 'dark';
  }
  function apply(t) {
    var eff = t === 'system' ? (mq && mq.matches ? 'light' : 'dark') : t;
    document.documentElement.setAttribute('data-theme', eff);
    var pick = document.querySelectorAll('[data-tonk-pick]');
    for (var i = 0; i < pick.length; i++) pick[i].classList.toggle('on', pick[i].getAttribute('data-tonk-pick') === t);
  }
  function set(t) {
    if (!valid(t)) return;
    try { localStorage.setItem(KEY, t); } catch (e) {}
    if (shared) document.cookie = KEY + '=' + t + ';domain=.6b74.dev;path=/;max-age=31536000;SameSite=Lax;Secure';
    apply(t);
  }
  function mount(host) {
    if (!host || host.querySelector('.tonk-tp')) return;
    var d = document.createElement('details');
    d.className = 'tonk-tp';
    d.innerHTML = '<summary title="Theme" aria-label="Theme"><svg viewBox="0 0 16 16" width="15" height="15" aria-hidden="true">' +
      '<circle cx="8" cy="8" r="6.25" fill="none" stroke="currentColor" stroke-width="1.5"/><path d="M8 1.75a6.25 6.25 0 0 1 0 12.5z" fill="currentColor"/></svg></summary>' +
      '<div class="tonk-tp-m" role="menu">' + LIST.map(function (x) {
        return '<button type="button" role="menuitemradio" data-tonk-pick="' + x[0] + '"><i class="tonk-sw tonk-sw-' + x[0] + '"></i>' + x[1] + '</button>';
      }).join('') + '</div>';
    d.addEventListener('click', function (e) {
      var b = e.target.closest && e.target.closest('[data-tonk-pick]');
      if (b) { set(b.getAttribute('data-tonk-pick')); d.removeAttribute('open'); }
    });
    document.addEventListener('click', function (e) { if (!d.contains(e.target)) d.removeAttribute('open'); });
    document.addEventListener('keydown', function (e) { if (e.key === 'Escape' && d.open) { d.removeAttribute('open'); d.querySelector('summary').focus(); } });
    host.appendChild(d);
    apply(get());
  }
  window.TonkTheme = { list: LIST, get: get, set: set, mount: mount };
  apply(get());
  if (mq && mq.addEventListener) mq.addEventListener('change', function () { if (get() === 'system') apply('system'); });
  window.addEventListener('storage', function (e) { if (e.key === KEY) apply(get()); });
  // picked on another TONK site while this tab sat in the background
  document.addEventListener('visibilitychange', function () { if (!document.hidden) apply(get()); });
  function auto() { var els = document.querySelectorAll('[data-tonk-theme]'); for (var i = 0; i < els.length; i++) mount(els[i]); }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', auto); else auto();
})();
