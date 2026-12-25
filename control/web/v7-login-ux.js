'use strict';

/* GeDefense V7 Gateway Login — CSP-safe UX helpers (zero inline handlers).
 * Production version: does NOT intercept form submit — real POST /login runs untouched!
 *
 * The eye button may carry server-localised data-label-show / data-label-hide
 * attributes. When they are absent the V7 i18n catalogue and finally the
 * original German labels are used, so the script also works standalone.
 */
(() => {
  function localised(key, fallback) {
    try {
      const i18n = window.GeDefenseV7I18n;
      const value = i18n && typeof i18n.text === 'function' ? i18n.text(key) : '';
      return value && value !== key ? value : fallback;
    } catch (_) {
      return fallback;
    }
  }

  const pw = document.getElementById('password');
  const toggle = document.getElementById('pwToggle');
  const caps = document.getElementById('capsHint');

  if (toggle && pw) {
    toggle.addEventListener('click', () => {
      const show = pw.type === 'password';
      pw.type = show ? 'text' : 'password';
      toggle.setAttribute('aria-pressed', show ? 'true' : 'false');
      const fallback = show ? 'Passwort verbergen' : 'Passwort anzeigen';
      const key = show ? 'login.passwordHide' : 'login.passwordShow';
      const label = toggle.getAttribute(show ? 'data-label-hide' : 'data-label-show')
        || localised(key, fallback);
      toggle.setAttribute('aria-label', label);
      pw.focus();
    });
  }

  if (pw && caps) {
    const check = (e) => {
      if (typeof e.getModifierState === 'function') {
        caps.hidden = !e.getModifierState('CapsLock');
      }
    };
    pw.addEventListener('keydown', check);
    pw.addEventListener('keyup', check);
    pw.addEventListener('blur', () => { caps.hidden = true; });
  }
})();
