// Phoenix dashboard: signing in with a passkey. In the installed app (the
// home-screen PWA) the passkey comes first and the password is one tap away;
// in a browser tab the password comes first, the passkey right under it.

(function() {
    'use strict';

    function el(id) { return document.getElementById(id); }
    var T = window.PhoenixTap, box = el('login-passkey'), form = el('login-form');
    if (!box || !T || !window.PublicKeyCredential) { if (box) box.hidden = true; return; }

    var app = window.matchMedia('(display-mode: standalone)').matches || navigator.standalone === true;
    if (app) {
        form.hidden = true;
        el('use-password').hidden = false;
        el('use-password').addEventListener('click', function() {
            form.hidden = false;
            this.hidden = true;
            form.querySelector('input[type=password]').focus();
        });
        form.querySelector('input[type=password]').removeAttribute('autofocus');
    } else {
        form.after(box);
    }

    var error = el('passkey-error'), busy = false;
    el('passkey-signin').addEventListener('click', async function() {
        if (busy) return;
        busy = true;
        error.hidden = true;
        try {
            var o = await T.send('/dashboard/login/passkey/options', {});
            var a = await T.getAssertion(o, '');
            var next = form.querySelector('input[name=next]');
            if (next) a.next = next.value;
            var done = await T.send('/dashboard/login/passkey', a);
            location.assign(done.next);
            return;
        } catch (err) {
            error.textContent = T.cancelled(err) ? 'No passkey was used. Try again, or use the password.' : (err && err.message) || 'That did not work.';
            error.hidden = false;
            if (app) { form.hidden = false; el('use-password').hidden = true; }
        }
        busy = false;
    });
})();
