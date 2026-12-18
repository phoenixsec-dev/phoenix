// A browser tab stays password-first. The installed app can try one normal
// passkey sign-in, then waits for an explicit tap.
(function() {
    'use strict';

    // Look up controls on the sign-in page.
    function el(id) { return document.getElementById(id); }
    var T = window.PhoenixTap, session = window.PhoenixSession;
    var box = el('login-passkey'), form = el('login-form');
    if (!box || !T || !session || !window.PublicKeyCredential || !navigator.credentials || !navigator.credentials.get) {
        if (box) box.hidden = true;
        return;
    }

    var button = el('passkey-signin'), password = el('use-password'), error = el('passkey-error');
    var next = form.querySelector('input[name=next]');
    if (next && next.value === '/dashboard/requests' && /^#(?:req|chr)_[0-9a-f]{32}$/.test(location.hash)) {
        next.value += '/' + location.hash.slice(1);
    }
    var failed = document.querySelector('.flash-error:not([hidden])');
    var automatic = session.app && next && !failed;
    var busy = false, retry = null, until = 0;

    // The password signs in under the existing policy, even on a failed tap.
    function showPassword() {
        automatic = false;
        form.hidden = false;
        password.hidden = true;
        form.querySelector('input[type=password]').focus();
    }

    // A browser may require credentials.get directly inside a click. Keep
    // unused options in memory for that retry, only until their timeout.
    async function unlock() {
        if (busy || document.hidden) return;
        automatic = false;
        busy = button.disabled = password.disabled = true;
        error.hidden = true;
        try {
            if (!retry || Date.now() >= until) {
                var started = Date.now();
                retry = await T.send('/dashboard/login/passkey/options', {});
                until = started + retry.timeout;
            }
            if (document.hidden) throw new DOMException('', 'AbortError');
            var a = await T.getAssertion(Object.assign({}, retry), '');
            retry = null;
            if (next) a.next = next.value;
            var done = await T.send('/dashboard/login/passkey', a);
            session.usedPasskey();
            location.replace(done.next);
            return;
        } catch (err) {
            if (!document.hidden || !T.cancelled(err)) {
                error.textContent = T.cancelled(err) ? 'No passkey was used. Try again or use the password.' : (err && err.message) || 'That did not work.';
                error.hidden = false;
            }
        }
        busy = button.disabled = password.disabled = false;
    }

    // Background launches wait for the app. Returning from the picker or
    // a cancelled attempt must never start another one.
    function whenVisible() {
        if (!automatic || document.hidden) return;
        automatic = false;
        if (session.startAutomatic()) unlock();
    }

    window.addEventListener('pageshow', function(e) {
        if (e.persisted) busy = button.disabled = password.disabled = false;
    });
    button.addEventListener('click', unlock);
    form.addEventListener('submit', function(e) {
        if (busy) e.preventDefault();
        else { automatic = false; busy = button.disabled = true; }
    });
    if (session.app) {
        button.textContent = 'Unlock';
        if (!failed) {
            form.hidden = true;
            password.hidden = false;
            password.addEventListener('click', showPassword);
            form.querySelector('input[type=password]').removeAttribute('autofocus');
        }
        document.addEventListener('visibilitychange', whenVisible);
        whenVisible();
    } else {
        form.after(box);
    }
})();
