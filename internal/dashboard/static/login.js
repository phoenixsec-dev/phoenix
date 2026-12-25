// A browser tab stays password-first. The installed app can try one normal
// passkey sign-in, then waits for an explicit tap.
(function() {
    'use strict';

    // Look up controls on the sign-in page.
    function el(id) { return document.getElementById(id); }
    var T = window.PhoenixTap, session = window.PhoenixSession;
    var box = el('login-passkey'), form = el('login-form');
    if (!box || !T || !session || !session.foreground || !window.PublicKeyCredential || !navigator.credentials || !navigator.credentials.get) {
        if (box) box.hidden = true;
        return;
    }

    var button = el('passkey-signin'), password = el('use-password'), error = el('passkey-error');
    var next = form.querySelector('input[name=next]');
    if (next && next.value === '/dashboard/requests' && /^#(?:req|chr)_[0-9a-f]{32}$/.test(location.hash)) {
        next.value += '/' + location.hash.slice(1);
    }
    var failed = document.querySelector('.flash-error:not([hidden])');
    var automatic = !!next && !failed, generation = 0, offered = false, preparing = false;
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
    async function unlock(auto) {
        if (busy || !session.foreground()) return;
        var attempt = generation;
        automatic = false;
        busy = button.disabled = password.disabled = true;
        error.hidden = true;
        try {
            if (!retry || Date.now() >= until) {
                var started = Date.now();
                preparing = auto;
                var options = await T.send('/dashboard/login/passkey/options', {});
                if (attempt !== generation) return;
                preparing = false;
                retry = options;
                until = started + retry.timeout;
            }
            if (!session.foreground() || (auto && !session.app)) {
                // No picker was attempted. Focus can finish this launch.
                automatic = auto;
            } else if (!auto || session.startAutomatic()) {
                var a = await T.getAssertion(Object.assign({}, retry), '');
                if (attempt !== generation) return;
                retry = null;
                if (next) a.next = next.value;
                var done = await T.send('/dashboard/login/passkey', a);
                if (attempt !== generation) return;
                session.usedPasskey();
                location.replace(done.next);
                return;
            }
        } catch (err) {
            if (attempt !== generation) return;
            preparing = false;
            if (!document.hidden || !T.cancelled(err)) {
                error.textContent = T.cancelled(err) ? 'No passkey was used. Try again or use the password.' : (err && err.message) || 'That did not work.';
                error.hidden = false;
            }
        }
        busy = button.disabled = password.disabled = false;
    }

    // Present Unlock on installed launches, including a late mode change.
    // A password already being entered always takes precedence.
    function whenVisible() {
        if (!session.app) return;
        if (!offered) {
            offered = true;
            button.textContent = 'Unlock';
            if (!failed) {
                form.hidden = true;
                password.hidden = false;
                form.querySelector('input[type=password]').removeAttribute('autofocus');
            }
        }
        if (automatic && session.foreground() && session.eligible()) unlock(true);
    }

    // A restored login must never submit or redirect from a previous attempt.
    function discard() {
        if (preparing) automatic = true;
        preparing = false;
        generation++;
        retry = null;
        session.cancelPicker();
        busy = button.disabled = password.disabled = false;
    }

    window.addEventListener('pagehide', discard);
    window.addEventListener('storage', function(e) {
        if (e.key === null || (e.key === 'phoenix-passkey-used' && !e.newValue)) {
            discard();
            automatic = false;
        }
    });
    window.addEventListener('pageshow', function(e) {
        if (e.persisted) discard();
        whenVisible();
    });
    button.addEventListener('click', function() { return unlock(false); });
    password.addEventListener('click', showPassword);
    form.addEventListener('input', function() { automatic = false; offered = true; });
    form.addEventListener('submit', function(e) {
        if (busy) e.preventDefault();
        else { automatic = false; busy = button.disabled = true; }
    });
    if (!session.app) form.after(box);
    document.addEventListener('visibilitychange', whenVisible);
    window.addEventListener('focus', whenVisible);
    if (session.mode.addEventListener) session.mode.addEventListener('change', whenVisible);
    whenVisible();
})();
