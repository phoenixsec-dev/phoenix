// Phoenix dashboard: the Passkeys page. Adds a passkey (with a tap of one you
// already have, or the one-time code) and removes one (with a tap).

(function() {
    'use strict';

    function el(id) { return document.getElementById(id); }
    var T = window.PhoenixTap;

    // say shows a message under the form.
    function say(box, text, bad) {
        box.textContent = text;
        box.className = 'flash flash-sticky ' + (bad ? 'flash-error' : 'flash-ok');
        box.hidden = !text;
    }

    var add = el('passkey-add'), msg = el('passkey-message');
    if (!add) return;
    var csrf = add.getAttribute('data-csrf');
    var codeField = el('passkey-code-field'), codeInput = el('passkey-code');
    var useCode = el('passkey-use-code');
    if (useCode) {
        useCode.addEventListener('click', function(e) {
            e.preventDefault();
            codeField.hidden = false;
            codeInput.focus();
        });
    }

    var busy = false;
    add.addEventListener('submit', async function(e) {
        e.preventDefault();
        if (busy) return;
        busy = true;
        say(msg, '');
        var code = codeField.hidden ? '' : codeInput.value.trim();
        try {
            if (!codeField.hidden && !code) throw new Error('Type the one-time code.');
            // With a code the server checks it; without, it asks for a tap
            // of a passkey already added (PhoenixTap does that).
            var base = { _csrf: csrf };
            if (code) base.code = code;
            var o = await T.post('/dashboard/passkeys/options', base);
            o.challenge = T.fromB64(o.challenge);
            o.user.id = T.fromB64(o.user.id);
            o.excludeCredentials = T.ids(o.excludeCredentials);
            if (document.hidden) throw new DOMException('', 'AbortError');
            var cred = await navigator.credentials.create({ publicKey: o, signal: window.PhoenixSession.signal });
            var done = await T.send('/dashboard/passkeys/add', Object.assign(base, {
                name: el('passkey-name').value, tapped: o.tapped || '',
                clientDataJSON: T.toB64(cred.response.clientDataJSON),
                attestationObject: T.toB64(cred.response.attestationObject)
            }));
            window.PhoenixSession.usedPasskey();
            codeInput.value = '';
            if (done.warning) alert(done.warning);
            location.reload();
            return;
        } catch (err) {
            if (T.cancelled(err)) say(msg, 'No passkey was added.', true);
            else if (err && err.message) say(msg, err.message, true);
        }
        busy = false;
    });

    document.querySelectorAll('[data-remove]').forEach(function(btn) {
        btn.addEventListener('click', async function() {
            if (busy) return;
            if (!confirm('Remove the passkey "' + btn.getAttribute('data-name') + '"? It stops working here at once.')) return;
            busy = true;
            try {
                // With the code typed in, the code allows it (every place is
                // taken by lost passkeys); otherwise a tap does.
                var form = { _csrf: csrf, id: btn.getAttribute('data-remove') };
                if (!codeField.hidden && codeInput.value.trim()) form.code = codeInput.value.trim();
                var done = await T.post('/dashboard/passkeys/remove', form);
                if (done.warning) alert(done.warning);
                location.reload();
                return;
            } catch (err) {
                if (err && err.message) say(msg, err.message, true);
            }
            busy = false;
        });
    });
})();
