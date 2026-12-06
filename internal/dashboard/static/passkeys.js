// Phoenix dashboard: passkeys (SPIKE). Adds and removes passkeys on the
// Passkeys page, and on a secret's page shows the value after a fingerprint,
// face or PIN instead of the password.

(function() {
    'use strict';

    function el(id) { return document.getElementById(id); }

    // Binary fields travel as base64url, as WebAuthn's own JSON does.
    function toB64(buf) {
        var s = '', b = new Uint8Array(buf);
        for (var i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
        return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    }
    function fromB64(s) {
        s = s.replace(/-/g, '+').replace(/_/g, '/');
        var raw = atob(s), out = new Uint8Array(raw.length);
        for (var i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
        return out.buffer;
    }
    function ids(list) {
        return list.map(function(c) { return { type: c.type, id: fromB64(c.id) }; });
    }

    // say shows a message under the form or the value.
    function say(box, text, bad) {
        box.textContent = text;
        box.className = 'flash flash-sticky ' + (bad ? 'flash-error' : 'flash-ok');
        box.hidden = !text;
    }

    // A cancelled fingerprint prompt is not an error worth a red box.
    function cancelled(e) { return e && (e.name === 'NotAllowedError' || e.name === 'AbortError'); }

    // --- Passkeys page ---

    var add = el('passkey-add');
    if (add) {
        var csrf = add.getAttribute('data-csrf'), msg = el('passkey-message');
        add.addEventListener('submit', async function(e) {
            e.preventDefault();
            say(msg, '');
            try {
                var o = await PhoenixSecrets.post('/dashboard/passkeys/options', { _csrf: csrf });
                o.challenge = fromB64(o.challenge);
                o.user.id = fromB64(o.user.id);
                o.excludeCredentials = ids(o.excludeCredentials);
                var cred = await navigator.credentials.create({ publicKey: o });
                var done = await PhoenixSecrets.post('/dashboard/passkeys/add', {
                    _csrf: csrf, name: el('passkey-name').value,
                    clientDataJSON: toB64(cred.response.clientDataJSON),
                    attestationObject: toB64(cred.response.attestationObject)
                });
                if (done.warning) alert(done.warning);
                location.reload();
            } catch (err) {
                if (cancelled(err)) say(msg, 'No passkey was added.', true);
                else if (err && err.message) say(msg, err.message, true);
            }
        });
        document.querySelectorAll('[data-remove]').forEach(function(btn) {
            btn.addEventListener('click', async function() {
                if (!confirm('Remove the passkey "' + btn.getAttribute('data-name') + '"? It stops working here at once.')) return;
                try {
                    var done = await PhoenixSecrets.post('/dashboard/passkeys/remove', { _csrf: csrf, id: btn.getAttribute('data-remove') });
                    if (done.warning) alert(done.warning);
                    location.reload();
                } catch (err) {
                    if (err && err.message) say(msg, err.message, true);
                }
            });
        });
    }

    // --- A secret's page: Show with passkey ---

    var btn = el('show-passkey'), secret = el('secret');
    if (btn && secret) {
        var scsrf = secret.getAttribute('data-csrf'), path = secret.getAttribute('data-path');
        var box = el('value'), smsg = el('secret-message'), timer = null;
        var hide = function() {
            clearTimeout(timer);
            box.textContent = '••••••••';
            box.classList.remove('shown');
        };
        document.addEventListener('visibilitychange', function() { if (document.hidden) hide(); });
        window.addEventListener('pagehide', hide);
        btn.addEventListener('click', async function() {
            say(smsg, '');
            try {
                var o = await PhoenixSecrets.post('/dashboard/secrets/value/options', { _csrf: scsrf, path: path, use: 'show' });
                o.challenge = fromB64(o.challenge);
                o.allowCredentials = ids(o.allowCredentials);
                var a = await navigator.credentials.get({ publicKey: o });
                var answer = await PhoenixSecrets.post('/dashboard/secrets/value/passkey', {
                    _csrf: scsrf, path: path, use: 'show', id: toB64(a.rawId),
                    clientDataJSON: toB64(a.response.clientDataJSON),
                    authenticatorData: toB64(a.response.authenticatorData),
                    signature: toB64(a.response.signature),
                    userHandle: a.response.userHandle ? toB64(a.response.userHandle) : ''
                });
                if (document.hidden) return;
                box.textContent = answer.value;
                box.classList.add('shown');
                timer = setTimeout(hide, 20000);
            } catch (err) {
                if (cancelled(err)) say(smsg, 'Nothing was shown.', true);
                else if (err && err.message) say(smsg, err.message, true);
            }
        });
    }
})();
