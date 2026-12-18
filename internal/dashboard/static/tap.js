// Phoenix dashboard: posting an action that may need a passkey tap or the
// password (tap.go on the server says which). Every page that changes or
// opens something posts through PhoenixTap.post.
//
// The server answers 401 with "passkey" when it wants a tap, or with
// "reauth" when it wants the password typed again. post then asks the phone
// for a fingerprint, face or PIN (or the password) and sends the action once
// more. A passkey that is cancelled or fails can fall back to the password
// when the server allows it ("fallback"); that is logged and pings the owner.

window.PhoenixTap = (function() {
    'use strict';

    var session = window.PhoenixSession;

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
        return (list || []).map(function(c) { return { type: c.type, id: fromB64(c.id) }; });
    }

    // A cancelled fingerprint prompt, or one the browser refused.
    function cancelled(e) { return e && (e.name === 'NotAllowedError' || e.name === 'AbortError'); }

    function NeedsPassword() {}
    function NeedsPasskey(answer) { this.fallback = !!answer.fallback; this.message = answer.error || ''; }
    // TapRefused: the server turned the tap down; the password may still do.
    function TapRefused(answer) { this.fallback = !!answer.fallback; this.message = answer.error || 'The passkey was not accepted.'; }

    // fields turns what a page passes (an object, URLSearchParams or
    // FormData) into a list of [name, value], so repeated fields (an
    // approval's paths) stay repeated.
    function fields(data) {
        var list = [];
        if (data instanceof URLSearchParams || data instanceof FormData) {
            data.forEach(function(v, k) { list.push([k, v]); });
        } else {
            Object.keys(data).forEach(function(k) { list.push([k, data[k]]); });
        }
        return list;
    }

    // body is the form: the page's fields and, after them, extra.
    function body(list, extra) {
        var p = new URLSearchParams();
        list.forEach(function(kv) { p.append(kv[0], kv[1]); });
        Object.keys(extra || {}).forEach(function(k) { p.set(k, extra[k]); });
        return p;
    }

    // send POSTs a form and returns the JSON answer. opts.keep returns a JSON
    // answer that is not ok instead of throwing (the Requests page has its own
    // messages in it).
    async function send(url, data, opts) {
        if (session.locked) throw new Error('You are signed out.');
        var r;
        try {
            r = await fetch(url, {
                method: 'POST', body: data instanceof URLSearchParams ? data : body(fields(data)), redirect: 'manual',
                credentials: 'same-origin', cache: 'no-store', headers: { 'Accept': 'application/json' }
            });
        } catch (e) {
            throw new Error('Phoenix could not be reached. Nothing was confirmed; try again.');
        }
        if (r.type === 'opaqueredirect') { // signed out
            if (session.app && document.body.dataset.section) session.expire();
            else location.assign('/dashboard/login');
            throw new Error('You are signed out.');
        }
        var answer;
        try { answer = await r.json(); } catch (e) { throw new Error('The request was refused. Reload the page and try again.'); }
        if (session.locked) throw new Error('You are signed out.');
        if (r.status === 401 && answer.passkey) throw new NeedsPasskey(answer);
        if (answer.reauth) throw new NeedsPassword();
        if (r.status === 401 && session.app && document.body.dataset.section) {
            session.expire();
            throw new Error('You are signed out.');
        }
        if (r.ok && data instanceof URLSearchParams && data.has('pk_id')) session.usedPasskey();
        if (r.status === 403 && 'fallback' in answer) throw new TapRefused(answer);
        if (!r.ok && !(opts && opts.keep)) throw new Error(answer.error || 'Something went wrong.');
        return answer;
    }

    // askPassword opens the password box and resolves once it was accepted.
    // Rejects with no message when cancelled.
    function askPassword(csrf, note) {
        var dialog = el('reauth'), form = el('reauth-form'), input = el('reauth-password'), error = el('reauth-error');
        if (!dialog) return Promise.reject(new Error('Reload the page and try again.'));
        var hint = el('reauth-note');
        if (hint) { hint.textContent = note || ''; hint.hidden = !note; }
        return new Promise(function(resolve, reject) {
            var ok = false, checking = false;
            error.hidden = true;
            input.value = '';
            form.onsubmit = async function(e) {
                e.preventDefault();
                if (checking) return;
                checking = true;
                try {
                    await send('/dashboard/reauth', { _csrf: csrf, password: input.value });
                    ok = true;
                    dialog.close();
                } catch (err) {
                    checking = false;
                    error.textContent = err.message;
                    error.hidden = false;
                    input.value = '';
                    input.focus();
                }
            };
            // Not while the server is checking: it would unlock all the same.
            el('reauth-cancel').onclick = function() { if (!checking) dialog.close(); };
            dialog.oncancel = function(e) { if (checking) e.preventDefault(); };
            window.addEventListener('pagehide', function() { input.value = ''; if (dialog.open) dialog.close(); }, { once: true });
            dialog.onclose = function() {
                input.value = '';
                if (ok) resolve(); else reject(new Error(''));
            };
            dialog.showModal();
            input.focus();
        });
    }

    // getAssertion asks the phone for a tap with the server's options and
    // returns the answer as form fields named with prefix.
    async function getAssertion(o, prefix) {
        if (session.locked || document.hidden) throw new DOMException('Nothing was done.', 'AbortError');
        o.challenge = fromB64(o.challenge);
        o.allowCredentials = ids(o.allowCredentials);
        var a = await navigator.credentials.get({ publicKey: o, signal: session.signal });
        var f = {};
        f[prefix + 'id'] = toB64(a.rawId);
        f[prefix + 'clientDataJSON'] = toB64(a.response.clientDataJSON);
        f[prefix + 'authenticatorData'] = toB64(a.response.authenticatorData);
        f[prefix + 'signature'] = toB64(a.response.signature);
        f[prefix + 'userHandle'] = a.response.userHandle ? toB64(a.response.userHandle) : '';
        return f;
    }

    // usePassword asks whether to use the password instead, which the owner
    // will hear about.
    function usePassword(why) {
        return confirm((why ? why + '\n\n' : '') + 'Use the dashboard password instead? It is logged and you get a ping about it.');
    }

    // post is send, with a passkey tap or the password when the server asks.
    async function post(url, data, opts) {
        var list = fields(data), extra = {};
        var csrf = (list.filter(function(kv) { return kv[0] === '_csrf'; })[0] || [])[1];
        for (var round = 0; round < 4; round++) {
            try {
                return await send(url, body(list, extra), opts);
            } catch (e) {
                if (e instanceof NeedsPassword) {
                    await askPassword(csrf, extra.pk_password ? 'Instead of a passkey: this is logged and pings you.' : '');
                    continue;
                }
                if (!(e instanceof NeedsPasskey) && !(e instanceof TapRefused)) throw e;
                if (e instanceof TapRefused || extra.pk_id) {
                    if (e.fallback && usePassword(e.message)) { extra = { pk_password: '1' }; continue; }
                    throw new Error(e.message);
                }
                try {
                    var o = await send(url, body(list, { pk_options: '1' }));
                    extra = await getAssertion(o, 'pk_');
                } catch (err) {
                    if (session.locked || document.hidden) throw err;
                    var why = cancelled(err) ? 'No passkey was used.' : (err && err.message) || 'The passkey did not work.';
                    if (e.fallback && usePassword(why)) { extra = { pk_password: '1' }; continue; }
                    throw new Error(cancelled(err) ? 'Nothing was done: no passkey was used.' : why);
                }
            }
        }
        throw new Error('Nothing was done. Reload the page and try again.');
    }

    return { post: post, send: send, cancelled: cancelled, toB64: toB64, fromB64: fromB64, ids: ids, getAssertion: getAssertion };
})();
