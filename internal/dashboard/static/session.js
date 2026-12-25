// Shared by the installed dashboard and its sign-in page. The browser remembers
// only that a passkey worked here. It never decides whether a login is valid.
window.PhoenixSession = (function() {
    'use strict';

    var mode = window.matchMedia('(display-mode: standalone), (display-mode: minimal-ui), (display-mode: window-controls-overlay)');

    // Read the current display mode on resume. Fullscreen alone can be a tab.
    function installed() { return mode.matches || navigator.standalone === true; }

    // A newly navigated window can become visible before it has focus.
    function foreground() { return !document.hidden && document.hasFocus(); }

    if (navigator.serviceWorker && navigator.serviceWorker.addEventListener) {
        navigator.serviceWorker.addEventListener('message', function(e) {
            if (e.data === 'phoenix-installed' && e.ports[0]) e.ports[0].postMessage(installed());
        });
    }
    var hint = 'phoenix-passkey-used';
    var pending = 'phoenix-unlocking';
    var position = 'phoenix-scroll';
    var locked = false, returnTo = '';
    var ceremony = new AbortController();

    // Remember only server-confirmed use, including enrollment and action taps.
    function usedPasskey() {
        if (locked) return;
        try { localStorage.setItem(hint, '1'); } catch (_) {}
    }

    // Recheck the sign-out hint after fetching options in case another window left.
    function eligible() {
        try { return localStorage.getItem(hint) === '1' && !sessionStorage.getItem(pending); }
        catch (_) { return false; }
    }

    // Limit automatic attempts to one until a protected page actually loads.
    // This also bounds retries if the browser rejects the login cookie.
    function startAutomatic() {
        try {
            if (!eligible()) return false;
            sessionStorage.setItem(pending, '1');
            return true;
        } catch (_) { return false; }
    }

    // A request link takes precedence over the old scroll position. Never
    // carry a search, secret name, form field or arbitrary URL into login.
    function destination() {
        var section = document.body.dataset.section;
        var card = document.activeElement && document.activeElement.closest('.rq-card, .ch-card');
        if (card && /^(?:req|chr)_[0-9a-f]{32}$/.test(card.dataset.request)) {
            return '/dashboard/requests/' + card.dataset.request;
        }
        if (section === 'requests') {
            var page = document.querySelector('[data-requests-page]');
            var id = page.dataset.focus || location.hash.slice(1);
            if (/^(?:req|chr)_[0-9a-f]{32}$/.test(id)) return '/dashboard/requests/' + id;
        }
        return '/dashboard/' + (section === 'overview' ? '' : section);
    }

    // Cover this page and stop its actions before navigating away.
    function lock() {
        locked = true;
        ceremony.abort();
        document.body.hidden = true;
    }

    // A hidden page still owns its notifications. Wait to leave until it
    // becomes visible, unless a notification has already chosen a destination.
    function resume() {
        if (!returnTo || !foreground()) return;
        location.replace('/dashboard/login?next=' + encodeURIComponent(returnTo));
        returnTo = '';
    }

    // A click wins over a pending unlock and any late poll or action response.
    function openRequest(id) {
        if (!/^(?:req|chr)_[0-9a-f]{32}$/.test(id)) return;
        returnTo = '';
        lock();
        location.replace('/dashboard/requests/' + id);
    }

    // Keep only navigation context from the expired document.
    function expire() {
        if (locked) return;
        var next = destination();
        if (installed() && !next.startsWith('/dashboard/requests/') && next === location.pathname && !location.search) {
            try { sessionStorage.setItem(position, JSON.stringify([next, window.scrollY])); } catch (_) {}
        }
        returnTo = next;
        lock();
        resume();
    }

    // Clear the hint before the logout POST, even if the session just expired.
    function signOut(e) {
        if (!e.target.matches('form[action="/dashboard/logout"], form[data-sign-out]')) return;
        locked = true;
        ceremony.abort();
        try { localStorage.removeItem(hint); } catch (_) {}
    }

    if (document.body.dataset.section) {
        document.addEventListener('submit', signOut);
        try {
            sessionStorage.removeItem(pending);
            var saved = JSON.parse(sessionStorage.getItem(position));
            sessionStorage.removeItem(position);
            if (installed() && saved && saved[0] === location.pathname) window.scrollTo(0, saved[1]);
        } catch (_) {}
    }

    // Discard a login picker when leaving its document or signing out elsewhere.
    function cancelPicker() {
        ceremony.abort();
        ceremony = new AbortController();
    }

    return { get app() { return installed(); }, mode: mode, foreground: foreground, eligible: eligible,
        get signal() { return ceremony.signal; }, cancelPicker: cancelPicker,
        usedPasskey: usedPasskey, startAutomatic: startAutomatic,
        expire: expire, resume: resume, openRequest: openRequest, get locked() { return locked; } };
})();
