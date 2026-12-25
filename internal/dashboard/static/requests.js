// Live access requests, on every dashboard page (see requests.go).
//
// Asks the server every two seconds what is waiting. On the Requests page new
// cards join the list; anywhere else they pop up. A card that is on screen is
// never redrawn, so ticks, a picked time or a half-typed note stay as they are;
// only the lines about its key can change.
// When its request ends, the card says how.
(function () {
    'use strict';

    var POLL_MS = 2000;       // page visible
    var RETRY_MAX_MS = 10000; // server unreachable
    var TIMEOUT_MS = 8000;    // a request a proxy never answers
    var ARM_MS = 700;         // a popup ignores taps this long, so one that
                              // appears under a finger is not answered by accident

    var session = window.PhoenixSession;
    var page = document.querySelector('[data-requests-page]');
    var list = document.querySelector('[data-requests-waiting]');
    var sections = document.querySelector('[data-requests-sections]');
    var rev = '', fails = 0, stopped = false, timer = 0, inFlight = null, first = true;
    var clock = page ? Number(page.dataset.now) - Date.now() : 0; // server minus browser
    var popups = null, offline = null;
    var baseTitle = document.title;

    // --- small storage helpers: work without storage too -------------------
    var memory = {};
    function remember(store, key) {
        memory[key] = true;
        try { window[store].setItem('phoenix-' + key, '1'); } catch (e) { /* private window */ }
    }
    function known(store, key) {
        if (memory[key]) return true;
        try { return window[store].getItem('phoenix-' + key) !== null; } catch (e) { return false; }
    }

    // --- countdown ----------------------------------------------------------
    function left(seconds) {
        if (seconds <= 0) return 'time is up';
        var h = Math.floor(seconds / 3600), m = Math.floor(seconds % 3600 / 60), s = seconds % 60;
        if (h > 0) return 'in ' + h + 'h ' + m + 'm';
        return 'in ' + m + ':' + (s < 10 ? '0' : '') + s;
    }
    function tick() {
        var now = Math.floor((Date.now() + clock) / 1000);
        document.querySelectorAll('[data-until]').forEach(function (el) {
            var card = el.closest('.rq-card');
            if (card && card.classList.contains('rq-done')) return;
            var text = left(Number(el.dataset.until) - now);
            el.textContent = card && text.indexOf('in ') === 0 ? text.slice(3) + ' left' : text;
        });
    }

    // --- cards ---------------------------------------------------------------
    // toElement makes a card from the server's HTML, its times already local,
    // so it compares equal to the card on screen (refreshCard).
    function toElement(html) {
        var t = document.createElement('template');
        t.innerHTML = html;
        localize(t.content);
        return t.content.querySelector('.rq-card');
    }
    function localize(el) { if (window.PhoenixTime) window.PhoenixTime.apply(el); }
    function container() {
        if (list) return list;
        if (!popups) {
            popups = document.createElement('div');
            popups.className = 'rq-popups';
            popups.setAttribute('role', 'alert');
            document.body.appendChild(popups);
        }
        return popups;
    }
    function shown(id) { return document.querySelector('.rq-card[data-request="' + id + '"]'); }

    function addCard(item) {
        if (!list && known('sessionStorage', 'later-' + item.id)) return;
        var card = toElement(item.html);
        if (!card) return;
        if (!list) {
            var later = document.createElement('button');
            later.type = 'button';
            later.className = 'rq-later';
            later.textContent = 'Later';
            later.addEventListener('click', function () {
                remember('sessionStorage', 'later-' + item.id);
                card.remove();
            });
            card.insertBefore(later, card.firstChild);
            arm(card);
        }
        container().appendChild(card);
        wire(card);
    }
    // refreshCard gives a card the form token of the login now in use, in case
    // someone signed in again in another tab, and what it says about the key the
    // request brings, in case another key was refused since. New words about the
    // key hold the buttons for a moment. It also follows the Settings page
    // (syncFacts). Nothing else on it is touched.
    function refreshCard(card, html) {
        var fresh = toElement(html);
        if (!fresh) return;
        var token = fresh.querySelector('input[name=_csrf]');
        var old = card.querySelector('input[name=_csrf]');
        if (token && old) old.value = token.value;
        // The switches first, so that arm holds every button, a new Always too.
        syncFacts(card, fresh);
        var key = fresh.querySelector('[data-card-key]');
        var oldKey = card.querySelector('[data-card-key]');
        if (key && oldKey && !card.dataset.busy && !card.classList.contains('rq-done') && stableText(key) !== stableText(oldKey)) {
            oldKey.replaceWith(key);
            arm(card);
        }
    }
    // stableText is el's text with each time as the server wrote it, so a
    // time someone tapped open does not count as a change.
    function stableText(el) {
        var c = el.cloneNode(true);
        c.querySelectorAll('time[datetime]').forEach(function (t) { t.textContent = t.getAttribute('datetime'); });
        return c.textContent;
    }
    // problems are a card's general warnings, not the ones about its key.
    function problems(el) {
        return Array.prototype.filter.call(el.querySelectorAll('.rq-problem'), function (p) { return !p.closest('[data-card-key]'); });
    }
    // syncFacts follows the Settings page while the card is open: the Always
    // button, what an answer hands over, and why a yes would fail. Ticked boxes,
    // chosen limits and typed notes stay.
    function syncFacts(card, fresh) {
        if (!fresh || card.dataset.busy || card.classList.contains('rq-done')) return;
        var want = fresh.querySelector('button[value=always]'), have = card.querySelector('button[value=always]');
        if (have && !want) have.remove();
        if (want && !have) card.querySelector('.rq-buttons').appendChild(want);
        var facts = card.querySelector('.rq-facts'), now = fresh.querySelector('.rq-facts');
        if (facts && now && facts.innerHTML !== now.innerHTML) facts.replaceWith(now);
        var old = problems(card), news = problems(fresh);
        var same = old.length === news.length && old.every(function (p, i) { return p.textContent === news[i].textContent; });
        if (!same) {
            var at = card.querySelector('[data-card-key]') || card.querySelector('.rq-reason');
            old.forEach(function (p) { p.remove(); });
            news.slice().reverse().forEach(function (p) { at.after(p); });
        }
    }
    function arm(card) {
        var buttons = card.querySelectorAll('button[name=choice]');
        buttons.forEach(function (b) { b.disabled = true; });
        setTimeout(function () {
            if (!card.dataset.busy) buttons.forEach(function (b) { b.disabled = false; });
        }, ARM_MS);
    }

    // endCard turns a card into a line saying how its request ended.
    function endCard(card, text, state) {
        if (card.classList.contains('rq-done')) return;
        card.classList.add('rq-done');
        card.querySelectorAll('button, input, select').forEach(function (el) {
            if (!el.classList.contains('rq-later')) el.disabled = true;
        });
        // The countdown goes; when it was asked stays.
        card.querySelectorAll('[data-until]').forEach(function (el) { el.remove(); });
        var error = card.querySelector('.rq-error');
        if (error) error.remove();
        var out = document.createElement('div');
        out.className = 'rq-outcome';
        var badge = document.createElement('span');
        badge.className = 'status-badge status-' + state;
        badge.textContent = text;
        out.appendChild(badge);
        card.appendChild(out);
        var later = card.querySelector('.rq-later');
        if (later) {
            later.textContent = 'Close';
            // An expired one stays until it is closed, so nobody misses it.
            if (state !== 'expired') setTimeout(function () { card.remove(); }, 4000);
        }
    }

    // wire makes a card answer in place instead of loading a page.
    function wire(card) {
        var form = card.querySelector('form');
        if (!form || form.dataset.wired) return;
        form.dataset.wired = '1';
        form.addEventListener('submit', function (e) {
            e.preventDefault();
            if (card.dataset.busy || card.classList.contains('rq-done')) return; // double tap
            var choice = e.submitter && e.submitter.value;
            if (!choice) return;
            var body = new URLSearchParams(new FormData(form));
            body.set('choice', choice);
            card.dataset.busy = '1';
            var buttons = form.querySelectorAll('button[name=choice]');
            buttons.forEach(function (b) { b.disabled = true; });
            say(card, '');
            send(form.getAttribute('action'), body).then(function (r) {
                if (r.closed) endCard(card, r.message, r.ok ? r.state : (r.state || 'expired'));
                else if (!r.ok) say(card, r.message || r.error || 'That did not work.');
            }).catch(function (err) {
                say(card, err.message);
            }).then(function () {
                delete card.dataset.busy;
                rev = ''; // what came in meanwhile was not put on this card
                if (!card.classList.contains('rq-done')) buttons.forEach(function (b) { b.disabled = false; });
                rev = ''; // a busy card was passed over; look again
                poll();
            });
        });
    }
    function say(card, text) {
        var el = card.querySelector('.rq-error');
        if (!el) {
            el = document.createElement('div');
            el.className = 'rq-error';
            el.setAttribute('role', 'alert');
            card.querySelector('.rq-buttons').after(el);
        }
        el.textContent = text;
    }

    // send posts a form and returns the server's JSON answer. A Yes may need
    // a passkey tap or the password; PhoenixTap (tap.js) asks for it.
    function send(url, body) {
        return window.PhoenixTap.post(url, body, { keep: true });
    }

    // --- sections below the list (Requests page) -------------------------------
    var waitingSections = null, shownSections = null;
    function showSections(html) {
        // Not while someone is on a button or field in there. A time someone
        // tapped open does not count: it would hold up every update.
        var at = document.activeElement;
        if (at && sections.contains(at) && at.matches('button, input, select, textarea, a, summary')) {
            waitingSections = html;
            return;
        }
        waitingSections = null;
        // Compared with what the server sent last, as the page's own copy
        // has local times in it.
        if (shownSections !== html) {
            shownSections = html;
            sections.innerHTML = html;
            localize(sections);
            if (page && /^chr_[0-9a-f]{32}$/.test(page.dataset.focus)) {
                var target = document.getElementById(page.dataset.focus);
                if (target) target.classList.add('rq-focus');
                else if (!document.querySelector('.rq-ended-focus, [data-focus-missing]')) {
                    notice('That permission change is no longer waiting. Check the history below.', false);
                }
            }
        }
        tick();
    }
    function wireSections() {
        sections.addEventListener('focusout', function () {
            setTimeout(function () { if (waitingSections !== null) showSections(waitingSections); }, 0);
        });
        sections.addEventListener('submit', function (e) {
            e.preventDefault();
            var form = e.target, button = form.querySelector('button');
            if (button.disabled) return;
            button.disabled = true;
            send(form.getAttribute('action'), new URLSearchParams(new FormData(form))).then(function (r) {
                notice(r.message || r.error || 'That did not work.', !r.ok);
            }).catch(function (err) { notice(err.message, true); }).then(function () {
                button.disabled = false;
                button.blur();
                rev = '';
                poll();
            });
        });
    }
    function notice(text, bad) {
        var box = document.querySelector('[data-requests-notice]');
        var el = document.createElement('div');
        el.className = 'flash flash-sticky ' + (bad ? 'flash-error' : 'flash-info');
        el.setAttribute('role', 'status');
        el.textContent = text;
        box.replaceChildren(el);
        if (!bad) setTimeout(function () { el.remove(); }, 8000);
    }

    // --- browser notification ---------------------------------------------------
    function canNotify() { return 'Notification' in window && window.isSecureContext; }
    async function notifyFor(item) {
        if (known('localStorage', 'seen-' + item.id)) return;
        if (!document.hidden) { remember('localStorage', 'seen-' + item.id); return; }
        if (!canNotify() || Notification.permission !== 'granted') return;
        // Permission alone also covers Web Push. Never mirror a push
        // subscription, even if storage was cleared or another tab enrolled.
        if (known('localStorage', 'push-quiet')) return;
        if (navigator.serviceWorker) {
            try {
                var active = await navigator.serviceWorker.getRegistration('/dashboard/');
                if (active && active.pushManager && await active.pushManager.getSubscription()) return;
            } catch (_) { return; }
            if (known('localStorage', 'push-quiet') || !document.hidden || session.locked) return;
        }
        var url = '/dashboard/requests/' + item.id;
        // No secret names: a notification can show on a locked screen.
        var title = 'Phoenix: A request needs your approval.';
        var options = { body: 'Open Phoenix to answer.', tag: item.id, data: { url: url } };
        try {
            var n = new Notification(title, options);
            n.onclick = function () {
                if (session.app) session.openRequest(item.id);
                else window.location.href = url;
                window.focus();
            };
            remember('localStorage', 'seen-' + item.id);
        } catch (e) {
            // Android only allows this from a service worker, if there is one.
            if (!navigator.serviceWorker) return;
            navigator.serviceWorker.getRegistration('/dashboard/').then(function (reg) {
                if (!reg) return;
                return reg.showNotification(title, options).then(function () { remember('localStorage', 'seen-' + item.id); });
            }).catch(function () { /* tried again on the next poll that changes */ });
        }
    }
    function offerNotify() {
        var box = document.querySelector('[data-requests-notify]');
        if (known('localStorage', 'push-quiet') || !box || !canNotify() || Notification.permission !== 'default') return;
        box.hidden = false;
        box.querySelector('button').addEventListener('click', function () {
            Notification.requestPermission().then(function () { box.hidden = true; });
        });
    }

    // --- polling ------------------------------------------------------------------
    function apply(feed) {
        rev = feed.rev;
        clock = feed.now - Date.now();
        var waiting = {};
        feed.waiting.forEach(function (item) {
            waiting[item.id] = true;
            var there = shown(item.id);
            if (there) refreshCard(there, item.html); else addCard(item);
            notifyFor(item);
        });
        var ended = {};
        feed.ended.forEach(function (e) { ended[e.id] = e; });
        document.querySelectorAll('.rq-card').forEach(function (card) {
            var id = card.dataset.request;
            if (waiting[id] || card.dataset.busy) return;
            var e = ended[id] || { text: 'No longer waiting', state: 'expired' };
            endCard(card, e.text, e.state);
        });
        var n = feed.waiting.length;
        document.querySelectorAll('[data-requests-badge]').forEach(function (b) {
            b.textContent = n;
            b.hidden = n === 0;
        });
        document.title = n > 0 ? '(' + n + ') ' + baseTitle : baseTitle;
        var empty = document.querySelector('[data-requests-empty]');
        if (empty) empty.hidden = list.children.length > 0;
        if (sections && feed.sections) showSections(feed.sections);
        if (first) { first = false; focusCard(); }
        tick();
    }
    function poll() {
        if (stopped || inFlight || session.locked) return;
        clearTimeout(timer);
        var ctl = inFlight = new AbortController();
        var cut = setTimeout(function () { ctl.abort(); }, TIMEOUT_MS);
        fetch('/dashboard/requests/feed?rev=' + rev + (page ? '&page=1' : ''), {
            credentials: 'same-origin', cache: 'no-store', signal: ctl.signal
        }).then(function (r) {
            if (ctl !== inFlight) return null;
            if (r.status === 401) {
                if (session.app) return session.expire();
                stopped = true;
                banner('Signed out. ', page ? '/dashboard/login?next=/dashboard/requests' : '/dashboard/login');
                return null;
            }
            if (r.status !== 200 && r.status !== 204) throw new Error('HTTP ' + r.status);
            return r.status === 204 ? null : r.json();
        }).then(function (feed) {
            if (ctl !== inFlight || stopped || session.locked) return;
            fails = 0;
            banner('');
            if (feed) apply(feed);
            if (!document.hidden) document.body.classList.remove('checking-session');
        }).catch(function () {
            if (ctl !== inFlight || session.locked) return;
            fails++;
            // One miss is nothing; say so when it lasts.
            if (fails > 1 || document.body.classList.contains('checking-session')) {
                banner('Connection lost. Trying again...');
            }
        }).then(function () {
            clearTimeout(cut);
            if (ctl !== inFlight) return;
            inFlight = null;
            next();
        });
    }
    function next() {
        if (stopped || session.locked) return;
        // A tab nobody looks at and that may not notify has nothing to do.
        if (document.hidden && !(canNotify() && Notification.permission === 'granted')) return;
        timer = setTimeout(poll, Math.min(POLL_MS * Math.max(1, fails), RETRY_MAX_MS));
    }
    function banner(text, loginURL) {
        if (!text) {
            if (offline) { offline.remove(); offline = null; }
            return;
        }
        if (!offline) {
            offline = document.createElement('div');
            offline.className = 'rq-offline';
            offline.setAttribute('role', 'status');
            document.body.appendChild(offline);
        }
        offline.textContent = text;
        if (loginURL) {
            var a = document.createElement('a');
            a.href = loginURL;
            a.textContent = 'Log in';
            offline.appendChild(a);
        }
    }

    // focusCard brings the request a link named to the top of the screen.
    function focusCard() {
        if (!page) return;
        var id = page.dataset.focus || location.hash.slice(1);
        if (!/^(?:req|chr)_[0-9a-f]{32}$/.test(id)) return;
        var card = id.startsWith('chr_') ? document.getElementById(id) : shown(id);
        if (card) {
            card.classList.add('rq-focus');
            card.scrollIntoView({ block: 'center' });
        } else if (!page.dataset.focus) {
            location.replace('/dashboard/requests/' + id); // an old #req_... link to one that ended
        }
    }

    document.querySelectorAll('.rq-card').forEach(wire);
    if (sections) wireSections();
    offerNotify();
    // Keep the old page covered until a check begun in the foreground
    // succeeds. A delayed background answer cannot uncover it.
    function checkSession() {
        if (session.locked) return session.resume();
        if (session.app) {
            document.body.classList.add('checking-session');
            if (!document.hidden && inFlight) {
                inFlight.abort();
                inFlight = null;
            }
        }
        if (document.hidden) return;
        stopped = false; // maybe logged in again in another tab
        poll();
    }
    document.addEventListener('visibilitychange', checkSession);
    window.addEventListener('focus', function() {
        // Dismissing a picker can restore focus without ever hiding the form.
        if (!session.app || document.hidden) return;
        if (session.locked) session.resume();
        else poll();
    });
    window.addEventListener('pagehide', function () {
        if (!session.app) return;
        document.body.classList.add('checking-session');
        stopped = true;
        if (inFlight) inFlight.abort();
        inFlight = null;
    });
    window.addEventListener('online', poll);
    window.addEventListener('pageshow', function (e) {
        if (!e.persisted) return;
        if (session.app) location.replace(location.href); // discard restored forms
        else poll();
    });
    if (session.app && document.hidden) document.body.classList.add('checking-session');
    tick();
    setInterval(tick, 1000);
    poll();
})();
