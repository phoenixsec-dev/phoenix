// Run the shipped scripts in isolated pages with a synthetic authenticator.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const vm = require('node:vm');
const fs = require('node:fs');
const path = require('node:path');
const id = 'req_' + '1'.repeat(32);
const link = '/dashboard/requests/' + id;

// Supply only the fields the dashboard reads, including on early Node 18.
function reply(data, { status = 200 } = {}) {
    return { status, ok: status >= 200 && status < 300, json: async () => data };
}

// Load a script as the page or service worker would.
function run(context, file) {
    vm.runInNewContext(fs.readFileSync(path.join(__dirname, '../static', file + '.js'), 'utf8'), context);
}

// Wait for the fetch and WebAuthn promise handlers.
function settle() { return new Promise(resolve => setImmediate(resolve)); }

// Model browser storage shared across document loads.
function storage() {
    const items = new Map();
    return { getItem: k => items.get(k) ?? null, setItem: (k, v) => items.set(k, v), removeItem: k => items.delete(k) };
}

// Supply the DOM events and controls used by the login and polling scripts.
function element() {
    const classes = new Set();
    return {
        dataset: {}, classList: { add: k => classes.add(k), remove: k => classes.delete(k), contains: k => classes.has(k) },
        addEventListener(name, fn) { this[name === 'focus' ? 'onfocus' : name] = fn; },
        after() {}, removeAttribute() {}, focus() {}, appendChild() {}, setAttribute() {}, remove() {}
    };
}

// Build an installed app unless a test explicitly asks for a tab.
function page({ app = true, hidden = false, next = link, section, local = storage(), tab = storage() } = {}) {
    const controls = {}, redirects = [], calls = [];
    const get = key => controls[key] ||= element();
    const body = element();
    body.dataset.section = section;
    get('login-form').querySelector = key => key.includes('next') ? (next && { value: next }) : get('password');
    get('requests').dataset.focus = id;
    const context = {
        ...element(), document: {
            ...element(), body, hidden, hasFocus: () => true, getElementById: get, querySelectorAll: () => [], createElement: element,
            querySelector: s => s === '[data-requests-page]' && section === 'requests' ? get('requests') : null
        },
        localStorage: local, sessionStorage: tab, location: { replace: url => redirects.push(url), hash: '', pathname: link },
        matchMedia: () => ({ matches: app }), PublicKeyCredential: class {},
        navigator: { credentials: { async get() {
            calls.push('prompt');
            return { rawId: new ArrayBuffer(1), response: {} };
        } } },
        async fetch(url, options) {
            calls.push(url);
            if (url.endsWith('/options')) return reply({ challenge: 'AA', timeout: 120000 });
            if (url.endsWith('/passkey')) return reply({ next: options.body.get('next') });
            return reply(null, { status: 204 });
        },
        AbortController, URLSearchParams, FormData, DOMException, atob, btoa,
        setTimeout() {}, clearTimeout() {}, setInterval() {}
    };
    context.window = context;
    run(context, 'session');
    run(context, 'tap');
    return { context, calls, redirects, get, body, local, tab, session: context.PhoenixSession };
}

test('no local evidence requires Unlock, then next launch signs in to the exact request', async () => {
    const p = page();
    run(p.context, 'login');
    assert.deepEqual(p.calls, []);
    assert.equal(p.get('passkey-signin').textContent, 'Unlock');
    await p.get('passkey-signin').click();
    const cold = page({ local: p.local });
    run(cold.context, 'login');
    await settle();
    assert.deepEqual(cold.calls, ['/dashboard/login/passkey/options', 'prompt', '/dashboard/login/passkey']);
    assert.deepEqual(cold.redirects, [link]);
});

test('browser, explicit logout, missing API and blocked storage stay manual', async () => {
    for (const options of [{ app: false }, { next: null }, { unavailable: true }, { blocked: true }]) {
        const p = page(options);
        p.session.usedPasskey();
        if (options.unavailable) delete p.context.navigator.credentials;
        if (options.blocked) p.local.getItem = () => { throw new Error(); };
        run(p.context, 'login');
        await settle();
        assert.deepEqual(p.calls, []);
        if (options.app === false || options.unavailable) assert.ok(!p.get('login-form').hidden);
    }
    const p = page({ section: 'sessions' });
    p.session.usedPasskey();
    p.context.document.submit({ target: { matches: selector => selector.includes('data-sign-out') } });
    assert.equal(page({ local: p.local }).session.startAutomatic(), false);
});

test('background, overlapping events and cancellation do not multiply prompts', async () => {
    const p = page({ hidden: true });
    p.session.usedPasskey();
    p.context.navigator.credentials.get = () => { p.calls.push('cancel'); throw new DOMException('', 'NotAllowedError'); };
    run(p.context, 'login');
    assert.deepEqual(p.calls, []);
    const doc = p.context.document;
    doc.hidden = false;
    doc.visibilitychange();
    p.get('passkey-signin').click();
    await settle();
    doc.visibilitychange();
    await settle();
    assert.deepEqual(p.calls, ['/dashboard/login/passkey/options', 'cancel']);
    assert.ok(!p.get('passkey-signin').disabled);
    await p.get('passkey-signin').click();
    assert.equal(p.calls.at(-1), 'cancel');
    assert.equal(p.calls.length, 3); // retry consumed no gesture waiting for new options
    p.get('use-password').click();
    assert.equal(p.get('login-form').hidden, false);
    assert.deepEqual(p.redirects, []);
});

test('hiding during the options fetch never opens a background picker', async () => {
    const p = page();
    p.session.usedPasskey();
    run(p.context, 'login');
    p.context.document.hidden = true;
    await settle();
    assert.deepEqual(p.calls, ['/dashboard/login/passkey/options']);
    assert.equal(p.get('passkey-signin').disabled, false);
    assert.equal(p.get('passkey-error').hidden, true);
});

test('resume keeps content covered through a lost connection and locks on expiry', async () => {
    const p = page({ section: 'requests' });
    const doc = p.context.document;
    run(p.context, 'requests');
    doc.hidden = true;
    doc.visibilitychange();
    p.context.fetch = () => Promise.reject(new Error());
    doc.hidden = false;
    doc.visibilitychange();
    await settle();
    assert.ok(p.body.classList.contains('checking-session'));
    assert.deepEqual(p.redirects, []);
    p.context.fetch = async () => reply(null, { status: 401 });
    p.context.online();
    await settle();
    assert.equal(p.body.hidden, true);
    assert.deepEqual(p.redirects, ['/dashboard/login?next=' + encodeURIComponent(link)]);
});

test('action challenges stay separate, expired writes lock once and never replay', async () => {
    const p = page({ section: 'secrets' });
    const send = () => p.context.PhoenixTap.send('/action', {});
    for (const answer of [{ passkey: true }, { reauth: true }]) {
        p.context.fetch = async () => reply(answer, { status: 401 });
        await assert.rejects(send());
        assert.equal(p.session.locked, false);
    }
    let writes = 0;
    p.context.fetch = async () => { writes++; return { type: 'opaqueredirect' }; };
    await assert.rejects(p.context.PhoenixTap.post('/action', {}));
    await assert.rejects(send());
    assert.equal(writes, 1);
    assert.deepEqual(p.redirects, ['/dashboard/login?next=%2Fdashboard%2Fsecrets']);
});

test('notification navigates before focusing and accepts only dashboard requests', async () => {
    const events = [], worker = element(), origin = 'https://example.org';
    worker.location = { origin };
    const client = {
        postMessage(_, ports) { ports[0].postMessage(true); },
        async navigate(url) { events.push(url); return this; },
        focus() { events.push('focus'); }
    };
    run({ self: worker, URL, MessageChannel, setTimeout, clearTimeout, clients: { matchAll: async () => [client] } }, 'sw');
    for (const url of ['//other.example' + link, '/dashboard/settings', link]) {
        let pending;
        worker.notificationclick({ notification: { data: { url }, close() {} }, waitUntil: p => { pending = p; } });
        await pending;
    }
    assert.deepEqual(events, [origin + link, 'focus']);
});

test('enrollment remembers the device only after the server accepts the credential', async () => {
    for (const accepted of [false, true]) {
        const p = page({ section: 'passkeys' });
        p.get('passkey-add').getAttribute = () => '';
        p.get('passkey-code-field').hidden = true;
        p.context.navigator.credentials.create = async () => ({ response: {} });
        p.context.location.reload = () => {};
        p.context.fetch = async url => url.endsWith('/options')
            ? reply({ challenge: 'AA', user: { id: 'AA' } })
            : reply({ ok: accepted }, { status: accepted ? 200 : 403 });
        run(p.context, 'passkeys');
        await p.get('passkey-add').submit({ preventDefault() {} });
        assert.equal(page({ local: p.local }).session.startAutomatic(), accepted);
    }
});

test('only a matching section consumes the previous position, never a new notification', () => {
    for (const target of ['/dashboard/audit', link]) {
        const p = page({ section: 'audit' });
        p.context.location.pathname = '/dashboard/audit';
        p.context.scrollY = 200;
        p.session.expire();
        const restored = [];
        p.context.location.pathname = target;
        p.context.scrollTo = (_, y) => restored.push(y);
        run(p.context, 'session');
        assert.deepEqual(restored, target === link ? [] : [200]);
    }
});

test('a rejected login cookie cannot cause an automatic prompt loop', async () => {
    const p = page();
    p.session.usedPasskey();
    run(p.context, 'login');
    await settle();
    assert.deepEqual(p.redirects, [link]);
    const again = page({ local: p.local, tab: p.tab });
    run(again.context, 'login');
    await settle();
    assert.deepEqual(again.calls, []);
});

// Make a real page-owned notification from a background feed, then let
// focus fire visibilitychange before the browser commits the navigation.
async function notified(app = true) {
    const p = page({ section: 'audit', hidden: true, app });
    const c = p.context;
    c.isSecureContext = true;
    c.Notification = class {
        static permission = 'granted';
        constructor() { p.notification = this; }
    };
    c.document.createElement = () => ({ content: { querySelector: () => null } });
    c.focus = () => {
        c.document.hidden = false;
        c.document.visibilitychange();
    };
    c.fetch = async () => reply({ waiting: [{ id }], ended: [], now: Date.now() });
    run(c, 'requests');
    await settle();
    assert.ok(p.notification);
    c.fetch = async () => reply({}, { status: 401 });
    return p;
}

test('a background 401 locks but keeps the notification click handler alive', async () => {
    const p = await notified();
    p.context.online();
    await settle();
    assert.equal(p.body.hidden, true);
    assert.deepEqual(p.redirects, []);
    p.notification.onclick();
    await settle();
    assert.deepEqual(p.redirects, [link]);
});

test('notification focus and a late expired action cannot replace the target', async () => {
    const p = await notified();
    const pending = p.context.PhoenixTap.send('/action', {});
    p.notification.onclick();
    await assert.rejects(pending);
    await settle();
    assert.deepEqual(p.redirects, [link]);
    assert.equal(p.session.signal.aborted, true);
});

test('ordinary resume after a background 401 returns once to the current section', async () => {
    const p = await notified();
    p.context.online();
    await settle();
    assert.deepEqual(p.redirects, []);
    p.context.focus();
    p.context.focus();
    await settle();
    assert.deepEqual(p.redirects, ['/dashboard/login?next=%2Fdashboard%2Faudit']);
});

test('browser notification preserves the previous tab history entry', async () => {
    const p = await notified(false);
    p.notification.onclick();
    await settle();
    assert.equal(p.context.location.href, link);
    assert.deepEqual(p.redirects, []);
});

test('network loss during use shows a banner without hiding an active form', async () => {
    const p = page({ section: 'requests' });
    let banner;
    p.body.appendChild = b => { banner = b; };
    p.context.fetch = async () => { throw new Error(); };
    run(p.context, 'requests');
    await settle();
    p.context.online();
    await settle();
    p.context.onfocus({ type: 'focus' }); // a permission sheet closed without hiding the page
    await settle();
    assert.match(banner.textContent, /Connection lost/);
    assert.equal(p.body.classList.contains('checking-session'), false);
    assert.equal(p.session.locked, false);
});

test('an action interrupted before the picker has a nonempty message', async () => {
    const p = page({ section: 'requests' });
    p.context.fetch = async (_, opts) => {
        if (!opts.body.has('pk_options')) return reply({ passkey: true }, { status: 401 });
        p.context.document.hidden = true;
        return reply({ challenge: 'AA' });
    };
    await assert.rejects(p.context.PhoenixTap.post('/action', {}), /Nothing was done/);
    assert.deepEqual(p.calls, []);
});

test('cold push launch returns to the older exact change after unlock', async () => {
    const worker = element(), origin = 'https://example.org', shown = [], launches = [];
    worker.location = { origin };
    worker.registration = { async showNotification(title, options) { shown.push(options); } };
    run({ self: worker, URL, clients: { matchAll: async () => [], openWindow: url => launches.push(url) } }, 'sw');
    const change = 'chr_' + 'a'.repeat(32);
    for (const target of [change, id]) {
        let pending;
        worker.push({ data: { json: () => ({ kind: 'request', id: target, url: '//other.example', reason: 'ignored' }) },
            waitUntil: p => { pending = p; } });
        await pending;
    }
    assert.equal(shown[0].body, 'A request needs your approval.');
    assert.equal(shown[0].tag, change);
    assert.equal(JSON.stringify(shown).includes('ignored'), false);
    let pending;
    worker.notificationclick({ notification: { data: shown[0].data, close() {} }, waitUntil: p => { pending = p; } });
    await pending;
    const path = '/dashboard/requests/' + change;
    assert.deepEqual(launches, [origin + path]);
    const p = page({ next: path });
    p.session.usedPasskey();
    run(p.context, 'login');
    await settle();
    assert.deepEqual(p.redirects, [path]);
    const resumed = page({ section: 'requests' });
    resumed.get('requests').dataset.focus = change;
    resumed.session.expire();
    assert.deepEqual(resumed.redirects, ['/dashboard/login?next=' + encodeURIComponent(path)]);
});

test('push worker uses fixed text and ignores malformed destinations and labels', () => {
    const worker = element(), context = { self: worker, URL };
    run(context, 'sw');
    const n = context.notification;
    assert.equal(n({ kind: 'request', id, agent: 'Courier', action: 'ssh' }).body, 'Courier requests an SSH login.');
    assert.equal(n({ kind: 'request', id, agent: 'host/path', action: 'ssh' }).body, 'An agent requests an SSH login.');
    assert.equal(n({ kind: 'request', id: id + '/answer', url: '//other.example' }).data.kind, 'security');
    assert.equal(n({ kind: 'security', id: 'B'.repeat(26) }).body, 'Security activity in Phoenix.');
});

test('push subscription suppresses polling even when local storage was cleared', async () => {
    const p = page({ section: 'audit', hidden: true }), c = p.context;
    c.isSecureContext = true;
    let notices = 0;
    c.Notification = class { static permission = 'granted'; constructor() { notices++; } };
    c.navigator.serviceWorker = { getRegistration: async () => ({ pushManager: { getSubscription: async () => ({}) } }) };
    c.document.createElement = () => ({ content: { querySelector: () => null } });
    c.fetch = async () => reply({ waiting: [{ id }], ended: [], now: Date.now() });
    run(c, 'requests');
    await settle();
    assert.equal(notices, 0);
});

test('explicit permission precedes subscribe and verified enrollment, stale subscriptions stay removed', async () => {
    const p = page({ section: 'settings' }), c = p.context, steps = [];
    const box = p.get('notifications');
    box.querySelector = p.get;
    p.get('push-devices').replaceChildren = p.get('push-timing').replaceChildren = () => {};
    p.get('settings').querySelector = () => true;
    c.Event = Event;
    c.dispatchEvent = () => {};
    c.isSecureContext = true;
    c.location.protocol = 'https:';
    c.PushManager = class {};
    c.Notification = { permission: 'default', async requestPermission() {
        steps.push('permission'); this.permission = 'granted';
    } };
    let sub = null;
    c.navigator.serviceWorker = { ready: Promise.resolve({ pushManager: {
        async getSubscription() { return sub; },
        async subscribe() {
            steps.push('subscribe');
            return sub = { toJSON: () => ({ keys: {} }) };
        }
    } }) };
    c.PhoenixTap.post = async (url, form) => {
        if (url.endsWith('/status')) return { devices: [], current: '', revision: 'one', public: 'AA' };
        steps.push('verify');
        assert.equal(form.requests, true);
        assert.equal(form.security, false);
        assert.equal(form.details, false);
        return {};
    };
    run(c, 'push');
    await settle();
    const click = async push => {
        box.click({ target: { closest: () => ({ dataset: { push } }) } });
        await settle();
    };
    assert.deepEqual(steps, []);
    await click('enable');
    assert.deepEqual(steps, ['permission']);
    await click('enable');
    await click('refresh');
    assert.deepEqual(steps, ['permission', 'subscribe', 'verify']);
    assert.equal(p.get('push-options').hidden, true);
    assert.equal(p.get('[data-push="repair"]').hidden, false);
});

// A notification or icon may launch a visible window before focus settles.
test('cold app waits for focus, and defocus during options costs no automatic attempt', async () => {
    for (const target of [link, '/dashboard/secrets']) {
        const p = page({ next: target }), c = p.context;
        let focused = false;
        c.document.hasFocus = () => focused;
        p.session.usedPasskey();
        run(c, 'login');
        c.pageshow({ persisted: false });
        assert.deepEqual(p.calls, []);
        assert.equal(p.get('passkey-signin').textContent, 'Unlock');
        focused = true;
        c.onfocus();
        focused = false;
        await settle();
        assert.deepEqual(p.calls, ['/dashboard/login/passkey/options']);
        focused = true;
        c.onfocus();
        c.document.visibilitychange();
        c.onfocus();
        await settle();
        assert.deepEqual(p.calls, ['/dashboard/login/passkey/options', 'prompt', '/dashboard/login/passkey']);
        assert.deepEqual(p.redirects, [target]);
    }
});

test('Recents rechecks an expired Settings page before showing it and prompts once', async () => {
    const p = page({ section: 'settings' }), c = p.context;
    p.session.usedPasskey();
    let focused = false, finish;
    c.document.hasFocus = () => focused;
    c.fetch = () => new Promise(resolve => { finish = resolve; });
    run(c, 'requests');
    c.document.hidden = true;
    c.document.visibilitychange();
    assert.ok(p.body.classList.contains('checking-session'));
    const old = finish;
    c.document.hidden = false;
    c.document.visibilitychange();
    old(reply(null, { status: 204 }));
    await settle();
    assert.ok(p.body.classList.contains('checking-session'));
    finish(reply(null, { status: 401 }));
    await settle();
    assert.deepEqual(p.redirects, []);
    focused = true;
    c.onfocus();
    c.onfocus();
    await settle();
    assert.deepEqual(p.redirects, ['/dashboard/login?next=%2Fdashboard%2Fsettings']);
    const login = page({ local: p.local, tab: p.tab, next: '/dashboard/settings' });
    run(login.context, 'login');
    login.context.onfocus();
    await settle();
    assert.deepEqual(login.redirects, ['/dashboard/settings']);
    assert.equal(login.calls.filter(v => v === 'prompt').length, 1);
});

test('a restored page discards pending responses and keeps cancelled prompts manual', async () => {
    const p = page({ hidden: true }), c = p.context;
    p.session.usedPasskey();
    c.navigator.credentials.get = async () => { p.calls.push('prompt'); throw new DOMException('', 'NotAllowedError'); };
    run(c, 'login');
    c.document.hidden = false;
    c.pageshow({ persisted: true });
    await settle();
    c.pagehide();
    c.pageshow({ persisted: true });
    c.onfocus();
    await settle();
    assert.equal(p.calls.filter(v => v === 'prompt').length, 1);
    assert.equal(p.get('passkey-signin').disabled, false);
    const old = page();
    old.session.usedPasskey();
    run(old.context, 'login');
    old.context.pagehide();
    await settle();
    assert.deepEqual(old.calls, ['/dashboard/login/passkey/options']);
    old.context.pageshow({ persisted: true });
    await settle();
    assert.deepEqual(old.redirects, [link]);
});

test('late installed mode can unlock, logout in another window cancels pending options', async () => {
    for (const logout of [false, true]) {
        const p = page({ app: false }), c = p.context;
        p.session.usedPasskey();
        run(c, 'login');
        c.onfocus();
        assert.deepEqual(p.calls, []);
        p.session.mode.matches = true;
        c.onfocus();
        if (logout) {
            p.local.removeItem('phoenix-passkey-used');
            c.storage({ key: 'phoenix-passkey-used', newValue: null });
        }
        await settle();
        assert.deepEqual(p.redirects, logout ? [] : [link]);
        assert.equal(p.calls.includes('prompt'), !logout);
    }
});

test('a click skips ordinary tabs and stale app clients and keeps the clicked destination', async () => {
    const worker = element(), events = [], origin = 'https://example.org';
    worker.location = { origin };
    // Model client replies to the display-mode probe sent by the worker.
    function client(app, stale) {
        return {
            postMessage(_, ports) { ports[0].postMessage(app); },
            async navigate(target) {
                if (!app) events.push('tab');
                if (stale) throw new Error();
                events.push(target);
                return { focus: async () => events.push('focus') };
            }
        };
    }
    const open = [client(false), client(true, true), client(true)];
    run({ self: worker, URL, MessageChannel, setTimeout, clearTimeout, clients: {
        matchAll: async () => open, openWindow: async url => events.push('open ' + url)
    } }, 'sw');
    for (const count of [3, 2, 1]) {
        open.length = count;
        let pending;
        worker.notificationclick({ notification: { data: { kind: 'request', id }, close() {} }, waitUntil: p => { pending = p; } });
        await pending;
    }
    assert.deepEqual(events, [origin + link, 'focus', 'open ' + origin + link, 'open ' + origin + link]);
});

// Model the worker's single IndexedDB record without a browser dependency.
function timingStore() {
    let value;
    return { open() {
        const open = {};
        queueMicrotask(() => {
            open.result = { close() {}, transaction() {
                const tx = { objectStore: () => ({
                    get() {
                        const read = { result: structuredClone(value) };
                        queueMicrotask(() => { read.onsuccess(); tx.oncomplete(); });
                        return read;
                    },
                    put(rows) { value = structuredClone(rows); }
                }) };
                return tx;
            } };
            open.onsuccess();
        });
        return open;
    } };
}

test('worker display needs no network or session and records only bounded local times and results', async () => {
    const worker = element(), shown = [];
    let clock = Date.now(), finish;
    worker.registration = { showNotification(_, options) {
        shown.push(options);
        return new Promise((resolve, reject) => { finish = shown.length % 2 ? resolve : reject; });
    } };
    run({ self: worker, indexedDB: timingStore(), Date: { now: () => ++clock } }, 'sw');
    // Read through the same probe used by Settings.
    async function status() {
        let pending, data;
        worker.message({ data: 'phoenix-push-status', ports: [{ postMessage(reply) { data = reply; } }], waitUntil: p => { pending = p; } });
        await pending;
        return data;
    }
    for (let i = 0; i < 8; i++) {
        let pending, ended = false;
        worker.push({ data: { json: () => ({ kind: 'request', id, agent: 'Courier', action: 'ssh' }) },
            waitUntil(p) { pending = p.then(() => { ended = true; }); } });
        assert.equal(shown.length, i + 1);
        assert.ok(!('icon' in shown[i]));
        await settle();
        assert.equal(ended, false);
        assert.equal((await status()).rows[0].finished, undefined);
        finish(new Error('ignored'));
        await pending;
    }
    const { version, rows } = await status();
    assert.equal(version, 1);
    assert.equal(rows.length, 6);
    for (const [i, row] of rows.entries()) {
        assert.deepEqual(Object.keys(row), ['received', 'called', 'finished', 'ok']);
        assert.ok(row.received <= row.called && row.called <= row.finished);
        assert.equal(row.ok, i % 2 === 1);
    }
});

test('two shows in the same millisecond keep both results in reverse completion order', async () => {
    const worker = element(), pending = [];
    worker.registration = { showNotification: () => new Promise((resolve, reject) => pending.push({ resolve, reject })) };
    const context = { self: worker, indexedDB: timingStore(), Date: { now: () => 1000 } };
    run(context, 'sw');
    const first = context.display({});
    await settle();
    const second = context.display({});
    await settle();
    pending[1].reject();
    await second;
    pending[0].resolve();
    await first;
    const rows = await context.timings();
    assert.equal(rows.length, 2);
    assert.ok(rows.some(r => r.ok === false) && rows.some(r => r.ok === true));
});

test('a committed notification navigation stops even if focus is refused', async () => {
    const calls = [];
    const installed = {
        postMessage(_, ports) { ports[0].postMessage(true); },
        async navigate() {
            calls.push('navigate');
            return { async focus() { throw new Error(); } };
        }
    };
    const context = { self: element(), MessageChannel, setTimeout, clearTimeout, clients: {
        matchAll: async () => [installed, installed], openWindow: async () => calls.push('open')
    } };
    run(context, 'sw');
    await context.launch(link);
    assert.deepEqual(calls, ['navigate']);
});

test('upgrade replaces only Phoenix static caches and skips no-store responses', async () => {
    const worker = element(), removed = [], stored = [], claims = [];
    worker.location = { origin: 'https://example.org' };
    worker.skipWaiting = async () => claims.push('ready');
    worker.clients = { claim: async () => claims.push('active') };
    const context = { self: worker, URL, caches: {
        async open() { return { put: async path => stored.push(path) }; },
        async keys() { return ['unrelated', 'phoenix-static-6', 'phoenix-static-7']; },
        async delete(name) { removed.push(name); }
    }, async fetch(path) {
        return { ok: true, type: 'basic', url: worker.location.origin + path,
            headers: { get: name => name === 'Content-Type' ? 'text/javascript' : path.endsWith('/tap.js') ? 'no-store' : '' } };
    } };
    run(context, 'sw');
    let pending;
    for (const event of ['install', 'activate']) {
        worker[event]({ waitUntil: p => { pending = p; } });
        await pending;
    }
    assert.deepEqual(removed, ['phoenix-static-6']);
    assert.ok(stored.includes('/dashboard/static/session.js'));
    assert.ok(!stored.includes('/dashboard/static/tap.js'));
    assert.deepEqual(claims, ['ready', 'active']);
});

// Exercise registration, background status reads and explicit local recovery.
async function settings() {
    const p = page({ section: 'settings' }), c = p.context, timers = new Map();
    const box = p.get('notifications');
    box.querySelector = p.get;
    p.get('push-devices').replaceChildren = p.get('push-timing').replaceChildren = () => {};
    p.get('settings').querySelector = () => true;
    c.Event = Event;
    c.dispatchEvent = () => {};
    c.isSecureContext = true;
    c.location.protocol = 'https:';
    c.PushManager = class {};
    c.Notification = { permission: 'granted' };
    c.setTimeout = (fn, delay) => timers.set(delay, fn);
    const state = { key: '', current: '', revision: 0, sub: null, sends: 0, enrolls: 0, disconnects: 0 };
    const manager = {
        async getSubscription() { return state.sub; },
        async subscribe() {
            state.enrolls++;
            return state.sub = {
                toJSON: () => ({ keys: {} }),
                async unsubscribe() { state.disconnects++; state.sub = null; return true; }
            };
        }
    };
    c.navigator.serviceWorker = { ready: Promise.resolve({ pushManager: manager }) };
    c.PhoenixTap.post = async (url, fields) => {
        if (url.endsWith('/status')) {
            const data = { public: state.key, current: state.current, revision: state.revision, retired: state.retired,
                devices: state.current ? [{ ...state.preferences, id: state.current }] : [] };
            if (state.delay) return new Promise(resolve => { state.finish = () => resolve(data); });
            return data;
        }
        assert.equal(fields.revision, state.revision);
        if (url.endsWith('/setup')) state.key = 'AA';
        if (url.endsWith('/test')) { state.sends++; return {}; }
        if (url.endsWith('/enroll') || url.endsWith('/update')) {
            state.current = 'local';
            state.preferences = fields;
            if (state.lost) throw new Error('Response lost.');
        }
        state.revision++;
        return {};
    };
    run(c, 'push');
    await settle();
    // Simulate the same delegated click used for the dynamic removal buttons.
    async function click(push) {
        box.click({ target: { closest: () => ({ dataset: { push } }) } });
        await settle();
    }
    await click('setup');
    assert.equal(p.get('push-options').hidden, false);
    return { ...p, state, click, timers };
}

test('a first-send retirement replaces the success message, reconnect needs another tap', async () => {
    const p = await settings(), s = p.state;
    p.get('push-security').checked = true;
    await p.click('enable');
    assert.equal(s.preferences.security, true);
    assert.equal(s.preferences.details, false);
    s.current = '';
    s.revision++;
    s.retired = 'HTTP 410';
    await p.timers.get(1000)();
    await settle();
    assert.match(p.get('push-retired').textContent, /410/);
    assert.equal(p.get('push-result').textContent, '');
    assert.equal(p.get('push-options').hidden, true);
    await p.click('repair');
    assert.equal(s.disconnects, 1);
    assert.equal(s.enrolls, 1);
    assert.equal(s.sends, 0);
    assert.equal(p.get('push-security').checked, false);
    await p.click('enable');
    assert.equal(s.enrolls, 2);
    assert.equal(s.preferences.requests, true);
    assert.equal(s.preferences.security, false);
});

test('a late test check cannot replace a new preference save or revive a removed device', async () => {
    const p = await settings(), s = p.state;
    await p.click('enable');
    await p.click('test');
    s.delay = true;
    const pending = p.timers.get(1000)();
    await settle();
    s.delay = false;
    p.get('push-details').checked = true;
    await p.click('enable');
    assert.equal(s.preferences.details, true);
    s.current = '';
    s.revision++;
    await p.click('refresh');
    s.finish();
    await pending;
    assert.equal(p.get('push-options').hidden, true);
    assert.equal(s.sends, 1);
    assert.equal(s.enrolls, 1);
    s.current = 'another-tab';
    await p.click('repair');
    assert.equal(s.disconnects, 0);
});

test('ambiguous enrollment never unsubscribes, and expired browser state disables test', async () => {
    const p = await settings(), s = p.state;
    s.lost = true;
    await p.click('enable');
    assert.equal(s.disconnects, 0);
    assert.equal(p.get('push-options').hidden, false);
    s.sub.expirationTime = Date.now() - 1;
    await p.click('refresh');
    assert.equal(p.get('[data-push="test"]').hidden, true);
    assert.equal(p.get('[data-push="enable"]').hidden, true);
    assert.equal(p.get('[data-push="stop"]').hidden, false);
    assert.equal(s.enrolls, 1);
});

test('follow-up reads retain registration and queued test guidance', async () => {
    const p = await settings();
    for (const action of ['enable', 'test']) {
        await p.click(action);
        const message = p.get('push-result').textContent;
        assert.match(message, /Registration saved|Test queued/);
        await p.timers.get(1000)();
        await p.timers.get(6000)();
        assert.equal(p.get('push-result').textContent, message);
    }
});

test('invalid timing samples cannot hide later pending and complete calls', async () => {
    const p = await settings(), lines = [];
    p.get('push-timing').appendChild = row => lines.push(row.textContent);
    // Deliver a worker response synchronously through the test channel.
    p.context.MessageChannel = class {
        constructor() { this.port1 = this.port2 = { close() {} }; }
    };
    const reg = await p.context.navigator.serviceWorker.ready;
    reg.active = { postMessage(_, ports) {
        ports[0].onmessage({ data: { version: 1, rows: [
            { received: 'bad', called: 1 }, { received: 1, called: 2, finished: 1e20 },
            { received: 1, called: 2 }, { received: 1, called: 2, finished: 3, ok: true }
        ] } });
    } };
    await p.click('refresh');
    assert.equal(lines.length, 2);
    assert.match(lines[0], /no result/);
    assert.match(lines[1], /completed/);
});
