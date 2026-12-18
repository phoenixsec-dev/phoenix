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
        addEventListener(name, fn) { this[name] = fn; },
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
            ...element(), body, hidden, getElementById: get, querySelectorAll: () => [], createElement: element,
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
        async navigate(url) { events.push(url); return this; },
        focus() { events.push('focus'); }
    };
    run({ self: worker, URL, clients: { matchAll: async () => [client] } }, 'sw');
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
    p.get('push-devices').replaceChildren = () => {};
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
