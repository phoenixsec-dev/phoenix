// Device capabilities stay in the browser's PushManager. Storage holds only
// the choice to suppress the old polling alert, including after remote removal.
(function() {
    'use strict';
    var box = document.getElementById('notifications');
    if (!box) return;
    var tap = window.PhoenixTap, csrf = document.getElementById('settings').dataset.csrf;
    var registration, subscription, view, busy = false;
    var secure = location.protocol === 'https:' && window.isSecureContext;
    var supported = secure && 'Notification' in window && 'PushManager' in window && navigator.serviceWorker;

    // Find a named control in the notifications section.
    function field(name) { return document.getElementById('push-' + name); }
    // Find an action without relying on translated button text.
    function button(action) { return box.querySelector('[data-push="' + action + '"]'); }

    // A subscription and its keys go only to the current origin in a POST.
    function proof(sub) {
        if (!sub) return {};
        var json = sub.toJSON();
        return { endpoint: json.endpoint, auth: json.keys.auth, p256dh: json.keys.p256dh };
    }

    // Only an explicit enable or save sends the choices.
    function choices() {
        return { name: field('name').value, requests: field('requests').checked,
            security: field('security').checked, details: field('details').checked };
    }

    // Separate the system permission from the user's local-only choice.
    function quiet(on) {
        if (on) localStorage.setItem('phoenix-push-quiet', '1');
        else localStorage.removeItem('phoenix-push-quiet');
        window.dispatchEvent(new Event('phoenix-notifications'));
    }

    // Keep removal available even on a browser that cannot receive push.
    function devices() {
        var list = field('devices');
        list.replaceChildren();
        view.devices.forEach(function(device) {
            var row = document.createElement('div'), label = document.createElement('p');
            row.className = 'st-row';
            label.textContent = device.name + ' · ' + device.id.slice(-6) +
                (device.id === view.current ? ' · This device' : '') +
                (device.requests ? ' · Requests' : '') + (device.security ? ' · Security' : '') +
                (device.details ? ' · Detailed previews' : ' · Generic previews') +
                (device.status ? ' · ' + device.status : '');
            row.appendChild(label);
            if (device.id !== view.current) {
                var remove = document.createElement('button');
                remove.className = 'btn btn-revoke';
                remove.dataset.push = 'remove';
                remove.dataset.id = device.id;
                remove.textContent = 'Remove ' + device.name + ' · ' + device.id.slice(-6);
                row.appendChild(remove);
            }
            list.appendChild(row);
        });
    }

    // Check for a lost permission, changed key or revocation without subscribing.
    async function refresh() {
        field('setup').hidden = field('options').hidden = button('repair').hidden = true;
        field('devices').replaceChildren();
        button('local').hidden = true;
        if (!secure) { field('status').textContent = 'Open Phoenix over trusted HTTPS to manage notifications.'; return; }
        registration = subscription = null;
        if (supported) {
            try {
                registration = await Promise.race([navigator.serviceWorker.ready, new Promise(function(resolve) {
                    setTimeout(function() { resolve(null); }, 5000);
                })]);
                if (registration) subscription = await registration.pushManager.getSubscription();
            } catch (_) { registration = null; }
        }
        view = await tap.post('/dashboard/push/status', Object.assign({ _csrf: csrf }, proof(subscription)));
        devices();
        var current = view.devices.find(function(d) { return d.id === view.current; });
        var key = subscription && subscription.options && subscription.options.applicationServerKey;
        var stale = subscription && (!current || (key && tap.toB64(key) !== view.public) ||
            (subscription.expirationTime && subscription.expirationTime <= Date.now()));
        var denied = supported && Notification.permission === 'denied';
        var status = field('status');
        button('repair').hidden = !subscription || !!current;
        if (supported && !subscription && Notification.permission === 'granted') {
            button('local').hidden = false;
            button('local').textContent = localStorage.getItem('phoenix-push-quiet') ?
                'Enable alerts only while open' : 'Stop browser-only alerts';
        }
        if (!registration) { status.textContent = 'Push is unavailable here. Check browser support and the Home Screen instructions above.'; return; }
        if (denied && !current) { status.textContent = 'Notifications are blocked. Allow them in your browser or device settings, then refresh.'; return; }
        if (!view.public) {
            status.textContent = 'First, set up this server once.';
            field('setup').hidden = false;
            return;
        }
        if (stale && !current) {
            status.textContent = 'This subscription was removed or expired. Disconnect it before enabling again.';
            return;
        }
        field('options').hidden = false;
        field('name').value = current ? current.name : 'My phone';
        field('requests').checked = current ? current.requests : true;
        field('security').checked = current ? current.security : false;
        field('details').checked = current ? current.details : false;
        button('stop').hidden = !current;
        button('test').hidden = !current || !!stale || denied;
        button('enable').hidden = !!stale || !!denied;
        button('enable').textContent = current ? 'Save preferences' :
            Notification.permission === 'default' ? 'Allow notifications' : 'Enable on this device';
        status.textContent = denied || stale ? 'Stop this subscription, check browser permissions and enable again.' :
            current ? 'Enabled on this device.' : 'Off on this device. Choose alerts below.';
    }

    // Ask the OS, subscribe and verify in that order. Never subscribe from
    // page load or after waiting on a password or WebAuthn challenge.
    async function enable() {
        quiet(true);
        if (Notification.permission !== 'granted') {
            await Notification.requestPermission();
            if (Notification.permission !== 'granted') return 'Permission was not granted.';
            return 'Permission granted. Tap Enable on this device to finish.';
        }
        var sub;
        try {
            sub = await registration.pushManager.subscribe({ userVisibleOnly: true,
                applicationServerKey: tap.fromB64(view.public) });
        } catch (_) {
            throw new Error('Subscription failed. Check browser permissions and the connection, then refresh.');
        }
        try {
            await edit('enroll', Object.assign(proof(sub), choices()));
        } catch (err) {
            // A lost response or a concurrent tab may have enrolled this
            // subscription. Only undo an unclaimed browser subscription.
            var state = await tap.post('/dashboard/push/status', Object.assign({ _csrf: csrf }, proof(sub)));
            if (!state.current) await sub.unsubscribe();
            throw err;
        }
        return 'Enabled. Send a test and check this device.';
    }

    // Bind all changes to the list the person actually saw.
    function edit(action, fields) {
        return tap.post('/dashboard/push/' + action, Object.assign({ _csrf: csrf, revision: view.revision }, fields));
    }

    // Remote removal does not need access to the other browser's capability.
    async function act(action, id) {
        switch (action) {
        case 'setup':
            await edit('setup', { contact: field('contact').value });
            field('contact').value = '';
            return 'Signing key ready. Now enable this device.';
        case 'enable':
            if (!view.current) return enable();
            await edit('update', Object.assign({ id: view.current }, proof(subscription), choices()));
            return 'Preferences saved.';
        case 'test':
            await edit('test', Object.assign({ id: view.current }, proof(subscription)));
            return 'Test queued. Refresh for provider status. Only a visible alert confirms delivery.';
        case 'remove':
            if (!confirm('Stop alerts on this device? A notification already sent may still arrive.')) return '';
            await edit('remove', { id: id });
            return 'Device removed.';
        case 'stop':
            await edit('remove', { id: view.current });
            await subscription.unsubscribe();
            return 'Notifications stopped. An alert already sent may still arrive.';
        case 'repair':
            await subscription.unsubscribe();
            return 'Disconnected. Enable again if you want notifications.';
        case 'local':
            var stop = !localStorage.getItem('phoenix-push-quiet');
            quiet(stop);
            return stop ? 'Browser-only alerts stopped.' : 'Alerts enabled while the dashboard is open.';
        default: return '';
        }
    }

    // Browser errors can contain provider addresses. Show only server messages
    // or local guidance and never log subscriptions or exception objects.
    async function perform(action, id) {
        if (busy) return;
        busy = true;
        box.setAttribute('aria-busy', 'true');
        field('result').textContent = '';
        try {
            var before = view && view.revision;
            var requested = action === 'enable' && !view.current && Notification.permission === 'default' && choices();
            var message = await act(action, id);
            await refresh();
            if (requested && !view.current) {
                field('name').value = requested.name;
                field('requests').checked = requested.requests;
                field('security').checked = requested.security;
                field('details').checked = requested.details;
            }
            field('result').textContent = message;
            if (before !== undefined && view && view.revision !== before) {
                var list = document.getElementById('settings');
                if (!list.querySelector('[data-reload-alerts]')) {
                    var link = document.createElement('a');
                    link.dataset.reloadAlerts = '1';
                    link.href = '/dashboard/settings';
                    link.textContent = 'Reload to update server alert switches';
                    list.prepend(link);
                }
            }
        } catch (err) {
            field('status').textContent = 'Refresh to check the current device settings.';
            field('result').textContent = err.constructor === Error && err.message ? err.message :
                'Could not confirm this change. Check permissions, refresh and try again.';
        } finally {
            box.removeAttribute('aria-busy');
            busy = false;
        }
    }
    box.addEventListener('click', function(e) {
        var b = e.target.closest('[data-push]');
        if (b) perform(b.dataset.push, b.dataset.id);
    });
    perform('refresh');
})();
