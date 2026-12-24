// Keep subscription capabilities in PushManager. Never persist proofs or previews.
(function() {
    'use strict';
    var box = document.getElementById('notifications');
    if (!box) return;
    var tap = window.PhoenixTap, csrf = document.getElementById('settings').dataset.csrf;
    var registration, subscription, view, busy = false, probe = 0;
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

    // Only integer milliseconds in the JavaScript Date range can be formatted.
    function validTime(value) {
        return Number.isSafeInteger(value) && value >= 0 && value <= 8640000000000000;
    }

    // Render only expected numeric times and fixed show outcomes.
    function workerStatus() {
        var status = field('worker'), timing = field('timing'), check = ++probe;
        if (!status || !timing) return;
        timing.replaceChildren();
        status.textContent = 'No active worker detected. Reload while connected.';
        if (!registration || !registration.active || !window.MessageChannel) return;
        var channel = new MessageChannel();
        status.textContent = 'Checking the active worker…';
        var timer = setTimeout(function() {
            channel.port1.close();
            if (check === probe) status.textContent = 'No worker reply. Close all Phoenix windows, reopen online and refresh.';
        }, 2000);
        channel.port1.onmessage = function(event) {
            channel.port1.close();
            clearTimeout(timer);
            if (check !== probe) return;
            var data = event.data;
            if (!data || data.version !== 1) { status.textContent = 'Worker changed. Reload while connected.'; return; }
            status.textContent = 'Worker v1 · ' + (!Array.isArray(data.rows) ? 'Local timing unavailable.' :
                data.rows.length ? 'Local push history' : 'No local push recorded.');
            if (!Array.isArray(data.rows)) return;
            data.rows.forEach(function(r) {
                if (!r || !validTime(r.received) || !validTime(r.called) ||
                    (r.finished !== undefined && (!validTime(r.finished) || typeof r.ok !== 'boolean'))) return;
                var line = document.createElement('p');
                line.textContent = 'Received ' + new Date(r.received).toISOString() +
                    ' · show called ' + new Date(r.called).toISOString() +
                    (r.finished !== undefined ? (r.ok ? ' · completed ' : ' · failed ') + new Date(r.finished).toISOString() : ' · no result recorded');
                timing.appendChild(line);
            });
        };
        try { registration.active.postMessage('phoenix-push-status', [channel.port2]); }
        catch (_) { /* timeout gives recovery guidance */ }
    }

    // Keep removal available even on a browser that cannot receive push.
    function devices() {
        if (field('retired')) field('retired').textContent = view.retired ? 'Last automatic removal on this server · ' + view.retired : '';
        workerStatus();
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
            if (device.recent && device.recent.length > 1) {
                var earlier = document.createElement('details'), summary = document.createElement('summary');
                summary.textContent = 'Earlier sends (UTC)';
                earlier.appendChild(summary);
                device.recent.slice(1).forEach(function(line) {
                    var text = document.createElement('p');
                    text.textContent = line;
                    earlier.appendChild(text);
                });
                row.appendChild(earlier);
            }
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

    // Compare complete subscriptions, including key rotation at the same endpoint.
    function same(a, b) {
        return JSON.stringify(proof(a)) === JSON.stringify(proof(b));
    }

    // A browser may return an existing subscription from subscribe().
    function outdated(sub) {
        var key = sub && sub.options && sub.options.applicationServerKey;
        return sub && ((key && tap.toB64(key) !== view.public) ||
            (sub.expirationTime && sub.expirationTime <= Date.now()));
    }

    // Only a status read is needed to observe a queued send.
    function statusFor(sub) {
        return tap.post('/dashboard/push/status', Object.assign({ _csrf: csrf }, proof(sub)));
    }

    // Follow a first send or test without overwriting edits or applying a late response.
    function follow(snapshot) {
        var newest = 0, warning = 'Could not check delivery. Refresh status.';
        [1000, 6000, 16000].forEach(function(delay) {
            setTimeout(async function() {
                if (busy || view !== snapshot || document.hidden) return;
                newest = delay;
                var sub, latest;
                try {
                    sub = await registration.pushManager.getSubscription();
                    latest = await statusFor(sub);
                } catch (_) {
                    if (!busy && view === snapshot && delay === newest) field('result').textContent = warning;
                    return;
                }
                if (busy || view !== snapshot || delay !== newest) return;
                if (latest.revision !== view.revision || !same(sub, subscription) || outdated(sub) || Notification.permission !== 'granted') {
                    perform('refresh');
                    return;
                }
                view.devices = latest.devices;
                devices();
                if (field('result').textContent === warning) field('result').textContent = '';
            }, delay);
        });
    }

    // Check for a lost permission, changed key or revocation without subscribing.
    async function refresh() {
        view = null;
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
        view = await statusFor(subscription);
        devices();
        var current = view.devices.find(function(d) { return d.id === view.current; });
        var stale = subscription && (!current || outdated(subscription));
        var denied = supported && (Notification.permission === 'denied' || (current && Notification.permission !== 'granted'));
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
            status.textContent = 'This browser subscription is unregistered, changed or expired. Remove any old device entry, disconnect here, then enable again.';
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
            current ? 'Registered on this device. Send a test and look for the alert.' : 'Off on this device. Remove any obsolete entry before enabling.';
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
        var sub, requested = choices();
        try {
            if (await registration.pushManager.getSubscription()) throw new Error();
            sub = await registration.pushManager.subscribe({ userVisibleOnly: true,
                applicationServerKey: tap.fromB64(view.public) });
        } catch (_) {
            throw new Error('Subscription failed. Check browser permissions and the connection, then refresh.');
        }
        if (outdated(sub)) throw new Error('Subscription expired or changed. Refresh status and disconnect before retrying.');
        // Never undo an ambiguous enrollment. Another tab or a lost response
        // may have registered the same subscription.
        await edit('enroll', Object.assign(proof(sub), requested));
        subscription = sub;
        return 'Registration saved. Delivery has not been confirmed.';
    }

    // Disconnect only the checked, unclaimed subscription. Always verify
    // the browser result, including when unsubscribe resolves false.
    async function disconnect() {
        var manager = registration.pushManager;
        try {
            if (!same(subscription, await manager.getSubscription()) || (await statusFor(subscription)).current) throw new Error();
            await subscription.unsubscribe();
            if (await manager.getSubscription()) throw new Error();
        } catch (_) {
            throw new Error('Could not confirm disconnection. Refresh status and check browser permissions.');
        }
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
            await disconnect();
            return 'Notifications stopped. An alert already sent may still arrive.';
        case 'repair':
            await disconnect();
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
        if (busy || (!view && action !== 'refresh')) return;
        busy = true;
        box.setAttribute('aria-busy', 'true');
        field('result').textContent = '';
        try {
            var before = view && view.revision;
            var requested = action === 'enable' && !view.current && Notification.permission === 'default' && choices();
            var track = action === 'test' || (action === 'enable' && !requested);
            var previous = view && view.current;
            // Serialize browser subscription changes across cooperating tabs.
            var change = ['enable', 'repair', 'stop'].includes(action);
            var message = change && !requested && navigator.locks ?
                await navigator.locks.request('phoenix-push', { ifAvailable: true }, function(lock) {
                    if (!lock) throw new Error('Another window is changing notifications. Refresh status.');
                    return act(action, id);
                }) : await act(action, id);
            var expected = subscription;
            await refresh();
            if (requested && !view.current) {
                field('name').value = requested.name;
                field('requests').checked = requested.requests;
                field('security').checked = requested.security;
                field('details').checked = requested.details;
            }
            if (track) {
                if (!view.current || (previous && previous !== view.current) || !same(expected, subscription) ||
                    outdated(subscription) || Notification.permission !== 'granted') {
                    message = 'Registration could not be confirmed. Check the device list and reconnect if needed.';
                } else follow(view);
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
            if (action !== 'refresh' && view) {
                try { await refresh(); } catch (_) { /* leave refresh available */ }
            }
            if (!view) field('status').textContent = 'Refresh to check the current device settings.';
            field('result').textContent = err && err.constructor === Error && err.message ? err.message :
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
