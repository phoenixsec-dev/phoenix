// Phoenix dashboard: the Settings page.
(function() {
    'use strict';

    var list = document.getElementById('settings'), message = document.getElementById('settings-message');
    if (!list) return;

    // Only this browser knows whether it may show notifications.
    function browserRow() {
        var row = list.querySelector('[data-browser]');
        if (!row) return;
        var state = row.querySelector('[data-state]'), why = row.querySelector('[data-why]');
        var can = window.isSecureContext && 'Notification' in window;
        var on = can && Notification.permission === 'granted';
        state.textContent = on ? 'On' : 'Off';
        state.className = 'st-state ' + (on ? 'st-on' : 'st-off');
        why.textContent = on ? '' : !window.isSecureContext ? 'Browsers allow it only over HTTPS.' :
            !can ? 'This browser has no notifications.' :
            Notification.permission === 'denied' ? "They are blocked in this browser's own settings." : 'Not turned on in this browser yet.';
        why.hidden = on;
        row.classList.toggle('st-missing', !on);
    }

    function say(text, problem) {
        message.className = 'flash flash-sticky ' + (problem ? 'flash-error' : 'flash-ok');
        message.textContent = text;
        message.hidden = !text;
    }

    var busy = false;
    list.addEventListener('click', async function(e) {
        var button = e.target.closest('[data-switch]');
        if (!button || busy) return;
        busy = true;
        button.setAttribute('aria-busy', 'true');
        var name = button.getAttribute('data-switch');
        say('');
        try {
            var answer = await window.PhoenixSecrets.post('/dashboard/settings/switch', {
                _csrf: list.getAttribute('data-csrf'), 'switch': name,
                to: button.getAttribute('aria-checked') === 'true' ? 'off' : 'on'
            });
            list.innerHTML = answer.html;
            browserRow();
            say(answer.message, answer.problem);
        } catch (err) {
            button.removeAttribute('aria-busy');
            say(err.message, true); // no message: the password box was cancelled
        }
        var again = list.querySelector('[data-switch="' + name + '"]');
        if (again) again.focus({ preventScroll: true });
        busy = false;
    });

    browserRow();
})();
