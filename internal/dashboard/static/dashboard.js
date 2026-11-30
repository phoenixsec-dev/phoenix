// Phoenix Dashboard — minimal client-side behavior

(function() {
    'use strict';

    // Confirm dialogs for destructive actions
    document.querySelectorAll('[data-confirm]').forEach(function(btn) {
        btn.addEventListener('click', function(e) {
            if (!confirm(this.getAttribute('data-confirm'))) {
                e.preventDefault();
            }
        });
    });

    // Times are shown in the viewer's own zone by localtime.js.

    // Auto-refresh audit page every 30s
    var auditTable = document.getElementById('audit-table');
    if (auditTable) {
        setInterval(function() {
            var url = window.location.href;
            fetch(url, { credentials: 'same-origin' })
                .then(function(r) { return r.text(); })
                .then(function(html) {
                    var parser = new DOMParser();
                    var doc = parser.parseFromString(html, 'text/html');
                    var newTable = doc.getElementById('audit-table');
                    if (newTable) {
                        auditTable.innerHTML = newTable.innerHTML;
                        if (window.PhoenixTime) window.PhoenixTime.apply(auditTable);
                    }
                })
                .catch(function() {}); // silently fail
        }, 30000);
    }

    // Installable app. The worker stores only static files (sw.js).
    if ('serviceWorker' in navigator && window.isSecureContext) {
        navigator.serviceWorker.register('/dashboard/sw.js', { scope: '/dashboard/' }).catch(function() {});
    }

    // Auto-dismiss flash messages after 5s
    document.querySelectorAll('.flash:not(.flash-sticky)').forEach(function(el) {
        setTimeout(function() {
            el.style.transition = 'opacity 0.3s';
            el.style.opacity = '0';
            setTimeout(function() { el.remove(); }, 300);
        }, 5000);
    });
})();
