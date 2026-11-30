// Phoenix: every time on the dashboard in the viewer's own time zone.
//
// The server writes each time as <time datetime="...Z" data-local> with a UTC
// fallback (localTime in dashboard.go). apply() swaps that text for the
// browser's local time, in the browser's language, so 12 or 24 hour follows
// the device:
//
//   today 2:14 PM, yesterday 9:02 PM, tomorrow 9:00 AM   within a day of today
//   Nov 28, 2:14 PM                                       this year
//   Nov 28, 2025, 2:14 PM                                 another year
//
// data-local="ago" adds how long ago on a line of its own: "today 2:14 PM",
// then "5m ago" (these sit in narrow table columns).
// data-after="<datetime>": when it falls on the same day as that time, only the
// clock is shown ("asked today 2:14 PM, answered 2:20 PM").
// A tap (or Enter) shows the full date, time and zone name; a second tap goes
// back. A mouse also gets it as a tooltip.
//
// Loaded before dashboard.js and requests.js, which use window.PhoenixTime.
// node can require it too, for the tests in internal/dashboard/jstest.
(function (root) {
    'use strict';

    // formatter returns an Intl.DateTimeFormat, made once per language, zone
    // and form: making one is slow, and the Audit page shows up to 500 times.
    var formatters = {};
    function formatter(form, locale, zone, options) {
        var key = form + '|' + locale + '|' + zone;
        if (!formatters[key]) {
            formatters[key] = new Intl.DateTimeFormat(locale, Object.assign({ timeZone: zone }, options));
        }
        return formatters[key];
    }

    // dayNumber is the calendar day of d in the zone, as a number to compare,
    // and its year.
    function dayNumber(d, zone) {
        var p = {};
        formatter('day', 'en-US', zone, { year: 'numeric', month: 'numeric', day: 'numeric' })
            .formatToParts(d).forEach(function (x) { p[x.type] = x.value; });
        return { day: Date.UTC(Number(p.year), Number(p.month) - 1, Number(p.day)) / 86400000, year: Number(p.year) };
    }

    // clock is "2:14 PM" or "14:14", as the locale writes it.
    function clock(d, opt) {
        return formatter('clock', opt.locale, opt.zone, { hour: 'numeric', minute: '2-digit' }).format(d);
    }

    // short is the everyday form of d, seen at opt.now (a Date). opt.locale and
    // opt.zone are for tests; left out, they are the browser's.
    function short(d, opt) {
        opt = opt || {};
        var now = opt.now || new Date();
        var a = dayNumber(d, opt.zone), b = dayNumber(now, opt.zone);
        var diff = a.day - b.day;
        if (diff >= -1 && diff <= 1) {
            var word = new Intl.RelativeTimeFormat(opt.locale, { numeric: 'auto' }).format(diff, 'day');
            return word + ' ' + clock(d, opt);
        }
        var f = { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' };
        if (a.year !== b.year) f.year = 'numeric';
        return formatter(f.year ? 'date-year' : 'date', opt.locale, opt.zone, f).format(d);
    }

    // sameDay says whether two times fall on the same local day.
    function sameDay(d, e, opt) {
        return dayNumber(d, (opt || {}).zone).day === dayNumber(e, (opt || {}).zone).day;
    }

    // full is the whole thing: "Saturday, November 28, 2026 at 2:14:05 PM
    // Eastern Standard Time".
    function full(d, opt) {
        opt = opt || {};
        return formatter('full', opt.locale, opt.zone, {
            weekday: 'long', year: 'numeric', month: 'long', day: 'numeric',
            hour: 'numeric', minute: '2-digit', second: '2-digit', timeZoneName: 'long'
        }).format(d);
    }

    // ago is "40s ago", "5m ago", "3h 2m ago" or "2d ago".
    function ago(d, opt) {
        var now = (opt && opt.now) || new Date();
        var s = Math.max(0, Math.floor((now - d) / 1000));
        if (s < 60) return s + 's ago';
        if (s < 3600) return Math.floor(s / 60) + 'm ago';
        if (s < 86400) return Math.floor(s / 3600) + 'h ' + Math.floor(s % 3600 / 60) + 'm ago';
        return Math.floor(s / 86400) + 'd ago';
    }

    // text is what a <time data-local> element shows, from its attributes.
    function text(when, kind, after, opt) {
        if (after && sameDay(when, after, opt)) return clock(when, opt || {});
        var s = short(when, opt);
        return kind === 'ago' ? s + '\n' + ago(when, opt) : s;
    }

    // here is the browser's zone now, read on each pass rather than kept,
    // so a phone that changes zone with the page open follows it.
    function here() {
        return { zone: new Intl.DateTimeFormat().resolvedOptions().timeZone };
    }

    // apply rewrites every <time data-local> under el (default: the page).
    // One showing its full form stays full, in the zone of now.
    function apply(el) {
        var opt = here();
        (el || document).querySelectorAll('time[data-local]').forEach(function (t) {
            var when = new Date(t.getAttribute('datetime'));
            if (isNaN(when)) return;
            t.title = full(when, opt);
            if (!t.hasAttribute('tabindex')) t.tabIndex = 0;
            if (t.dataset.open) {
                t.textContent = t.title;
                return;
            }
            var after = t.dataset.after ? new Date(t.dataset.after) : null;
            t.textContent = text(when, t.dataset.local, after && !isNaN(after) ? after : null, opt);
        });
    }

    // toggle swaps one time between its short and full forms.
    function toggle(t) {
        var when = new Date(t.getAttribute('datetime'));
        if (isNaN(when)) return;
        if (t.dataset.open) {
            delete t.dataset.open;
            apply(t.parentNode);
        } else {
            t.dataset.open = '1';
            t.textContent = full(when, here());
        }
    }

    var api = { short: short, full: full, ago: ago, text: text, clock: clock, apply: apply };
    if (typeof module !== 'undefined' && module.exports) {
        module.exports = api;
        return;
    }
    root.PhoenixTime = api;
    document.addEventListener('click', function (e) {
        var t = e.target.closest && e.target.closest('time[data-local]');
        if (t) toggle(t);
    });
    document.addEventListener('keydown', function (e) {
        if ((e.key === 'Enter' || e.key === ' ') && e.target.matches && e.target.matches('time[data-local]')) {
            e.preventDefault();
            toggle(e.target);
        }
    });
    apply();
    setInterval(apply, 15000); // "5m ago" moves on, and "today" becomes "yesterday"
})(this);
