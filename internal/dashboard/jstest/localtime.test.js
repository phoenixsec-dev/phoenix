// Tests for static/localtime.js with a fixed zone, language and clock.
// Run: node --test internal/dashboard/jstest/localtime.test.js
// go test ./internal/dashboard runs it too, when node is installed.
'use strict';
const test = require('node:test');
const assert = require('node:assert');
const T = require('../static/localtime.js');

// Seen on Sunday 2026-11-29 at 10:00 in New York (15:00 UTC).
const ny = { zone: 'America/New_York', locale: 'en-US', now: new Date('2026-11-29T15:00:00Z') };
// Normalise the narrow spaces some ICU versions put before AM/PM.
const s = (x) => x.replace(/[  ]/g, ' ');

test('today, yesterday, tomorrow', () => {
    assert.strictEqual(s(T.short(new Date('2026-11-29T19:14:00Z'), ny)), 'today 2:14 PM');
    assert.strictEqual(s(T.short(new Date('2026-11-29T02:02:00Z'), ny)), 'yesterday 9:02 PM'); // still the 28th in New York
    assert.strictEqual(s(T.short(new Date('2026-11-30T14:00:00Z'), ny)), 'tomorrow 9:00 AM');
});

test('older this year, and another year', () => {
    assert.strictEqual(s(T.short(new Date('2026-11-26T19:14:00Z'), ny)), 'Nov 26, 2:14 PM');
    assert.strictEqual(s(T.short(new Date('2025-11-26T19:14:00Z'), ny)), 'Nov 26, 2025, 2:14 PM');
});

test('the zone decides the day', () => {
    // 20:00 UTC on the 29th is the 30th in Kolkata (01:30), seen at 20:30 there.
    const in_ = { zone: 'Asia/Kolkata', locale: 'en-US', now: new Date('2026-11-29T15:00:00Z') };
    assert.strictEqual(s(T.short(new Date('2026-11-29T20:00:00Z'), in_)), 'tomorrow 1:30 AM');
});

test('24 hour clock follows the language', () => {
    const de = { zone: 'Europe/Berlin', locale: 'de-DE', now: new Date('2026-11-29T15:00:00Z') };
    assert.strictEqual(T.short(new Date('2026-11-29T13:14:00Z'), de), 'heute 14:14');
});

test('ago, and a second time on the same day', () => {
    const when = new Date('2026-11-29T14:55:00Z');
    assert.strictEqual(s(T.text(when, 'ago', null, ny)), 'today 9:55 AM · 5m ago');
    const asked = new Date('2026-11-29T14:14:00Z');
    assert.strictEqual(s(T.text(new Date('2026-11-29T14:29:00Z'), '', asked, ny)), '9:29 AM');
    assert.strictEqual(s(T.text(new Date('2026-11-30T14:29:00Z'), '', asked, ny)), 'tomorrow 9:29 AM');
});

test('full names the zone', () => {
    assert.strictEqual(s(T.full(new Date('2026-11-29T19:14:05Z'), ny)), 'Sunday, November 29, 2026 at 2:14:05 PM Eastern Standard Time');
});
