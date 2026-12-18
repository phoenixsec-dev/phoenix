package api

import (
	"path/filepath"
	"testing"

	"github.com/phoenixsec/phoenix/internal/change"
	"github.com/phoenixsec/phoenix/internal/config"
	"github.com/phoenixsec/phoenix/internal/settings"
	"github.com/phoenixsec/phoenix/internal/webpush"
)

type pushLog []webpush.Event

// Enabled simulates one device that opted into both categories.
func (p *pushLog) Enabled(bool) bool { return true }

// Notify captures only the event contract, before encryption.
func (p *pushLog) Notify(e webpush.Event) bool { *p = append(*p, e); return true }

// TestPushRequest checks both destinations, duplicate filing and the operator gate.
func TestPushRequest(t *testing.T) {
	e := newGrantEnv(t)
	var events pushLog
	e.srv.SetPush(&events)
	sw := settings.Open(filepath.Join(t.TempDir(), "settings.json"))
	e.srv.SetSettings(sw, nil)
	ts, hits := fakeNtfy(t, 201)
	e.set(func(s *config.AccessRequestsSettings) { s.NotifyURL = ts.URL })
	id := e.request(t, courierTok, "infra/b2/app-key")
	waitHit(t, hits)
	expect(t, e.do("POST", "/v1/access-requests", courierTok, `{"paths":["infra/b2/app-key"],"action":"read_value","reason":"backup job fails auth","ttl":"30m"}`), 200, "")
	if len(events) != 1 || events[0].ID != id || !events[0].Pending() {
		t.Fatal("missing or repeated alert")
	}
	e.approve(t, id, "")
	if events[0].Pending() {
		t.Fatal("retry after approval")
	}
	if err := sw.Set(settings.RequestAlerts, false); err != nil {
		t.Fatal(err)
	}
	e.request(t, courierTok, "infra/other")
	if len(events) != 1 {
		t.Fatal("alert while switched off")
	}
	expectNoHit(t, hits)
}

// TestPushWithoutWebhook verifies security eligibility and independent grouping.
func TestPushWithoutWebhook(t *testing.T) {
	e := newGrantEnv(t)
	var events pushLog
	e.srv.SetPush(&events)
	if !e.srv.NotifyConfigured() || e.srv.WebhookConfigured() {
		t.Fatal("wrong destinations")
	}
	e.request(t, courierTok, "infra/b2/app-key")
	e.srv.NotifySecretUsed("infra/a", "shown", "one", "", "")
	e.srv.NotifySecretUsed("infra/a", "copied", "one", "", "")
	e.srv.NotifyPasskey("ignored", settings.Change{})
	if err := e.srv.NotifySetting(settings.Change{}); err != nil {
		t.Fatal("attempted empty webhook")
	}
	e.srv.notifyChangeAsked(change.Request{})
	e.srv.notifyChangeApplied(change.Change{})
	want := []webpush.Action{webpush.Access, webpush.Reveal, webpush.Passkey, webpush.Setting, webpush.Change}
	if len(events) != len(want) {
		t.Fatal("wrong alert count")
	}
	for i, kind := range want {
		if events[i].Action != kind {
			t.Fatal("wrong alert type")
		}
	}
}
