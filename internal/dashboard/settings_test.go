package dashboard

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/phoenixsec/phoenix/internal/audit"
	"github.com/phoenixsec/phoenix/internal/config"
	"github.com/phoenixsec/phoenix/internal/settings"
	"github.com/phoenixsec/phoenix/internal/store"
)

// settingsEnv is a signed-in dashboard whose config allows everything but what
// change takes away.
type settingsEnv struct {
	*secretsEnv
	sw *settings.Store
	n  *fakeNotifier
}

func newSettingsEnv(t *testing.T, change func(*config.Config)) *settingsEnv {
	t.Helper()
	cfg := config.DefaultConfig()
	cfg.Dashboard = config.DashboardConfig{Enabled: true, Reveal: true}
	cfg.AccessRequests = config.NewInstallAccessRequests()
	cfg.AccessRequests.NotifyURL = "https://ntfy.example.net/fake-topic"
	cfg.AccessRequests.NotifyIncludePaths, cfg.AccessRequests.NotifyDashboardURL = true, "https://phoenix.example.net"
	cfg.AccessRequests.Approvers = []string{"courier"}
	no := false
	cfg.AccessRequests.RequireSealed, cfg.AccessRequests.BindSourceIP = &no, &no
	cfg.Dashboard.TrustedProxies = []string{"192.0.2.9"}
	cfg.Session = config.SessionConfig{Enabled: true, Roles: map[string]config.RoleConfig{"dev": {Namespaces: []string{"dev/**"}, BootstrapTrust: []string{"bearer"}}}}
	cfg.SSHCA = &config.SSHCAConfig{Enabled: true, Hosts: map[string]config.SSHHost{"build-1": {Address: "192.0.2.20"}}}
	if change != nil {
		change(cfg)
	}
	e := &settingsEnv{newSecretsEnv(t, cfg.Dashboard, ""), settings.Open(filepath.Join(t.TempDir(), "dashboard-settings.json")), &fakeNotifier{}}
	e.n.unset = cfg.AccessRequests.NotifyURL == ""
	e.h.deps.Notify = e.n
	e.use(e.sw, cfg)
	return e
}

// use makes sw the switches.
func (e *settingsEnv) use(sw *settings.Store, cfg *config.Config) {
	e.sw, e.h.deps.Settings = sw, sw
	e.h.deps.Features = func() settings.List { return settings.Features(cfg, sw, "/etc/phoenix/config.json") }
}

// switches lists every switch the page offers now.
func (e *settingsEnv) switches() []settings.Switch {
	var out []settings.Switch
	for _, g := range e.h.featureList().Groups {
		for _, f := range g.Features {
			if f.Switch != "" {
				out = append(out, f.Switch)
			}
		}
	}
	return out
}

// safe is the position that moves sw to its safe side, and the other one.
func safe(sw settings.Switch) (to, back string) {
	if settings.SafeOn(sw) {
		return "on", "off"
	}
	return "off", "on"
}

// flip taps a switch and returns the status and the page's message.
func (e *settingsEnv) flip(sw settings.Switch, to string) (int, string) {
	w := e.post("/dashboard/settings/switch", "switch", string(sw), "to", to)
	var a struct{ Message, Error string }
	json.Unmarshal(w.Body.Bytes(), &a)
	return w.Code, a.Message + a.Error
}

// Each switch goes off and on again, with an audit line and an alert each time,
// and the page shows it.
func TestSwitchesOnThePage(t *testing.T) {
	e := newSettingsEnv(t, nil)
	page := e.do("GET", "/dashboard/settings", nil).Body.String()
	all := e.switches()
	if n := strings.Count(page, `role="switch"`); n != len(all) || n != 21 {
		t.Fatalf("%d switches, want %d", n, len(all))
	}
	if strings.Contains(page, "fake-topic") || !strings.Contains(page, "Audit log") || !strings.Contains(page, "/etc/phoenix/config.json") {
		t.Error("the page shows the alert address, or not the log or config file")
	}
	for _, sw := range all {
		there, back := safe(sw)
		for i, to := range []string{there, back} {
			e.audit.Reset()
			e.n.changes = nil
			if code, msg := e.flip(sw, to); code != http.StatusOK || !strings.Contains(msg, "now "+to) || !strings.Contains(msg, "alert about it was sent") {
				t.Fatalf("%s %s: %d %s", sw, to, code, msg)
			}
			if e.sw.Moved(sw) != (i == 0) {
				t.Errorf("%s: not in force", sw)
			}
			log := e.audit.String()
			for _, want := range []string{`"action":"settings.change.attempt"`, `"action":"settings.change"`, `"path":"` + string(sw) + `"`, `"to":"` + to + `"`, `"dashboard.login":`} {
				if !strings.Contains(log, want) {
					t.Errorf("%s %s: audit lacks %s", sw, to, want)
				}
			}
			if len(e.n.changes) != 1 || e.n.changes[0].Login == "" || e.n.changes[0].IP != "192.0.2.1" {
				t.Errorf("%s %s: %d alerts", sw, to, len(e.n.changes))
			}
			if i == 0 && !strings.Contains(e.do("GET", "/dashboard/settings", nil).Body.String(), `aria-checked="`+map[string]string{"on": "true", "off": "false"}[to]+`" aria-labelledby="st-`+string(sw)) {
				t.Errorf("%s: the page does not show it %s", sw, to)
			}
		}
		// Asked for what it already is: nothing happens.
		e.n.changes = nil
		if code, msg := e.flip(sw, back); code != http.StatusOK || !strings.Contains(msg, "already "+back) || len(e.n.changes) != 0 {
			t.Errorf("%s again: %d %s", sw, code, msg)
		}
	}
}

// The config file wins: what it does not allow cannot be switched, whatever is
// posted, and stays off even when nothing is switched off.
func TestPageCannotGoPastTheConfig(t *testing.T) {
	off := false
	for sw, change := range map[settings.Switch]func(*config.Config){
		settings.Reveal:           func(c *config.Config) { c.Dashboard.Reveal = false },
		settings.RevealAlerts:     func(c *config.Config) { c.Dashboard.NotifyOnReveal = &off },
		settings.Requests:         func(c *config.Config) { c.AccessRequests.Enabled = false },
		settings.Always:           func(c *config.Config) { c.AccessRequests.Enabled = false },
		settings.RequestAlerts:    func(c *config.Config) { c.AccessRequests.NotifyURL = "" },
		settings.ChangeAlerts:     func(c *config.Config) { c.AccessRequests.NotifyURL = "" },
		settings.CLIApprovers:     func(c *config.Config) { c.AccessRequests.Approvers = nil },
		settings.SealedOnly:       func(c *config.Config) { c.AccessRequests.RequireSealed = nil }, // the config asks for it
		settings.Sessions:         func(c *config.Config) { c.Session.Enabled = false },
		settings.UseWithoutSeeing: func(c *config.Config) { c.Agents.UseWithoutSeeing = true }, // likewise
		settings.SSHLogins:        func(c *config.Config) { c.SSHCA = nil },
		settings.TrustProxies:     func(c *config.Config) { c.Dashboard.TrustedProxies = nil },
		settings.AlertLink:        func(c *config.Config) { c.AccessRequests.NotifyDashboardURL = "" },
	} {
		e := newSettingsEnv(t, change)
		for _, to := range []string{"on", "off"} {
			if code, _ := e.flip(sw, to); code != http.StatusForbidden || e.sw.Moved(sw) || len(e.n.changes) != 0 {
				t.Errorf("%s %s: %d", sw, to, code)
			}
		}
		if !strings.Contains(e.audit.String(), "not_allowed_by_config") {
			t.Errorf("%s: refusal not audited", sw)
		}
	}
	e := newSettingsEnv(t, func(c *config.Config) { c.Dashboard.Reveal = false })
	if w := e.showValue(); w.Code != http.StatusForbidden {
		t.Errorf("shown: %d", w.Code)
	}
	for _, bad := range [][2]string{{"audit", "off"}, {"", "off"}, {"always", "maybe"}} {
		if code, _ := e.flip(settings.Switch(bad[0]), bad[1]); code != http.StatusBadRequest {
			t.Errorf("%v: %d", bad, code)
		}
	}
}

// A change needs the password typed lately and the form's token.
func TestSwitchNeedsRecentPassword(t *testing.T) {
	e := newSettingsEnv(t, nil)
	e.age(recentAuthWindow + time.Second)
	if code, _ := e.flip(settings.Always, "off"); code != http.StatusUnauthorized {
		t.Errorf("old password: %d", code)
	}
	e.age(0)
	e.csrf = "wrong"
	if code, _ := e.flip(settings.Always, "off"); code != http.StatusForbidden {
		t.Errorf("wrong token: %d", code)
	}
	if e.sw.Off(settings.Always) || len(e.n.changes) != 0 {
		t.Error("switched or alerted")
	}
}

// Turning alerts off says so before they stop; anything else after it took
// effect. A failed alert blocks neither, and the page says so.
func TestAlertAboutAChange(t *testing.T) {
	e := newSettingsEnv(t, nil)
	var movedDuring bool
	for _, sw := range e.switches() {
		e.n.before = func() { movedDuring = e.sw.Moved(sw) }
		to, _ := safe(sw)
		e.n.changes = nil
		if code, msg := e.flip(sw, to); code != http.StatusOK {
			t.Fatalf("%s: %d %s", sw, code, msg)
		}
		if sw == settings.ChangeAlerts || e.sw.Off(settings.ChangeAlerts) {
			// Off, they send only their own last alert.
			if sw == settings.ChangeAlerts && (movedDuring || len(e.n.changes) != 1) {
				t.Error("settings alerts did not say goodbye")
			}
			continue
		}
		// Only an alert being turned off says goodbye first. Permission alerts
		// are safe on, so turning them on is an ordinary change.
		goodbye := settings.IsAlert(sw) && to == "off"
		if movedDuring == goodbye {
			t.Errorf("%s: already switched when the alert went out: %v", sw, movedDuring)
		}
		if goodbye && !strings.Contains(e.n.changes[len(e.n.changes)-1].Text, "last alert") {
			t.Errorf("%s: the last alert does not say so", sw)
		}
	}
	// While settings alerts are off, a change says that nobody was told.
	if _, msg := e.flip(settings.Always, "on"); !strings.Contains(msg, "settings alerts are switched off") {
		t.Error(msg)
	}
	e.flip(settings.Always, "off")
	e.flip(settings.ChangeAlerts, "on")
	e.n.before, e.n.fail = nil, errors.New("down")
	e.audit.Reset()
	for _, sw := range e.switches() {
		if sw == settings.ChangeAlerts {
			continue
		}
		back, there := safe(sw)
		for i, to := range []string{there, back} {
			if code, msg := e.flip(sw, to); code != http.StatusOK || !strings.Contains(msg, "could NOT be sent") || e.sw.Moved(sw) != (i == 1) {
				t.Errorf("%s %s: %d %s", sw, to, code, msg)
			}
		}
	}
	if !strings.Contains(e.audit.String(), `"reason":"alert_failed"`) {
		t.Error("failed alert not in the audit log")
	}
	e.n.unset = true
	if _, msg := e.flip(settings.Always, "on"); !strings.Contains(msg, "no notify_url is set") {
		t.Error(msg)
	}

	// Signed out while the last alert was on its way: nothing changes.
	e = newSettingsEnv(t, nil)
	e.n.before = func() {
		for _, l := range e.h.logins.list(time.Now()) {
			e.h.logins.removeByID(l.ID)
		}
	}
	if code, _ := e.flip(settings.RequestAlerts, "off"); code != http.StatusForbidden || e.sw.Off(settings.RequestAlerts) {
		t.Errorf("signed out meanwhile: %d, off %v", code, e.sw.Off(settings.RequestAlerts))
	}
}

// onceWriter runs during the first audit write that holds text.
type onceWriter struct {
	io.Writer
	text string
	run  func()
}

func (o *onceWriter) Write(b []byte) (int, error) {
	if o.run != nil && strings.Contains(string(b), o.text) {
		run := o.run
		o.run = nil
		run()
	}
	return o.Writer.Write(b)
}

// A change that had to wait is checked again right before it is made: signed
// out, or the password typed too long ago by then, and nothing changes.
func TestSwitchIsCheckedAgainBeforeItHappens(t *testing.T) {
	for _, sw := range []settings.Switch{settings.Always, settings.RevealAlerts} {
		for name, during := range map[string]func(*settingsEnv){
			"signed out": func(e *settingsEnv) {
				for _, l := range e.h.logins.list(time.Now()) {
					e.h.logins.removeByID(l.ID)
				}
			},
			"password too old": nil,
		} {
			e := newSettingsEnv(t, nil)
			want := http.StatusForbidden
			if during == nil {
				// Admitted just inside the window; over it once the line is written.
				e.age(recentAuthWindow - 300*time.Millisecond)
				during = func(*settingsEnv) { time.Sleep(400 * time.Millisecond) }
				want = http.StatusUnauthorized
			}
			e.h.deps.Audit = audit.NewWriterLogger(&onceWriter{e.audit, "settings.change.attempt", func() { during(e) }})
			if code, _ := e.flip(sw, "off"); code != want || e.sw.Off(sw) {
				t.Errorf("%s, %s: %d, off %v", sw, name, code, e.sw.Off(sw))
			}
		}
	}

	// Waiting for its turn counts too.
	e := newSettingsEnv(t, nil)
	e.age(recentAuthWindow - 300*time.Millisecond)
	e.h.settingsMu.Lock()
	done := make(chan int)
	go func() { code, _ := e.flip(settings.Always, "off"); done <- code }()
	time.Sleep(400 * time.Millisecond)
	e.h.settingsMu.Unlock()
	if code := <-done; code != http.StatusUnauthorized || e.sw.Off(settings.Always) {
		t.Errorf("queued: %d", code)
	}
	// Also when there is nothing to change by then.
	e = newSettingsEnv(t, nil)
	e.h.settingsMu.Lock()
	go func() {
		w := e.post("/dashboard/settings/switch", "switch", "always", "to", "on")
		if strings.Contains(w.Body.String(), "st-row") {
			t.Error("a signed-out browser got the list")
		}
		done <- w.Code
	}()
	time.Sleep(200 * time.Millisecond)
	for _, l := range e.h.logins.list(time.Now()) {
		e.h.logins.removeByID(l.ID)
	}
	e.h.settingsMu.Unlock()
	if code := <-done; code == http.StatusOK {
		t.Errorf("queued, nothing to change: %d", code)
	}
}

type deviceOnlyNotifier struct{ *fakeNotifier }

// WebhookConfigured models a queued device warning without a webhook.
func (deviceOnlyNotifier) WebhookConfigured() bool { return false }

// A change that cannot be saved, or audited, is not made.
func TestSwitchThatCannotBeSaved(t *testing.T) {
	e := newSettingsEnv(t, nil)
	cfg := config.DefaultConfig()
	cfg.Dashboard, cfg.AccessRequests = config.DashboardConfig{Enabled: true, Reveal: true}, config.NewInstallAccessRequests()
	e.use(settings.Open(filepath.Join(t.TempDir(), "missing", "s.json")), cfg)
	if code, msg := e.flip(settings.Reveal, "off"); code != http.StatusInternalServerError || !strings.Contains(msg, "Nothing changed") || e.sw.Off(settings.Reveal) {
		t.Errorf("%d %s", code, msg)
	}
	if !strings.Contains(e.audit.String(), "store_write_failed") || len(e.n.changes) != 0 {
		t.Error("not audited, or alerted")
	}
	// The same for an alert, whose last message goes out first.
	cfg.AccessRequests.NotifyURL = "https://ntfy.example.net/fake-topic"
	if code, msg := e.flip(settings.RequestAlerts, "off"); code != http.StatusInternalServerError || !strings.Contains(msg, "went out anyway") || e.sw.Off(settings.RequestAlerts) {
		t.Errorf("%d %s", code, msg)
	}
	e.h.deps.Notify = deviceOnlyNotifier{e.n}
	if code, msg := e.flip(settings.RequestAlerts, "off"); code != http.StatusInternalServerError || !strings.Contains(msg, "queued") || e.sw.Off(settings.RequestAlerts) {
		t.Fatal("failed save must still disclose the queued warning")
	}
	e.h.deps.Notify = e.n
	e.n.fail = errors.New("down")
	if _, msg := e.flip(settings.RequestAlerts, "off"); !strings.Contains(msg, "could NOT be sent") || !strings.Contains(e.audit.String(), "alert_failed") {
		t.Errorf("the failed alert is hidden: %s", msg)
	}
}

// switchingBackend runs during a Get, like a slow read that someone's change
// overtakes.
type switchingBackend struct {
	store.SecretBackend
	during func()
}

func (b switchingBackend) Get(path string) (*store.Secret, error) {
	s, err := b.SecretBackend.Get(path)
	b.during()
	return s, err
}

// Showing switched off takes effect at once, also for a read under way.
func TestShowingSwitchedOff(t *testing.T) {
	e := newSettingsEnv(t, nil)
	if w := e.showValue(); w.Code != http.StatusOK {
		t.Fatalf("%d", w.Code)
	}
	plain := e.h.deps.Backend
	e.h.deps.Backend = switchingBackend{plain, func() { e.sw.Set(settings.Reveal, false) }}
	if w := e.showValue(); w.Code != http.StatusForbidden || strings.Contains(w.Body.String(), fakeValue) {
		t.Errorf("read under way: %d", w.Code)
	}
	e.h.deps.Backend = plain
	if w := e.showValue(); w.Code != http.StatusForbidden {
		t.Errorf("after: %d", w.Code)
	}
	if page := e.openPage(); !strings.Contains(page, `href="/dashboard/settings">Settings</a> page`) || strings.Contains(page, "config-line") || strings.Contains(page, `id="show"`) {
		t.Error("the secret's page does not point to Settings")
	}

	e.sw.Set(settings.Reveal, true)
	e.sw.Set(settings.RevealAlerts, false)
	e.n.pings = nil
	if w := e.showValue(); w.Code != http.StatusOK || len(e.n.pings) != 0 {
		t.Errorf("look alerts off: %d, %d pings", w.Code, len(e.n.pings))
	}
}

// A damaged file: the page says so, showing is off, and one change repairs it.
func TestDamagedSettingsFileOnThePage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.json")
	if err := os.WriteFile(path, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	e := newSettingsEnv(t, nil)
	cfg := config.DefaultConfig()
	cfg.Dashboard, cfg.AccessRequests = config.DashboardConfig{Enabled: true, Reveal: true}, config.NewInstallAccessRequests()
	e.use(settings.Open(path), cfg)
	if page := e.do("GET", "/dashboard/settings", nil).Body.String(); !strings.Contains(page, `id="settings-problem"`) {
		t.Error("the page does not say so")
	}
	if w := e.showValue(); w.Code != http.StatusForbidden {
		t.Errorf("shown: %d", w.Code)
	}
	for _, sw := range []settings.Switch{settings.Reveal, settings.FindSecrets} {
		if code, msg := e.flip(sw, "on"); code != http.StatusOK {
			t.Fatalf("%d %s", code, msg)
		}
	}
	if page := e.do("GET", "/dashboard/settings", nil).Body.String(); strings.Contains(page, `id="settings-problem"`) || e.showValue().Code != http.StatusOK {
		t.Error("not repaired")
	}
	if !e.sw.Off(settings.Always) || !strings.Contains(e.audit.String(), "replaces_damaged_file") {
		t.Error("the others must stay off until switched, and the audit line must say the file was replaced")
	}
}

// Always switched off: no button, and no such answer through an old page.
func TestAlwaysSwitchedOff(t *testing.T) {
	e := newAccessEnv(t)
	sw := settings.Open(filepath.Join(t.TempDir(), "s.json"))
	e.h.deps.Settings = sw
	e.srv.SetSettings(sw, nil)
	rq := e.request(t, "why", 30*time.Minute, "infra/a")
	e.feed(t, "") // draws the card into the cache
	sw.Set(settings.Always, false)
	if page := e.get(t, "/dashboard/requests"); strings.Contains(page, ">Always</button>") {
		t.Error("the button is still there")
	}
	if _, f := e.feed(t, ""); strings.Contains(string(f.Waiting[0].HTML), ">Always</button>") {
		t.Error("the live list still has the old card")
	}
	if code := redirectParam(t, e.answer(t, rq.ID, "always", nil), "error"); code != "ALWAYS_NOT_ALLOWED" || e.canRead("infra/a") {
		t.Errorf("code %q, can read %v", code, e.canRead("infra/a"))
	}
	if code := redirectParam(t, e.answer(t, rq.ID, "once", nil), "error"); code != "" {
		t.Errorf("once: %s", code)
	}
	sw.Set(settings.Always, true)
	rq = e.request(t, "why", 30*time.Minute, "infra/b")
	if code := redirectParam(t, e.answer(t, rq.ID, "always", map[string][]string{"path": {"infra/b"}}), "error"); code != "" || !e.canRead("infra/b") {
		t.Errorf("on again: %q", code)
	}
}

// The secrets pages, changing secrets and the reverse proxies each switch off
// at once.
func TestDashboardSwitches(t *testing.T) {
	e := newSettingsEnv(t, nil)
	add := func() int {
		return e.post("/dashboard/secrets/new", "path", "shop/other", "value", "fake-new-value").Code
	}
	e.sw.Set(settings.ChangeSecrets, false)
	if code := add(); code != http.StatusMethodNotAllowed || strings.Contains(e.do("GET", "/dashboard/secrets", nil).Body.String(), "Add secret") {
		t.Errorf("change off: add %d", code)
	}
	if e.showValue().Code != http.StatusOK {
		t.Error("showing stopped with changing")
	}
	e.sw.Set(settings.ChangeSecrets, true)
	if code := add(); code != http.StatusOK {
		t.Errorf("change on again: %d", code)
	}

	e.sw.Set(settings.FindSecrets, false)
	for _, p := range []string{"/dashboard/secrets", "/dashboard/secrets/open?path=shop/petstore", "/dashboard/secrets/new"} {
		if w := e.do("GET", p, nil); w.Code != http.StatusForbidden || strings.Contains(w.Body.String(), "petstore") && p == "/dashboard/secrets" {
			t.Errorf("%s: %d", p, w.Code)
		}
	}
	if w := e.showValue(); w.Code != http.StatusForbidden || strings.Contains(w.Body.String(), fakeValue) {
		t.Errorf("value while the pages are off: %d", w.Code)
	}
	e.sw.Set(settings.FindSecrets, true)

	// From the listed proxy its header counts, until the switch says no.
	via := func() string {
		form := url.Values{"_csrf": {e.csrf}, "path": {"shop/petstore"}, "use": {"copy"}}
		r := httptest.NewRequest("POST", "/dashboard/secrets/value", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("X-Forwarded-For", "203.0.113.9")
		r.RemoteAddr = "192.0.2.9:1234"
		r.AddCookie(e.cookie)
		e.n.pings = nil
		e.h.ServeHTTP(httptest.NewRecorder(), r)
		if len(e.n.pings) != 1 {
			return ""
		}
		return e.n.pings[0]
	}
	e.age(0)
	if got := via(); !strings.HasSuffix(got, " 203.0.113.9") {
		t.Errorf("trusted: %q", got)
	}
	e.sw.Set(settings.TrustProxies, false)
	if got := via(); !strings.HasSuffix(got, " 192.0.2.9") {
		t.Errorf("switched off: %q", got)
	}
}

// Turning an alert off says goodbye even while settings alerts are off.
func TestGoodbyeWithSettingsAlertsOff(t *testing.T) {
	e := newSettingsEnv(t, nil)
	e.sw.Set(settings.ChangeAlerts, false)
	for _, sw := range []settings.Switch{settings.RequestAlerts, settings.RevealAlerts} {
		e.n.changes = nil
		e.flip(sw, "off")
		if len(e.n.changes) != 1 || !strings.Contains(e.n.changes[0].Text, "last alert") {
			t.Errorf("%s: %d alerts", sw, len(e.n.changes))
		}
	}
}

// Closing the secrets pages during a read stops the value, and a change in
// flight is stopped too.
func TestSecretsClosedUnderWay(t *testing.T) {
	e := newSettingsEnv(t, nil)
	plain := e.h.deps.Backend
	e.h.deps.Backend = switchingBackend{plain, func() { e.sw.Set(settings.FindSecrets, false) }}
	if w := e.showValue(); w.Code != http.StatusForbidden || strings.Contains(w.Body.String(), fakeValue) {
		t.Errorf("show: %d", w.Code)
	}
	e.h.deps.Backend = plain
	e.sw.Set(settings.FindSecrets, true)
	e.sw.Set(settings.ChangeSecrets, false)
	if err := e.h.whileWritable(func() error { t.Error("written"); return nil }); !errors.Is(err, errSwitchedOff) {
		t.Errorf("write: %v", err)
	}
}
