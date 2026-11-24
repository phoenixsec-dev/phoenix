package dashboard

import (
	"bytes"
	"errors"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/phoenixsec/phoenix/internal/fsutil"
	"github.com/phoenixsec/phoenix/internal/settings"
)

// The Settings page: every feature, whether it is on, and how to change it.
//
// The config file allows; this page switches within it. It can switch off what
// the config allows and undo that, and nothing else, so a stolen dashboard
// password cannot widen what the owner allowed. Every change needs a recently
// typed password, an audit line first, and alerts the owner.

// maxSettingForm caps a POST here.
const maxSettingForm = 4 << 10

// settingsRoutes registers the Settings page.
func (h *Handler) settingsRoutes() {
	h.mux.HandleFunc("GET /dashboard/settings", h.requireAuth(h.handleSettings))
	set := h.requireAuth(h.requireRecent(h.handleSettingSwitch))
	// The body is capped before requireAuth reads the form for the CSRF token.
	h.mux.HandleFunc("POST /dashboard/settings/switch", func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, maxSettingForm)
		set(w, r)
	})
}

// showing reports whether secret values may be shown and copied now.
func (h *Handler) showing() bool { return h.reveal && !h.deps.Settings.Off(settings.Reveal) }

// pinging reports whether showing or copying one pings the owner now.
func (h *Handler) pinging() bool { return h.pingReveal && !h.deps.Settings.Off(settings.RevealAlerts) }

// switchState changes whenever a switch does.
func (h *Handler) switchState() string { return fmt.Sprint(h.deps.Settings.SwitchedOff()) }

// switchText is what an alert or message calls each switch. The alerts among
// them are also the ones that say goodbye before they stop.
var switchText = map[settings.Switch]struct {
	name  string
	alert bool
}{
	settings.Reveal:        {"Showing secrets", false},
	settings.RevealAlerts:  {"Look alerts", true},
	settings.Requests:      {"Access requests", false},
	settings.Always:        {"Always as an answer", false},
	settings.RequestAlerts: {"Request alerts", true},
}

// featureList is the list the page shows.
func (h *Handler) featureList() settings.List {
	if h.deps.Features == nil {
		return settings.List{Config: h.configName()}
	}
	return h.deps.Features()
}

// handleSettings: GET /dashboard/settings.
func (h *Handler) handleSettings(w http.ResponseWriter, r *http.Request) {
	h.render(w, "settings.html", map[string]interface{}{
		"CSRF":   r.Header.Get("X-Csrf-Token"),
		"Active": "settings",
		"List":   h.featureList(),
		"Plain":  unencrypted(r),
	})
}

// handleSettingSwitch: POST /dashboard/settings/switch with switch and to ("on"
// or "off"). The answer has a message, whether it is a problem, and the list as
// it is now.
func (h *Handler) handleSettingSwitch(w http.ResponseWriter, r *http.Request) {
	sw, to := settings.Switch(r.PostFormValue("switch")), r.PostFormValue("to")
	text, known := switchText[sw]
	if !known || (to != "on" && to != "off") {
		writeError(w, http.StatusBadRequest, "Bad request.")
		return
	}
	if h.deps.Audit == nil || h.deps.Settings == nil {
		writeError(w, http.StatusServiceUnavailable, "Settings can't be changed on this server.")
		return
	}
	// One at a time, and checked once it is this one's turn.
	h.settingsMu.Lock()
	defer h.settingsMu.Unlock()
	if !h.maySwitch(w, r, sw, to) {
		return
	}
	const action = "settings.change"
	f, ok := h.featureList().Find(sw)
	if !ok {
		h.denySecret(w, r, action, string(sw), "not_allowed_by_config", "The config file doesn't allow this, so the page can't switch it. Reload the page to see the line to change.", "to", to)
		return
	}
	on := to == "on"
	if f.SwitchOn == on {
		h.answerSetting(w, fmt.Sprintf("%s: already %s.", text.name, to), false)
		return
	}
	ip := extractClientIP(r)
	md := h.auditMeta(r, "to", to)
	if h.deps.Settings.Problem() != "" {
		md["replaces_damaged_file"] = "true"
	}
	if err := h.deps.Audit.LogAllowedWithMetadata("dashboard@"+ip, action+".attempt", string(sw), ip, md); err != nil {
		log.Printf("dashboard: audit write failed, %s not switched: %v", sw, err)
		writeError(w, http.StatusInternalServerError, "The audit log can't be written, so nothing was changed.")
		return
	}

	// An alert that is being turned off says so while it still can.
	last := text.alert && !on
	alert := ""
	if last {
		alert = h.alertSetting(r, sw, text.name+" are being turned off in the dashboard. This is the last alert before they stop.", md)
	}
	// Waiting for the disk and the alert takes time.
	if !h.maySwitch(w, r, sw, to) {
		return
	}

	err := h.deps.Settings.Set(sw, on)
	unconfirmed := errors.Is(err, fsutil.ErrDirSyncFailed)
	if err != nil {
		log.Printf("dashboard: saving %s: %v", sw, err)
		if !unconfirmed {
			h.deps.Audit.LogDeniedWithMetadata("dashboard@"+ip, action, string(sw), ip, "store_write_failed", md)
			msg := "It could not be saved. Nothing changed."
			switch alert {
			case "sent":
				msg += " The alert saying it was being turned off went out anyway."
			case "failed":
				msg += " The alert about it could NOT be sent."
			}
			writeError(w, http.StatusInternalServerError, msg)
			return
		}
		md["saved"] = "unconfirmed"
	}
	aerr := h.deps.Audit.LogAllowedWithMetadata("dashboard@"+ip, action, string(sw), ip, md)
	if aerr != nil {
		log.Printf("WARNING: audit log write failed for %s of %s to %s by dashboard@%s: %v", action, sw, to, ip, aerr)
	}
	if !last {
		verb := " was turned "
		if strings.HasSuffix(text.name, "s") && sw != settings.Reveal {
			verb = " were turned "
		}
		alert = h.alertSetting(r, sw, text.name+verb+to+" in the dashboard.", md)
	}

	msg, problem := fmt.Sprintf("%s: now %s.", text.name, to), alert == "failed"
	switch alert {
	case "sent":
		msg += " An alert about it was sent."
	case "failed":
		msg += " The alert about it could NOT be sent."
	default:
		msg += " No alert was sent: no notify_url is set."
	}
	if unconfirmed {
		msg, problem = msg+" The disk could not confirm the save: check here again after a restart.", true
	}
	h.answerSetting(w, msg, problem)
}

// maySwitch answers with the reason unless the login that asked for the change
// is still signed in and its password was typed lately enough. requireRecent
// checked that too, but a change can wait for its turn, the disk and an alert.
func (h *Handler) maySwitch(w http.ResponseWriter, r *http.Request, sw settings.Switch, to string) bool {
	if !h.stillSignedIn(r) {
		h.denySecret(w, r, "settings.change", string(sw), "signed_out", "Your sign-in changed. Nothing was changed. Reload the page.", "to", to)
		return false
	}
	if l, ok := requestLogin(r); !ok || !l.recent(time.Now()) {
		if h.deps.Audit != nil {
			ip := extractClientIP(r)
			h.deps.Audit.LogDeniedWithMetadata("dashboard@"+ip, "settings.change", string(sw), ip, "password_too_old", h.auditMeta(r, "to", to))
		}
		askPassword(w)
		return false
	}
	return true
}

// alertSetting sends the alert about a change and says how that went: "sent",
// "failed" (which is audited) or "unset" (nowhere to send it).
func (h *Handler) alertSetting(r *http.Request, sw settings.Switch, text string, md map[string]string) string {
	if h.deps.Notify == nil || !h.deps.Notify.NotifyConfigured() {
		return "unset"
	}
	c := settings.Change{Text: text, IP: extractClientIP(r)}
	if l, ok := requestLogin(r); ok {
		c.Login, c.Device = l.ID, l.Device
	}
	if h.deps.Notify.NotifySetting(c) != nil {
		if err := h.deps.Audit.LogDeniedWithMetadata("dashboard@"+c.IP, "settings.alert", string(sw), c.IP, "alert_failed", md); err != nil {
			log.Printf("WARNING: audit log write failed: %v", err)
		}
		return "failed"
	}
	return "sent"
}

// answerSetting answers a change with the list as it is now.
func (h *Handler) answerSetting(w http.ResponseWriter, msg string, problem bool) {
	var b bytes.Buffer
	if err := h.tmpls["settings.html"].ExecuteTemplate(&b, "settings-list", h.featureList()); err != nil {
		log.Printf("dashboard: rendering settings: %v", err)
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"message": msg, "problem": problem, "html": template.HTML(b.String())})
}
