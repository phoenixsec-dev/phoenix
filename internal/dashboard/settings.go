package dashboard

import (
	"bytes"
	"errors"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"time"

	"github.com/phoenixsec/phoenix/internal/fsutil"
	"github.com/phoenixsec/phoenix/internal/settings"
)

// The Settings page: every feature, whether it is on, and how to change it.
//
// The config file allows; this page switches within it. A switch only moves its
// feature to the safe side and back, so a stolen dashboard password cannot widen
// what the owner allowed. Every change needs a recently typed password and an
// audit line first. It alerts the owner unless settings alerts are off; an alert
// being turned off always sends its own last one.

// maxSettingForm caps a POST here.
const maxSettingForm = 4 << 10

// settingsRoutes registers the Settings page.
func (h *Handler) settingsRoutes() {
	h.mux.HandleFunc("GET /dashboard/settings", h.requireAuth(h.handleSettings))
	set := h.requireAuth(h.requireTap(tapRule{recentBefore: true, target: func(r *http.Request) (tapTarget, bool) {
		return tapTarget{Action: "settings." + r.PostFormValue("to"), What: r.PostFormValue("switch")}, true
	}}, h.handleSettingSwitch))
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
func (h *Handler) switchState() string {
	return fmt.Sprint(h.deps.Settings.SwitchedOff(), h.deps.Settings.SwitchedOn())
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
	if !settings.Known(sw) || (to != "on" && to != "off") {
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
		h.answerSetting(w, fmt.Sprintf("%s: already %s.", f.Name, to), false)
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
	last := settings.IsAlert(sw) && !on
	alert := ""
	if last {
		alert = h.alertSetting(r, sw, "Settings page: "+f.Name+" are being turned off. This is the last alert before they stop.", md, true)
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
			case "queued":
				msg += " A device alert about switching it off was queued anyway."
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
		alert = h.alertSetting(r, sw, "Settings page: "+f.Name+" turned "+to+".", md, false)
	}

	msg, problem := fmt.Sprintf("%s: now %s.", f.Name, to), alert == "failed"
	switch alert {
	case "queued":
		msg += " A device alert was queued."
	case "sent":
		msg += " An alert about it was sent."
	case "failed":
		msg += " The alert about it could NOT be sent."
	case "off":
		msg += " No alert was sent: settings alerts are switched off."
	default:
		msg += " No alert was sent: no notify_url is set and no device receives security alerts."
	}
	if unconfirmed {
		msg, problem = msg+" The disk could not confirm the save: check here again after a restart.", true
	}
	h.answerSetting(w, msg, problem)
}

// maySwitch answers with the reason unless the login that asked for the change
// is still signed in and, unless a passkey tap let it through, its password was
// typed lately enough. requireTap checked that too, but a change can wait for
// its turn, the disk and an alert.
func (h *Handler) maySwitch(w http.ResponseWriter, r *http.Request, sw settings.Switch, to string) bool {
	if !h.stillSignedIn(r) {
		h.denySecret(w, r, "settings.change", string(sw), "signed_out", "Your sign-in changed. Nothing was changed. Reload the page.", "to", to)
		return false
	}
	// The password stood in for a tap while that was allowed; if the
	// fallback was switched off meanwhile, a change admitted that way waits
	// no longer.
	if requestAuth(r) == authFallback && !h.fallbackOn() {
		h.denySecret(w, r, "settings.change", string(sw), "fallback_off", "The password can no longer stand in for a passkey. Nothing was changed.", "to", to)
		return false
	}
	if l, ok := requestLogin(r); !ok || (requestAuth(r) != authPasskey && !l.recent(time.Now())) {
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
// "failed" (which is audited), "off" (settings alerts are switched off) or
// "unset" (nowhere to send it).
//
// goodbye is the last alert of an alert being turned off: it goes out even
// while settings alerts are off, so no alert ever stops in silence.
func (h *Handler) alertSetting(r *http.Request, sw settings.Switch, text string, md map[string]string, goodbye bool) string {
	if h.deps.Notify == nil || !h.deps.Notify.NotifyConfigured() {
		return "unset"
	}
	// Turning these off sends its own last alert: it is still on then.
	if !goodbye && h.deps.Settings.Off(settings.ChangeAlerts) {
		return "off"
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
	if n, ok := h.deps.Notify.(interface{ WebhookConfigured() bool }); ok && !n.WebhookConfigured() {
		return "queued"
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
