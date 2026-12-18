package dashboard

import (
	"log"
	"net/http"
	"strings"

	"github.com/phoenixsec/phoenix/internal/settings"
	"github.com/phoenixsec/phoenix/internal/webpush"
)

// pushRoutes keeps even the device check in a capped form body. Subscription
// material must never appear in a query string, redirect or audit target.
func (h *Handler) pushRoutes() {
	h.mux.HandleFunc("POST /dashboard/push/{operation}", capBody(16<<10, h.requireAuth(h.pushOperation)))
}

// pushOrigin does not trust forwarded TLS unless this peer is a trusted proxy.
func (h *Handler) pushOrigin(r *http.Request) string {
	peer, ok := parseHop(r.RemoteAddr)
	if r.TLS == nil && (!ok || !contains(h.trusted, peer) || h.deps.Settings.Off(settings.TrustProxies) || !isTLS(r)) {
		return ""
	}
	origin := "https://" + strings.ToLower(canonicalAuthority("https", r.Host))
	if len(r.Header.Values("Origin")) != 1 || r.Header.Get("Origin") != origin || h.pk.rp != nil && !h.atPasskeyOrigin(r) {
		return ""
	}
	return origin
}

// pushOperation allows an authenticated browser to recognize its subscription.
// All changes and test sends require separate, form-bound verification.
func (h *Handler) pushOperation(w http.ResponseWriter, r *http.Request) {
	origin := h.pushOrigin(r)
	switch {
	case h.deps.PushDisabled:
		writeError(w, http.StatusForbidden, "Web Push is disabled by the server operator.")
		return
	case origin == "":
		writeError(w, http.StatusForbidden, "Use your trusted HTTPS dashboard address. Behind a proxy, check trusted_proxies and forwarded HTTPS.")
		return
	case h.deps.Push == nil:
		writeError(w, http.StatusServiceUnavailable, pushMessage(webpush.ErrState))
		return
	case r.URL.RawQuery != "" || r.ParseForm() != nil || r.PostForm.Get("_csrf") == "":
		writeError(w, http.StatusBadRequest, "Invalid notification form.")
		return
	}
	op := r.PathValue("operation")
	switch op {
	case "status", "setup", "enroll", "update", "test", "remove":
	default:
		writeError(w, http.StatusBadRequest, "Unknown notification operation.")
		return
	}
	var sub webpush.Subscription
	sub.Endpoint = r.PostForm.Get("endpoint")
	sub.Keys.Auth = r.PostForm.Get("auth")
	sub.Keys.P256dh = r.PostForm.Get("p256dh")
	view, err := h.deps.Push.View(origin, sub)
	if err != nil {
		writeError(w, http.StatusConflict, pushMessage(err))
		return
	}
	if op == "status" {
		writeJSON(w, http.StatusOK, view)
		return
	}
	id := r.PostForm.Get("id")
	target := "notifications"
	if op != "setup" && op != "enroll" {
		for _, d := range view.Devices {
			if d.ID == id {
				target = d.ID
			}
		}
		if target == "notifications" {
			writeError(w, http.StatusConflict, pushMessage(webpush.ErrStale))
			return
		}
	}
	edit := webpush.Edit{Origin: origin, Revision: r.PostForm.Get("revision"), ID: id, Action: op, Sub: sub, Name: strings.TrimSpace(r.PostForm.Get("name"))}
	edit.Requests = r.PostForm.Get("requests") == "true"
	edit.Security = r.PostForm.Get("security") == "true"
	edit.Details = r.PostForm.Get("details") == "true"
	rule := tapRule{recentBefore: true, target: func(*http.Request) (tapTarget, bool) { return tapTarget{Action: "push." + op, What: target}, true }}
	h.requireTap(rule, func(w http.ResponseWriter, r *http.Request) { h.editPush(w, r, edit, target) })(w, r)
}

// editPush serializes device edits with settings. Only opaque IDs from the
// server are safe to audit, including on failure and password fallback.
func (h *Handler) editPush(w http.ResponseWriter, r *http.Request, e webpush.Edit, target string) {
	h.settingsMu.Lock()
	defer h.settingsMu.Unlock()
	if h.deps.Audit == nil || h.pushOrigin(r) != e.Origin {
		writeError(w, http.StatusForbidden, "Notification settings are unavailable.")
		return
	}
	if !h.maySwitch(w, r, "notifications", e.Action) {
		return
	}
	ip := extractClientIP(r)
	action := "dashboard.push." + e.Action
	md := h.auditMeta(r)
	if err := h.deps.Audit.LogAllowedWithMetadata("dashboard@"+ip, action+".attempt", target, ip, md); err != nil {
		writeError(w, http.StatusInternalServerError, "Cannot write the audit log. Nothing changed.")
		return
	}
	if !h.maySwitch(w, r, "notifications", e.Action) {
		return
	}
	var err error
	if e.Action == "setup" {
		err = h.deps.Push.Setup(e.Origin, strings.TrimSpace(r.PostForm.Get("contact")))
	} else {
		var id string
		id, err = h.deps.Push.Apply(e)
		if err == nil {
			target = id
		}
	}
	if err != nil {
		h.denySecret(w, r, action, target, "push_operation_failed", pushMessage(err))
		return
	}
	if err := h.deps.Audit.LogAllowedWithMetadata("dashboard@"+ip, action, target, ip, md); err != nil {
		log.Print("WARNING: could not audit completed push operation")
	}
	if e.Action != "test" {
		h.alertSetting(r, "notifications", "Dashboard notification devices changed: "+e.Action+".", md, false)
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// pushMessage keeps transport, file and parsing errors out of browser responses.
func pushMessage(err error) string {
	switch err {
	case webpush.ErrStale:
		return "Device settings changed. Reload before trying again."
	case webpush.ErrInvalid:
		return "Check the device name, subscription and preferences. Only supported push providers can be used."
	case webpush.ErrBusy:
		return "Too many notifications. Try again later."
	case webpush.ErrContact:
		return "Enter a contact email address without a mailto: prefix."
	case webpush.ErrOrigin:
		return "Use the original HTTPS dashboard address to manage notifications."
	case webpush.ErrLimit:
		return "Remove an old device first. Phoenix allows up to 16 devices."
	default:
		return "Notifications paused. Check the server log for locking problems, then check the private push file and its permissions before restarting Phoenix."
	}
}
