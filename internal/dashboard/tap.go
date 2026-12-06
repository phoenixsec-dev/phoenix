package dashboard

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/phoenixsec/phoenix/internal/passkey"
	"github.com/phoenixsec/phoenix/internal/settings"
)

// The passkey tap (docs/passkeys.md). Once a passkey was added, every action
// that opens or changes a secret, approves a request or a permission change,
// or flips a Settings switch needs one tap of a passkey, tied to that one
// action. The password can still stand in, unless the config or the Settings
// page switched that off; each time it does, the audit line says so and the
// owner gets a ping. Before the first passkey, these actions work as they
// always did.
//
// How the page and requireTap talk, on the action's own URL:
//   1. The page posts the action as usual. With passkeys in force the answer
//      is 401 {"passkey": true, "fallback": bool}.
//   2. The page posts the same form with pk_options=1 and gets a challenge tied
//      to this login and this action (tapPurpose).
//   3. After the tap it posts the form again with the answer in pk_id,
//      pk_clientDataJSON, pk_authenticatorData, pk_signature, pk_userHandle.
//   Instead of 2 and 3 it may post pk_password=1 to use the password; the
//   answer is then the usual 401 {"reauth": true} until it was typed lately.

// authHow is how a protected action was let through, for its audit line.
type authHow string

const (
	authPassword authHow = "password"          // no passkeys in force: as before them
	authPasskey  authHow = "passkey"           // a passkey tap for this action
	authFallback authHow = "password_fallback" // the password instead of a passkey
)

// authKey is the request context key of the authHow.
type authKey struct{}

// requestAuth is how this request was let through, "" if it needed nothing.
func requestAuth(r *http.Request) authHow {
	a, _ := r.Context().Value(authKey{}).(authHow)
	return a
}

// tapTarget is the one thing a tap unlocks. Action names what is done
// ("secret.show"), What the thing it is done to (a path, a request ID). The
// tap also covers every other field of the form (tapPurpose).
type tapTarget struct {
	Action, What string
}

// tapRule says what a route's tap covers. target returns false when this
// request needs no tap at all (saying No to a request).
type tapRule struct {
	target func(*http.Request) (tapTarget, bool)
	// recentBefore: before passkeys, the action needed the password typed in
	// the last 5 minutes (showing secrets); otherwise being signed in did.
	recentBefore bool
	// noPassword: the password never stands in (adding a passkey).
	noPassword bool
}

// tapPurpose ties a challenge to one login, one target and the exact form
// sent with it: every field but the form token and the tap's own, so a tap
// asked for one edit or answer can't carry another. Each part goes in with
// its length, and the result is a hash, so a long form keeps nothing big in
// the waiting list.
func tapPurpose(loginID string, t tapTarget, r *http.Request) string {
	r.ParseForm() // a form that doesn't parse covers nothing, and its handler refuses it
	h := sha256.New()
	part := func(p string) { fmt.Fprintf(h, "%d:%s;", len(p), p) }
	part(loginID)
	part(t.Action)
	part(t.What)
	names := slices.Sorted(maps.Keys(r.PostForm))
	for _, name := range names {
		if name == "_csrf" || strings.HasPrefix(name, "pk_") {
			continue
		}
		vals := r.PostForm[name]
		part(name)
		part(strconv.Itoa(len(vals))) // how many: the grouping is never ambiguous
		for _, v := range vals {      // in the order sent: the handler reads the first
			part(v)
		}
	}
	return "tap:" + hex.EncodeToString(h.Sum(nil))
}

// passkeysInForce reports whether protected actions need a tap now. Never
// without passkey_origin: then the dashboard works as it did before passkeys.
// Otherwise once a passkey was ever added (the switch saved before it), while
// any is listed, or while the passkey file can't be read: a broken or
// missing file never quietly brings back the password alone.
func (h *Handler) passkeysInForce() bool {
	if h.pk.rp == nil {
		return false
	}
	st, problem := h.pkFile()
	return h.deps.Settings.On(settings.PasskeysRequired) || problem != "" || (st != nil && len(st.List()) > 0)
}

// fallbackOn reports whether the password may stand in for a tap now.
func (h *Handler) fallbackOn() bool {
	return h.pkFallback && !h.deps.Settings.Off(settings.PasskeyFallback)
}

// tapUsable says why a tap can't be made on this page now, or "".
func (h *Handler) tapUsable(r *http.Request) string {
	st, problem := h.pkFile()
	switch {
	case st == nil:
		return "The passkey file can't be read (" + problem + "). The server's owner can make a one-time code: phoenix-server --passkey-code."
	case len(st.List()) == 0:
		return "There is no passkey yet. Add one on the Passkeys page with a one-time code from the server's owner."
	case !h.atPasskeyOrigin(r):
		return "Passkeys work only at " + h.pk.rp.Origin + "."
	}
	return ""
}

// requireTap guards a protected action with the rule's tap (see above). The
// login goes along in the request context, and so does
// how it was let through, which auditMeta adds to the action's own line.
func (h *Handler) requireTap(rule tapRule, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		l, ok := h.currentLogin(r)
		if !ok {
			writeError(w, http.StatusUnauthorized, "You are signed out.")
			return
		}
		pass := func(how authHow) {
			ctx := context.WithValue(r.Context(), loginKey{}, l)
			if how != "" {
				ctx = context.WithValue(ctx, authKey{}, how)
			}
			next(w, r.WithContext(ctx))
		}
		t, needed := rule.target(r)
		if !needed {
			pass("")
			return
		}
		if !h.passkeysInForce() {
			if rule.recentBefore && !l.recent(time.Now()) {
				askPassword(w)
				return
			}
			how := authHow("")
			if rule.recentBefore {
				how = authPassword
			}
			pass(how)
			return
		}
		purpose := tapPurpose(l.ID, t, r)
		why := h.tapUsable(r)
		fallback := h.fallbackOn() && !rule.noPassword
		switch {
		case r.PostFormValue("pk_options") == "1":
			if why != "" {
				writeError(w, http.StatusConflict, why)
				return
			}
			h.writeTapOptions(w, purpose)
		case r.PostFormValue("pk_id") != "":
			if why != "" {
				writeError(w, http.StatusConflict, why)
				return
			}
			k, err := h.checkTap(r, l, purpose, t)
			if errors.Is(err, errAuditFailed) {
				writeError(w, http.StatusInternalServerError, "The audit log can't be written, so nothing was done.")
				return
			} else if err != nil {
				writeJSON(w, http.StatusForbidden, map[string]interface{}{"error": "The passkey was not accepted: " + passkeyText(err), "fallback": fallback})
				return
			}
			r = r.WithContext(context.WithValue(r.Context(), tapKeyKey{}, k.ID))
			pass(authPasskey)
		case r.PostFormValue("pk_password") != "1":
			// Always the passkey first, also where it can't work here: the
			// page then hears why and offers the password, never quietly.
			msg := "Use your passkey."
			if why != "" {
				msg = why
			}
			writeJSON(w, http.StatusUnauthorized, map[string]interface{}{"error": msg, "passkey": true, "fallback": fallback})
		case !fallback:
			msg := "Only a passkey can do this."
			if why != "" {
				msg += " " + why
			}
			if !rule.noPassword {
				h.auditTap(r, false, "dashboard.passkey_fallback", t, "fallback_off", nil)
			}
			writeError(w, http.StatusForbidden, msg)
		case !l.recent(time.Now()):
			askPassword(w)
		default:
			// The line and the ping come before the action: a person who did
			// not do it hears about it even if the action then fails.
			if err := h.auditTap(r, true, "dashboard.passkey_fallback", t, "", nil); err != nil {
				writeError(w, http.StatusInternalServerError, "The audit log can't be written, so nothing was done.")
				return
			}
			h.pingPasskey(r, l, "The password was used instead of a passkey to "+tapText(t)+".")
			pass(authFallback)
		}
	}
}

// tapText says in words what a tap or the password was used for: "show
// shop/petstore". Whether it then worked is in the action's own audit line.
func tapText(t tapTarget) string {
	what := map[string]string{
		"secret.show": "show %s", "secret.copy": "copy %s", "secret.add": "add the secret %s",
		"secret.details": "change the details of %s", "secret.replace": "change the value of %s",
		"change.approve": "approve the permission change %s", "passkey.remove": "remove a passkey",
		"settings.on": "switch on %s on the Settings page", "settings.off": "switch off %s on the Settings page",
	}[t.Action]
	if what == "" && strings.HasPrefix(t.Action, "request.") {
		what = "approve request %s (" + strings.TrimPrefix(t.Action, "request.") + ")"
	}
	if what == "" {
		what = t.Action + " %s"
	}
	if !strings.Contains(what, "%s") {
		return what
	}
	return fmt.Sprintf(what, t.What)
}

// writeTapOptions answers with what navigator.credentials.get needs for one tap.
func (h *Handler) writeTapOptions(w http.ResponseWriter, purpose string) {
	allow := []map[string]string{}
	st, _ := h.pkFile()
	for _, k := range st.List() {
		allow = append(allow, map[string]string{"type": "public-key", "id": b64.EncodeToString(k.ID)})
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"challenge":        b64.EncodeToString(h.pk.ch.New(purpose)),
		"rpId":             h.pk.rp.ID,
		"allowCredentials": allow,
		"userVerification": "required",
		"timeout":          int(passkey.ChallengeTTL / time.Millisecond),
	})
}

// checkTap checks the tap the form carries against a challenge issued for
// purpose, and saves the passkey's new counter. Allowed and refused taps are
// both audited.
func (h *Handler) checkTap(r *http.Request, l dashLogin, purpose string, t tapTarget) (passkey.Saved, error) {
	k, err := h.verifyAssertion(r, "pk_", h.pk.ch, purpose)
	meta := map[string]string{"dashboard.login": l.ID, "passkey.name": k.Name}
	if err != nil {
		h.auditTap(r, false, "dashboard.passkey", t, passkeyReason(err), meta)
		return k, err
	}
	if aerr := h.auditTap(r, true, "dashboard.passkey", t, "", meta); aerr != nil {
		return k, errAuditFailed
	}
	return k, nil
}

// tapKeyKey is the request context key of the credential ID a tap was made
// with, for adding a passkey: the one that allowed it must still be there.
type tapKeyKey struct{}

// errAuditFailed: the tap was good, but its audit line could not be written.
var errAuditFailed = errors.New("audit log write failed")

// verifyAssertion reads a passkey answer from the form fields named with
// prefix, takes its challenge for purpose from ch, checks it and saves the new
// counter. It returns the passkey used.
func (h *Handler) verifyAssertion(r *http.Request, prefix string, ch *passkey.Challenges, purpose string) (passkey.Saved, error) {
	a, sent, err := sentAssertion(r, prefix)
	if err != nil {
		return passkey.Saved{}, err
	}
	if !ch.Take(sent, purpose) {
		return passkey.Saved{}, passkey.ErrChallenge
	}
	st, _ := h.pkFile()
	if st == nil {
		return passkey.Saved{}, errNotHere
	}
	k, ok := st.Find(a.CredentialID)
	if !ok {
		return passkey.Saved{}, errNotHere
	}
	u, err := h.pk.rp.VerifyAssertion(sent, k.Credential(), a)
	if err != nil {
		return k, err
	}
	// The new counter must reach the disk: a lost one lets a copied key's
	// older count pass later.
	return k, st.Used(k.ID, k.PublicKey, u, time.Now())
}

// errNotHere is a passkey this dashboard does not know (removed, or another
// site's).
var errNotHere = errors.New("passkey: not registered here")

// auditTap writes the line for a tap, or for the password standing in for
// one. An allowed line that can't be written is returned: no line, no action.
func (h *Handler) auditTap(r *http.Request, allowed bool, action string, t tapTarget, reason string, meta map[string]string) error {
	if h.deps.Audit == nil {
		return nil
	}
	ip := extractClientIP(r)
	if meta == nil {
		meta = h.auditMeta(r)
		if l, ok := h.currentLogin(r); ok {
			meta["dashboard.login"] = l.ID
		}
	}
	meta["dashboard.action"] = t.Action
	if !allowed {
		if err := h.deps.Audit.LogDeniedWithMetadata("dashboard@"+ip, action, t.What, ip, reason, meta); err != nil {
			log.Printf("dashboard: audit write failed for a refused %s: %v", action, err)
		}
		return nil
	}
	if err := h.deps.Audit.LogAllowedWithMetadata("dashboard@"+ip, action, t.What, ip, meta); err != nil {
		log.Printf("dashboard: audit write failed for %s: %v", action, err)
		return err
	}
	return nil
}

// PasskeyNotifier pings the owner about passkeys: one added or removed, a
// one-time code made or used, the password used instead of a passkey.
// *api.Server implements it; a Notify without it pings nobody about these.
type PasskeyNotifier interface {
	// NotifyPasskey sends text, naming the login, device and address in c. It
	// must not wait for the ping.
	NotifyPasskey(text string, c settings.Change)
}

// pingPasskey sends a passkey ping, if there is somewhere to send it.
func (h *Handler) pingPasskey(r *http.Request, l dashLogin, text string) {
	n, ok := h.deps.Notify.(PasskeyNotifier)
	if !ok || !h.deps.Notify.NotifyConfigured() {
		return
	}
	n.NotifyPasskey(text, settings.Change{Text: text, Login: l.ID, Device: l.Device, IP: extractClientIP(r)})
}
