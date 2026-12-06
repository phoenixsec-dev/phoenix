package dashboard

// SPIKE (branch spike/passkeys, never merged as is): a passkey — fingerprint,
// face or device PIN — instead of typing the password again to show a secret
// value. Phoenix keeps only each passkey's public key (passkey package).
//
// The flow for one value: the page asks /dashboard/secrets/value/options for
// a challenge tied to this login and this secret; the browser
// has the phone sign it; /dashboard/secrets/value/passkey checks the signature
// and then runs the same handleSecretValue the password path runs, with the
// same audit line, policy checks and ping.

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/phoenixsec/phoenix/internal/fsutil"
	"github.com/phoenixsec/phoenix/internal/passkey"
)

// passkeyState is the dashboard's passkey setup. rp nil = passkeys off.
type passkeyState struct {
	rp      *passkey.RP
	store   *passkey.Store
	ch      *passkey.Challenges
	problem string // why passkeys are off although configured; "" = fine
}

// passkeyUserID is the WebAuthn user handle. The dashboard has one person
// today; with several, each gets a random one.
var passkeyUserID = []byte("phoenix-dashboard")

// passkeyRP checks dashboard.passkey_origin and returns the relying party.
// "" = passkeys off. Only https, or http on localhost for trying it out;
// never an IP address, which browsers refuse for passkeys.
func passkeyRP(origin string) (*passkey.RP, error) {
	if origin == "" {
		return nil, nil
	}
	u, err := url.Parse(origin)
	bad := func(why string) error {
		return fmt.Errorf("dashboard.passkey_origin: %s; it should look like https://phoenix.example.com", why)
	}
	if err != nil || u.Hostname() == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return nil, bad("not an address of the form scheme://host[:port]")
	}
	host := strings.ToLower(u.Hostname())
	if strings.Contains(host, ":") { // "host:443:8443"; IPv6 is refused below anyway
		return nil, bad("not an address of the form scheme://host[:port]")
	}
	port := u.Port()
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return nil, bad("the port is not a number from 1 to 65535")
		}
		// Browsers leave the default port out of an origin, so must we.
		if (u.Scheme == "https" && n == 443) || (u.Scheme == "http" && n == 80) {
			port = ""
		} else {
			port = strconv.Itoa(n)
		}
	}
	switch {
	case net.ParseIP(host) != nil:
		return nil, bad("passkeys need a host name, not an IP address")
	case u.Scheme == "http" && host != "localhost":
		return nil, bad("passkeys need https (plain http only on localhost)")
	case u.Scheme != "https" && u.Scheme != "http":
		return nil, bad("passkeys need https")
	}
	origin = u.Scheme + "://" + host
	if port != "" {
		origin += ":" + port
	}
	return &passkey.RP{ID: host, Origin: origin, UserID: passkeyUserID}, nil
}

// passkeyRoutes sets passkeys up and adds their routes. A passkey file that
// can't be read does not stop the server: passkeys stay off, the page says
// why, and the password works as before.
func (h *Handler) passkeyRoutes(origin string) error {
	rp, err := passkeyRP(origin)
	if err != nil {
		return err
	}
	h.pk.ch = passkey.NewChallenges()
	if rp != nil && h.deps.PasskeyPath != "" {
		st, err := passkey.OpenStore(h.deps.PasskeyPath)
		if err != nil {
			log.Printf("dashboard: passkeys off: %v", err)
			h.pk.problem = err.Error()
		} else {
			h.pk.rp, h.pk.store = rp, st
		}
	}
	post := func(path string, f http.HandlerFunc) {
		checked := h.requireAuth(f)
		h.mux.HandleFunc("POST "+path, func(w http.ResponseWriter, r *http.Request) {
			r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
			checked(w, r)
		})
	}
	h.mux.HandleFunc("GET /dashboard/passkeys", h.requireAuth(h.handlePasskeys))
	// Adding or removing a passkey needs the password typed lately, as every
	// other change to how the dashboard is unlocked does.
	post("/dashboard/passkeys/options", h.requireRecent(h.handlePasskeyAddOptions))
	post("/dashboard/passkeys/add", h.requireRecent(h.handlePasskeyAdd))
	post("/dashboard/passkeys/remove", h.requireRecent(h.handlePasskeyRemove))
	// Showing a value: the passkey replaces the recent password. Show only
	// in the spike; copy and the rest come with the build.
	post("/dashboard/secrets/value/options", h.findingOn(h.handleValueOptions))
	post("/dashboard/secrets/value/passkey", h.findingOn(h.requirePasskey(h.handleSecretValue)))
	return nil
}

// passkeyReady reports whether a passkey can be used on this page now: set
// up, at least one added, and the page opened at the configured address.
func (h *Handler) passkeyReady(r *http.Request) bool {
	return h.pk.store != nil && len(h.pk.store.List()) > 0 && h.atPasskeyOrigin(r)
}

// atPasskeyOrigin reports whether the page was opened at the address the
// passkeys belong to. Elsewhere (the IP address, another name) the browser
// would refuse, so the page says where to go instead.
func (h *Handler) atPasskeyOrigin(r *http.Request) bool {
	scheme := "http"
	if isTLS(r) {
		scheme = "https"
	}
	return h.pk.rp != nil && strings.EqualFold(scheme+"://"+canonicalAuthority(scheme, r.Host), h.pk.rp.Origin)
}

// passkeyRow is one line of the Passkeys page.
type passkeyRow struct {
	ID       string // hex, for the remove button
	Name     string
	Kind     string // what the authenticator last said about backups
	Added    time.Time
	LastUsed time.Time
}

// passkeyKind says whether a passkey would survive losing the device, going
// by what its authenticator last reported.
func passkeyKind(k passkey.Saved) string {
	switch {
	case k.BackedUp:
		return "Synced: backed up to the phone's account"
	case k.BackupEligible:
		return "Can sync, but not backed up yet"
	}
	return "This device only"
}

// handlePasskeys: GET /dashboard/passkeys lists the passkeys and adds new ones.
func (h *Handler) handlePasskeys(w http.ResponseWriter, r *http.Request) {
	var rows []passkeyRow
	if h.pk.store != nil {
		for _, k := range h.pk.store.List() {
			rows = append(rows, passkeyRow{ID: hex.EncodeToString(k.ID), Name: k.Name, Kind: passkeyKind(k), Added: k.Added, LastUsed: k.LastUsed})
		}
	}
	origin := ""
	if h.pk.rp != nil {
		origin = h.pk.rp.Origin
	}
	h.render(w, "passkeys.html", map[string]interface{}{
		"CSRF":     r.Header.Get("X-Csrf-Token"),
		"Active":   "more",
		"Off":      h.pk.rp == nil && h.pk.problem == "",
		"Problem":  h.pk.problem,
		"Origin":   origin,
		"Here":     h.atPasskeyOrigin(r),
		"Passkeys": rows,
		"Config":   h.configName(),
	})
}

// b64 is how binary fields travel between page and server.
var b64 = base64.RawURLEncoding

// handlePasskeyAddOptions: POST /dashboard/passkeys/options returns what
// navigator.credentials.create needs.
func (h *Handler) handlePasskeyAddOptions(w http.ResponseWriter, r *http.Request) {
	if !h.passkeysUsable(w, r) {
		return
	}
	l, _ := requestLogin(r)
	exclude := []map[string]string{}
	for _, k := range h.pk.store.List() {
		exclude = append(exclude, map[string]string{"type": "public-key", "id": b64.EncodeToString(k.ID)})
	}
	params := []map[string]interface{}{}
	for _, alg := range passkey.Algs {
		params = append(params, map[string]interface{}{"type": "public-key", "alg": alg})
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"challenge":          b64.EncodeToString(h.pk.ch.New("add:" + l.ID)),
		"rp":                 map[string]string{"id": h.pk.rp.ID, "name": "Phoenix"},
		"user":               map[string]string{"id": b64.EncodeToString(passkeyUserID), "name": "dashboard", "displayName": "Phoenix dashboard"},
		"pubKeyCredParams":   params,
		"excludeCredentials": exclude,
		// Required: a fingerprint, face or device PIN, never a bare touch.
		"authenticatorSelection": map[string]string{"residentKey": "preferred", "userVerification": "required"},
		"attestation":            "none",
		"timeout":                int(passkey.ChallengeTTL / time.Millisecond),
	})
}

// handlePasskeyAdd: POST /dashboard/passkeys/add with name, clientDataJSON
// and attestationObject saves a new passkey.
func (h *Handler) handlePasskeyAdd(w http.ResponseWriter, r *http.Request) {
	if !h.passkeysUsable(w, r) {
		return
	}
	l, _ := requestLogin(r)
	if h.deps.Audit == nil {
		writeError(w, http.StatusServiceUnavailable, "The audit log is off, so passkeys can't be changed.")
		return
	}
	name := strings.TrimSpace(r.PostFormValue("name"))
	if name == "" || utf8.RuneCountInString(name) > 40 {
		writeError(w, http.StatusBadRequest, "Give the passkey a short name, such as the phone it is on.")
		return
	}
	cd, err1 := b64.DecodeString(r.PostFormValue("clientDataJSON"))
	ao, err2 := b64.DecodeString(r.PostFormValue("attestationObject"))
	ch, err3 := sentChallenge(cd)
	if err := errors.Join(err1, err2, err3); err != nil {
		writeError(w, http.StatusBadRequest, "Bad request.")
		return
	}
	ip := extractClientIP(r)
	var c *passkey.Credential
	err := passkey.ErrChallenge
	if h.pk.ch.Take(ch, "add:"+l.ID) {
		c, err = h.pk.rp.VerifyRegistration(ch, cd, ao)
	}
	if err != nil {
		if aerr := h.deps.Audit.LogDeniedWithMetadata("dashboard@"+ip, "dashboard.passkey_add", name, ip, passkeyReason(err), h.auditMeta(r)); aerr != nil {
			log.Printf("dashboard: audit write failed for a refused passkey: %v", aerr)
		}
		writeError(w, http.StatusForbidden, "The passkey was not added: "+passkeyText(err))
		return
	}
	// The audit line comes first, as for a value: no line, no change.
	md := h.auditMeta(r, "passkey.backup_eligible", fmt.Sprint(c.BackupEligible), "passkey.backed_up", fmt.Sprint(c.BackedUp))
	if err := h.deps.Audit.LogAllowedWithMetadata("dashboard@"+ip, "dashboard.passkey_add", name, ip, md); err != nil {
		writeError(w, http.StatusInternalServerError, "The audit log can't be written, so the passkey was not added.")
		return
	}
	h.passkeySaved(w, h.pk.store.Add(c, name, time.Now()), "added", "dashboard.passkey_add", name, ip, r)
}

// passkeySaved answers an add or remove that was already logged. A failure
// gets its own audit line, so the log never shows a change that didn't
// happen without saying so.
func (h *Handler) passkeySaved(w http.ResponseWriter, err error, done, action, name, ip string, r *http.Request) {
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true})
	case errors.Is(err, fsutil.ErrDirSyncFailed):
		log.Printf("dashboard: passkey %s, but the disk did not confirm it: %v", done, err)
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true,
			"warning": "The passkey was " + done + ", but the disk did not confirm the save. After a power cut, check this page again."})
	default:
		log.Printf("dashboard: passkey not %s: %v", done, err)
		if aerr := h.deps.Audit.LogDeniedWithMetadata("dashboard@"+ip, action, name, ip, "save_failed", h.auditMeta(r)); aerr != nil {
			log.Printf("dashboard: audit write failed: passkey %q logged as %s but not saved: %v", name, done, aerr)
		}
		writeError(w, http.StatusInternalServerError, "The passkey was not "+done+": it could not be saved.")
	}
}

// handlePasskeyRemove: POST /dashboard/passkeys/remove with id (hex).
func (h *Handler) handlePasskeyRemove(w http.ResponseWriter, r *http.Request) {
	if !h.passkeysUsable(w, r) {
		return
	}
	if h.deps.Audit == nil {
		writeError(w, http.StatusServiceUnavailable, "The audit log is off, so passkeys can't be changed.")
		return
	}
	id, err := hex.DecodeString(r.PostFormValue("id"))
	k, ok := h.pk.store.Find(id)
	if err != nil || !ok {
		writeError(w, http.StatusNotFound, "There is no such passkey.")
		return
	}
	ip := extractClientIP(r)
	if err := h.deps.Audit.LogAllowedWithMetadata("dashboard@"+ip, "dashboard.passkey_remove", k.Name, ip, h.auditMeta(r)); err != nil {
		writeError(w, http.StatusInternalServerError, "The audit log can't be written, so the passkey was not removed.")
		return
	}
	h.passkeySaved(w, h.pk.store.Remove(id), "removed", "dashboard.passkey_remove", k.Name, ip, r)
}

// valuePurpose ties a challenge to one login and showing one secret. Each
// part goes in with its length, so no two different inputs give the same
// text, whatever a secret's name contains.
func valuePurpose(loginID, path string) string {
	return fmt.Sprintf("show:%d:%s:%d:%s", len(loginID), loginID, len(path), path)
}

// handleValueOptions: POST /dashboard/secrets/value/options with path and
// use returns what navigator.credentials.get needs to unlock that one value.
func (h *Handler) handleValueOptions(w http.ResponseWriter, r *http.Request) {
	if !h.passkeysUsable(w, r) {
		return
	}
	l, ok := h.currentLogin(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "You are signed out.")
		return
	}
	path := r.PostFormValue("path")
	if r.PostFormValue("use") != "show" || path == "" {
		writeError(w, http.StatusBadRequest, "Bad request.")
		return
	}
	allow := []map[string]string{}
	for _, k := range h.pk.store.List() {
		allow = append(allow, map[string]string{"type": "public-key", "id": b64.EncodeToString(k.ID)})
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"challenge":        b64.EncodeToString(h.pk.ch.New(valuePurpose(l.ID, path))),
		"rpId":             h.pk.rp.ID,
		"allowCredentials": allow,
		"userVerification": "required",
		"timeout":          int(passkey.ChallengeTTL / time.Millisecond),
	})
}

// requirePasskey lets a value request through when it carries a good passkey
// signature over a challenge issued for this login, secret and use. It stands
// in for requireRecent: the login goes along in the context the same way.
func (h *Handler) requirePasskey(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !h.passkeysUsable(w, r) {
			return
		}
		l, ok := h.currentLogin(r)
		if !ok {
			writeError(w, http.StatusUnauthorized, "You are signed out.")
			return
		}
		ip := extractClientIP(r)
		path := r.PostFormValue("path")
		if r.PostFormValue("use") != "show" {
			writeError(w, http.StatusBadRequest, "Bad request.")
			return
		}
		a, ch, err := sentAssertion(r)
		var k passkey.Saved
		if err == nil {
			err = passkey.ErrChallenge
			if h.pk.ch.Take(ch, valuePurpose(l.ID, path)) {
				err = errors.New("passkey: not registered here")
				if k, ok = h.pk.store.Find(a.CredentialID); ok {
					var u passkey.Use
					if u, err = h.pk.rp.VerifyAssertion(ch, k.Credential(), a); err == nil {
						// The new counter must reach the disk: a lost one lets a
						// copied key's older count pass later.
						err = h.pk.store.Used(k.ID, k.PublicKey, u, time.Now())
					}
				}
			}
		}
		meta := map[string]string{"dashboard.login": l.ID, "passkey.name": k.Name}
		if err != nil {
			if h.deps.Audit != nil {
				if aerr := h.deps.Audit.LogDeniedWithMetadata("dashboard@"+ip, "dashboard.passkey", path, ip, passkeyReason(err), meta); aerr != nil {
					log.Printf("dashboard: audit write failed for a refused passkey tap: %v", aerr)
				}
			}
			writeError(w, http.StatusForbidden, "The passkey was not accepted: "+passkeyText(err))
			return
		}
		if h.deps.Audit != nil {
			// The value itself is only sent after its own read_value line.
			if aerr := h.deps.Audit.LogAllowedWithMetadata("dashboard@"+ip, "dashboard.passkey", path, ip, meta); aerr != nil {
				log.Printf("dashboard: audit write failed for a passkey tap: %v", aerr)
			}
		}
		next(w, r.WithContext(context.WithValue(r.Context(), loginKey{}, l)))
	}
}

// passkeysUsable answers for the page when passkeys can't be used here.
func (h *Handler) passkeysUsable(w http.ResponseWriter, r *http.Request) bool {
	switch {
	case h.pk.store == nil:
		writeError(w, http.StatusServiceUnavailable, "Passkeys are off on this server.")
	case !h.atPasskeyOrigin(r):
		writeError(w, http.StatusConflict, "Passkeys work only at "+h.pk.rp.Origin+".")
	default:
		return true
	}
	return false
}

// sentChallenge reads the challenge the browser says it signed. It is only
// used to find the waiting challenge; the verifier checks it again.
func sentChallenge(clientDataJSON []byte) ([]byte, error) {
	var cd struct {
		Challenge string `json:"challenge"`
	}
	if err := json.Unmarshal(clientDataJSON, &cd); err != nil {
		return nil, err
	}
	return b64.DecodeString(cd.Challenge)
}

// sentAssertion reads a sign-in answer from the form.
func sentAssertion(r *http.Request) (passkey.Assertion, []byte, error) {
	var a passkey.Assertion
	var errs [4]error
	a.CredentialID, errs[0] = b64.DecodeString(r.PostFormValue("id"))
	a.ClientDataJSON, errs[1] = b64.DecodeString(r.PostFormValue("clientDataJSON"))
	a.AuthenticatorData, errs[2] = b64.DecodeString(r.PostFormValue("authenticatorData"))
	a.Signature, errs[3] = b64.DecodeString(r.PostFormValue("signature"))
	if uh := r.PostFormValue("userHandle"); uh != "" {
		var err error
		if a.UserHandle, err = b64.DecodeString(uh); err != nil {
			errs[0] = errors.Join(errs[0], err)
		}
	}
	if err := errors.Join(errs[:]...); err != nil {
		return a, nil, fmt.Errorf("%w: %v", passkey.ErrMalformed, err)
	}
	ch, err := sentChallenge(a.ClientDataJSON)
	if err != nil {
		return a, nil, fmt.Errorf("%w: %v", passkey.ErrMalformed, err)
	}
	return a, ch, nil
}

// passkeyReason is the audit reason for a refused passkey.
func passkeyReason(err error) string {
	for _, e := range []struct {
		err    error
		reason string
	}{
		{passkey.ErrChallenge, "challenge"}, {passkey.ErrOrigin, "origin"}, {passkey.ErrRPID, "rp_id"},
		{passkey.ErrNoUser, "no_user_verification"}, {passkey.ErrSignature, "signature"},
		{passkey.ErrCounter, "counter"}, {passkey.ErrMalformed, "malformed"}, {passkey.ErrUser, "user"},
	} {
		if errors.Is(err, e.err) {
			return e.reason
		}
	}
	return "refused"
}

// passkeyText is what the person reads about a refused passkey.
func passkeyText(err error) string {
	switch {
	case errors.Is(err, passkey.ErrChallenge):
		return "it took too long or was already used. Try again."
	case errors.Is(err, passkey.ErrNoUser):
		return "the phone did not check a fingerprint, face or PIN."
	case errors.Is(err, passkey.ErrCounter):
		return "this passkey may have been copied. Remove it on the Passkeys page and add it again."
	}
	return "try again, or use the password."
}
