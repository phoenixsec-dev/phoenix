package dashboard

// Passkeys on the dashboard (docs/passkeys.md): a key kept by a phone or
// computer, unlocked with a fingerprint, face or device PIN. Phoenix keeps
// only each passkey's public half (passkey package).
//
// This file is the Passkeys page (list, add, remove), signing in with a
// passkey, and the one-time code. The tap that guards each protected action
// is in tap.go.

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/phoenixsec/phoenix/internal/config"
	"github.com/phoenixsec/phoenix/internal/fsutil"
	"github.com/phoenixsec/phoenix/internal/passkey"
	"github.com/phoenixsec/phoenix/internal/settings"
)

// passkeyState is the dashboard's passkey setup. rp nil = passkeys off.
type passkeyState struct {
	rp       *passkey.RP
	store    *passkey.Store      // nil while the file can't be read
	ch       *passkey.Challenges // taps and adding, for signed-in pages
	signIn   *passkey.Challenges // the sign-in page's, apart so it can't crowd out the others
	problem  string              // why the passkey file can't be read; "" = fine
	codePath string              // the one-time code file

	mu       sync.Mutex   // one add at a time; guards seenCode
	fileMu   sync.RWMutex // guards store and problem, which the code may replace
	seenCode string       // the hash of the last code the watcher logged
}

// passkeyUserID is the WebAuthn user handle of the one dashboard person. It is
// stored with each passkey, so the file can hold several people later.
var passkeyUserID = []byte("phoenix-dashboard")

// codeWatchEvery is how often the server looks for a new one-time code, to log
// and ping that one was made even if it is never typed.
const codeWatchEvery = 15 * time.Second

// passkeyRoutes sets passkeys up and adds their routes. A passkey file that
// can't be read does not stop the server: the page says why, and the
// protected actions follow passkeysInForce.
func (h *Handler) passkeyRoutes(cfg config.DashboardConfig) error {
	origin, host, err := cfg.PasskeyOriginParts()
	if err != nil {
		return err
	}
	h.pkFallback = cfg.PasskeyFallbackAllowed()
	h.pk.ch, h.pk.signIn = passkey.NewChallenges(), passkey.NewChallenges()
	if origin != "" && h.deps.PasskeyPath != "" {
		h.pk.rp = &passkey.RP{ID: host, Origin: origin, UserID: passkeyUserID}
		h.pk.codePath = h.deps.PasskeyCodePath
		st, err := passkey.OpenStore(h.deps.PasskeyPath)
		if err != nil {
			log.Printf("dashboard: passkey file can't be read: %v", err)
			h.pk.problem = strings.TrimPrefix(err.Error(), "passkey file: ")
		} else {
			h.pk.store = st
			// A settings file rewritten since (or damaged) may have lost the
			// switch; the passkeys themselves say it was set.
			if len(st.List()) > 0 && !h.deps.Settings.On(settings.PasskeysRequired) && h.deps.Settings.Problem() == "" {
				if err := h.deps.Settings.Set(settings.PasskeysRequired, true); err != nil && !errors.Is(err, fsutil.ErrDirSyncFailed) {
					log.Printf("dashboard: saving that passkeys are required: %v", err)
				}
			}
		}
		if h.pk.codePath != "" {
			if info, err := passkey.ReadCode(h.pk.codePath); err == nil {
				h.pk.seenCode = info.Hash // made before this start: logged at its first use
			}
			go h.watchCode()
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
	// Adding needs the one-time code or a tap of a passkey you already have,
	// never the password alone.
	post("/dashboard/passkeys/options", h.handlePasskeyAddOptions)
	post("/dashboard/passkeys/add", h.handlePasskeyAdd)
	post("/dashboard/passkeys/remove", h.requireTap(tapRule{target: func(r *http.Request) (tapTarget, bool) {
		return tapTarget{Action: "passkey.remove", What: r.PostFormValue("id")}, true
	}}, h.handlePasskeyRemove))
	// Signing in: no login yet, so no CSRF token; ServeHTTP's same-origin
	// check covers these POSTs as it covers the password's.
	signIn := func(path string, f http.HandlerFunc) {
		h.mux.HandleFunc("POST "+path, func(w http.ResponseWriter, r *http.Request) {
			r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
			f(w, r)
		})
	}
	signIn("/dashboard/login/passkey/options", h.handleSignInOptions)
	signIn("/dashboard/login/passkey", h.handleSignInPasskey)
	return nil
}

// pkFile returns the passkey file in use, and why it can't be read.
func (h *Handler) pkFile() (*passkey.Store, string) {
	h.pk.fileMu.RLock()
	defer h.pk.fileMu.RUnlock()
	return h.pk.store, h.pk.problem
}

// signInReady reports whether the sign-in page can offer a passkey here.
func (h *Handler) signInReady(r *http.Request) bool {
	st, _ := h.pkFile()
	return st != nil && len(st.List()) > 0 && h.atPasskeyOrigin(r)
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
		return "Synced: backed up"
	case k.BackupEligible:
		return "Can sync, but not backed up yet"
	}
	return "This device only"
}

// handlePasskeys: GET /dashboard/passkeys lists the passkeys and adds new ones.
func (h *Handler) handlePasskeys(w http.ResponseWriter, r *http.Request) {
	var rows []passkeyRow
	st, problem := h.pkFile()
	if st != nil {
		for _, k := range st.List() {
			rows = append(rows, passkeyRow{ID: hex.EncodeToString(k.ID), Name: k.Name, Kind: passkeyKind(k), Added: k.Added, LastUsed: k.LastUsed})
		}
	}
	origin := ""
	if h.pk.rp != nil {
		origin = h.pk.rp.Origin
	}
	h.render(w, "passkeys.html", map[string]interface{}{
		"CSRF":     r.Header.Get("X-Csrf-Token"),
		"Active":   "passkeys",
		"Off":      h.pk.rp == nil,
		"Problem":  problem,
		"Origin":   origin,
		"Here":     h.atPasskeyOrigin(r),
		"Passkeys": rows,
		"Config":   h.configName(),
		"InForce":  h.passkeysInForce(),
		"Fallback": h.fallbackOn(),
		"IPOnly":   h.pk.rp == nil && isIPHost(r.Host),
	})
}

// isIPHost reports whether a Host header is an IP address, where passkeys
// never work.
func isIPHost(hostport string) bool {
	host := hostport
	if i := strings.LastIndex(host, ":"); i >= 0 && !strings.HasSuffix(host, "]") {
		host = host[:i]
	}
	host = strings.Trim(host, "[]")
	return host != "" && strings.Trim(host, "0123456789.") == "" || strings.Contains(host, ":")
}

// b64 is how binary fields travel between page and server.
var b64 = base64.RawURLEncoding

// addPurpose ties a creation challenge to a login and how adding was allowed
// ("tap", or "code:" and the code's hash).
func addPurpose(loginID, how string) string {
	return fmt.Sprintf("add:%d:%s:%s", len(loginID), loginID, how)
}

// handlePasskeyAddOptions: POST /dashboard/passkeys/options returns what
// navigator.credentials.create needs. With "code": the one-time code. Without:
// a tap of a passkey already added, as for any protected action.
func (h *Handler) handlePasskeyAddOptions(w http.ResponseWriter, r *http.Request) {
	if h.pk.rp == nil {
		writeError(w, http.StatusServiceUnavailable, "Passkeys are off on this server.")
		return
	}
	if !h.atPasskeyOrigin(r) {
		writeError(w, http.StatusConflict, "Passkeys work only at "+h.pk.rp.Origin+".")
		return
	}
	l, ok := h.currentLogin(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "You are signed out.")
		return
	}
	if code := r.PostFormValue("code"); code != "" {
		info, ok := h.checkCode(w, r, l, code)
		if !ok {
			return
		}
		h.writeAddOptions(w, addPurpose(l.ID, "code:"+info.Hash))
		return
	}
	// Never the password alone, and never just being signed in: without a
	// passkey to tap, only the code adds one.
	if st, _ := h.pkFile(); st == nil || len(st.List()) == 0 || !h.passkeysInForce() {
		writeError(w, http.StatusForbidden, "The first passkey needs a one-time code from the server's owner: phoenix-server --passkey-code.")
		return
	}
	h.requireTap(tapRule{noPassword: true, target: func(*http.Request) (tapTarget, bool) {
		return tapTarget{Action: "passkey.add"}, true
	}}, func(w http.ResponseWriter, r *http.Request) {
		h.writeAddOptions(w, addPurpose(l.ID, "tap"))
	})(w, r)
}

// writeAddOptions answers with what navigator.credentials.create needs.
func (h *Handler) writeAddOptions(w http.ResponseWriter, purpose string) {
	exclude := []map[string]string{}
	if st, _ := h.pkFile(); st != nil {
		for _, k := range st.List() {
			exclude = append(exclude, map[string]string{"type": "public-key", "id": b64.EncodeToString(k.ID)})
		}
	}
	params := []map[string]interface{}{}
	for _, alg := range passkey.Algs {
		params = append(params, map[string]interface{}{"type": "public-key", "alg": alg})
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"challenge":          b64.EncodeToString(h.pk.ch.New(purpose)),
		"rp":                 map[string]string{"id": h.pk.rp.ID, "name": "Phoenix"},
		"user":               map[string]string{"id": b64.EncodeToString(passkeyUserID), "name": "dashboard", "displayName": "Phoenix dashboard"},
		"pubKeyCredParams":   params,
		"excludeCredentials": exclude,
		// Required: a fingerprint, face or device PIN, never a bare touch.
		// A passkey the phone keeps for sign-in, where it can.
		"authenticatorSelection": map[string]string{"residentKey": "preferred", "userVerification": "required"},
		"attestation":            "none",
		"timeout":                int(passkey.ChallengeTTL / time.Millisecond),
	})
}

// checkCode checks a typed one-time code, counted against the same limit as
// wrong passwords. It answers for the page when the code is no good.
func (h *Handler) checkCode(w http.ResponseWriter, r *http.Request, l dashLogin, code string) (passkey.CodeInfo, bool) {
	ip := extractClientIP(r)
	keys := []string{ip, "login:" + l.ID}
	meta := map[string]string{"dashboard.login": l.ID}
	if err := h.loginRL.admit(keys...); err != nil {
		h.auditCode(false, "rate_limited", ip, meta)
		writeError(w, http.StatusTooManyRequests, "Too many wrong codes. Wait a minute and try again.")
		return passkey.CodeInfo{}, false
	}
	info, err := passkey.CheckCode(h.pk.codePath, code, time.Now())
	if err != nil {
		reason := "wrong"
		switch {
		case errors.Is(err, passkey.ErrNoCode):
			reason = "none"
		case errors.Is(err, passkey.ErrCodeExpired):
			reason = "expired"
		case !errors.Is(err, passkey.ErrCodeWrong):
			reason, err = "unreadable", errors.New("the code file can't be read; make a new code")
			log.Printf("dashboard: %v", err)
		}
		h.auditCode(false, reason, ip, meta)
		writeError(w, http.StatusForbidden, upperFirst(err.Error())+".")
		return passkey.CodeInfo{}, false
	}
	h.loginRL.recordSuccess(keys...)
	h.noteCode(info)
	return info, true
}

// upperFirst starts a sentence.
func upperFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// auditCode logs a typed one-time code that was refused.
func (h *Handler) auditCode(allowed bool, reason, ip string, meta map[string]string) {
	if h.deps.Audit == nil || allowed {
		return
	}
	if err := h.deps.Audit.LogDeniedWithMetadata("dashboard@"+ip, "dashboard.passkey_code", "use", ip, reason, meta); err != nil {
		log.Printf("dashboard: audit write failed for a refused one-time code: %v", err)
	}
}

// watchCode logs and pings each new one-time code soon after it was made,
// so a code nobody asked for is noticed even if it is never typed.
func (h *Handler) watchCode() {
	t := time.NewTicker(codeWatchEvery)
	defer t.Stop()
	for range t.C {
		if info, err := passkey.ReadCode(h.pk.codePath); err == nil {
			h.noteCode(info)
		}
	}
}

// noteCode logs and pings a one-time code the first time the server sees it.
func (h *Handler) noteCode(info passkey.CodeInfo) {
	h.pk.mu.Lock()
	seen := h.pk.seenCode == info.Hash
	h.pk.seenCode = info.Hash
	h.pk.mu.Unlock()
	if seen {
		return
	}
	if h.deps.Audit != nil {
		md := map[string]string{"passkey_code.by": info.By, "passkey_code.expires": info.Expires.UTC().Format(time.RFC3339)}
		if err := h.deps.Audit.LogAllowedWithMetadata("server", "dashboard.passkey_code", "made", "", md); err != nil {
			log.Printf("dashboard: audit write failed for a new one-time code: %v", err)
		}
	}
	if n, ok := h.deps.Notify.(PasskeyNotifier); ok && h.deps.Notify.NotifyConfigured() {
		text := "A one-time code for adding a passkey was made on the server (by " + info.By + "). It works until " + info.Expires.UTC().Format("15:04 UTC") + "."
		n.NotifyPasskey(text, settings.Change{Text: text})
	}
}

// handlePasskeyAdd: POST /dashboard/passkeys/add with name, clientDataJSON,
// attestationObject and, when adding with it, the one-time code.
func (h *Handler) handlePasskeyAdd(w http.ResponseWriter, r *http.Request) {
	if h.pk.rp == nil {
		writeError(w, http.StatusServiceUnavailable, "Passkeys are off on this server.")
		return
	}
	if !h.atPasskeyOrigin(r) {
		writeError(w, http.StatusConflict, "Passkeys work only at "+h.pk.rp.Origin+".")
		return
	}
	l, ok := h.currentLogin(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "You are signed out.")
		return
	}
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
	meta := map[string]string{"dashboard.login": l.ID}
	// How adding was allowed decides which challenge it may answer.
	how, code := "tap", passkey.CodeInfo{}
	if typed := r.PostFormValue("code"); typed != "" {
		var ok bool
		if code, ok = h.checkCode(w, r, l, typed); !ok {
			return
		}
		how = "code:" + code.Hash
		meta["dashboard.auth"] = "one_time_code"
	} else {
		meta["dashboard.auth"] = string(authPasskey)
	}
	var c *passkey.Credential
	err := passkey.ErrChallenge
	if h.pk.ch.Take(ch, addPurpose(l.ID, how)) {
		c, err = h.pk.rp.VerifyRegistration(ch, cd, ao)
	}
	if err != nil {
		if aerr := h.deps.Audit.LogDeniedWithMetadata("dashboard@"+ip, "dashboard.passkey_add", name, ip, passkeyReason(err), meta); aerr != nil {
			log.Printf("dashboard: audit write failed for a refused passkey: %v", aerr)
		}
		writeError(w, http.StatusForbidden, "The passkey was not added: "+passkeyText(err))
		return
	}
	c.UserID = passkeyUserID

	h.pk.mu.Lock()
	defer h.pk.mu.Unlock()
	st, _ := h.pkFile()
	fresh := st == nil
	if fresh {
		// Only the code gets past a file that can't be read: it is put aside
		// and a new one started, which this passkey is the first of.
		if code.Hash == "" {
			writeError(w, http.StatusConflict, "The passkey file can't be read. Add a passkey with a one-time code from the server's owner.")
			return
		}
		var aside string
		var err error
		if st, aside, err = h.startOverPasskeys(); err != nil {
			log.Printf("dashboard: starting a new passkey file: %v", err)
			writeError(w, http.StatusInternalServerError, "The passkey was not added: the old passkey file could not be put aside.")
			return
		}
		meta["passkey.old_file"] = aside
	}
	// "Required" is saved before the passkey: a crash between the two leaves
	// it required with no passkey, which the code fixes, never the other way.
	if err := h.deps.Settings.Set(settings.PasskeysRequired, true); err != nil && !errors.Is(err, fsutil.ErrDirSyncFailed) && h.deps.Settings != nil {
		log.Printf("dashboard: saving that passkeys are required: %v", err)
		writeError(w, http.StatusInternalServerError, "The passkey was not added: the settings file could not be saved.")
		return
	}
	// The audit line comes first, as for a value: no line, no change.
	md := map[string]string{"passkey.backup_eligible": fmt.Sprint(c.BackupEligible), "passkey.backed_up": fmt.Sprint(c.BackedUp)}
	for k, v := range meta {
		md[k] = v
	}
	if err := h.deps.Audit.LogAllowedWithMetadata("dashboard@"+ip, "dashboard.passkey_add", name, ip, md); err != nil {
		writeError(w, http.StatusInternalServerError, "The audit log can't be written, so the passkey was not added.")
		return
	}
	err = st.Add(c, name, time.Now())
	if fresh && (err == nil || errors.Is(err, fsutil.ErrDirSyncFailed)) {
		h.pk.fileMu.Lock()
		h.pk.store, h.pk.problem = st, ""
		h.pk.fileMu.Unlock()
	}
	if err == nil || errors.Is(err, fsutil.ErrDirSyncFailed) {
		if code.Hash != "" {
			if rerr := passkey.RemoveCode(h.pk.codePath, code.Hash); rerr != nil {
				log.Printf("dashboard: removing the used one-time code: %v", rerr)
			}
			h.deps.Audit.LogAllowedWithMetadata("dashboard@"+ip, "dashboard.passkey_code", "used", ip, meta)
		}
		h.pingPasskey(r, l, "A passkey was added on the dashboard: "+name+".")
	}
	h.passkeySaved(w, err, "added", "dashboard.passkey_add", name, ip, r)
}

// startOverPasskeys puts a passkey file that can't be read aside, under the
// quarantine name the other data files use, and opens a new empty one. Called
// with pk.mu held.
func (h *Handler) startOverPasskeys() (*passkey.Store, string, error) {
	path := fsutil.RealPath(h.deps.PasskeyPath)
	aside := fmt.Sprintf("%s.corrupt-%d", path, time.Now().Unix())
	if err := os.Rename(path, aside); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, "", err
	}
	st, err := passkey.OpenStore(h.deps.PasskeyPath)
	if err != nil {
		return nil, "", err
	}
	return st, aside, nil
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
		writeError(w, http.StatusInternalServerError, "The passkey was not "+done+": "+err.Error()+".")
	}
}

// handlePasskeyRemove: POST /dashboard/passkeys/remove with id (hex). The last
// one stays: with none, only the one-time code gets back in.
func (h *Handler) handlePasskeyRemove(w http.ResponseWriter, r *http.Request) {
	st, _ := h.pkFile()
	if st == nil {
		writeError(w, http.StatusServiceUnavailable, "Passkeys are off on this server.")
		return
	}
	if h.deps.Audit == nil {
		writeError(w, http.StatusServiceUnavailable, "The audit log is off, so passkeys can't be changed.")
		return
	}
	id, err := hex.DecodeString(r.PostFormValue("id"))
	k, ok := st.Find(id)
	if err != nil || !ok {
		writeError(w, http.StatusNotFound, "There is no such passkey.")
		return
	}
	if len(st.List()) == 1 {
		writeError(w, http.StatusConflict, "This is the last passkey. Add another first: with none left, only a one-time code from the server's owner gets back in.")
		return
	}
	ip := extractClientIP(r)
	if err := h.deps.Audit.LogAllowedWithMetadata("dashboard@"+ip, "dashboard.passkey_remove", k.Name, ip, h.auditMeta(r)); err != nil {
		writeError(w, http.StatusInternalServerError, "The audit log can't be written, so the passkey was not removed.")
		return
	}
	err = st.Remove(id)
	if l, ok := requestLogin(r); ok && (err == nil || errors.Is(err, fsutil.ErrDirSyncFailed)) {
		h.pingPasskey(r, l, "A passkey was removed on the dashboard: "+k.Name+".")
	}
	h.passkeySaved(w, err, "removed", "dashboard.passkey_remove", k.Name, ip, r)
}

// signInPurpose is the purpose of a sign-in challenge: no login yet.
const signInPurpose = "signin"

// handleSignInOptions: POST /dashboard/login/passkey/options returns what
// navigator.credentials.get needs to sign in.
func (h *Handler) handleSignInOptions(w http.ResponseWriter, r *http.Request) {
	if !h.signInReady(r) {
		writeError(w, http.StatusConflict, "Sign in with the password here.")
		return
	}
	allow := []map[string]string{}
	st, _ := h.pkFile()
	for _, k := range st.List() {
		allow = append(allow, map[string]string{"type": "public-key", "id": b64.EncodeToString(k.ID)})
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"challenge":        b64.EncodeToString(h.pk.signIn.New(signInPurpose)),
		"rpId":             h.pk.rp.ID,
		"allowCredentials": allow,
		"userVerification": "required",
		"timeout":          int(passkey.ChallengeTTL / time.Millisecond),
	})
}

// handleSignInPasskey: POST /dashboard/login/passkey with a passkey answer
// (id, clientDataJSON, authenticatorData, signature, userHandle) and next.
// It signs in like the password does, without counting as the password typed.
func (h *Handler) handleSignInPasskey(w http.ResponseWriter, r *http.Request) {
	ip := extractClientIP(r)
	if !h.signInReady(r) {
		writeError(w, http.StatusConflict, "Sign in with the password here.")
		return
	}
	if err := h.loginRL.admit(ip); err != nil {
		if h.deps.Audit != nil {
			h.deps.Audit.LogDenied("dashboard", "dashboard.login", "rate_limited", ip, err.Error())
		}
		writeError(w, http.StatusTooManyRequests, "Too many tries. Wait a minute and try again.")
		return
	}
	k, err := h.verifyAssertion(r, "", h.pk.signIn, signInPurpose)
	if err != nil {
		if h.deps.Audit != nil {
			h.deps.Audit.LogDeniedWithMetadata("dashboard", "dashboard.login", "login", ip, "passkey_"+passkeyReason(err), map[string]string{"dashboard.auth": "passkey", "passkey.name": k.Name})
		}
		writeError(w, http.StatusForbidden, "The passkey was not accepted: "+passkeyText(err))
		return
	}
	h.loginRL.recordSuccess(ip)
	rec := &jsonRedirect{header: http.Header{}}
	to, ok := h.mintDashboardSession(rec, r, ip, "dashboard.login", false)
	for _, c := range rec.header.Values("Set-Cookie") {
		w.Header().Add("Set-Cookie", c)
	}
	if !ok {
		writeError(w, http.StatusInternalServerError, "Something went wrong.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"next": to})
}

// jsonRedirect catches the cookie mintDashboardSession sets, so a sign-in
// that answers JSON can pass it on.
type jsonRedirect struct{ header http.Header }

func (j *jsonRedirect) Header() http.Header         { return j.header }
func (j *jsonRedirect) Write(b []byte) (int, error) { return len(b), nil }
func (j *jsonRedirect) WriteHeader(int)             {}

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

// sentAssertion reads a passkey answer from the form fields named with prefix.
func sentAssertion(r *http.Request, prefix string) (passkey.Assertion, []byte, error) {
	var a passkey.Assertion
	var errs [4]error
	a.CredentialID, errs[0] = b64.DecodeString(r.PostFormValue(prefix + "id"))
	a.ClientDataJSON, errs[1] = b64.DecodeString(r.PostFormValue(prefix + "clientDataJSON"))
	a.AuthenticatorData, errs[2] = b64.DecodeString(r.PostFormValue(prefix + "authenticatorData"))
	a.Signature, errs[3] = b64.DecodeString(r.PostFormValue(prefix + "signature"))
	if uh := r.PostFormValue(prefix + "userHandle"); uh != "" {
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
		{errNotHere, "unknown_passkey"},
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
	case errors.Is(err, errNotHere):
		return "this passkey is not added here."
	}
	return "try again."
}
