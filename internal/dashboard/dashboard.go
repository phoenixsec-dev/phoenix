// Package dashboard implements a lightweight operator web UI for Phoenix.
// All templates, CSS, JS, and SVG are embedded via go:embed — no external deps.
package dashboard

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"io/fs"
	"log"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/phoenixsec/phoenix/internal/acl"
	"github.com/phoenixsec/phoenix/internal/audit"
	"github.com/phoenixsec/phoenix/internal/config"
	"github.com/phoenixsec/phoenix/internal/grant"
	"github.com/phoenixsec/phoenix/internal/machine"
	"github.com/phoenixsec/phoenix/internal/policy"
	"github.com/phoenixsec/phoenix/internal/recognize"
	"github.com/phoenixsec/phoenix/internal/session"
	"github.com/phoenixsec/phoenix/internal/settings"
	"github.com/phoenixsec/phoenix/internal/store"
	"github.com/phoenixsec/phoenix/internal/webpush"

	"golang.org/x/crypto/bcrypt"
)

// Login rate limiting — exponential backoff per IP.
const (
	loginMaxFailures = 5
	loginBaseDelay   = 1 * time.Second
	loginMaxDelay    = 60 * time.Second
	loginCleanupAge  = 10 * time.Minute
)

type loginRateEntry struct {
	failures  int
	blockedAt time.Time
}

type loginRateLimiter struct {
	mu      sync.Mutex
	entries map[string]*loginRateEntry
}

func newLoginRateLimiter() *loginRateLimiter {
	rl := &loginRateLimiter{entries: make(map[string]*loginRateEntry)}
	go rl.cleanupLoop()
	return rl
}

// admit lets one password attempt through for every key (an address, or a
// login), or says how long to wait. It counts the attempt as failed right
// away; recordSuccess takes that back. Checking and counting are one step, so
// parallel guesses cannot all get in before the first failure counts.
func (rl *loginRateLimiter) admit(keys ...string) error {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	for _, k := range keys {
		if err := rl.checkLocked(k); err != nil {
			return err
		}
	}
	for _, k := range keys {
		e, ok := rl.entries[k]
		if !ok {
			e = &loginRateEntry{}
			rl.entries[k] = e
		}
		e.failures++
		e.blockedAt = time.Now()
	}
	return nil
}

// checkLocked reports whether key must wait. Caller holds rl.mu.
func (rl *loginRateLimiter) checkLocked(ip string) error {
	e, ok := rl.entries[ip]
	if !ok || e.failures < loginMaxFailures {
		return nil
	}
	exp := e.failures - loginMaxFailures
	if exp > 6 {
		exp = 6
	}
	delay := loginBaseDelay * (1 << exp)
	if delay > loginMaxDelay {
		delay = loginMaxDelay
	}
	if time.Since(e.blockedAt) < delay {
		return fmt.Errorf("too many login attempts, retry in %s", (delay - time.Since(e.blockedAt)).Truncate(time.Second))
	}
	return nil
}

// recordSuccess clears the count for each key after a right password.
func (rl *loginRateLimiter) recordSuccess(keys ...string) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	for _, k := range keys {
		delete(rl.entries, k)
	}
}

func (rl *loginRateLimiter) cleanupLoop() {
	ticker := time.NewTicker(loginCleanupAge)
	defer ticker.Stop()
	for range ticker.C {
		rl.mu.Lock()
		cutoff := time.Now().Add(-loginCleanupAge)
		for ip, e := range rl.entries {
			if e.blockedAt.Before(cutoff) {
				delete(rl.entries, ip)
			}
		}
		rl.mu.Unlock()
	}
}

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static/*
var staticFS embed.FS

// Deps holds pointers to the stores the dashboard needs.
// The dashboard accesses these directly — it does not proxy through the HTTP API.
type Deps struct {
	Sessions     *session.Store
	SessionRoles map[string]config.RoleConfig
	AuditPath    string
	Backend      store.SecretBackend
	ACL          *acl.ACL
	Policy       *policy.Engine
	StartTime    time.Time
	Audit        *audit.Logger
	// Request-use grants (access.go). Both nil = the access request section
	// and grants page show "not configured".
	Grants *grant.Store
	Access AccessApprover
	// Changes answers requests to change permissions and rules; nil = none.
	Changes ChangeApprover
	// Machines says which identities without a token are used through a machine's
	// socket; nil = none.
	Machines *machine.Store
	// CallerRules say the same of identities used by a rule; nil = none.
	CallerRules *recognize.Store
	// Notify pings the owner when a value is shown or copied; nil = nobody is.
	Notify       RevealNotifier
	Push         *webpush.Service
	PushDisabled bool
	// Settings are the switches of the Settings page; nil = nothing switched off
	// and nothing to switch. Features is the list it shows.
	Settings *settings.Store
	Features func() settings.List
	// ConfigPath is named on pages that say which setting to change.
	ConfigPath string
	// PasskeyPath is the passkey file; "" = no passkeys (passkeys.go).
	// PasskeyCodePath is where phoenix-server --passkey-code leaves the
	// one-time code for adding one.
	PasskeyPath, PasskeyCodePath string
}

// Handler serves the dashboard web UI.
type Handler struct {
	deps       Deps
	tmpls      map[string]*template.Template
	cookieKey  []byte // 32 bytes, HMAC signing
	passwordH  []byte // bcrypt hash of the dashboard password
	sessionTTL time.Duration
	loginRL    *loginRateLimiter
	logins     *loginTable    // signed-in browsers (logins.go)
	reveal     bool           // the config lets secret values be shown (settings.go: showing)
	pingReveal bool           // the config lets that ping the owner (settings.go: pinging)
	settingsMu sync.Mutex     // one change on the Settings page at a time
	cards      cardCache      // drawn request cards (requests.go)
	trusted    []netip.Prefix // reverse proxies whose headers count (clientip.go)
	hints      proxyHints
	pk         passkeyState // passkeys.go
	pkFallback bool         // the config lets the password stand in for a passkey tap (tap.go)
	mux        *http.ServeMux
}

// cookiePayload is the signed cookie content.
type cookiePayload struct {
	Exp   int64  `json:"exp"`
	CSRF  string `json:"csrf"`
	Nonce string `json:"nonce"` // binds cookie to one entry in the login table
}

// New creates a dashboard handler from config and deps.
func New(cfg config.DashboardConfig, deps Deps) (*Handler, error) {
	// Generate cookie signing key
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("generating cookie key: %w", err)
	}

	h := &Handler{
		deps:       deps,
		cookieKey:  key,
		sessionTTL: 4 * time.Hour,
		loginRL:    newLoginRateLimiter(),
		logins:     newLoginTable(),
		reveal:     cfg.Reveal,
		pingReveal: cfg.NotifyOnRevealEnabled(),
		mux:        http.NewServeMux(),
	}

	trusted, err := cfg.TrustedProxyPrefixes()
	if err != nil {
		return nil, err
	}
	h.trusted = trusted

	// Parse session TTL
	if cfg.SessionTTL != "" {
		d, err := time.ParseDuration(cfg.SessionTTL)
		if err == nil {
			h.sessionTTL = d
		}
	}

	if cfg.PasswordHash != "" {
		h.passwordH = []byte(cfg.PasswordHash)
	}

	// Parse templates: each page gets its own template set so that
	// {{define "content"}} blocks don't collide across pages.
	funcMap := template.FuncMap{
		"truncate":  truncate,
		"localTime": localTime,
		"agoTime":   agoTime,
		"laterTime": laterTime,
		"fmtAgo":    fmtAgo,
		"ttlRemain": ttlRemain,
		"join":      strings.Join,
		"upper":     strings.ToUpper,
		"hasPrefix": strings.HasPrefix,
		"caller":    callerText,
	}

	pageTemplates := []string{
		"templates/audit.html",
		"templates/login.html",
		"templates/more.html",
		"templates/overview.html",
		"templates/passkeys.html",
		"templates/requests.html",
		"templates/roles.html",
		"templates/secret.html",
		"templates/secret_edit.html",
		"templates/secrets.html",
		"templates/sessions.html",
		"templates/settings.html",
	}
	h.tmpls = make(map[string]*template.Template, len(pageTemplates))
	for _, page := range pageTemplates {
		t, err := template.New("").Funcs(funcMap).ParseFS(templateFS, "templates/layout.html", page)
		if err != nil {
			return nil, fmt.Errorf("parsing template %s: %w", page, err)
		}
		// Key by filename: "approvals.html", "sessions.html", etc.
		name := page[len("templates/"):]
		h.tmpls[name] = t
	}

	// Static file server (strip /dashboard/static/ prefix)
	staticSub, _ := fs.Sub(staticFS, "static")
	staticHandler := http.FileServer(http.FS(staticSub))

	// Routes
	h.mux.HandleFunc("GET /dashboard/login", h.handleLoginPage)
	h.mux.HandleFunc("POST /dashboard/login", h.handleLogin)
	h.mux.HandleFunc("POST /dashboard/logout", h.requireAuth(h.handleLogout))
	h.mux.HandleFunc("GET /dashboard/", h.requireAuth(h.handleOverview))
	h.requestRoutes()
	h.changeRoutes()
	h.mux.HandleFunc("GET /dashboard/sessions", h.requireAuth(h.handleSessions))
	h.mux.HandleFunc("POST /dashboard/sessions/{id}/revoke", h.requireAuth(h.handleRevoke))
	h.mux.HandleFunc("POST /dashboard/logins/{id}/revoke", h.requireAuth(h.handleLoginRevoke))
	h.mux.HandleFunc("GET /dashboard/audit", h.requireAuth(h.handleAudit))
	h.mux.HandleFunc("GET /dashboard/roles", h.requireAuth(h.handleRoles))
	h.mux.HandleFunc("GET /dashboard/more", h.requireAuth(h.handleMore))
	h.mux.Handle("GET /dashboard/static/", http.StripPrefix("/dashboard/static/", staticHandler))
	h.appRoutes()
	h.secretRoutes()
	h.settingsRoutes()
	h.pushRoutes()
	if err := h.passkeyRoutes(cfg); err != nil {
		return nil, err
	}

	return h, nil
}

// ServeHTTP implements http.Handler.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	trusted := h.trusted
	if h.deps.Settings.Off(settings.TrustProxies) {
		trusted = nil // the Settings page took them back; no hint to list them again
	} else {
		h.hints.check(r, trusted)
	}
	r = withClient(r, trusted)
	setSecurityHeaders(w, r)
	if r.Method == http.MethodPost && !sameOrigin(r) {
		if h.deps.Audit != nil {
			h.deps.Audit.LogDenied("dashboard", "dashboard.csrf", r.URL.Path, extractClientIP(r), "cross_site_request")
		}
		http.Error(w, "This request came from another site", http.StatusForbidden)
		return
	}
	h.mux.ServeHTTP(w, r)
}

// --- Auth ---

func (h *Handler) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	h.render(w, "login.html", map[string]interface{}{
		"Error":   r.URL.Query().Get("error"),
		"Next":    safeNext(r.URL.Query().Get("next")),
		"Passkey": h.signInReady(r),
	})
}

func (h *Handler) handleLogin(w http.ResponseWriter, r *http.Request) {
	clientIP := extractClientIP(r)

	// Rate limit check
	if err := h.loginRL.admit(clientIP); err != nil {
		if h.deps.Audit != nil {
			h.deps.Audit.LogDenied("dashboard", "dashboard.login", "rate_limited", clientIP, err.Error())
		}
		http.Redirect(w, r, "/dashboard/login?error="+escapeFlash(err.Error())+nextParam(r), http.StatusSeeOther)
		return
	}

	credential := r.FormValue("credential")
	if !h.checkCredential(credential) {
		if h.deps.Audit != nil {
			h.deps.Audit.LogDenied("dashboard", "dashboard.login", "login", clientIP, "invalid_credentials")
		}
		http.Redirect(w, r, "/dashboard/login?error=invalid+credentials"+nextParam(r), http.StatusSeeOther)
		return
	}

	h.loginRL.recordSuccess(clientIP)
	if to, ok := h.mintDashboardSession(w, r, clientIP, "dashboard.login", true); ok {
		http.Redirect(w, r, to, http.StatusSeeOther)
	}
}

// mintDashboardSession creates a new dashboard cookie and records the login
// in the login table, signing out the least recently used one if at the cap.
// password says the password was typed for it (a passkey sign-in did not, so
// the password-only actions still ask for it). It returns where to go next;
// false means it already answered with an error.
func (h *Handler) mintDashboardSession(w http.ResponseWriter, r *http.Request, clientIP, auditAction string, password bool) (string, bool) {
	now := time.Now()
	nonce := randomHex(16)
	payload := cookiePayload{
		Exp:   now.Add(h.sessionTTL).Unix(),
		CSRF:  randomHex(16),
		Nonce: nonce,
	}
	cookie, err := h.signCookie(payload)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return "", false
	}

	h.setLoginCookie(w, r, cookie, h.sessionTTL)
	authAt, how := now, "password"
	if !password {
		authAt, how = time.Time{}, "passkey"
	}

	ua := r.UserAgent()
	if len(ua) > 256 {
		ua = ua[:256]
	}
	id := randomHex(8)
	evicted := h.logins.add(&dashLogin{
		ID:        id,
		nonce:     nonce,
		Device:    describeDevice(ua),
		UserAgent: ua,
		IP:        clientIP,
		Started:   now,
		authAt:    authAt,
		LastUsed:  now,
		Expires:   time.Unix(payload.Exp, 0),
	}, now)

	if h.deps.Audit != nil {
		h.deps.Audit.LogAllowedWithMetadata("dashboard@"+clientIP, auditAction, "login", clientIP, map[string]string{"dashboard.login": id, "dashboard.auth": how})
		if evicted != nil {
			h.deps.Audit.LogAllowed("dashboard@"+clientIP, "dashboard.login_evicted", evicted.ID, evicted.IP)
		}
	}

	to := "/dashboard/"
	if next := safeNext(r.FormValue("next")); next != "" {
		to = next
	}
	return to, true
}

// setLoginCookie sends a signed login cookie that lasts ttl.
func (h *Handler) setLoginCookie(w http.ResponseWriter, r *http.Request, cookie string, ttl time.Duration) {
	http.SetCookie(w, &http.Cookie{
		Name:     "phoenix_dash",
		Value:    cookie,
		Path:     "/dashboard/",
		HttpOnly: true,
		Secure:   isTLS(r),
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(ttl.Seconds()),
	})
}

// checkCredential verifies the dashboard password against its bcrypt hash.
func (h *Handler) checkCredential(credential string) bool {
	if h.passwordH == nil {
		return false
	}
	return bcrypt.CompareHashAndPassword(h.passwordH, []byte(credential)) == nil
}

func (h *Handler) handleLogout(w http.ResponseWriter, r *http.Request) {
	clientIP := extractClientIP(r)

	if p, err := h.verifyCookie(r); err == nil {
		h.logins.remove(p.Nonce)
	}

	http.SetCookie(w, &http.Cookie{
		Name:     "phoenix_dash",
		Value:    "",
		Path:     "/dashboard/",
		HttpOnly: true,
		MaxAge:   -1,
	})
	if h.deps.Audit != nil {
		h.deps.Audit.LogAllowed("dashboard@"+clientIP, "dashboard.logout", "logout", clientIP)
	}
	http.Redirect(w, r, "/dashboard/login", http.StatusSeeOther)
}

// requireAuth wraps a handler with cookie auth and CSRF validation for POST.
func (h *Handler) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		payload, err := h.verifyCookie(r)
		if err != nil {
			// Audit expired/invalid dashboard sessions (but not missing cookies —
			// those are just unauthenticated first visits, not security events).
			if h.deps.Audit != nil {
				if _, cookieErr := r.Cookie("phoenix_dash"); cookieErr == nil {
					// Cookie was present but invalid/expired
					clientIP := extractClientIP(r)
					h.deps.Audit.LogDenied("dashboard", "dashboard.auth", r.URL.Path, clientIP, err.Error())
				}
			}
			http.Redirect(w, r, loginPath(r), http.StatusSeeOther)
			return
		}

		// CSRF check on POST
		if r.Method == "POST" {
			formCSRF := r.FormValue("_csrf")
			if !hmac.Equal([]byte(payload.CSRF), []byte(formCSRF)) {
				if h.deps.Audit != nil {
					clientIP := extractClientIP(r)
					h.deps.Audit.LogDenied("dashboard", "dashboard.csrf", r.URL.Path, clientIP, "csrf_token_mismatch")
				}
				http.Error(w, "CSRF validation failed", http.StatusForbidden)
				return
			}
		}

		h.logins.touch(payload.Nonce, extractClientIP(r), time.Now())

		// Inject CSRF into request context via query param for templates
		r.Header.Set("X-Csrf-Token", payload.CSRF)
		next(w, r)
	}
}

func (h *Handler) signCookie(p cookiePayload) (string, error) {
	data, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, h.cookieKey)
	mac.Write(data)
	sig := hex.EncodeToString(mac.Sum(nil))
	return hex.EncodeToString(data) + "." + sig, nil
}

func (h *Handler) verifyCookie(r *http.Request) (*cookiePayload, error) {
	c, err := r.Cookie("phoenix_dash")
	if err != nil {
		return nil, err
	}

	parts := strings.SplitN(c.Value, ".", 2)
	if len(parts) != 2 {
		return nil, fmt.Errorf("invalid cookie format")
	}

	data, err := hex.DecodeString(parts[0])
	if err != nil {
		return nil, err
	}

	sig, err := hex.DecodeString(parts[1])
	if err != nil {
		return nil, err
	}

	mac := hmac.New(sha256.New, h.cookieKey)
	mac.Write(data)
	if !hmac.Equal(mac.Sum(nil), sig) {
		return nil, fmt.Errorf("invalid signature")
	}

	var p cookiePayload
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, err
	}

	if time.Now().Unix() > p.Exp {
		h.logins.remove(p.Nonce)
		return nil, fmt.Errorf("cookie expired")
	}

	// The login must still be in the table: logout, sign-out from the
	// Sessions page and the login cap all remove it.
	if !h.logins.valid(p.Nonce, time.Now()) {
		return nil, fmt.Errorf("signed out")
	}

	return &p, nil
}

// --- Page Handlers ---

func (h *Handler) handleOverview(w http.ResponseWriter, r *http.Request) {
	// Gather stats
	secretCount := 0
	if h.deps.Backend != nil {
		secretCount = h.deps.Backend.Count()
	}

	agentCount := 0
	if h.deps.ACL != nil {
		agentCount = len(h.deps.ACL.ListAgents())
	}

	activeSessionCount := 0
	if h.deps.Sessions != nil {
		activeSessionCount = h.deps.Sessions.ActiveCount()
	}

	// Request-use grants: pending count and degraded state.
	var accessHealth *grant.Health
	if h.deps.Grants != nil {
		hl := h.deps.Grants.Health()
		accessHealth = &hl
	}

	// Recent audit
	var recentAudit []audit.Entry
	if h.deps.AuditPath != "" {
		recentAudit, _ = audit.Query(h.deps.AuditPath, audit.QueryOptions{Limit: 10})
	}
	// Reverse for newest first
	for i, j := 0, len(recentAudit)-1; i < j; i, j = i+1, j-1 {
		recentAudit[i], recentAudit[j] = recentAudit[j], recentAudit[i]
	}

	h.render(w, "overview.html", map[string]interface{}{
		"CSRF":            r.Header.Get("X-Csrf-Token"),
		"Active":          "overview",
		"SecretCount":     secretCount,
		"AgentCount":      agentCount,
		"SessionCount":    activeSessionCount,
		"PendingAccess":   h.pendingAccessCount(),
		"AccessHealth":    accessHealth,
		"AccessOn":        h.accessEnabled() && h.deps.Access.AccessRequestSettings().Enabled,
		"Uptime":          fmtAgo(h.deps.StartTime),
		"RecentAudit":     recentAudit,
		"SessionsEnabled": h.deps.Sessions != nil,
	})
}

func (h *Handler) handleSessions(w http.ResponseWriter, r *http.Request) {
	var sessions []*session.Session
	if h.deps.Sessions != nil {
		sessions = h.deps.Sessions.List()
	}

	roleFilter := r.URL.Query().Get("role")
	agentFilter := r.URL.Query().Get("agent")

	if roleFilter != "" || agentFilter != "" {
		var filtered []*session.Session
		for _, s := range sessions {
			if roleFilter != "" && s.Role != roleFilter {
				continue
			}
			if agentFilter != "" && !strings.Contains(s.Agent, agentFilter) {
				continue
			}
			filtered = append(filtered, s)
		}
		sessions = filtered
	}

	sort.Slice(sessions, func(i, j int) bool {
		return sessions[i].CreatedAt.After(sessions[j].CreatedAt)
	})

	// Collect role names for filter dropdown
	var roleNames []string
	for name := range h.deps.SessionRoles {
		roleNames = append(roleNames, name)
	}
	sort.Strings(roleNames)

	currentLogin := ""
	if p, err := h.verifyCookie(r); err == nil {
		for _, l := range h.logins.list(time.Now()) {
			if l.nonce == p.Nonce {
				currentLogin = l.ID
			}
		}
	}

	h.render(w, "sessions.html", map[string]interface{}{
		"CSRF":         r.Header.Get("X-Csrf-Token"),
		"Active":       "sessions",
		"Logins":       h.logins.list(time.Now()),
		"MaxLogins":    maxDashboardLogins,
		"CurrentLogin": currentLogin,
		"Sessions":     sessions,
		"Roles":        roleNames,
		"RoleFilter":   roleFilter,
		"AgentFilter":  agentFilter,
		"Flash":        r.URL.Query().Get("flash"),
	})
}

func (h *Handler) handleRevoke(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if h.deps.Sessions == nil {
		http.Redirect(w, r, "/dashboard/sessions?flash=sessions+not+configured", http.StatusSeeOther)
		return
	}

	if err := h.deps.Sessions.Revoke(id); err != nil {
		http.Redirect(w, r, "/dashboard/sessions?flash="+escapeFlash(err.Error()), http.StatusSeeOther)
		return
	}

	clientIP := extractClientIP(r)
	if h.deps.Audit != nil {
		h.deps.Audit.LogAllowed("dashboard@"+clientIP, "session.revoke", id, clientIP)
	}

	http.Redirect(w, r, "/dashboard/sessions?flash=revoked+"+id, http.StatusSeeOther)
}

// handleLoginRevoke signs out one dashboard login from the Sessions page.
// Signing out your own login works like Logout.
func (h *Handler) handleLoginRevoke(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	own, _ := h.verifyCookie(r) // requireAuth already checked it
	l := h.logins.removeByID(id)
	if l == nil {
		http.Redirect(w, r, "/dashboard/sessions?flash=login+already+signed+out", http.StatusSeeOther)
		return
	}
	clientIP := extractClientIP(r)
	if h.deps.Audit != nil {
		h.deps.Audit.LogAllowed("dashboard@"+clientIP, "dashboard.login_revoke", id, clientIP)
	}
	if own != nil && own.Nonce == l.nonce {
		http.SetCookie(w, &http.Cookie{Name: "phoenix_dash", Value: "", Path: "/dashboard/", HttpOnly: true, MaxAge: -1})
		http.Redirect(w, r, "/dashboard/login", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/dashboard/sessions?flash=signed+out+"+escapeFlash(l.Device), http.StatusSeeOther)
}

func (h *Handler) handleAudit(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	agentFilter := q.Get("agent")
	statusFilter := q.Get("status")
	limitStr := q.Get("limit")

	limit := 50
	switch limitStr {
	case "100":
		limit = 100
	case "500":
		limit = 500
	}

	// Status is filtered inside the search, so a page of "denied" holds
	// `limit` denied entries rather than the denied ones among the newest
	// `limit` of everything.
	opts := audit.QueryOptions{
		Limit: limit, Agent: agentFilter, Status: statusFilter,
		Who: q.Get("who"), Host: q.Get("host"), Authority: q.Get("authority"),
	}
	if h.deps.ACL != nil && agentFilter != "" {
		opts.FormerAgents = h.deps.ACL.FormerNames(agentFilter)
	}
	var res audit.Result
	if h.deps.AuditPath != "" {
		res, _ = audit.Search(h.deps.AuditPath, opts)
	}
	entries := res.Entries

	// Reverse for newest first
	for i, j := 0, len(entries)-1; i < j; i, j = i+1, j-1 {
		entries[i], entries[j] = entries[j], entries[i]
	}

	h.render(w, "audit.html", map[string]interface{}{
		"CSRF":            r.Header.Get("X-Csrf-Token"),
		"Active":          "audit",
		"Entries":         entries,
		"AgentFilter":     agentFilter,
		"FormerAgents":    opts.FormerAgents,
		"WhoFilter":       opts.Who,
		"HostFilter":      opts.Host,
		"AuthorityFilter": opts.Authority,
		"StatusFilter":    statusFilter,
		"Limit":           limit,
		"Truncated":       res.Truncated,
		"ScanMB":          audit.DefaultMaxScanBytes >> 20,
	})
}

func (h *Handler) handleRoles(w http.ResponseWriter, r *http.Request) {
	// Build ordered role list
	type roleDisplay struct {
		Name   string
		Config config.RoleConfig
	}
	var roles []roleDisplay
	for name, cfg := range h.deps.SessionRoles {
		roles = append(roles, roleDisplay{Name: name, Config: cfg})
	}
	sort.Slice(roles, func(i, j int) bool {
		return roles[i].Name < roles[j].Name
	})

	h.render(w, "roles.html", map[string]interface{}{
		"CSRF":   r.Header.Get("X-Csrf-Token"),
		"Active": "roles",
		"Roles":  roles,
	})
}

// --- Rendering ---

func (h *Handler) render(w http.ResponseWriter, name string, data map[string]interface{}) {
	// Count pending access requests for the nav badge
	data["PendingCount"] = h.pendingAccessCount()
	t, ok := h.tmpls[name]
	if !ok {
		log.Printf("dashboard: unknown template %q", name)
		http.Error(w, "template error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := t.ExecuteTemplate(w, name, data); err != nil {
		log.Printf("dashboard: template error: %v", err)
		http.Error(w, "template error", http.StatusInternalServerError)
	}
}

// --- Helpers ---

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// localTime writes a time for a person to read: a <time> element that
// localtime.js turns into the viewer's own zone, with UTC until it has.
// A zero time is "-".
func localTime(t time.Time) template.HTML {
	return timeElement(t, "", time.Time{})
}

// agoTime is localTime that also says how long ago, on a second line.
func agoTime(t time.Time) template.HTML {
	return timeElement(t, "ago", time.Time{})
}

// laterTime is localTime for a time that follows another one on the same
// line: on the same day as before it shows only the clock ("asked today
// 2:14 PM, answered 2:20 PM").
func laterTime(t, before time.Time) template.HTML {
	return timeElement(t, "", before)
}

// timeElement builds the element for the three above. Every part of it is a
// formatted time or a fixed word, so nothing needs escaping.
func timeElement(t time.Time, kind string, after time.Time) template.HTML {
	if t.IsZero() {
		return "-"
	}
	t = t.UTC()
	attrs := `datetime="` + t.Format(time.RFC3339) + `" data-local="` + kind + `"`
	if !after.IsZero() {
		attrs += ` data-after="` + after.UTC().Format(time.RFC3339) + `"`
	}
	return template.HTML("<time " + attrs + ">" + t.Format("2006-01-02 15:04 UTC") + "</time>")
}

func fmtAgo(t time.Time) string {
	d := time.Since(t)
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh %dm", int(d.Hours()), int(d.Minutes())%60)
	default:
		return fmt.Sprintf("%dd %dh", int(d.Hours())/24, int(d.Hours())%24)
	}
}

func ttlRemain(t time.Time) string {
	d := time.Until(t)
	if d <= 0 {
		return "expired"
	}
	if d < time.Minute {
		return fmt.Sprintf("%ds", int(d.Seconds()))
	}
	if d < time.Hour {
		return fmt.Sprintf("%dm %ds", int(d.Minutes()), int(d.Seconds())%60)
	}
	return fmt.Sprintf("%dh %dm", int(d.Hours()), int(d.Minutes())%60)
}

func escapeFlash(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, " ", "+"), "&", "%26")
}
