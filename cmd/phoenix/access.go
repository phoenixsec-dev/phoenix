package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Request-use grants on the CLI (plan section 12): an agent asks a human for
// temporary use of exact secret paths, an approver decides, and the agent
// uses the grant through phoenix exec. Everything here runs on the agent's
// own identity (its token or socket): the server
// refuses session tokens for requests and grants. All text that came from
// the server is passed through cleanServerText before it is printed.

var (
	requestIDPattern = regexp.MustCompile(`^req_[0-9a-f]{32}$`)
	grantIDPattern   = regexp.MustCompile(`^gnt_[0-9a-f]{32}$`)
)

// accessRequestView is the subset of a request's JSON the CLI prints.
type accessRequestView struct {
	SSHSignByRequest bool   `json:"ssh_sign_by_request"`
	ID               string `json:"id"`
	Status           string `json:"status"`
	Agent            string `json:"agent"`
	SourceIP         string `json:"source_ip"`
	AuthMethod       string `json:"auth_method"`
	callerOrigin
	Paths               []string `json:"paths"`
	Action              string   `json:"action"`
	Reason              string   `json:"reason"`
	RequestedTTL        string   `json:"requested_ttl"`
	ExpiresAt           string   `json:"expires_at"`
	NextStep            string   `json:"next_step"`
	Message             string   `json:"message"`
	GrantID             string   `json:"grant_id"`
	GrantedPaths        []string `json:"granted_paths"`
	GrantExpiresAt      string   `json:"grant_expires_at"`
	AlreadyAllowedPaths []string `json:"already_allowed_paths"`
	Note                string   `json:"note"`
	// How it was allowed: standing access, or a grant with a use limit.
	Always   bool             `json:"always"`
	MaxUses  int64            `json:"max_uses"`
	UsesLeft map[string]int64 `json:"uses_left"`
	// The key a yes would register, and what an approver should know about it.
	NewSealKey          string `json:"new_seal_key"` // approvers only
	NewSealKeyPrint     string `json:"new_seal_key_fingerprint"`
	OtherKeyRefusedAt   string `json:"other_key_refused_at"`
	OtherKeyRefusedFrom string `json:"other_key_refused_from"`
}

// grantView is the subset of a grant's JSON the CLI prints.
type grantView struct {
	callerOrigin
	ID         string   `json:"id"`
	Agent      string   `json:"agent"`
	Paths      []string `json:"paths"`
	Action     string   `json:"action"`
	State      string   `json:"state"`
	ExpiresAt  string   `json:"expires_at"`
	UseCount   int64    `json:"use_count"`
	LastUsedAt string   `json:"last_used_at"`

	MaxUses  int64            `json:"max_uses"`
	UsesLeft map[string]int64 `json:"uses_left"`
}

// requireBootstrapAuth is requireAuth for request-use commands. They must
// run on the agent's own identity, so PHOENIX_ROLE is ignored (no session is
// minted) and a phxs_ session token is refused before anything is sent.
func requireBootstrapAuth() error {
	if err := refuseInSocketMode(); err != nil {
		return err
	}
	if strings.HasPrefix(token, "phxs_") {
		return fmt.Errorf("access requests and grants use the agent's own identity (bootstrap PHOENIX_TOKEN), not a phxs_ session token\n  next: %s", noLoginHint)
	}
	if token != "" {
		return nil
	}
	return errors.New(withHint("no auth configured: set PHOENIX_TOKEN", "  ", noLoginHint))
}

// requireRequestAuth accepts a socket for the requester's own operations.
// Approvals and other administration still require a bootstrap token.
func requireRequestAuth() error {
	if usesSocket() {
		return nil
	}
	return requireBootstrapAuth()
}

// apiJSON sends a request and decodes a 200/201 JSON reply into out. Any
// other status becomes the usual cleaned denial error.
func apiJSON(method, path string, body any, out any) (int, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		rd = bytes.NewReader(b)
	}
	resp, err := apiRequest(method, path, rd)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return resp.StatusCode, handleError(resp)
	}
	if out != nil {
		if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
			return resp.StatusCode, fmt.Errorf("decoding response: %w", err)
		}
	}
	return resp.StatusCode, nil
}

// cleanList cleans each server-supplied string and joins them. It is used
// for path lists, so items are never shortened below a valid path.
func cleanList(items []string, sep string) string {
	out := make([]string, len(items))
	for i, s := range items {
		out[i] = cleanPath(s)
	}
	return strings.Join(out, sep)
}

// cmdRequest handles "phoenix request <path>... --reason ... [--ttl] [--wait]"
// and "phoenix request status <req_id>".
func cmdRequest(args []string) error {
	if len(args) > 0 && args[0] == "status" {
		return cmdRequestStatus(args[1:])
	}
	var paths []string
	var reason, ttl string
	wait, action := false, "read_value"
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--reason", "-r":
			if i+1 >= len(args) {
				return fmt.Errorf("--reason needs a value")
			}
			i++
			reason = args[i]
		case "--ttl":
			if i+1 >= len(args) {
				return fmt.Errorf("--ttl needs a duration like 30m")
			}
			i++
			ttl = args[i]
		case "--wait":
			wait = true
		case "--look":
			action = "look"
		default:
			// checkArgs already refused unknown options, so this is a path.
			paths = append(paths, strings.TrimPrefix(args[i], "phoenix://"))
		}
	}
	if len(paths) == 0 || strings.TrimSpace(reason) == "" {
		return fmt.Errorf(`usage: phoenix request <path>... --reason "why you need it" [--look] [--ttl 30m] [--wait]`)
	}
	if err := requireRequestAuth(); err != nil {
		return err
	}
	key, err := keyForRequest()
	if err != nil {
		return err
	}
	if key.note != "" {
		fmt.Fprintln(os.Stderr, "Note: "+key.note)
	}
	var rq accessRequestView
	code, err := apiJSON("POST", "/v1/access-requests", readRequestBody(paths, action, reason, ttl, key), &rq)
	if err != nil {
		return err
	}
	if code == http.StatusOK {
		fmt.Fprintln(os.Stderr, "An identical request is already pending; showing it.")
	}
	printRequest(rq)
	if line := newKeyLine(rq, key); line != "" {
		fmt.Println("Key:     " + line)
	}
	if !wait {
		return nil
	}
	return waitForDecision(rq)
}

// readRequestBody is the request for paths, with the key it brings. action is
// "read_value" to use them, or "look" to see their values once.
func readRequestBody(paths []string, action, reason, ttl string, key askKey) map[string]any {
	body := map[string]any{"paths": paths, "action": action, "reason": reason, "ttl": ttl}
	if key.public != "" {
		body["seal_public_key"] = key.public
	}
	return body
}

// newKeyLine tells the agent that its request brings a new key, and where the
// private half is. "" when it brings none.
func newKeyLine(rq accessRequestView, key askKey) string {
	if key.public == "" || rq.NewSealKeyPrint != fingerprintOf(key.public) {
		return ""
	}
	return "new; a yes registers " + key.public + " (private half stays in " + key.path + ")"
}

// cmdRequestStatus prints one request and what to do next.
func cmdRequestStatus(args []string) error {
	if len(args) != 1 || !requestIDPattern.MatchString(args[0]) {
		return fmt.Errorf("usage: phoenix request status <req_id>")
	}
	if err := requireRequestAuth(); err != nil {
		return err
	}
	var rq accessRequestView
	if _, err := apiJSON("GET", "/v1/access-requests/"+escapeSegment(args[0]), nil, &rq); err != nil {
		return err
	}
	printRequest(rq)
	return nil
}

// printRequest shows a request's state for the agent that asked.
func printRequest(rq accessRequestView) {
	fprintRequest(os.Stdout, rq)
}

func fprintRequest(w io.Writer, rq accessRequestView) {
	fmt.Fprintf(w, "Request: %s\n", cleanServerText(rq.ID))
	fmt.Fprintf(w, "Status:  %s\n", cleanServerText(rq.Status))
	fmt.Fprintf(w, "Paths:   %s\n", cleanList(rq.Paths, ", "))
	if len(rq.GrantedPaths) > 0 {
		fmt.Fprintf(w, "Granted: %s, %s\n", cleanList(rq.GrantedPaths, ", "), grantedLimit(rq))
	}
	if rq.Note != "" {
		fmt.Fprintf(w, "Note:    %s\n", cleanServerText(rq.Note))
	}
	fmt.Fprintf(w, "Next:    %s\n", requestNextHint(rq))
}

// grantedLimit says in a few words how far a yes goes: "always", "until 14:32
// UTC", or "one use left, until 14:32 UTC".
func grantedLimit(rq accessRequestView) string {
	if rq.Always {
		return "always"
	}
	until := "until " + clockTime(rq.GrantExpiresAt)
	if uses := usesLeftText(rq.MaxUses, rq.UsesLeft); uses != "" {
		return uses + ", " + until
	}
	return until
}

// usesLeftText is "one use left", "2 uses left", "no uses left", or "" when
// there is no limit. Paths with different numbers left are listed.
func usesLeftText(maxUses int64, left map[string]int64) string {
	if maxUses == 0 {
		return ""
	}
	say := func(n int64) string {
		switch {
		case n <= 0:
			return "no uses left"
		case n == 1:
			return "one use left"
		}
		return fmt.Sprintf("%d uses left", n)
	}
	paths := slices.Sorted(maps.Keys(left))
	if len(paths) == 0 {
		return say(maxUses)
	}
	same := true
	for _, p := range paths {
		same = same && left[p] == left[paths[0]]
	}
	switch {
	case same && len(paths) == 1:
		return say(left[paths[0]])
	case same:
		return say(left[paths[0]]) + " for each secret"
	}
	var each []string
	for _, p := range paths {
		each = append(each, cleanPath(p)+": "+say(left[p]))
	}
	return strings.Join(each, "; ")
}

// clockTime shows a server time as a local clock time, with the date when it
// is not today. Text that is not a time is shown cleaned.
func clockTime(s string) string {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return cleanServerText(s)
	}
	t = t.Local()
	if t.Format(time.DateOnly) == time.Now().Format(time.DateOnly) {
		return t.Format("15:04 MST")
	}
	return t.Format("2006-01-02 15:04 MST")
}

// auditTime shows an audit entry's time in this machine's zone, to the
// second. Text that is not a time is shown cleaned.
func auditTime(s string) string {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return cleanServerText(s)
	}
	return t.Local().Format("2006-01-02 15:04:05 MST")
}

// localStamp shows a time from the server as a date and clock in this
// machine's zone.
func localStamp(t time.Time) string {
	return t.Local().Format("2006-01-02 15:04 MST")
}

// requestNextHint is the client-authored "what now" for a request. For an
// active grant it names the exact phoenix exec command.
func requestNextHint(rq accessRequestView) string {
	if rq.NextStep == "use_exec" && len(rq.GrantedPaths) > 0 {
		if rq.Action == "ssh_login" {
			if p := strings.TrimPrefix(rq.GrantedPaths[0], "ssh/"); sshMachinePattern.MatchString(p) && requestIDPattern.MatchString(rq.ID) {
				if !rq.SSHSignByRequest {
					return "this server cannot select a specific SSH approval. Update phoenix-server to log in by request id"
				}
				return "phoenix ssh " + p + " --request-id " + rq.ID + " -- <command>"
			}
			return nextStepHint("ask_user")
		}
		if rq.Action == "look" {
			return lookHint(rq)
		}
		if p := hintPath(usablePath(rq)); p != "" {
			return "phoenix exec --redact-output --env NAME=phoenix://" + p + " -- <command>"
		}
	}
	if rq.NextStep == "request_use" { // it ran out
		p := "<path>"
		if len(rq.Paths) == 1 && hintPath(rq.Paths[0]) != "" {
			p = rq.Paths[0]
		}
		switch rq.Action {
		case "ssh_login":
			return "it has ended; to ask a human again: phoenix ssh " + strings.TrimPrefix(p, "ssh/") + ` --reason "why you need it" -- '<command>'`
		case "look":
			return "it has ended; to ask a human for another look: phoenix request " + p + ` --look --reason "why"`
		}
		return denialHintForPath("GRANT_EXPIRED", "request_use", p)
	}
	if rq.Status == "denied" {
		return "a human said no. Do not ask again; ask the user in chat if it is really needed"
	}
	return nextStepHint(rq.NextStep)
}

// usablePath is a granted path that still has a use left.
func usablePath(rq accessRequestView) string {
	for _, p := range rq.GrantedPaths {
		if left, limited := rq.UsesLeft[p]; !limited || left > 0 {
			return p
		}
	}
	return rq.GrantedPaths[0]
}

// waitForDecision polls a request every 5s until it is decided or expires.
// A deny or expiry is returned as an error so scripts can tell.
func waitForDecision(rq accessRequestView) error {
	return waitForDecisionTo(os.Stdout, rq)
}

// waitForDecisionTo is waitForDecision with the final summary sent to w. phoenix
// ssh uses stderr, because its stdout belongs to the remote command.
func waitForDecisionTo(w io.Writer, rq accessRequestView) error {
	// The id comes from the server and is reused in a URL: accept only the
	// real format.
	if !requestIDPattern.MatchString(rq.ID) {
		return fmt.Errorf("server returned an invalid request id %q", cleanServerText(rq.ID))
	}
	id := rq.ID
	deadline := time.Now().Add(time.Hour + time.Minute) // the default wait, if the server did not say
	if t, err := time.Parse(time.RFC3339, rq.ExpiresAt); err == nil {
		deadline = t.Add(5 * time.Second)
	}
	// A request can wait an hour. Say that stopping is safe.
	fmt.Fprintf(os.Stderr, "Waiting for a human to decide, at most until %s. Stopping this wait (Ctrl-C) leaves the request open: phoenix request status %s checks it later.\n", clockTime(rq.ExpiresAt), id)
	for rq.Status == "pending" {
		if time.Now().After(deadline) {
			return fmt.Errorf("request %s was not decided in time", id)
		}
		time.Sleep(5 * time.Second)
		var next accessRequestView
		if status, err := apiJSON("GET", "/v1/access-requests/"+escapeSegment(id), nil, &next); err != nil {
			if usesSocket() && status == http.StatusNotFound {
				return errors.New("this request is no longer available to this socket. Check phoenix whoami and ask again if needed")
			}
			fmt.Fprintf(os.Stderr, "  poll error: %v\n", err)
			continue
		}
		// Keep polling the id we validated; a reply about another id is
		// a broken or hostile server.
		if next.ID != id {
			return fmt.Errorf("server answered for a different request id %q", cleanServerText(next.ID))
		}
		rq = next
	}
	fprintRequest(w, rq)
	if rq.Status != "approved" {
		return fmt.Errorf("request %s %s", id, cleanServerText(rq.Status))
	}
	return nil
}

// cmdWhoami prints who the server thinks this CLI is, its ACL rules, its
// active grants and pending requests.
func cmdWhoami(args []string) error {
	if err := requireAnyAuth(); err != nil {
		return err
	}
	if usesSocket() {
		return whoamiOverSocket()
	}
	var w struct {
		Agent      string   `json:"agent"`
		AuthMethod string   `json:"auth_method"`
		SourceIP   string   `json:"source_ip"`
		Kind       string   `json:"kind"`
		Formerly   []string `json:"formerly"`
		Attested   *bool    `json:"attested"` // nil from a server without identity fields
		Who        string   `json:"who"`
		Host       string   `json:"host"`
		Authority  string   `json:"authority"`
		ACL        []struct {
			Path    string   `json:"path"`
			Actions []string `json:"actions"`
			Always  bool     `json:"always"`
		} `json:"acl"`
		Session *struct {
			Role       string   `json:"role"`
			Namespaces []string `json:"namespaces"`
			Actions    []string `json:"actions"`
		} `json:"session"`
		Grants []struct {
			ID        string   `json:"id"`
			Paths     []string `json:"paths"`
			Action    string   `json:"action"`
			ExpiresAt string   `json:"expires_at"`

			MaxUses  int64            `json:"max_uses"`
			UsesLeft map[string]int64 `json:"uses_left"`
		} `json:"grants"`
		Pending []struct {
			ID        string   `json:"id"`
			Paths     []string `json:"paths"`
			ExpiresAt string   `json:"expires_at"`
		} `json:"pending_requests"`
		Access struct {
			Enabled           bool `json:"enabled"`
			SealedRequired    bool `json:"sealed_required"`
			SealKeyRegistered bool `json:"seal_key_registered"`

			SealKeyFingerprint string `json:"seal_key_fingerprint"`
		} `json:"access_requests"`
	}
	if _, err := apiJSON("GET", "/v1/whoami", nil, &w); err != nil {
		return err
	}
	fmt.Printf("Agent:     %s (%s from %s)\n", cleanServerText(w.Agent), cleanServerText(w.AuthMethod), cleanServerText(w.SourceIP))
	if w.Attested != nil {
		fmt.Printf("Who:       %s\n", orDash(w.Who))
		fmt.Printf("Host:      %s\n", orDash(w.Host))
		fmt.Printf("Authority: %s\n", orDash(w.Authority))
		fmt.Printf("Kind:      %s\n", orDash(w.Kind))
		fmt.Printf("Formerly:  %s\n", listOrDash(w.Formerly))
		fmt.Printf("Attested:  %s\n", attestedText(*w.Attested))
	}
	if w.Session != nil {
		fmt.Printf("Session:   role %s, %s on %s\n", cleanServerText(w.Session.Role),
			cleanList(w.Session.Actions, ","), cleanList(w.Session.Namespaces, ", "))
		fmt.Println("           Grants are used through the agent's own identity, not a session.")
	}
	for _, r := range w.ACL {
		from := ""
		if r.Always {
			from = "  (always, from an access request)"
		}
		fmt.Printf("ACL:       %s  %s%s\n", cleanPath(r.Path), cleanList(r.Actions, ","), from)
	}
	for _, g := range w.Grants {
		uses := ""
		if u := usesLeftText(g.MaxUses, g.UsesLeft); u != "" {
			uses = ", " + u
		}
		fmt.Printf("Grant:     %s  %s  %s until %s%s\n", cleanServerText(g.ID), cleanList(g.Paths, ", "),
			cleanServerText(g.Action), cleanServerText(g.ExpiresAt), uses)
	}
	for _, p := range w.Pending {
		fmt.Printf("Pending:   %s  %s (expires %s)\n", cleanServerText(p.ID), cleanList(p.Paths, ", "), cleanServerText(p.ExpiresAt))
	}
	fmt.Printf("Requests:  enabled=%v sealed_required=%v seal_key_registered=%v\n",
		w.Access.Enabled, w.Access.SealedRequired, w.Access.SealKeyRegistered)
	if w.Access.SealKeyFingerprint != "" {
		fmt.Printf("Seal key:  %s\n", cleanServerText(w.Access.SealKeyFingerprint))
	}
	return nil
}

// callerOrigin is how a caller of a machine's local service came in: its socket,
// or the rule that recognized it. Empty for one with a token.
type callerOrigin struct {
	Machine string `json:"machine"`
	Socket  string `json:"socket"`
	Rule    string `json:"rule"`
	UID     uint32 `json:"uid"`
	Login   string `json:"login"`
	Program string `json:"program"`
	Folder  string `json:"folder"`
}

// suffix identifies it to approvers without changing bearer output.
func (o callerOrigin) suffix() string {
	out := ""
	switch {
	case o.Socket != "":
		out = " socket=" + cleanServerText(o.Socket)
	case o.Rule != "":
		for _, f := range [][2]string{{"rule", o.Rule}, {"login", o.login()}, {"program", o.Program}, {"folder", o.Folder}} {
			if f[1] != "" {
				out += " " + f[0] + "=" + strconv.Quote(cleanServerText(f[1]))
			}
		}
	default:
		return ""
	}
	return out + " machine=" + cleanServerText(o.Machine)
}

// login is the login's name, or its number where it has none.
func (o callerOrigin) login() string {
	if o.Login == "" {
		return strconv.FormatUint(uint64(o.UID), 10)
	}
	return o.Login
}

// cmdPending lists access requests waiting for a human. If the caller may
// not see them, that is reported, not fatal.
func cmdPending(args []string) error {
	if err := requireBootstrapAuth(); err != nil {
		return err
	}
	var reqs struct {
		Requests []accessRequestView `json:"requests"`
	}
	fmt.Println("Access requests:")
	if _, err := apiJSON("GET", "/v1/access-requests?status=pending", nil, &reqs); err != nil {
		fmt.Printf("  (not available: %s)\n", oneLine(err))
	} else if len(reqs.Requests) == 0 {
		fmt.Println("  none")
	}
	for _, r := range reqs.Requests {
		fmt.Printf("  %s  agent=%s%s %s ttl=%s expires=%s\n", cleanServerText(r.ID), cleanServerText(r.Agent), r.suffix(),
			cleanServerText(r.Action), cleanServerText(r.RequestedTTL), cleanServerText(r.ExpiresAt))
		for _, p := range r.Paths {
			fmt.Printf("      %s\n", cleanPath(p))
		}
		if r.NewSealKey != "" {
			fmt.Printf("      brings a new key: %s\n", cleanServerText(r.NewSealKey))
		}
	}
	return nil
}

// oneLine flattens an error for an indented list.
func oneLine(err error) string {
	return strings.Join(strings.Fields(err.Error()), " ")
}

// cmdApprove approves an access request (req_...). Step-up session
// approvals (apr_...) were removed; those IDs get the removal message.
func cmdApprove(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: phoenix approve <req_id> [--ttl 15m] [--uses N] [--path p ...] [--yes]")
	}
	if strings.HasPrefix(args[0], "apr_") {
		exitRemoved("phoenix approve apr_...", removedCommands["approve apr_"])
	}
	return cmdApproveAccess(args)
}

// cmdApproveAccess approves an access request after showing every path,
// the action, TTL and the agent's (unverified) reason. --path narrows the
// grant, --ttl shortens it, --uses limits it to N uses. --yes skips the y/N prompt; without it the
// answer is read from /dev/tty, or stdin when there is no terminal.
func cmdApproveAccess(args []string) error {
	id := args[0]
	if !requestIDPattern.MatchString(id) {
		return fmt.Errorf("invalid request id %q", cleanServerText(id))
	}
	var paths []string
	var ttl string
	var uses int64
	yes := false
	for i := 1; i < len(args); i++ {
		switch args[i] {
		case "--path":
			if i+1 >= len(args) {
				return fmt.Errorf("--path needs a value")
			}
			i++
			paths = append(paths, args[i])
		case "--ttl":
			if i+1 >= len(args) {
				return fmt.Errorf("--ttl needs a duration like 15m")
			}
			i++
			ttl = args[i]
		case "--uses":
			if i+1 >= len(args) {
				return fmt.Errorf("--uses needs a number like 1")
			}
			i++
			n, err := strconv.ParseInt(args[i], 10, 64)
			if err != nil || n < 1 {
				return fmt.Errorf("--uses must be a whole number of at least 1")
			}
			uses = n
		case "--yes", "-y":
			yes = true
		default:
			return fmt.Errorf("unknown argument %s", args[i])
		}
	}
	if err := requireBootstrapAuth(); err != nil {
		return err
	}
	var rq accessRequestView
	if _, err := apiJSON("GET", "/v1/access-requests/"+escapeSegment(id), nil, &rq); err != nil {
		return err
	}
	if rq.Status != "pending" {
		return fmt.Errorf("request %s is already %s", id, cleanServerText(rq.Status))
	}
	if rq.Action == "look" && uses == 0 {
		uses = 1 // the only answer the server takes
	}
	fmt.Fprint(os.Stderr, approvalPrompt(rq, paths, ttl, uses))
	if !yes {
		fmt.Fprint(os.Stderr, "\nApprove? [y/N]: ")
		answer, err := readFromTTY()
		if err != nil {
			return fmt.Errorf("reading confirmation: %w", err)
		}
		if a := strings.TrimSpace(strings.ToLower(answer)); a != "y" && a != "yes" {
			fmt.Fprintln(os.Stderr, "Not approved. The request stays pending; use phoenix deny to refuse it.")
			return nil
		}
	}
	body := map[string]any{}
	if rq.NewSealKey != "" {
		body["seal_public_key"] = rq.NewSealKey // the one just shown
	}
	if rq.OtherKeyRefusedAt != "" {
		body["other_key_seen"] = true
	}
	if paths != nil {
		body["paths"] = paths
	}
	if ttl != "" {
		body["ttl"] = ttl
	}
	endpoint := "/approve"
	if uses > 0 {
		// Its own address: a server too old to count uses must refuse, not
		// allow any number of them.
		body["uses"], endpoint = uses, "/approve-limited"
	}
	var res struct {
		GrantID   string   `json:"grant_id"`
		MaxUses   int64    `json:"max_uses"`
		Paths     []string `json:"paths"`
		ExpiresAt string   `json:"expires_at"`
	}
	resp, err := approveCall("/v1/access-requests/"+escapeSegment(id)+endpoint, body, &res)
	if err != nil {
		return err
	}
	if resp == http.StatusNotFound {
		return fmt.Errorf("this server is too old to limit uses; nothing was approved. Approve without --uses, or answer Once on the dashboard after updating it")
	}
	if uses > 0 && res.MaxUses != uses {
		msg := "the server answered with a grant that has a different use limit; check it with: phoenix grants"
		if grantIDPattern.MatchString(res.GrantID) { // only a real ID goes into a command to paste
			msg += "\n  or take it back: phoenix grants revoke " + res.GrantID
		}
		return errors.New(msg)
	}
	limit := ""
	if uses > 0 {
		limit = ", " + usesLeftText(uses, nil)
	}
	fmt.Fprintf(os.Stderr, "Approved: grant %s for %s until %s%s\n", cleanServerText(res.GrantID),
		cleanList(res.Paths, ", "), cleanServerText(res.ExpiresAt), limit)
	return nil
}

// approveCall posts an approval. A 404 without a denial code is a server that
// has no such address, reported as the status and no error.
func approveCall(path string, body any, out any) (int, error) {
	raw, err := json.Marshal(body)
	if err != nil {
		return 0, err
	}
	resp, err := apiRequest("POST", path, bytes.NewReader(raw))
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		var code string
		if code, resp = peekDenialCode(resp); code == "" {
			return http.StatusNotFound, nil
		}
	}
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, handleError(resp)
	}
	return resp.StatusCode, json.NewDecoder(resp.Body).Decode(out)
}

// approvalPrompt is the text shown before a y/N on an access request. It
// lists every path in full (marking ones --path removes), the action, the
// TTL that will be granted and the reason, labelled as unverified.
func approvalPrompt(rq accessRequestView, keep []string, ttl string, uses int64) string {
	var b strings.Builder
	fmt.Fprintf(&b, "\nAccess request %s\n", cleanServerText(rq.ID))
	fmt.Fprintf(&b, "  Agent:   %s (%s from %s)\n", cleanServerText(rq.Agent), cleanServerText(rq.AuthMethod), cleanServerText(rq.SourceIP))
	if rq.Socket != "" {
		fmt.Fprintf(&b, "  Socket:  %s on %s\n", cleanServerText(rq.Socket), cleanServerText(rq.Machine))
	}
	if rq.Rule != "" {
		fmt.Fprintf(&b, "  Seen as: login %s on %s, program %s in %s (rule %s)\n", cleanServerText(rq.login()), cleanServerText(rq.Machine), orDash(rq.Program), orDash(rq.Folder), cleanServerText(rq.Rule))
		fmt.Fprintln(&b, "           Everything that rule covers can use this. "+nameTagNote)
	}
	if rq.Action == "look" {
		fmt.Fprintln(&b, "  Action:  SEE the value; it then stays in the agent's conversation history")
	} else {
		fmt.Fprintf(&b, "  Action:  %s\n", cleanServerText(rq.Action))
	}
	fmt.Fprintln(&b, "  Paths:")
	for _, p := range rq.Paths {
		mark := "+"
		if keep != nil && !containsString(keep, p) {
			mark = "-" // removed by --path
		}
		note := ""
		if containsString(rq.AlreadyAllowedPaths, p) {
			note = "  (already allowed)"
		}
		fmt.Fprintf(&b, "    %s %s%s\n", mark, cleanPath(p), note)
	}
	if ttl == "" {
		ttl = rq.RequestedTTL
	}
	fmt.Fprintf(&b, "  TTL:     %s (requested %s)\n", cleanServerText(ttl), cleanServerText(rq.RequestedTTL))
	if uses > 0 {
		fmt.Fprintf(&b, "  Uses:    %d of each path\n", uses)
	}
	if rq.NewSealKey != "" {
		fmt.Fprintf(&b, "  New key: %s\n           a yes also registers it as this agent's seal key\n", cleanServerText(rq.NewSealKey))
	}
	if rq.OtherKeyRefusedAt != "" {
		fmt.Fprintf(&b, "  WARNING: somebody with the same token also asked with a different key, from %s at %s; refused\n",
			cleanServerText(rq.OtherKeyRefusedFrom), cleanServerText(rq.OtherKeyRefusedAt))
	}
	fmt.Fprintf(&b, "  Agent says (not verified): %s\n", cleanServerText(rq.Reason))
	fmt.Fprintln(&b, "  Revoking later does not recall a value already used.")
	return b.String()
}

func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// cmdDeny denies an access request (req_...), with an optional --note.
func cmdDeny(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: phoenix deny <req_id> [--note \"...\"]")
	}
	id := args[0]
	if strings.HasPrefix(id, "apr_") {
		exitRemoved("phoenix deny apr_...", removedCommands["approve apr_"])
	}
	note := ""
	for i := 1; i < len(args); i++ {
		if args[i] == "--note" && i+1 < len(args) {
			i++
			note = args[i]
			continue
		}
		return fmt.Errorf("unknown argument %s", args[i])
	}
	if err := requireBootstrapAuth(); err != nil {
		return err
	}
	if !requestIDPattern.MatchString(id) {
		return fmt.Errorf("invalid request id %q", cleanServerText(id))
	}
	if _, err := apiJSON("POST", "/v1/access-requests/"+escapeSegment(id)+"/deny", map[string]string{"note": note}, nil); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Denied %s. The agent cannot ask for those paths again for 10 minutes.\n", id)
	return nil
}

// cmdGrants handles "phoenix grants [--all] [--agent name]" and
// "phoenix grants revoke <gnt_id>". Approvers see every agent's grants,
// anyone else only their own.
func cmdGrants(args []string) error {
	if len(args) > 0 && args[0] == "revoke" {
		if len(args) != 2 || !grantIDPattern.MatchString(args[1]) {
			return fmt.Errorf("usage: phoenix grants revoke <gnt_id>")
		}
		if err := requireRequestAuth(); err != nil {
			return err
		}
		if _, err := apiJSON("POST", "/v1/grants/"+escapeSegment(args[1])+"/revoke", nil, nil); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "Revoked %s. A value already delivered is not recalled; rotate the secret if that matters.\n", args[1])
		return nil
	}
	q := url.Values{}
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--all":
			q.Set("include", "inactive")
		case args[i] == "--agent" && i+1 < len(args):
			i++
			if usesSocket() {
				return errors.New("a socket can only list its own grants. Run phoenix grants without --agent")
			}
			q.Set("agent", args[i])
		default:
			return fmt.Errorf("usage: phoenix grants [--all] [--agent <name>] | phoenix grants revoke <gnt_id>")
		}
	}
	if err := requireRequestAuth(); err != nil {
		return err
	}
	path := "/v1/grants"
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	var res struct {
		Grants []grantView `json:"grants"`
	}
	if _, err := apiJSON("GET", path, nil, &res); err != nil {
		return err
	}
	if len(res.Grants) == 0 {
		fmt.Println("No grants.")
		return nil
	}
	for _, g := range res.Grants {
		last := g.LastUsedAt
		if last == "" {
			last = "never"
		}
		left := ""
		if u := usesLeftText(g.MaxUses, g.UsesLeft); u != "" {
			left = "  (" + u + ")"
		}
		fmt.Printf("%s  %-8s  agent=%s%s  %s  expires=%s  uses=%d  last=%s%s\n", cleanServerText(g.ID), cleanServerText(g.State),
			cleanServerText(g.Agent), g.suffix(), cleanServerText(g.Action), cleanServerText(g.ExpiresAt), g.UseCount, cleanServerText(last), left)
		for _, p := range g.Paths {
			fmt.Printf("    %s\n", cleanPath(p))
		}
	}
	return nil
}
