package api

import (
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/phoenixsec/phoenix/internal/audit"
	"github.com/phoenixsec/phoenix/internal/grant"
	"github.com/phoenixsec/phoenix/internal/recognize"
)

// rulesEnv is a machineEnv that can recognize callers without a socket.
func rulesEnv(t *testing.T) *machineEnv {
	t.Helper()
	e := newMachineEnv(t, true)
	e.openRules()
	return e
}

func (e *machineEnv) openRules() {
	e.t.Helper()
	r, err := recognize.Open(filepath.Join(e.dir, "caller-rules.json"))
	if err != nil {
		e.t.Fatal(err)
	}
	e.srv.SetCallerRules(r)
}

// rule adds one and returns its id.
func (e *machineEnv) rule(body string, want int) string {
	e.t.Helper()
	r, _ := e.admin("POST", "/v1/machines/nas/rules", body, want)["rule"].(map[string]any)
	id, _ := r["id"].(string)
	return id
}

const (
	claudeAt = "/home/dev/.local/share/claude/versions/2.1.0"
	codexAt  = "/usr/local/bin/codex"
)

// process is one that a machine might see, all in order.
func process(file, folder string) recognize.Process {
	return recognize.Process{Program: recognize.Path{Path: file, State: recognize.OK}, Folder: recognize.Path{Path: folder, State: recognize.OK}, Normal: true}
}

// by is what the local service sends for a caller of this login with these
// processes above the CLI.
func (e *machineEnv) by(uid uint32, login string, above ...recognize.Process) http.Header {
	h := e.headers("")
	h.Set("X-Phoenix-Caller", recognize.Facts{UID: uid, Login: login, UnitRead: true,
		Chain: append([]recognize.Process{process("/usr/local/bin/phoenix", "/srv/app")}, above...)}.Encode())
	return h
}

func (e *machineEnv) as(h http.Header) answer {
	e.t.Helper()
	return e.send("POST", "/v1/resolve", h, refsBody("test/a"))
}

func TestRecognizedCaller(t *testing.T) {
	e := rulesEnv(t)
	claude := process(claudeAt, "/srv/app")
	e.want(e.as(e.by(1001, "dev", claude)), 403, CodeNotRecognized)
	if e.send("GET", "/v1/machine/config", e.headers(""), "").json()["recognize"] != nil {
		t.Error("a common socket without a rule")
	}
	e.rule(`{"program":"claude-code","identity":"app"}`, 400) // no login
	e.rule(`{"login":"65534","identity":"app"}`, 400)
	if _, err := e.store.Add("new", false); err != nil {
		t.Fatal(err)
	}
	e.admin("POST", "/v1/machines/new/rules", `{"login":"dev","identity":"app"}`, 409) // not confirmed
	e.rule(`{"login":"dev","program":"claude-code","identity":"ghost"}`, 404)
	id := e.rule(`{"login":"dev","program":"claude-code","folders":["/srv/app"],"identity":"app"}`, 201)
	if e.send("GET", "/v1/machine/config", e.headers(""), "").json()["recognize"] != true {
		t.Error("no common socket with a rule")
	}

	before := e.auditCount()
	if a := e.as(e.by(1001, "dev", claude)); a.refCode("test/a") != "" {
		t.Fatalf("recognized: %v", a)
	}
	line := e.lines(audit.QueryOptions{})[before]
	for k, want := range map[string]string{"machine": e.id, "login": "dev", "uid": "1001", "program": "claude-code", "folder": "/srv/app", "match": "program-file", "rule": id, "list_version": strconv.Itoa(recognize.ListVersion), "socket": ""} {
		if line.Metadata[k] != want {
			t.Errorf("audit %s: %q, want %q", k, line.Metadata[k], want)
		}
	}
	if line.Agent != "app" || line.Host != "nas" || !line.Attested {
		t.Errorf("audit line %+v", line)
	}
	who := e.send("GET", "/v1/whoami", e.by(1001, "dev", claude), "").json()
	if who["agent"] != "app" || who["login"] != "dev" || who["program"] != "claude-code" || who["rule"] != id || who["socket"] != nil {
		t.Errorf("whoami %v", who)
	}

	// The same key, everything else wrong.
	gone, private, node := claude, claude, process("/usr/bin/node", "/srv/app")
	gone.Program.State, private.Normal, private.Program.State = recognize.Deleted, false, recognize.Foreign
	node.Script = &recognize.Path{Path: "/secret/script.js", State: recognize.OK}
	for name, c := range map[string]struct {
		h    http.Header
		code string
	}{
		"another login":    {e.by(1002, "eve", claude), CodeNotRecognized},
		"another folder":   {e.by(1001, "dev", process(claudeAt, "/srv")), CodeNotRecognized},
		"no agent":         {e.by(1001, "dev"), CodeNotRecognized},
		"another script":   {e.by(1001, "dev", node), CodeNotRecognized},
		"a deleted file":   {e.by(1001, "dev", gone), CodeCallerUnclear},
		"a private view":   {e.by(1001, "dev", private), CodeCallerUnclear},
		"inside another":   {e.by(1001, "dev", claude, process(codexAt, "/srv/app")), CodeAgentInAgent},
		"no facts at all":  {e.headers(""), CodeCallerFactsInvalid},
		"facts of nothing": {e.headers(`{"v":2}`), CodeCallerFactsInvalid},
		"a made-up socket": {e.headers(`{"v":1,"socket":"dev","uid":1001}`), CodeNotRecognized},
	} {
		a := e.as(c.h)
		if a.denial() != c.code || strings.Contains(a.body, "synthetic-value") {
			t.Errorf("%s: %v, want %s", name, a, c.code)
		}
		if c.code == CodeCallerUnclear && !strings.Contains(a.body, "Phoenix can't tell") {
			t.Error("the refusal does not say what the agents' guide lists")
		}
		if c.code == CodeAgentInAgent && !strings.Contains(a.body, "Claude Code was started by Codex") {
			t.Error("the refusal does not say why")
		}
	}
	for _, l := range e.lines(audit.QueryOptions{}) {
		for _, v := range l.Metadata {
			if strings.Contains(v, "script.js") || strings.Contains(v, claudeAt) {
				t.Errorf("the audit log holds more than it should: %q", v)
			}
		}
	}

	// Live: gone at the next request, and a replaced identity is not the old one.
	e.admin("DELETE", "/v1/machines/nas/rules/"+id, "", 200)
	e.want(e.as(e.by(1001, "dev", claude)), 403, CodeNotRecognized)
	e.admin("DELETE", "/v1/machines/nas/rules/"+id, "", 404)
	e.rule(`{"login":"1001","identity":"app"}`, 201)
	e.rule(`{"login":"1001","identity":"app"}`, 409)
	if a := e.as(e.by(1001, "dev", claude)); a.refCode("test/a") != "" {
		t.Errorf("by number: %v", a)
	}
	e.swap()
	e.want(e.as(e.by(1001, "dev", claude)), 403, CodeIdentityChanged)
	rules := e.admin("GET", "/v1/machines", "", 200)["machines"].([]any)[0].(map[string]any)["rules"].([]any)
	if len(rules) != 1 || rules[0].(map[string]any)["identity_ok"] != false {
		t.Errorf("listed: %v", rules)
	}

	// The rules go with the machine.
	e.admin("DELETE", "/v1/machines/nas?id="+e.id, "", 200)
	if len(e.srv.callerRules.For(e.id)) != 0 {
		t.Error("rules of a removed machine are left")
	}
}

// Requests and grants belong to the rule, login, machine and identity that
// asked. What the same rule recognizes shares them.
func TestRecognizedCallerGrants(t *testing.T) {
	e := rulesEnv(t)
	e.enableSocketRequests(false)
	id := e.rule(`{"login":"dev","program":"claude-code","identity":"app"}`, 201)
	e.rule(`{"login":"eve","program":"claude-code","identity":"app"}`, 201)
	e.rule(`{"login":"dev","program":"codex","identity":"app"}`, 201)
	claude := e.by(1001, "dev", process(claudeAt, "/srv/app"))
	for _, body := range []string{`{"paths":["ssh/host"],"action":"ssh_login","reason":"job"}`, `{"paths":["other/b"],"reason":"job","seal_public_key":"junk"}`} {
		if a := e.send("POST", "/v1/access-requests", claude, body); a.code != 403 || a.denial() != CodeOperationNotAvailable {
			t.Errorf("a login or a key was asked for: %v", a)
		}
	}
	rq := e.askSocket(claude, 201)
	if _, _, err := e.srv.ApproveAccessRequestAs(rq, "operator", localAddr, grant.Approval{Always: true}); err == nil {
		t.Error("approved for always")
	}
	view := e.admin("GET", "/v1/access-requests/"+rq, "", 200)
	if view["login"] != "dev" || view["program"] != "claude-code" || view["machine"] != "nas" || view["folder"] != "/srv/app" {
		t.Errorf("the approver sees %v", view)
	}
	g, _ := e.admin("POST", "/v1/access-requests/"+rq+"/approve", `{}`, 200)["grant_id"].(string)
	if g == "" {
		t.Fatal("no grant")
	}
	read := func(h http.Header) string {
		return e.send("POST", "/v1/resolve", h, refsBody("other/b")).refCode("other/b")
	}

	otherID, otherKey := e.machine("second")
	r2, _ := e.admin("POST", "/v1/machines/second/rules", `{"login":"dev","program":"claude-code","identity":"app"}`, 201)["rule"].(map[string]any)
	if r2 == nil {
		t.Fatal("no rule")
	}
	second := claude.Clone()
	second.Set("Authorization", "PhoenixMachine "+otherID+":"+otherKey)
	for name, h := range map[string]http.Header{
		"another login":              e.by(1002, "eve", process(claudeAt, "/srv/app")),
		"another program, same name": e.by(1001, "dev", process(codexAt, "/srv/app")),
		"the login made again":       e.by(1003, "dev", process(claudeAt, "/srv/app")),
		"a socket":                   e.headers(appFacts),
		"another machine":            second,
	} {
		if c := read(h); c != CodeACLDenied {
			t.Errorf("%s used it: %s", name, c)
		}
		for _, target := range []string{"/v1/grants?include=inactive", "/v1/whoami", "/v1/access-requests/" + rq} {
			if a := e.send("GET", target, h, ""); strings.Contains(a.body, rq) || strings.Contains(a.body, g) {
				t.Errorf("%s sees it at %s", name, target)
			}
		}
		if a := e.send("POST", "/v1/grants/"+g+"/revoke", h, ""); a.code != 404 {
			t.Errorf("%s revoked it: %v", name, a)
		}
	}
	// The log says who asked and how each was recognized, also a script's weaker
	// match, and who revoked, which can be another program of the same rule.
	script := process("/usr/bin/node", "/srv/one")
	script.Script = &recognize.Path{Path: "/usr/bin/claude", State: recognize.OK}
	byScript := e.askSocket(e.by(1001, "dev", script), 201)
	own := jsonField(t, e, "POST", "/v1/access-requests/"+byScript+"/approve", "admin-token", "{}", 200, "grant_id")
	e.want(e.send("POST", "/v1/grants/"+own+"/revoke", e.by(1001, "dev", process(claudeAt, "/srv/two")), ""), 200, "")
	seen := map[string]string{}
	for _, l := range e.lines(audit.QueryOptions{}) {
		if l.Metadata["request_id"] == byScript && l.Agent == "app" && l.Host == "nas" {
			seen[l.Action] = l.Metadata["match"] + " " + l.Metadata["folder"] + " " + l.Metadata["program"] + " " + l.Metadata["list_version"]
		}
	}
	list := " claude-code " + strconv.Itoa(recognize.ListVersion)
	if seen["access_request.created"] != "script-name /srv/one"+list || seen["grant.revoked"] != "program-file /srv/two"+list {
		t.Errorf("audit: %v", seen)
	}

	// An approval to see a value once is bound the same way.
	look := func(h http.Header) string {
		return e.send("POST", "/v1/resolve-look", h, refsBody("other/b")).refCode("other/b")
	}
	seeing := e.send("POST", "/v1/access-requests", claude, `{"paths":["other/b"],"action":"look","reason":"job"}`)
	id2, _ := seeing.json()["id"].(string)
	jsonField(t, e, "POST", "/v1/access-requests/"+id2+"/approve", "admin-token", "{}", 200, "grant_id")
	for name, h := range map[string]http.Header{"another login": e.by(1002, "eve", process(claudeAt, "/srv/app")),
		"another program": e.by(1001, "dev", process(codexAt, "/srv/app")), "a socket": e.headers(appFacts), "another machine": second} {
		if c := look(h); c == "" {
			t.Errorf("%s saw a value approved for somebody else", name)
		}
	}
	if first, again := look(claude), look(claude); first != "" || again == "" {
		t.Errorf("an approved look: %q, then %q", first, again)
	}

	// Shared: the same program and login in any folder the rule covers, also
	// after a restart of the server.
	gs, err := grant.Open(grant.Options{Path: filepath.Join(e.dir, "grants.json")})
	if err != nil {
		t.Fatal(err)
	}
	e.openRules()
	e.srv.SetGrantStore(gs)
	if c := read(e.by(1001, "dev", process(claudeAt, "/srv/other"))); c != "" {
		t.Errorf("the same rule: %s", c)
	}

	// It ends with the rule, also when the same rule is made again.
	pending := e.askSocket(claude, 201)
	e.admin("DELETE", "/v1/machines/nas/rules/"+id, "", 200)
	e.rule(`{"login":"dev","program":"claude-code","identity":"app"}`, 201)
	if c := read(claude); c != CodeACLDenied {
		t.Errorf("after the rule was made again: %s", c)
	}
	if _, _, err := e.srv.ApproveAccessRequestAs(pending, "operator", localAddr, grant.Approval{}); err == nil {
		t.Error("approved for a rule that is gone")
	}

	// And with the identity.
	rq = e.askSocket(claude, 201)
	jsonField(t, e, "POST", "/v1/access-requests/"+rq+"/approve", "admin-token", "{}", 200, "grant_id")
	if c := read(claude); c != "" {
		t.Fatalf("approved: %s", c)
	}
	e.admin("DELETE", "/v1/agents/app", "", 200)
	e.admin("POST", "/v1/agents", `{"name":"app","no_token":true,"permissions":`+appACL+`}`, 200)
	e.want(e.as(claude), 403, CodeIdentityChanged)
}

// A machine that knows only sockets is told so, and one that sends the new facts
// to a server without rules gets nobody.
func TestRulesFileMissing(t *testing.T) {
	e := newMachineEnv(t, false)
	e.want(e.as(e.by(1001, "dev", process(claudeAt, "/"))), 403, CodeNotRecognized)
	e.admin("POST", "/v1/machines/nas/rules", `{"login":"dev","identity":"app"}`, 501)
	if a := e.resolve("test/a"); a.refCode("test/a") != "" {
		t.Errorf("a socket still works: %v", a)
	}
}

// An identity that is deleted and made again under the same name between the
// approval and its use gets neither the approval nor what was still waiting: not
// by the old rule, nor by a new one for the new identity, nor after a restart.
func TestRecognizedIdentityMadeAgain(t *testing.T) {
	e := rulesEnv(t)
	e.enableSocketRequests(false)
	const rule = `{"login":"dev","program":"claude-code","identity":"app"}`
	id := e.rule(rule, 201)
	claude := e.by(1001, "dev", process(claudeAt, "/srv/app"))
	approved := e.askSocket(claude, 201)
	g := jsonField(t, e, "POST", "/v1/access-requests/"+approved+"/approve", "admin-token", "{}", 200, "grant_id")
	waiting := e.askSocket(claude, 201)

	e.admin("DELETE", "/v1/agents/app", "", 200)
	e.admin("POST", "/v1/agents", `{"name":"app","no_token":true,"permissions":`+appACL+`}`, 200)
	read := func() answer { return e.send("POST", "/v1/resolve", claude, refsBody("other/b")) }
	e.want(read(), 403, CodeIdentityChanged)
	if _, _, err := e.srv.ApproveAccessRequestAs(waiting, "operator", localAddr, grant.Approval{}); err == nil {
		t.Error("approved what the old identity asked for")
	}

	e.admin("DELETE", "/v1/machines/nas/rules/"+id, "", 200)
	e.rule(rule, 201)
	check := func(when string) {
		t.Helper()
		if a := read(); a.refCode("other/b") != CodeACLDenied {
			t.Errorf("%s: the new identity got %v", when, a)
		}
		if a := e.as(claude); a.refCode("test/a") != "" {
			t.Errorf("%s: its own access: %v", when, a)
		}
		for _, target := range []string{"/v1/whoami", "/v1/grants?include=inactive", "/v1/access-requests/" + approved, "/v1/access-requests/" + waiting} {
			if a := e.send("GET", target, claude, ""); strings.Contains(a.body, g) || strings.Contains(a.body, approved) || strings.Contains(a.body, waiting) {
				t.Errorf("%s: %s shows the old identity's", when, target)
			}
		}
		if a := e.send("POST", "/v1/grants/"+g+"/revoke", claude, ""); a.code != 404 {
			t.Errorf("%s: revoke: %v", when, a)
		}
	}
	check("at once")
	gs, err := grant.Open(grant.Options{Path: filepath.Join(e.dir, "grants.json")})
	if err != nil {
		t.Fatal(err)
	}
	e.openRules()
	e.srv.SetGrantStore(gs)
	check("after a restart")
	if len(gs.ListGrants("app", false)) != 0 || len(gs.ListRequests("app", grant.StatusPending)) != 0 {
		t.Error("the old identity's are still active")
	}
}
