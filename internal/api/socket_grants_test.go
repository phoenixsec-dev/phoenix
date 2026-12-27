package api

import (
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/phoenixsec/phoenix/internal/config"
	"github.com/phoenixsec/phoenix/internal/crypto"
	"github.com/phoenixsec/phoenix/internal/grant"
	"github.com/phoenixsec/phoenix/internal/machine"
)

// enableSocketRequests configures short grants on the isolated test server.
func (e *machineEnv) enableSocketRequests(sealed bool) {
	e.srv.SetAccessRequests(config.AccessRequestsSettings{Enabled: true, GrantableActions: []string{"read_value"}, Approvers: []string{"admin"}, RequireSealed: sealed, RequestTTL: time.Minute, DefaultGrantTTL: time.Minute, MaxGrantTTL: time.Hour})
}

// askSocket files an identical request from each caller.
func (e *machineEnv) askSocket(h http.Header, want int) string {
	e.t.Helper()
	a := e.send("POST", "/v1/access-requests", h, `{"paths":["other/b"],"reason":"job"}`)
	if a.code != want {
		e.t.Fatalf("request %v, want %d", a, want)
	}
	id, _ := a.json()["id"].(string)
	if want < 300 && id == "" {
		e.t.Fatal("missing id")
	}
	return id
}

// TestSocketGrantIsolation keeps a neighbour, a second machine and a bearer
// apart even with the same identity, source IP and requested path.
func TestSocketGrantIsolation(t *testing.T) {
	e := newMachineEnv(t, true)
	e.enableSocketRequests(false)
	e.admin("POST", "/v1/agent-tokens/set", `{"name":"app","token":"separate-token"}`, 200)
	e.allow("nas", "side", "app")
	id, key := e.machine("second")
	e.allow("second", "app", "app")
	first := e.headers(appFacts)
	side := e.headers(`{"v":1,"socket":"side","uid":12345}`)
	second := first.Clone()
	second.Set("Authorization", "PhoenixMachine "+id+":"+key)
	bearer := http.Header{"Authorization": {"Bearer separate-token"}}
	rq := e.askSocket(first, 201)
	other := e.askSocket(second, 201)
	if rq == other || e.askSocket(first, 200) != rq || e.askSocket(bearer, 201) == rq || e.askSocket(second, 200) != other {
		t.Fatal("duplicate crossed credentials")
	}
	status := "/v1/access-requests/" + rq
	if _, _, err := e.srv.ApproveAccessRequestAs(rq, "operator", localAddr, grant.Approval{Always: true}); err == nil {
		t.Fatal("socket approved always")
	}
	g := jsonField(t, e, "POST", status+"/approve", "admin-token", "{}", 200, "grant_id")
	revoke := "/v1/grants/" + g + "/revoke"
	for _, h := range []http.Header{side, second, bearer} {
		for _, path := range []string{"/v1/whoami", "/v1/grants?include=inactive", status} {
			a := e.send("GET", path, h, "")
			if strings.Contains(a.body, rq) || strings.Contains(a.body, g) || path == status && a.code != 404 {
				t.Fatalf("cross-credential view %s: %v", path, a)
			}
		}
		if a := e.send("POST", revoke, h, ""); a.code != 404 {
			t.Fatalf("cross-credential revoke: %v", a)
		}
		if a := e.send("POST", "/v1/resolve", h, refsBody("other/b")); a.refCode("other/b") != CodeACLDenied {
			t.Fatalf("cross-credential resolve: %v", a)
		}
	}
	e.admin("POST", "/v1/agent-tokens/remove", `{"name":"app"}`, 200)
	if e.resolve("other/b").refCode("other/b") != "" {
		t.Fatal("token removal ended socket grant")
	}
	for _, path := range []string{"/v1/whoami", "/v1/grants", status} {
		if a := e.send("GET", path, first, ""); a.code != 200 || !strings.Contains(a.body, g) {
			t.Fatalf("missing own grant on %s", path)
		}
	}
	e.want(e.send("POST", revoke, first, ""), 200, "")
	if e.resolve("other/b").refCode("other/b") != CodeGrantRevoked || e.send("POST", "/v1/resolve", second, refsBody("other/b")).refCode("other/b") != CodeACLDenied {
		t.Fatal("revocation leaked or failed")
	}
}

// TestSocketGrantLifecycle proves old approvals and pending requests stay dead
// after replacement, including when both stores are reopened.
func TestSocketGrantLifecycle(t *testing.T) {
	for _, change := range []string{"identity", "machine", "enrolment", "socket"} {
		t.Run(change, func(t *testing.T) {
			e := newMachineEnv(t, false)
			e.enableSocketRequests(false)
			h := e.headers(appFacts)
			id := e.askSocket(h, 201)
			jsonField(t, e, "POST", "/v1/access-requests/"+id+"/approve", "admin-token", "{}", 200, "grant_id")
			pending := e.askSocket(h, 201)
			e.allow("nas", "app", "app")
			if e.resolve("other/b").refCode("other/b") != "" {
				t.Fatal("repeated allow ended grant")
			}
			switch change {
			case "identity":
				e.admin("DELETE", "/v1/agents/app", "", 200)
				e.admin("POST", "/v1/agents", `{"name":"app","no_token":true,"permissions":`+appACL+`}`, 200)
			case "machine":
				e.admin("DELETE", "/v1/machines/nas?id="+e.id, "", 200)
				e.id, e.key = e.machine("nas")
			case "enrolment":
				add, err := e.store.Add("nas", true)
				if err != nil {
					t.Fatal(err)
				}
				e.key = e.activate("nas", add.Code)
			case "socket":
				e.admin("DELETE", "/v1/machines/nas/sockets/app", "", 200)
				e.want(e.resolve("other/b"), 403, CodeNotRecognized)
			}
			e.allow("nas", "app", "app")
			ms, err := machine.Open(machine.Options{Path: filepath.Join(e.dir, "machines.json")})
			if err != nil {
				t.Fatal(err)
			}
			gs, err := grant.Open(grant.Options{Path: filepath.Join(e.dir, "grants.json")})
			if err != nil {
				t.Fatal(err)
			}
			e.srv.SetMachineStore(ms)
			e.srv.SetGrantStore(gs)
			if a := e.resolve("other/b"); a.refCode("other/b") != CodeACLDenied {
				t.Fatalf("inherited grant %v", a)
			}
			if len(gs.ListGrants("app", false)) != 0 || len(gs.ListRequests("app", grant.StatusPending)) != 0 {
				t.Fatal("dead socket still active")
			}
			if _, _, err := e.srv.ApproveAccessRequestAs(pending, "operator", localAddr, grant.Approval{}); err == nil {
				t.Fatal("approved stale request")
			}
			gs.Tick()
			if e.askSocket(e.headers(appFacts), 201) == pending {
				t.Fatal("inherited request")
			}
		})
	}
}

// TestSocketSealedGrant refuses key proposals, SSH and unsealed delivery.
// Only the matching public key can spend the one approved use.
func TestSocketSealedGrant(t *testing.T) {
	e := newMachineEnv(t, false)
	e.enableSocketRequests(true)
	h := e.headers(appFacts)
	e.askSocket(h, 400)
	for _, body := range []string{`{"paths":["ssh/host"],"action":"ssh_login","reason":"job"}`, `{"paths":["other/b"],"reason":"job","seal_public_key":"junk"}`} {
		if a := e.send("POST", "/v1/access-requests", h, body); a.code != 403 || a.denial() != CodeOperationNotAvailable {
			t.Fatalf("forbidden request %v", a)
		}
	}
	pair, _ := crypto.GenerateSealKeyPair()
	pub := crypto.EncodeSealKey(&pair.PublicKey)
	if err := e.srv.acl.SetAgentSealKey("app", pub); err != nil {
		t.Fatal(err)
	}
	id := e.askSocket(h, 201)
	if _, _, err := e.srv.ApproveAccessRequestAs(id, "operator", localAddr, grant.Approval{Uses: 1}); err != nil {
		t.Fatal(err)
	}
	if a := e.resolve("other/b"); a.refCode("other/b") != CodeSealedRequired {
		t.Fatalf("no key: %v", a)
	}
	other, _ := crypto.GenerateSealKeyPair()
	h.Set("X-Phoenix-Seal-Key", crypto.EncodeSealKey(&other.PublicKey))
	e.want(e.send("POST", "/v1/resolve", h, refsBody("other/b")), 400, "")
	h.Set("X-Phoenix-Seal-Key", pub)
	for _, want := range []string{"SEALED", CodeGrantExpired} {
		if a := e.send("POST", "/v1/resolve", h, refsBody("other/b")); a.refCode("other/b") != want {
			t.Fatalf("sealed resolve %v, want %s", a, want)
		}
	}
}

// TestSocketMetadataSwap requires the same actionable denial for both metadata routes.
func TestSocketMetadataSwap(t *testing.T) {
	for _, path := range []string{"/v1/metadata/", "/v1/metadata/test/a"} {
		e := newMachineEnv(t, false)
		e.srv.afterMachineAuth = e.swap
		h := e.headers(appFacts)
		kp, _ := crypto.GenerateSealKeyPair()
		h.Set("X-Phoenix-Seal-Key", crypto.EncodeSealKey(&kp.PublicKey))
		a := e.send("GET", path, h, "")
		if a.code != 403 || a.denial() != CodeIdentityChanged || !strings.Contains(a.body, "phoenix whoami") {
			t.Errorf("%s: %v", path, a)
		}
	}
}

// TestSocketLook: an agent behind a socket is shown nothing it may use, exec's
// marked read works, and an approved look is this socket's alone, once.
func TestSocketLook(t *testing.T) {
	e := newMachineEnv(t, true)
	e.enableSocketRequests(false)
	e.srv.SetUseWithoutSeeing(true)
	e.admin("POST", "/v1/agent-tokens/set", `{"name":"app","token":"separate-token"}`, 200)
	e.allow("nas", "side", "app")
	first := e.headers(appFacts)
	others := []http.Header{e.headers(`{"v":1,"socket":"side","uid":12345}`), {"Authorization": {"Bearer separate-token"}}}

	marked := strings.TrimSuffix(refsBody("test/a"), "}") + `,"purpose":"exec","all_or_nothing":true}`
	if a := e.send("POST", "/v1/resolve", first, marked); a.refCode("test/a") != "" {
		t.Fatalf("exec was refused: %v", a)
	}
	refusal := func(h http.Header) map[string]any {
		t.Helper()
		a := e.send("POST", "/v1/resolve", h, refsBody("test/a"))
		if a.refCode("test/a") != CodeUseOrAsk || strings.Contains(a.body, "synthetic-value") {
			t.Fatal("a plain read was not refused")
		}
		return a.json()["error_codes"].(map[string]any)["phoenix://test/a"].(map[string]any)
	}
	if refusal(first)["look_requestable"] != true {
		t.Fatal("a socket is not told that it can ask")
	}

	look := func(h http.Header) string {
		return e.send("POST", "/v1/resolve-look", h, refsBody("test/a")).refCode("test/a")
	}
	ask := func() string {
		t.Helper()
		a := e.send("POST", "/v1/access-requests", first, `{"paths":["test/a"],"action":"look","reason":"job"}`)
		if a.code != 201 {
			t.Fatalf("asking for a look: %v", a)
		}
		return a.json()["id"].(string)
	}
	approve := func(id string) {
		t.Helper()
		jsonField(t, e, "POST", "/v1/access-requests/"+id+"/approve", "admin-token", "{}", 200, "grant_id")
	}
	approve(ask())
	for _, h := range others {
		if refusal(h)["look_approved"] == true || look(h) != CodeUseOrAsk {
			t.Fatal("another credential of the same identity got the look")
		}
	}
	if refusal(first)["look_approved"] != true {
		t.Fatal("the socket is not told that its look is approved")
	}
	if c := look(first); c != "" {
		t.Fatalf("the approved look: %s", c)
	}
	if look(first) == "" {
		t.Fatal("shown twice")
	}

	// It ends with the socket's mapping, like any other approval.
	approve(ask())
	e.admin("DELETE", "/v1/machines/nas/sockets/app", "", 200)
	e.allow("nas", "app", "app")
	if look(first) == "" || refusal(first)["look_approved"] == true {
		t.Fatal("a remapped socket kept the look")
	}

	// A login stays impossible, and a service reads as before.
	if a := e.send("POST", "/v1/access-requests", first, `{"paths":["ssh/x"],"action":"ssh_login","reason":"job"}`); a.code != 403 {
		t.Fatalf("login through a socket: %v", a)
	}
	e.admin("PATCH", "/v1/agents/app/identity", `{"kind":"service"}`, 200)
	if a := e.resolve("test/a"); a.refCode("test/a") != "" {
		t.Fatalf("a service was refused: %v", a)
	}
}
