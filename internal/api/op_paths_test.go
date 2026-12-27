package api

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/phoenixsec/phoenix/internal/grant"
	"github.com/phoenixsec/phoenix/internal/op"
	"github.com/phoenixsec/phoenix/internal/policy"
	"github.com/phoenixsec/phoenix/internal/store"
)

// opEnv uses a fake CLI that accepts any spelling via read. Only the
// ID-based item lookup returns the field from the listing.
func opEnv(t *testing.T) (*grantEnv, func() int) {
	t.Helper()
	e := newGrantEnv(t)
	dir := t.TempDir()
	t.Setenv("TEST_LIST_LOG", filepath.Join(dir, "calls"))
	t.Setenv("TEST_VAULT", "up")
	script := `#!/bin/sh
case "$1 $2" in
  "item list")
    echo list >> "$TEST_LIST_LOG"
    [ "$TEST_VAULT" = down ] && exit 1
    echo '[{"id":"i1","title":"Dev"},{"id":"i2","title":"Infra"}]' ;;
  "item get")
    case "$3" in
      i1) [ "$TEST_VAULT" = dev-down ] && exit 1
        echo '{"id":"i1","title":"Dev","fields":[
        {"id":"f1","type":"STRING","label":"API Key","value":"1"},
        {"id":"f2","type":"STRING","label":"Private","value":"2"},
        {"id":"f3","type":"STRING","label":"Locked","value":"3"}]}' ;;
      i2)
        if [ "$TEST_VAULT" = collision ]; then
          echo '{"id":"i2","title":"Infra","fields":[{"id":"a","type":"STRING","label":"Key"},{"id":"b","type":"STRING","label":"key!"}]}'
        else
          echo '{"id":"i2","title":"Infra","fields":[{"id":"a","type":"STRING","label":"Key","value":"4"}]}'
        fi ;;
      *) exit 1 ;;
    esac ;;
  "read "*) echo 0 ;;
  *) exit 1 ;;
esac`
	bin := filepath.Join(dir, "op")
	if err := os.WriteFile(bin, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	e.srv.backend = store.NewOPBackend(op.New("TEST_OP_ENV", op.WithOPPath(bin)), "Test", 0)
	pe, err := policy.Load([]byte(`{"attestation":{"dev/*":{"allow_unseal":true},"dev/private":{"request_only":true},"dev/locked":{"source_ip":["192.0.2.30"],"allow_unseal":true}}}`))
	if err != nil {
		t.Fatal(err)
	}
	e.srv.SetPolicy(pe)
	return e, func() int {
		data, err := os.ReadFile(os.Getenv("TEST_LIST_LOG"))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		return strings.Count(string(data), "list")
	}
}

// Denials and request creation cannot probe vault membership or availability.
func TestOPPathDenials(t *testing.T) {
	e, calls := opEnv(t)
	t.Setenv("TEST_VAULT", "down")
	for _, p := range []string{"infra/key", "infra/missing", "Infra/Key"} {
		expect(t, e.sealedGet(p, courierTok), 403, CodeACLDenied)
	}
	expect(t, e.sealedGet("dev/private", courierTok), 403, CodeRequestOnly)
	expect(t, e.sealedGet("dev/locked", courierTok), 403, CodeAttestationRequired)
	expect(t, e.do("POST", "/v1/access-requests", courierTok, `{"paths":["Infra/Key"]}`), 400, CodeInvalidRequest)
	e.request(t, courierTok, "infra/key", "infra/missing")
	m := expect(t, e.resolve("", `{"refs":["phoenix://infra/key","phoenix://dev/locked","phoenix://dev/private"]}`), 200, "")
	if len(m["errors"].(map[string]any)) != 3 || calls() != 0 {
		t.Fatal("denied calls must not consult 1Password")
	}
}

// An alternate spelling cannot escape a rule on the listed spelling.
func TestOPPathExactReads(t *testing.T) {
	e, _ := opEnv(t)
	if e.openSealed(t, e.sealedGet("dev/api-key", courierTok)) != "1" {
		t.Fatal("read the wrong field")
	}
	for _, p := range []string{"dev/API%20Key", "dev/Private", "dev/LOCKED", "dev/f1", "dev/api", "dev/missing", "dev/sub/api-key"} {
		expect(t, e.sealedGet(p, courierTok), 404, "")
	}
	for path, want := range map[string]bool{"dev/api-key": true, "dev/API-Key": false, "dev/locked": false, "dev/missing": false} {
		m := expect(t, e.do("GET", "/v1/policy/check?check=allow_unseal&path="+path, courierTok, ""), 200, "")
		if m["allowed"] != want {
			t.Errorf("allow_unseal for %q: want %t", path, want)
		}
	}
}

// The unseal check must not reveal membership to a seal-denied caller.
func TestOPPathPolicyRequiresSeal(t *testing.T) {
	e, calls := opEnv(t)
	pe, err := policy.Load([]byte(`{"attestation":{"dev/*":{"allow_unseal":true,"require_sealed":true}}}`))
	if err != nil {
		t.Fatal(err)
	}
	e.srv.SetPolicy(pe)
	const url = "/v1/policy/check?check=allow_unseal&path=dev/"
	for _, key := range []string{"", "malformed"} {
		for _, p := range []string{"api-key", "missing"} {
			m := expect(t, e.do("GET", url+p, courierTok, "", "X-Phoenix-Seal-Key: "+key), 200, "")
			if m["allowed"] != false || calls() != 0 {
				t.Fatal("seal-denied check consulted the vault")
			}
		}
	}
	header := "X-Phoenix-Seal-Key: " + e.sealPub
	m := expect(t, e.do("GET", url+"api-key", courierTok, "", header), 200, "")
	if m["allowed"] != true || calls() != 1 {
		t.Fatal("validated seal key did not reach the exact field check")
	}
	t.Setenv("TEST_VAULT", "down")
	expect(t, e.do("GET", url+"api-key", courierTok, "", header), 503, "")
}

// A narrowed approval does not need to inspect unselected item fields.
func TestOPPathNarrowApproval(t *testing.T) {
	e, calls := opEnv(t)
	id := e.request(t, courierTok, "infra/key", "dev/private")
	t.Setenv("TEST_VAULT", "dev-down")
	expect(t, e.do("POST", "/v1/access-requests/"+id+"/approve", approverTok, `{"paths":["other/key"]}`), 400, CodeWideningNotAllowed)
	if calls() != 0 {
		t.Fatal("widening consulted the vault")
	}
	e.approve(t, id, `{"paths":["infra/key"]}`)
	if calls() != 1 {
		t.Fatal("approval should share one vault listing")
	}
}

// Normal and dry resolution share one vault walk per batch, including errors.
func TestOPPathBatch(t *testing.T) {
	e, calls := opEnv(t)
	for _, mode := range []string{"up", "down"} {
		t.Setenv("TEST_VAULT", mode)
		for _, query := range []string{"", "?dry_run=true"} {
			before := calls()
			m := expect(t, e.resolve(query, `{"refs":["phoenix://dev/api-key","phoenix://dev/Private","phoenix://dev/f1","phoenix://dev/private"]}`), 200, "")
			codes := m["error_codes"].(map[string]any)
			values := "sealed_values"
			if query != "" {
				values = "values"
			}
			want, n := CodeNotFound, 1
			if mode == "down" {
				want, n = CodeInternalError, 0
			}
			got := m[values].(map[string]any)
			if len(got) != n || (n == 1 && got["phoenix://dev/api-key"] == nil) || calls() != before+1 {
				t.Fatalf("unexpected batch deliveries or scan count for %s %s", mode, query)
			}
			for path, code := range map[string]string{"dev/Private": want, "dev/f1": want, "dev/private": CodeRequestOnly} {
				if codes["phoenix://"+path].(map[string]any)["code"] != code {
					t.Errorf("wrong code for %s, want %s", path, code)
				}
			}
		}
	}
	expect(t, e.sealedGet("dev/api-key", courierTok), http.StatusServiceUnavailable, "")
}

// Approval checks only the selected paths, including dashboard Always.
// A collision or outage at use time costs no use, even for resolve-approved.
func TestOPPathGrant(t *testing.T) {
	e, _ := opEnv(t)
	id := e.request(t, courierTok, "infra/key", "infra/unknown")
	url := "/v1/access-requests/" + id + "/approve"
	expect(t, e.do("POST", url, approverTok, ""), 404, CodeNotFound)
	if _, _, err := e.srv.ApproveAccessRequestAs(id, "dashboard", "192.0.2.1", grant.Approval{Always: true}); err != nil {
		var ae *ApprovalError
		if !errors.As(err, &ae) || ae.Code != CodeNotFound {
			t.Fatal("wrong Always refusal")
		}
	} else {
		t.Fatal("Always accepted an unknown path")
	}
	t.Setenv("TEST_VAULT", "down")
	expect(t, e.do("POST", url, approverTok, ""), 503, CodeInternalError)
	t.Setenv("TEST_VAULT", "up")
	gid := e.approve(t, id, `{"uses":1,"paths":["infra/key"]}`)
	const refs = `{"refs":["phoenix://infra/key"]}`
	for mode, code := range map[string]string{"down": CodeInternalError, "collision": CodeNotFound} {
		t.Setenv("TEST_VAULT", mode)
		m := expect(t, e.resolve("-approved", refs), 200, "")
		if len(m["sealed_values"].(map[string]any)) != 0 || m["error_codes"].(map[string]any)["phoenix://infra/key"].(map[string]any)["code"] != code {
			t.Fatalf("unexpected approved read for %s", mode)
		}
	}
	t.Setenv("TEST_VAULT", "up")
	expect(t, e.resolve("-approved?dry_run=true", refs), 200, "")
	expect(t, e.resolve("", `{"refs":["phoenix://infra/key","phoenix://dev/Private"],"all_or_nothing":true}`), 200, "")
	if e.left(t, gid, "infra/key") != 1 {
		t.Fatal("failed batch or dry run spent a use")
	}
	m := expect(t, e.resolve("-approved", refs), 200, "")
	if m["sealed_values"].(map[string]any)["phoenix://infra/key"] == nil || e.left(t, gid, "infra/key") != 0 {
		t.Fatal("approved read did not deliver exactly once")
	}
}

// A look at a 1Password field is approved, costs nothing when the vault fails,
// and is shown once. An unseal check that was slow asks the setting again.
func TestOPPathLook(t *testing.T) {
	e, _ := opEnv(t)
	e.srv.SetUseWithoutSeeing(true)
	const refs = `{"refs":["phoenix://infra/key"]}`
	rq := expect(t, e.do("POST", "/v1/access-requests", courierTok, `{"paths":["infra/key"],"action":"look","reason":"why"}`), 201, "")
	gid := e.approve(t, rq["id"].(string), "")
	for mode, code := range map[string]string{"down": CodeInternalError, "collision": CodeNotFound} {
		t.Setenv("TEST_VAULT", mode)
		m := expect(t, e.resolve("-look", refs), 200, "")
		if len(handedOut(m)) != 0 || m["error_codes"].(map[string]any)["phoenix://infra/key"].(map[string]any)["code"] != code || e.left(t, gid, "infra/key") != 1 {
			t.Fatalf("a failed look for %s", mode)
		}
	}
	t.Setenv("TEST_VAULT", "up")
	for _, want := range []int{1, 0} {
		if m := expect(t, e.resolve("-look", refs), 200, ""); len(handedOut(m)) != want {
			t.Fatalf("%d values, want %d", len(handedOut(m)), want)
		}
	}

	// dev/api-key has allow_unseal, and courier may read it.
	const check = "/v1/policy/check?path=dev/api-key&check=allow_unseal"
	seal := "X-Phoenix-Seal-Key: " + e.sealPub
	e.srv.SetUseWithoutSeeing(false)
	if m := expect(t, e.do("GET", check, courierTok, "", seal), 200, ""); m["allowed"] != true {
		t.Fatal("unsealing is refused while it is off")
	}
	e.srv.backend = flipBackend{e.srv.backend, func() { e.srv.SetUseWithoutSeeing(true) }}
	if m := expect(t, e.do("GET", check, courierTok, "", seal), 200, ""); m["allowed"] != false {
		t.Fatal("switched on during the listing, it may still unseal")
	}
}

// File-backed paths remain literal, including mixed case and more than two segments.
func TestOPPathFileParity(t *testing.T) {
	e := newGrantEnv(t)
	const path = "dev/Team/API%20Key"
	seedSecret(t, e.srv, adminTok, path, "1")
	if e.openSealed(t, e.sealedGet(path, courierTok)) != "1" {
		t.Fatal("file path changed")
	}
}

// A hidden 1Password item that can't be fetched answers like a missing one,
// and so does one hidden field of an item that agents otherwise see.
func TestOPHiddenFailsLikeMissing(t *testing.T) {
	e, _ := opEnv(t)
	for _, c := range []struct {
		pattern, hidden, missing string
		routes                   []string
	}{
		{"dev/*", "dev", "nil", []string{"/v1/metadata/%s/private", "/v1/metadata/%s/", "/v1/secrets/%s/", "/v1/metadata/%s/sub/x", "/v1/metadata/%s/sub/", "/v1/secrets/%s/sub/"}},
		{"dev/private", "private", "nil", []string{"/v1/metadata/dev/%s"}},
	} {
		pe, err := policy.Load([]byte(`{"attestation":{"` + c.pattern + `":{"hidden":true}}}`))
		if err != nil {
			t.Fatal(err)
		}
		e.srv.SetPolicy(pe)
		for _, vault := range []string{"up", "dev-down", "down"} {
			t.Setenv("TEST_VAULT", vault)
			for _, route := range c.routes {
				at := func(name string) (int, string) {
					w := e.do("GET", strings.Replace(route, "%s", name, 1), adminTok, "")
					return w.Code, w.Body.String()
				}
				c1, b1 := at(c.hidden)
				c2, b2 := at(c.missing)
				if c1 != c2 || b1 != b2 {
					t.Errorf("%s, vault %s: hidden %d %s, missing %d %s", route, vault, c1, failBody(b1), c2, failBody(b2))
				}
			}
		}
	}

	// Nor does it break the lists of everything else.
	pe, err := policy.Load([]byte(`{"attestation":{"dev/**":{"hidden":true}}}`))
	if err != nil {
		t.Fatal(err)
	}
	e.srv.SetPolicy(pe)
	t.Setenv("TEST_VAULT", "dev-down")
	for _, route := range []string{"/v1/secrets/", "/v1/metadata/", "/v1/metadata/?tag=x"} {
		if w := e.do("GET", route, adminTok, ""); w.Code != 200 || strings.Contains(w.Body.String(), "dev/") {
			t.Errorf("%s with a hidden item down: %d %s", route, w.Code, failBody(w.Body.String()))
		}
	}
}
