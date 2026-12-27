package localops

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
)

// T-OPS-1: exact strings only.
func TestMatch(t *testing.T) {
	for line, want := range map[string]string{
		"POST /v1/resolve":                           Resolve,
		"POST /v1/resolve?dry_run=true":              Resolve,
		"GET /v1/whoami":                             Whoami,
		"GET /v1/machine/config":                     Config,
		"HEAD /v1/whoami":                            "",
		"GET /v1/whoami/":                            "",
		"GET /v1/whoami?x=1":                         "",
		"POST /v1/resolve?dry_run=false":             "",
		"POST /v1/resolve?dry_run=true&dry_run=true": "",
		"POST /v1/resolve?dry_run=true&x=1":          "",
		"POST /v1/resolve?":                          "",
		"POST /v1/resolve/":                          "",
		"POST /v1/resolve-approved":                  "",
		"POST /v1/resolve-look":                      Resolve,
		"POST /v1/resolve-look?dry_run=true":         "",
		"POST /v1/Resolve":                           "",
		"POST /v1//resolve":                          "",
		"POST http://x/v1/resolve":                   "",
		"GET /v1/resolve":                            "",
		"POST /v1/whoami":                            "",
		"OPTIONS /v1/whoami":                         "",
		"CONNECT x:443":                              "",
		"GET *":                                      "",
		"get /v1/whoami":                             "",
	} {
		method, target, _ := strings.Cut(line, " ")
		op, ok := Match(method, target)
		if op.ID != want || ok != (want != "") {
			t.Errorf("%s: %q %v, want %q", line, op.ID, ok, want)
		}
	}
}

// T-OPS-2: the table is the one in the plan's operations.json.
func TestTableMatchesOperationsFile(t *testing.T) {
	b, err := os.ReadFile("testdata/operations.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Forwarded []struct {
			ID      string   `json:"id"`
			Method  string   `json:"method"`
			Targets []string `json:"request_targets_allowed_exactly"`
			Headers []string `json:"caller_headers_forwarded"`
			Body    string   `json:"body"`
		} `json:"forwarded"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	type row struct {
		id, method string
		targets    []string
		headers    string
		body       bool
	}
	var got, want []row
	for _, o := range f.Forwarded {
		want = append(want, row{o.ID, o.Method, o.Targets, strings.Join(o.Headers, ","), strings.HasPrefix(o.Body, "JSON, required")})
	}
	for _, o := range ops {
		if o.Forwarded {
			got = append(got, row{o.ID, o.Method, o.Targets, strings.Join(o.Headers, ","), o.Body})
		}
	}
	if len(want) == 0 || !reflect.DeepEqual(got, want) {
		t.Errorf("table %v, file %v", got, want)
	}
}

// TestSocketArguments checks that only canonical metadata, status and grant targets pass.
func TestSocketArguments(t *testing.T) {
	id := strings.Repeat("a", 32)
	for _, target := range []string{"/v1/metadata/", "/v1/metadata/a/b%3Fc", "/v1/metadata/a/?tag=one+two", "/v1/access-requests/req_" + id, "/v1/grants?include=inactive"} {
		if _, ok := Match("GET", target); !ok {
			t.Errorf("refused %q", target)
		}
	}
	for _, target := range []string{"/v1/metadata/a/b%5Cc", "/v1/metadata/a//b", "/v1/metadata/a/../agents", "/v1/metadata/%2E%2E", "/v1/metadata/a%2Fb", "/v1/metadata/%61", "/v1/metadata/?", "/v1/metadata/?tag=x&tag=y", "/v1/metadata/?tag=", "/v1/metadata/a?tag=x", "/v1/grants?agent=a", "/v1/access-requests/req_" + id + "/approve", "/v1/access-requests/req_" + id + "?x=1"} {
		if _, ok := Match("GET", target); ok {
			t.Errorf("accepted %q", target)
		}
	}
}

// A lost answer to a read that can spend an approval is never asked again.
func TestMayChange(t *testing.T) {
	for target, want := range map[string]bool{"/v1/resolve": true, "/v1/resolve-look": true, "/v1/resolve?dry_run=true": false} {
		if op, ok := Match("POST", target); !ok || op.MayChange(target) != want {
			t.Errorf("%s: %v, want %v", target, op.MayChange(target), want)
		}
	}
}
