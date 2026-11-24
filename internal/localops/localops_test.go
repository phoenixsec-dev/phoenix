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
