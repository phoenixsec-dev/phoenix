package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCmdPolicyTestNoTimeFlag(t *testing.T) {
	dir := t.TempDir()
	policyPath := filepath.Join(dir, "policy.json")
	policyData := `{
		"attestation": {
			"open/*": {}
		}
	}`
	os.WriteFile(policyPath, []byte(policyData), 0644)

	origPolicy := os.Getenv("PHOENIX_POLICY")
	os.Setenv("PHOENIX_POLICY", policyPath)
	defer os.Setenv("PHOENIX_POLICY", origPolicy)

	// An empty rule passes
	err := cmdPolicyTest([]string{"open/key"})
	if err != nil {
		t.Fatalf("expected pass: %v", err)
	}
}

func TestCmdPolicyTestNoMatch(t *testing.T) {
	dir := t.TempDir()
	policyPath := filepath.Join(dir, "policy.json")
	os.WriteFile(policyPath, []byte(`{"attestation":{"prod/*":{"source_ip":["10.0.0.1"]}}}`), 0644)

	origPolicy := os.Getenv("PHOENIX_POLICY")
	os.Setenv("PHOENIX_POLICY", policyPath)
	defer os.Setenv("PHOENIX_POLICY", origPolicy)

	// Path doesn't match any policy
	err := cmdPolicyTest([]string{"dev/key"})
	if err != nil {
		t.Fatalf("no-match should not return error: %v", err)
	}
}

func TestCmdPolicyTestIPCheck(t *testing.T) {
	dir := t.TempDir()
	policyPath := filepath.Join(dir, "policy.json")
	policyData := `{
		"attestation": {
			"net/*": {
				"source_ip": ["192.168.1.10"]
			}
		}
	}`
	os.WriteFile(policyPath, []byte(policyData), 0644)

	origPolicy := os.Getenv("PHOENIX_POLICY")
	os.Setenv("PHOENIX_POLICY", policyPath)
	defer os.Setenv("PHOENIX_POLICY", origPolicy)

	// Matching IP
	err := cmdPolicyTest([]string{"--ip", "192.168.1.10", "net/key"})
	if err != nil {
		t.Fatalf("expected pass with matching IP: %v", err)
	}

	// Non-matching IP — prints FAIL but no error return
	err = cmdPolicyTest([]string{"--ip", "10.0.0.1", "net/key"})
	if err != nil {
		t.Fatalf("should not return error: %v", err)
	}
}

func TestCmdPolicyShowIncludesRequireSealed(t *testing.T) {
	dir := t.TempDir()
	policyPath := filepath.Join(dir, "policy.json")
	policyData := `{
		"attestation": {
			"secure/*": {
				"require_sealed": true
			}
		}
	}`
	if err := os.WriteFile(policyPath, []byte(policyData), 0644); err != nil {
		t.Fatalf("write policy: %v", err)
	}

	out := captureStdout(t, func() {
		if err := cmdPolicyShow([]string{"secure/db", "--file", policyPath}); err != nil {
			t.Fatalf("cmdPolicyShow: %v", err)
		}
	})
	if !strings.Contains(out, "Pattern: secure/*") {
		t.Fatalf("expected matched pattern in output, got: %s", out)
	}
	if !strings.Contains(out, "require_sealed: true") {
		t.Fatalf("expected require_sealed in output, got: %s", out)
	}
}

func captureStdout(t *testing.T, fn func()) string {
	t.Helper()

	orig := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	os.Stdout = w
	defer func() { os.Stdout = orig }()

	fn()

	if err := w.Close(); err != nil {
		t.Fatalf("close write pipe: %v", err)
	}
	var buf bytes.Buffer
	if _, err := io.Copy(&buf, r); err != nil {
		t.Fatalf("read stdout: %v", err)
	}
	if err := r.Close(); err != nil {
		t.Fatalf("close read pipe: %v", err)
	}
	return buf.String()
}

// Without --file, policy show asks the server for the live rules and picks
// the one that matches, as the server would.
func TestCmdPolicyShowLive(t *testing.T) {
	var calls callLog
	useMockServer(t, func(w http.ResponseWriter, r *http.Request) {
		calls.add(r)
		w.Write([]byte(`{"rules":{"infra/*":{"source_ip":["192.0.2.10"]},"infra/db":{"require_sealed":true}},"file":"/x/policy.json"}`))
	})
	t.Setenv("PHOENIX_POLICY", "")
	out := captureStdout(t, func() {
		if err := cmdPolicyShow([]string{"infra/db"}); err != nil {
			t.Fatal(err)
		}
	})
	if !strings.Contains(out, "Pattern: infra/db") || !strings.Contains(out, "require_sealed: true") || strings.Contains(out, "192.0.2.10") {
		t.Fatalf("output: %s", out)
	}
	if !strings.Contains(calls.String(), "GET /v1/policy/rules") {
		t.Fatalf("calls: %s", calls.String())
	}
}

// add-source-ip sends only the addresses to add; the server keeps the rest.
func TestCmdPolicyAddSourceIP(t *testing.T) {
	var calls callLog
	useMockServer(t, func(w http.ResponseWriter, r *http.Request) {
		calls.add(r)
		w.Write([]byte(`{"status":"unchanged","message":"nothing to change"}`))
	})
	captureStdout(t, func() {
		if err := cmdPolicyAddSourceIP([]string{"infra/*", "192.0.2.7", "--reason", "new box"}); err != nil {
			t.Fatal(err)
		}
	})
	want := `POST /v1/policy/rules {"op":"add_source_ip","path":"infra/*","reason":"new box","rule":{"source_ip":["192.0.2.7"]}}`
	if got := calls.String(); !strings.Contains(got, want) {
		t.Fatalf("sent %s", got)
	}
	if err := cmdPolicyAddSourceIP([]string{"infra/*"}); err == nil {
		t.Fatal("no address must be a usage error")
	}
}

// An empty --file is a usage error, never a quiet switch to the live server.
func TestCmdPolicyShowEmptyFile(t *testing.T) {
	var calls callLog
	useMockServer(t, func(w http.ResponseWriter, r *http.Request) { calls.add(r) })
	if err := cmdPolicyShow([]string{"infra/db", "--file", ""}); err == nil || !strings.Contains(err.Error(), "usage") {
		t.Fatalf("err = %v", err)
	}
	if calls.String() != "" {
		t.Fatalf("the server was asked: %s", calls.String())
	}
}

// Rules read without admin may leave some out, so none of the commands says
// that nothing applies.
func TestPartialRulesClaimNothing(t *testing.T) {
	t.Setenv("PHOENIX_TOKEN", "test-token")
	withMockServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"rules":{},"file":"/data/policy.json","partial":true}`))
	}, func() {
		show, err := run(t, "", func() error { return cmdPolicyShow([]string{"app/key"}) })
		if err != nil {
			t.Fatal(err)
		}
		rules, err := run(t, "", func() error { return cmdPolicyRules(nil) })
		if err != nil {
			t.Fatal(err)
		}
		mcp, _ := mcpToolPolicyRule(json.RawMessage(`{}`), nil)
		for name, out := range map[string]string{"show": show, "rules": rules, "MCP": mcp} {
			if !strings.Contains(out, "not shown") || strings.Contains(out, "no address or sealing limit") || strings.Contains(strings.ToLower(out), "no rules") {
				t.Errorf("%s: %q", name, out)
			}
		}
	})
}
