package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/phoenixsec/phoenix/internal/acl"
	"github.com/phoenixsec/phoenix/internal/policy"
)

// phoenix generate and its tool print the path and nothing else, on success and
// on failure, and leave no value in the audit log.
func TestGeneratePrintsOnlyThePath(t *testing.T) {
	s := newLookServer(t, false)
	var out string
	errOut := captureStderr(t, func() {
		var err error
		if out, err = runCmd(t, cmdGenerate, "app/new", "--length", "30", "--chars", "alnum", "-d", "for tests"); err != nil {
			t.Error(err)
		}
	})
	if out != "app/new\n" || errOut != "" {
		t.Fatalf("printed %d and %d bytes, want the path alone", len(out), len(errOut))
	}
	first, err := s.backend.Get("app/new")
	if err != nil || len(first.Value) != 30 || first.Metadata.Description != "for tests" {
		t.Fatalf("not stored as asked: %v", err)
	}
	_, err = runCmd(t, cmdGenerate, "app/new")
	if err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("overwriting: %v", err)
	}
	text, isErr := mcpDispatchTool("phoenix_generate", json.RawMessage(`{"path":"app/new"}`), nil)
	if !isErr || !strings.Contains(text, "already exists") {
		t.Fatal("the tool replaced a secret")
	}
	if same, _ := s.backend.Get("app/new"); same.Value != first.Value {
		t.Fatal("replaced without being told to")
	}
	if text, isErr := mcpDispatchTool("phoenix_generate", json.RawMessage(`{"path":"app/new","overwrite":true}`), nil); isErr || text != "app/new" {
		t.Fatalf("the tool answered %d bytes, want the path alone", len(text))
	}
	second, _ := s.backend.Get("app/new")
	// An empty list of tags clears them; none given keeps them.
	for _, c := range []struct {
		args string
		want int
	}{{`"tags":["a","b"]`, 2}, {`"length":20`, 2}, {`"tags":[]`, 0}} {
		mcpDispatchTool("phoenix_generate", json.RawMessage(`{"path":"app/new","overwrite":true,`+c.args+`}`), nil)
		if got, _ := s.backend.Get("app/new"); len(got.Metadata.Tags) != c.want {
			t.Errorf("%s: tags %v", c.args, got.Metadata.Tags)
		}
	}
	log, _ := os.ReadFile(s.audit)
	for _, v := range []string{first.Value, second.Value} {
		if strings.Contains(string(log)+err.Error()+text, v) {
			t.Fatal("a generated value was shown")
		}
	}
}

// TestSealedWrites uses a key kept by the CLI and registered for the agent.
func TestSealedWrites(t *testing.T) {
	s := newLookServer(t, false)
	if err := s.acl.UpdateAgent("worker", token, []acl.Permission{{Path: "app/*", Actions: []acl.Action{acl.ActionWrite, acl.ActionDelete}}}); err != nil {
		t.Fatal(err)
	}
	pe, err := policy.Load([]byte(`{"attestation":{"app/*":{"require_sealed":true}}}`))
	if err != nil {
		t.Fatal(err)
	}
	s.srv.SetPolicy(pe)
	const path = "app/one"
	if err := cmdDelete([]string{path}); err == nil {
		t.Fatal("delete without key succeeded")
	}
	file, err := keptKeyPath("worker")
	if err != nil {
		t.Fatal(err)
	}
	key, err := ensureKeptKey(file, "worker")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.acl.SetAgentSealKey("worker", publicOf(key)); err != nil {
		t.Fatal(err)
	}
	other, err := makeKeptKey(file+".other", "worker")
	if err != nil {
		t.Fatal(err)
	}
	withSealKey(t, other)
	if _, bad := mcpDispatchTool("phoenix_generate", json.RawMessage(`{"path":"app/one","overwrite":true}`), nil); !bad {
		t.Fatal("accepted a different key")
	}
	withSealKey(t, nil)
	if err := cmdGenerate([]string{path, "--overwrite"}); err != nil {
		t.Fatal(err)
	}
	if _, bad := mcpDispatchTool("phoenix_generate", json.RawMessage(`{"path":"app/one","overwrite":true}`), nil); bad {
		t.Fatal("MCP generation failed")
	}
	withStdin(t, "synthetic input")
	if err := cmdSet([]string{path, "--value-stdin", "--overwrite"}); err != nil {
		t.Fatal(err)
	}
	if err := cmdDelete([]string{path}); err != nil {
		t.Fatal(err)
	}
}
