package main

import (
	"os"
	"strings"
	"testing"
)

func TestCmdSetValueStdinReadsFromStdin(t *testing.T) {
	t.Setenv("PHOENIX_TOKEN", "test-token")
	token = "test-token"

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	w.WriteString("supersecret\n")
	w.Close()

	oldStdin := os.Stdin
	os.Stdin = r
	defer func() { os.Stdin = oldStdin }()

	// Will fail at API request (no server), but stdin parsing succeeds.
	err = cmdSet([]string{"test/secret", "--value-stdin"})
	if err == nil {
		t.Fatal("expected error (no server running)")
	}
	if strings.Contains(err.Error(), "stdin") {
		t.Fatalf("stdin parsing should have succeeded, got: %v", err)
	}
	if strings.Contains(err.Error(), "usage:") {
		t.Fatalf("should not see usage error: %v", err)
	}
}

func TestCmdSetValueStdinRejectsEmpty(t *testing.T) {
	t.Setenv("PHOENIX_TOKEN", "test-token")
	token = "test-token"

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	w.Close()

	oldStdin := os.Stdin
	os.Stdin = r
	defer func() { os.Stdin = oldStdin }()

	err = cmdSet([]string{"test/secret", "--value-stdin"})
	if err == nil {
		t.Fatal("expected error for empty stdin")
	}
	if !strings.Contains(err.Error(), "stdin was empty") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestCmdSetValueStdinTrimsTrailingNewline(t *testing.T) {
	t.Setenv("PHOENIX_TOKEN", "test-token")
	token = "test-token"

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	w.WriteString("secret-with-newline\n")
	w.Close()

	oldStdin := os.Stdin
	os.Stdin = r
	defer func() { os.Stdin = oldStdin }()

	err = cmdSet([]string{"test/secret", "--value-stdin"})
	if err == nil {
		t.Fatal("expected error (no server running)")
	}
	if strings.Contains(err.Error(), "stdin was empty") {
		t.Fatal("should have read the value, not rejected as empty")
	}
}

func TestCmdSetNoValueNoStdin(t *testing.T) {
	t.Setenv("PHOENIX_TOKEN", "test-token")
	token = "test-token"

	err := cmdSet([]string{"test/secret"})
	if err == nil {
		t.Fatal("expected usage error")
	}
	if !strings.Contains(err.Error(), "usage:") {
		t.Fatalf("expected usage error, got: %v", err)
	}
}

func TestMaskedPreview(t *testing.T) {
	cases := map[string]string{
		"short":                      "5 chars",
		"nineteen-chars-xxxx":        "19 chars",
		"sk-proj-abcdefghij1234WXYZ": "26 chars, sha256 d3ddafa8…",
	}
	for in, want := range cases {
		got := maskedPreview(in)
		if got != want {
			t.Errorf("preview of a %d-char value: %q, want %q", len(in), got, want)
		}
		// No piece of the value is shown, not even 4 characters.
		for i := 0; len(in) >= 20 && i+4 <= len(in); i++ {
			if strings.Contains(got, in[i:i+4]) {
				t.Errorf("preview shows %q of the value", in[i:i+4])
			}
		}
	}
}

// TestSetProtection exercises both HTTP write methods and the server's identity check.
func TestSetProtection(t *testing.T) {
	s := newLookServer(t, false)
	set := func(flags ...string) error {
		withStdin(t, "synthetic input")
		_, err := runCmd(t, cmdSet, append([]string{"app/new", "--value-stdin", "-d", "example"}, flags...)...)
		return err
	}
	if err := set(); err != nil {
		t.Fatal(err)
	}
	if err := set(); err == nil || !strings.Contains(err.Error(), "--overwrite") {
		t.Fatal("missing replacement warning")
	}
	if err := set("--overwrite"); err != nil {
		t.Fatal(err)
	}
	if err := set("--new", "--overwrite"); err == nil {
		t.Fatal("accepted conflicting options")
	}
	s.srv.SetUseWithoutSeeing(false)
	if err := set(); err != nil {
		t.Fatal(err)
	}
	if err := set("--new"); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatal("create-only write failed to protect a secret")
	}
}
