package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/phoenixsec/phoenix/internal/op"
)

func TestSlugify(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"Database Creds", "database-creds"},
		{"API Key", "api-key"},
		{"my_app", "my_app"},
		{"Hello World!", "hello-world"},
		{"Stripe (Live)", "stripe-live"},
		{"simple", "simple"},
		{"ALL CAPS", "all-caps"},
		{"with  multiple   spaces", "with--multiple---spaces"},
	}
	for _, tc := range tests {
		got := slugify(tc.input)
		if got != tc.want {
			t.Errorf("slugify(%q) = %q, want %q", tc.input, got, tc.want)
		}
	}
}

func TestSkipCategory(t *testing.T) {
	skip := []string{"SSH_KEY", "DOCUMENT", "CREDIT_CARD", "BANK_ACCOUNT"}
	keep := []string{"LOGIN", "PASSWORD", "API_CREDENTIAL", "SECURE_NOTE", ""}

	for _, cat := range skip {
		if !skipCategory(cat) {
			t.Errorf("skipCategory(%q) should be true", cat)
		}
	}
	for _, cat := range keep {
		if skipCategory(cat) {
			t.Errorf("skipCategory(%q) should be false", cat)
		}
	}
}

func TestIsImportableField(t *testing.T) {
	importable := []string{"CONCEALED", "STRING", "PASSWORD", "EMAIL", "URL"}
	notImportable := []string{"OTP", "SECTION_HEADER", "MENU", "REFERENCE", ""}

	for _, ft := range importable {
		if !isImportableField(ft) {
			t.Errorf("isImportableField(%q) should be true", ft)
		}
	}
	for _, ft := range notImportable {
		if isImportableField(ft) {
			t.Errorf("isImportableField(%q) should be false", ft)
		}
	}
}

func TestPathMapping(t *testing.T) {
	// Verify the path construction matches expectations
	tests := []struct {
		prefix     string
		itemTitle  string
		fieldLabel string
		want       string
	}{
		{"myapp/", "Database Creds", "password", "myapp/database-creds/password"},
		{"myapp/", "Stripe API", "secret-key", "myapp/stripe-api/secret-key"},
		{"prod/", "Slack", "token", "prod/slack/token"},
		{"", "MyItem", "key", "myitem/key"},
	}
	for _, tc := range tests {
		got := tc.prefix + slugify(tc.itemTitle) + "/" + slugify(tc.fieldLabel)
		if got != tc.want {
			t.Errorf("path(%q, %q, %q) = %q, want %q", tc.prefix, tc.itemTitle, tc.fieldLabel, got, tc.want)
		}
	}
}

// writeFakeOP creates a shell script that mimics the op CLI.
func writeFakeOP(t *testing.T, script string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "op")
	content := "#!/bin/sh\n" + script
	if err := os.WriteFile(path, []byte(content), 0755); err != nil {
		t.Fatalf("writing fake op: %v", err)
	}
	return path
}

func TestImport1PasswordDryRun(t *testing.T) {
	// Create a fake op that returns realistic data
	fakeOP := writeFakeOP(t, `
if [ "$1" = "item" ] && [ "$2" = "list" ]; then
  echo '[
    {"id":"i1","title":"Database Creds","category":"LOGIN"},
    {"id":"i2","title":"SSH Key","category":"SSH_KEY"}
  ]'
elif [ "$1" = "item" ] && [ "$2" = "get" ] && [ "$3" = "i1" ]; then
  echo '{"id":"i1","title":"Database Creds","category":"LOGIN","vault":{"id":"v1"},"fields":[
    {"id":"f1","type":"STRING","label":"username","value":"admin"},
    {"id":"f2","type":"CONCEALED","label":"password","value":"hunter2"}
  ]}'
else
  echo "not found" >&2; exit 1
fi
`)
	t.Setenv("OP_SERVICE_ACCOUNT_TOKEN", "test-token")

	client := op.New("", op.WithOPPath(fakeOP))

	items, err := client.ListItems("TestVault")
	if err != nil {
		t.Fatalf("ListItems failed: %v", err)
	}

	if len(items) != 2 {
		t.Fatalf("expected 2 items, got %d", len(items))
	}

	// SSH_KEY should be skipped
	if !skipCategory(items[1].Category) {
		t.Error("SSH_KEY should be skipped")
	}
	if skipCategory(items[0].Category) {
		t.Error("LOGIN should not be skipped")
	}

	// Fetch full item and verify path construction
	full, err := client.GetItem("TestVault", items[0].ID)
	if err != nil {
		t.Fatalf("GetItem failed: %v", err)
	}

	prefix := "myapp/"
	for _, field := range full.Fields {
		if !isImportableField(field.Type) {
			continue
		}
		path := prefix + slugify(full.Title) + "/" + slugify(field.Label)
		if !strings.HasPrefix(path, "myapp/database-creds/") {
			t.Errorf("unexpected path: %s", path)
		}
	}

	// Verify exact paths
	paths := []string{}
	for _, field := range full.Fields {
		if field.Label == "" || !isImportableField(field.Type) {
			continue
		}
		paths = append(paths, prefix+slugify(full.Title)+"/"+slugify(field.Label))
	}
	expected := []string{"myapp/database-creds/username", "myapp/database-creds/password"}
	if len(paths) != len(expected) {
		t.Fatalf("expected %d paths, got %d: %v", len(expected), len(paths), paths)
	}
	for i, p := range paths {
		if p != expected[i] {
			t.Errorf("path[%d] = %q, want %q", i, p, expected[i])
		}
	}
}

func TestImport1PasswordSingleItem(t *testing.T) {
	fakeOP := writeFakeOP(t, `
if [ "$1" = "item" ] && [ "$2" = "get" ]; then
  echo '{"id":"i1","title":"API Key","category":"PASSWORD","vault":{"id":"v1"},"fields":[
    {"id":"f1","type":"CONCEALED","label":"key","value":"sk-abc123"}
  ]}'
else
  echo "unexpected command" >&2; exit 1
fi
`)
	t.Setenv("OP_SERVICE_ACCOUNT_TOKEN", "test-token")

	client := op.New("", op.WithOPPath(fakeOP))
	item, err := client.GetItem("Vault", "API Key")
	if err != nil {
		t.Fatalf("GetItem failed: %v", err)
	}

	if item.Title != "API Key" {
		t.Fatalf("expected title 'API Key', got %q", item.Title)
	}

	path := "prod/" + slugify(item.Title) + "/" + slugify(item.Fields[0].Label)
	if path != "prod/api-key/key" {
		t.Fatalf("expected 'prod/api-key/key', got %q", path)
	}
}

// importOneItem runs an import of one fake item, DB, with the
// fields username and password, against handler. It returns the error.
func importOneItem(t *testing.T, skipExisting bool, handler http.HandlerFunc) error {
	t.Helper()
	fakeOP := writeFakeOP(t, `
echo '{"id":"i1","title":"DB","category":"LOGIN","vault":{"id":"v1"},"fields":[
  {"id":"f1","type":"STRING","label":"username","value":"fake-user"},
  {"id":"f2","type":"CONCEALED","label":"password","value":"fake-pass"}
]}'
`)
	t.Setenv("PATH", filepath.Dir(fakeOP)+":"+os.Getenv("PATH"))
	t.Setenv("OP_SERVICE_ACCOUNT_TOKEN", "fake-op-token")
	t.Setenv("PHOENIX_OP_TOKEN_ENV", "")
	var err error
	withMockServer(t, handler, func() {
		captureStdout(t, func() {
			captureStderr(t, func() { err = import1Password("Vault", "DB", "myapp/", false, skipExisting) })
		})
	})
	return err
}

// --skip-existing never replaces a secret, also when the caller may write but
// not read it. The server decides, in one create-only write.
func TestImport1PasswordSkipExistingNeverOverwrites(t *testing.T) {
	secrets := map[string]string{"myapp/db/username": "kept"}
	err := importOneItem(t, true, func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.Path, "/v1/secrets/")
		var req struct{ Value string }
		json.NewDecoder(r.Body).Decode(&req)
		switch r.Method {
		case "GET": // no read_value
			http.Error(w, `{"error":"access_denied","code":"ACL_DENIED"}`, http.StatusForbidden)
			return
		case "POST":
			if _, ok := secrets[path]; ok {
				http.Error(w, `{"error":"secret already exists"}`, http.StatusConflict)
				return
			}
		}
		secrets[path] = req.Value
		w.Write([]byte(`{"status":"ok"}`))
	})
	if err != nil {
		t.Fatal(err)
	}
	if secrets["myapp/db/username"] != "kept" {
		t.Error("an existing secret was overwritten")
	}
	if secrets["myapp/db/password"] != "fake-pass" {
		t.Error("the new secret was not imported")
	}
}

// An older server has no create-only write. The import stops; it never falls
// back to a write that could overwrite.
func TestImport1PasswordSkipExistingOldServer(t *testing.T) {
	err := importOneItem(t, true, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case "POST":
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		case "PUT":
			t.Error("fell back to a write that overwrites")
		default:
			http.Error(w, `{"error":"secret not found"}`, http.StatusNotFound)
		}
	})
	if err == nil || !strings.Contains(err.Error(), "too old") {
		t.Fatalf("err = %v, want one saying the server is too old", err)
	}
}

func TestImport1PasswordFieldFiltering(t *testing.T) {
	// Verify that only importable field types are included
	fields := []op.Field{
		{ID: "f1", Type: "CONCEALED", Label: "password", Value: "secret"},
		{ID: "f2", Type: "STRING", Label: "username", Value: "admin"},
		{ID: "f3", Type: "OTP", Label: "otp", Value: "otpauth://..."},
		{ID: "f4", Type: "SECTION_HEADER", Label: "section", Value: ""},
		{ID: "f5", Type: "CONCEALED", Label: "", Value: "unlabeled"}, // empty label
		{ID: "f6", Type: "URL", Label: "website", Value: "https://example.com"},
	}

	var imported []string
	for _, field := range fields {
		if field.Label == "" || !isImportableField(field.Type) {
			continue
		}
		imported = append(imported, slugify(field.Label))
	}

	expected := []string{"password", "username", "website"}
	if len(imported) != len(expected) {
		t.Fatalf("expected %d importable fields, got %d: %v", len(expected), len(imported), imported)
	}
	for i, name := range imported {
		if name != expected[i] {
			t.Errorf("imported[%d] = %q, want %q", i, name, expected[i])
		}
	}
}

// The .env import has neither option. Ignoring them would overwrite secrets in
// what was asked to be a preview.
func TestImportEnvRefusesOptionsItLacks(t *testing.T) {
	file := filepath.Join(t.TempDir(), "app.env")
	if err := os.WriteFile(file, []byte("KEY=fake\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, source := range [][]string{nil, {"--from", "env"}} {
		for _, option := range []string{"--dry-run", "--skip-existing"} {
			withMockServer(t, func(w http.ResponseWriter, r *http.Request) {
				t.Errorf("%v %s: %s sent", source, option, r.Method)
			}, func() {
				err := cmdImport(append([]string{file, "-p", "app/", option}, source...))
				if err == nil || !strings.Contains(err.Error(), option) {
					t.Errorf("%v %s: err = %v", source, option, err)
				}
			})
		}
	}
}

// TestImportReportsConflict checks that scripts see a refused replacement
// even when another item in the same batch succeeds.
func TestImportReportsConflict(t *testing.T) {
	s := newLookServer(t, false)
	env := filepath.Join(t.TempDir(), "app.env")
	if err := os.WriteFile(env, []byte("ONE=synthetic\nTHREE=synthetic\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := runCmd(t, cmdImport, env, "-p", "app/"); err == nil || !strings.Contains(err.Error(), "--overwrite") {
		t.Errorf("missing conflict guidance: %v", err)
	}
	if err := importOneItem(t, false, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusConflict) }); err == nil || !strings.Contains(err.Error(), "--overwrite") {
		t.Errorf("missing 1Password conflict guidance: %v", err)
	}
	if got, err := s.backend.Get("app/one"); err != nil || got.Value != "synthetic-one" {
		t.Fatal("replaced existing value")
	}
	if _, err := s.backend.Get("app/three"); err != nil {
		t.Fatal("skipped new path")
	}
}
