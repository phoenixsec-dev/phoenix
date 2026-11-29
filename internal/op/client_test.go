package op

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// writeFakeOP creates a shell script that mimics the op CLI.
// It returns the path to the script.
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

func TestAvailableSuccess(t *testing.T) {
	fakeOP := writeFakeOP(t, `echo "ok"`)
	t.Setenv("OP_SERVICE_ACCOUNT_TOKEN", "test-token-value")

	c := New("", WithOPPath(fakeOP))
	if err := c.Available(); err != nil {
		t.Fatalf("Available() should succeed: %v", err)
	}
}

func TestAvailableMissingBinary(t *testing.T) {
	c := New("", WithOPPath("/nonexistent/op-binary-xyz"))
	err := c.Available()
	if err == nil {
		t.Fatal("Available() should fail with missing binary")
	}
	if !errors.Is(err, ErrNotAvailable) {
		t.Fatalf("expected ErrNotAvailable, got: %v", err)
	}
}

func TestAvailableMissingToken(t *testing.T) {
	fakeOP := writeFakeOP(t, `echo "ok"`)
	t.Setenv("OP_SERVICE_ACCOUNT_TOKEN", "")

	c := New("OP_SERVICE_ACCOUNT_TOKEN", WithOPPath(fakeOP))
	err := c.Available()
	if err == nil {
		t.Fatal("Available() should fail with missing token")
	}
	if !errors.Is(err, ErrTokenMissing) {
		t.Fatalf("expected ErrTokenMissing, got: %v", err)
	}
}

func TestReadSuccess(t *testing.T) {
	fakeOP := writeFakeOP(t, `echo "my-secret-value"`)
	t.Setenv("OP_SERVICE_ACCOUNT_TOKEN", "test-token")

	c := New("", WithOPPath(fakeOP))
	val, err := c.Read("op://Vault/Item/Field")
	if err != nil {
		t.Fatalf("Read() failed: %v", err)
	}
	if val != "my-secret-value" {
		t.Fatal("wrong value")
	}
}

func TestReadNotFound(t *testing.T) {
	fakeOP := writeFakeOP(t, `echo "\"Item\" isn't an item in vault" >&2; exit 1`)
	t.Setenv("OP_SERVICE_ACCOUNT_TOKEN", "test-token")

	c := New("", WithOPPath(fakeOP))
	_, err := c.Read("op://Vault/Nonexistent/Field")
	if err == nil {
		t.Fatal("Read() should fail for missing item")
	}
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got: %v", err)
	}
}

func TestReadPermissionDenied(t *testing.T) {
	fakeOP := writeFakeOP(t, `echo "unauthorized: Authentication required" >&2; exit 1`)
	t.Setenv("OP_SERVICE_ACCOUNT_TOKEN", "test-token")

	c := New("", WithOPPath(fakeOP))
	_, err := c.Read("op://Vault/Item/Field")
	if err == nil {
		t.Fatal("Read() should fail for permission denied")
	}
	if !errors.Is(err, ErrPermission) {
		t.Fatalf("expected ErrPermission, got: %v", err)
	}
}

func TestReadTimeout(t *testing.T) {
	fakeOP := writeFakeOP(t, `sleep 10`)
	t.Setenv("OP_SERVICE_ACCOUNT_TOKEN", "test-token")

	c := New("", WithOPPath(fakeOP), WithTimeout(100*time.Millisecond))
	_, err := c.Read("op://Vault/Item/Field")
	if err == nil {
		t.Fatal("Read() should fail on timeout")
	}
	if !errors.Is(err, ErrTimeout) {
		t.Fatalf("expected ErrTimeout, got: %v", err)
	}
}

// Errors are logged and printed, and what op prints can hold a value or the
// token. No error repeats any of it, whatever kind it is.
func TestErrorsHoldNoOPOutput(t *testing.T) {
	t.Setenv("OP_SERVICE_ACCOUNT_TOKEN", "fake-token")
	for name, script := range map[string]string{
		"plain failure":  `echo "fake-value fake-token"; echo "fake-value fake-token" >&2; exit 7`,
		"not found":      `echo "fake-value"; echo "fake-token not found" >&2; exit 1`,
		"permission":     `echo "fake-value"; echo "unauthorized fake-token" >&2; exit 1`,
		"not JSON":       `echo "~fake-value"`,
		"JSON, wrong":    `echo '{"fake-value": ["fake-token"], "fields": "fake-value"}'`,
		"cannot be read": `exec /nonexistent/fake-value`,
	} {
		t.Run(name, func(t *testing.T) {
			c := New("", WithOPPath(writeFakeOP(t, script)))
			var errs []error
			_, err := c.GetItem("Vault", "Item")
			errs = append(errs, err)
			_, err = c.ListItems("Vault")
			errs = append(errs, err)
			_, err = c.ListVaults()
			errs = append(errs, err)
			if strings.Contains(script, "exit") { // else Read succeeds
				_, err = c.Read("op://Vault/Item/Field")
				errs = append(errs, err)
			}
			for i, err := range errs {
				if err == nil {
					t.Fatalf("call %d: no error", i)
				}
				for _, leak := range []string{"fake-value", "fake-token", "'~'"} {
					if strings.Contains(err.Error(), leak) {
						t.Errorf("call %d: the error repeats op's output", i)
					}
				}
			}
		})
	}
	c := New("", WithOPPath(writeFakeOP(t, `exit 7`)))
	if _, err := c.Read("op://Vault/Item/Field"); err == nil || !strings.Contains(err.Error(), "exit 7") {
		t.Errorf("err = %v, want the exit code", err)
	}
}

func TestListVaults(t *testing.T) {
	fakeOP := writeFakeOP(t, `echo '[{"id":"abc","name":"Engineering"},{"id":"def","name":"Personal"}]'`)
	t.Setenv("OP_SERVICE_ACCOUNT_TOKEN", "test-token")

	c := New("", WithOPPath(fakeOP))
	vaults, err := c.ListVaults()
	if err != nil {
		t.Fatalf("ListVaults() failed: %v", err)
	}
	if len(vaults) != 2 {
		t.Fatalf("expected 2 vaults, got %d", len(vaults))
	}
	if vaults[0].Name != "Engineering" {
		t.Fatalf("expected 'Engineering', got %q", vaults[0].Name)
	}
}

func TestListItems(t *testing.T) {
	fakeOP := writeFakeOP(t, `echo '[{"id":"item1","title":"Database Creds","category":"LOGIN"},{"id":"item2","title":"API Key","category":"PASSWORD"}]'`)
	t.Setenv("OP_SERVICE_ACCOUNT_TOKEN", "test-token")

	c := New("", WithOPPath(fakeOP))
	items, err := c.ListItems("Engineering")
	if err != nil {
		t.Fatalf("ListItems() failed: %v", err)
	}
	if len(items) != 2 {
		t.Fatalf("expected 2 items, got %d", len(items))
	}
	if items[0].Title != "Database Creds" {
		t.Fatalf("expected 'Database Creds', got %q", items[0].Title)
	}
}

func TestGetItem(t *testing.T) {
	itemJSON := `{
		"id": "item1",
		"title": "Database Creds",
		"vault": {"id": "v1", "name": "Engineering"},
		"category": "LOGIN",
		"fields": [
			{"id": "f1", "type": "STRING", "label": "username", "value": "admin"},
			{"id": "f2", "type": "CONCEALED", "label": "password", "value": "hunter2"}
		]
	}`
	fakeOP := writeFakeOP(t, `echo '`+itemJSON+`'`)
	t.Setenv("OP_SERVICE_ACCOUNT_TOKEN", "test-token")

	c := New("", WithOPPath(fakeOP))
	item, err := c.GetItem("Engineering", "item1")
	if err != nil {
		t.Fatalf("GetItem() failed: %v", err)
	}
	if item.Title != "Database Creds" {
		t.Fatalf("expected 'Database Creds', got %q", item.Title)
	}
	if len(item.Fields) != 2 {
		t.Fatalf("expected 2 fields, got %d", len(item.Fields))
	}
	if item.Fields[1].Value != "hunter2" {
		t.Fatal("wrong field value")
	}
}

func TestCustomTokenEnv(t *testing.T) {
	fakeOP := writeFakeOP(t, `echo "ok"`)
	t.Setenv("MY_CUSTOM_TOKEN", "test-token")

	c := New("MY_CUSTOM_TOKEN", WithOPPath(fakeOP))
	if err := c.Available(); err != nil {
		t.Fatalf("Available() with custom token env should succeed: %v", err)
	}
}
