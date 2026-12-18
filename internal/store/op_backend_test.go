package store

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/phoenixsec/phoenix/internal/op"
)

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

// fakeFieldBackend serves successive item snapshots without invoking op read.
func fakeFieldBackend(t *testing.T, ttl time.Duration) *OPBackend {
	t.Helper()
	fakeOP := writeFakeOP(t, `
case "$1 $2" in
  "item list") echo '[{"id":"i1","title":"My App"}]' ;;
  "item get") [ "$3" = i1 ] || exit 1
    printf '{"id":"i1","title":"My App","fields":[{"type":"CONCEALED","id":"%s","label":"API Key","value":"%s"}]}' "$TEST_FIELD_ID" "$TEST_GENERATION" ;;
  *) exit 1 ;;
esac`)
	t.Setenv("TEST_FIELD_ID", "a")
	t.Setenv("TEST_GENERATION", "1")
	return NewOPBackend(op.New("TEST_OP_ENV", op.WithOPPath(fakeOP)), "Engineering", ttl)
}

// Only the path produced by the two slugs can open the listed field.
func TestOPBackendGet(t *testing.T) {
	b := fakeFieldBackend(t, 0)
	secret, err := b.Get("my-app/api-key")
	if err != nil || secret.Path != "my-app/api-key" || secret.Value != "1" {
		t.Fatalf("listed field read failed: %v", err)
	}
	for _, path := range []string{"My App/API Key", "MY-APP/api-key", "my-app/a", "i1/a", "my-app/section/api-key", "my-app/missing"} {
		if _, err := b.Get(path); !errors.Is(err, ErrSecretNotFound) {
			t.Errorf("unlisted path %q: %v", path, err)
		}
	}
}

// A listing must never silently pick a winner, even after a third collision.
func TestOPBackendCollisions(t *testing.T) {
	fake := writeFakeOP(t, `
case "$1 $2 $3" in
  "item list "*) echo '[{"id":"i1","title":"A!"},{"id":"i2","title":"a"}]' ;;
  "item get i1") echo '{"id":"i1","title":"A!","fields":[
    {"id":"one","type":"STRING","label":"User"},
    {"id":"two","type":"STRING","label":"user!"},
    {"id":"three","type":"STRING","label":"USER"},
    {"id":"four","type":"STRING","label":"Key"},
    {"id":"five","type":"STRING","label":"!"},
    {"id":"six","type":"STRING","label":"other"}]}' ;;
  "item get i2") echo '{"id":"i2","title":"a","fields":[{"id":"four","type":"STRING","label":"key"}]}' ;;
  *) exit 1 ;;
esac`)
	b := NewOPBackend(op.New("TEST_OP_ENV", op.WithOPPath(fake)), "Vault", time.Minute)
	paths, err := b.List("")
	if err != nil || len(paths) != 1 || paths[0] != "a/other" {
		t.Fatalf("listed %v, err %v", paths, err)
	}
	for _, p := range []string{"a/key", "a/user"} {
		if _, err := b.Get(p); !errors.Is(err, ErrSecretNotFound) {
			t.Errorf("collision at %s: %v", p, err)
		}
	}
}

// A cold read fetches only possible matches and reuses the matching value.
func TestOPBackendColdReadCost(t *testing.T) {
	log := filepath.Join(t.TempDir(), "calls")
	t.Setenv("TEST_CALLS", log)
	fake := writeFakeOP(t, `
echo "$2" >> "$TEST_CALLS"
case "$1 $2 $3" in
  "item list "*) echo '[{"id":"i1","title":"App"},{"id":"i2","title":"App2"},{"id":"i3","title":"Elsewhere"}]' ;;
  "item get i1") echo '{"id":"i1","title":"App","fields":[{"id":"a","type":"STRING","label":"key","value":"1"}]}' ;;
  *) exit 1 ;;
esac`)
	b := NewOPBackend(op.New("TEST_OP_ENV", op.WithOPPath(fake)), "Vault", 0)
	if s, err := b.Get("app/key"); err != nil || s.Value != "1" {
		t.Fatalf("cold read: %v", err)
	}
	if calls, err := os.ReadFile(log); err != nil || string(calls) != "list\nget\n" {
		t.Fatal("expected one item list and one item get")
	}
	if paths, err := b.List("app/"); err != nil || len(paths) != 1 {
		t.Fatalf("prefix lookup: %v", err)
	}
}

// Concurrent list and read calls must see the same complete group.
func TestOPBackendConcurrentLookup(t *testing.T) {
	b := fakeFieldBackend(t, time.Minute)
	var wg sync.WaitGroup
	for range 5 {
		wg.Go(func() {
			if paths, err := b.List("my-app/"); err != nil || len(paths) != 1 {
				t.Error("incomplete listing")
			}
		})
		wg.Go(func() {
			if s, err := b.Get("my-app/api-key"); err != nil || s.Value != "1" {
				t.Error("wrong field")
			}
		})
	}
	wg.Wait()
}

// Losing even one item makes uniqueness unknown and must not seed the cache.
func TestOPBackendPartialListing(t *testing.T) {
	fake := writeFakeOP(t, `
case "$1 $2 $3" in
  "item list "*) echo '[{"id":"i1","title":"app"},{"id":"i2","title":"App!"}]' ;;
  "item get i1") echo '{"id":"i1","title":"app","fields":[{"id":"a","type":"STRING","label":"key"}]}' ;;
  "item get i2") [ "$TEST_DOWN" = yes ] && exit 1
    echo '{"id":"i2","title":"App!","fields":[]}' ;;
  *) exit 1 ;;
esac`)
	b := NewOPBackend(op.New("TEST_OP_ENV", op.WithOPPath(fake)), "Vault", time.Minute)
	t.Setenv("TEST_DOWN", "yes")
	if paths, err := b.List(""); err == nil || len(paths) != 0 {
		t.Fatal("incomplete list succeeded")
	}
	if _, err := b.Get("app/key"); err == nil || errors.Is(err, ErrSecretNotFound) {
		t.Fatal("incomplete listing must fail as unavailable")
	}
	t.Setenv("TEST_DOWN", "no")
	if _, err := b.Get("app/key"); err != nil {
		t.Fatal(err)
	}
}

func TestOPBackendGetInvalidPath(t *testing.T) {
	client := op.New("")
	backend := NewOPBackend(client, "Engineering", 0)

	_, err := backend.Get("no-slash")
	if !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("expected ErrInvalidPath, got: %v", err)
	}
}

// An uncached value may only come from the field ID seen in the listing.
func TestOPBackendChangedField(t *testing.T) {
	b := fakeFieldBackend(t, time.Minute)
	if _, err := b.List(""); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TEST_FIELD_ID", "b")
	if _, err := b.Get("my-app/api-key"); !errors.Is(err, ErrSecretNotFound) {
		t.Fatalf("substituted field: %v", err)
	}
}

// The cached value and the listing expire together.
func TestOPBackendCacheExpiry(t *testing.T) {
	b := fakeFieldBackend(t, time.Minute)
	check := func(want string) {
		t.Helper()
		if s, err := b.Get("my-app/api-key"); err != nil || s.Value != want {
			t.Fatalf("wrong generation: %v", err)
		}
	}
	check("1")
	t.Setenv("TEST_GENERATION", "2")
	check("1")
	b.cache.expires = time.Now().Add(-time.Second)
	check("2")
}

func TestOPBackendSetDeleteReadOnly(t *testing.T) {
	client := op.New("")
	backend := NewOPBackend(client, "Vault", 0)

	if err := backend.Set("ns/key", "v", "agent", "", nil); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("Set should return ErrReadOnly, got: %v", err)
	}
	if err := backend.Delete("ns/key"); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("Delete should return ErrReadOnly, got: %v", err)
	}
}

func TestOPBackendProperties(t *testing.T) {
	client := op.New("")
	backend := NewOPBackend(client, "Vault", 0)

	if !backend.ReadOnly() {
		t.Fatal("OPBackend should be read-only")
	}
	if backend.Name() != "1password" {
		t.Fatalf("expected name '1password', got %q", backend.Name())
	}
	if backend.Count() != -1 {
		t.Fatalf("expected count -1, got %d", backend.Count())
	}
}

func TestOPBackendList(t *testing.T) {
	// Realistic fake: `op item list` returns metadata-only (no fields),
	// `op item get <id>` returns the full item with fields populated.
	fakeOP := writeFakeOP(t, `
if [ "$1" = "item" ] && [ "$2" = "list" ]; then
  echo '[
    {"id":"i1","title":"Database Creds","category":"LOGIN"},
    {"id":"i2","title":"API Key","category":"PASSWORD"},
    {"id":"i3","title":"SSH Access","category":"SSH_KEY"}
  ]'
elif [ "$1" = "item" ] && [ "$2" = "get" ]; then
  case "$3" in
    i1)
      echo '{"id":"i1","title":"Database Creds","category":"LOGIN","vault":{"id":"v1"},"fields":[
        {"id":"f1","type":"STRING","label":"username","value":"admin"},
        {"id":"f2","type":"CONCEALED","label":"password","value":"pw"}
      ]}'
      ;;
    i2)
      echo '{"id":"i2","title":"API Key","category":"PASSWORD","vault":{"id":"v1"},"fields":[
        {"id":"f3","type":"CONCEALED","label":"key","value":"sk-123"}
      ]}'
      ;;
    *)
      echo "not found" >&2; exit 1
      ;;
  esac
else
  echo "unknown command" >&2; exit 1
fi
`)
	t.Setenv("OP_SERVICE_ACCOUNT_TOKEN", "test-token")

	client := op.New("", op.WithOPPath(fakeOP))
	backend := NewOPBackend(client, "Vault", 0)

	paths, err := backend.List("")
	if err != nil {
		t.Fatalf("List() failed: %v", err)
	}

	// SSH_KEY should be skipped (not even fetched). We expect:
	// database-creds/username, database-creds/password, api-key/key
	if len(paths) != 3 {
		t.Fatalf("expected 3 paths, got %d: %v", len(paths), paths)
	}

	// Test with prefix filter
	paths2, err := backend.List("database-creds/")
	if err != nil {
		t.Fatalf("List(prefix) failed: %v", err)
	}
	if len(paths2) != 2 {
		t.Fatalf("expected 2 paths with prefix, got %d: %v", len(paths2), paths2)
	}
}

func TestOPBackendListCache(t *testing.T) {
	// Verify that List() caches results and doesn't re-fetch.
	dir := t.TempDir()
	counterFile := filepath.Join(dir, "count")
	os.WriteFile(counterFile, []byte("0"), 0644)

	fakeOP := writeFakeOP(t, `
COUNT=$(cat `+counterFile+`)
COUNT=$((COUNT + 1))
echo $COUNT > `+counterFile+`
if [ "$1" = "item" ] && [ "$2" = "list" ]; then
  echo '[{"id":"i1","title":"Test Item","category":"LOGIN"}]'
elif [ "$1" = "item" ] && [ "$2" = "get" ]; then
  echo '{"id":"i1","title":"Test Item","category":"LOGIN","vault":{"id":"v1"},"fields":[
    {"id":"f1","type":"CONCEALED","label":"secret","value":"val"}
  ]}'
fi
`)
	t.Setenv("OP_SERVICE_ACCOUNT_TOKEN", "test-token")

	client := op.New("", op.WithOPPath(fakeOP))
	backend := NewOPBackend(client, "Vault", 5*time.Minute)

	// First list — fetches from op
	p1, err := backend.List("")
	if err != nil {
		t.Fatalf("first List() failed: %v", err)
	}
	if len(p1) != 1 {
		t.Fatalf("expected 1 path, got %d", len(p1))
	}

	// Second list — should come from cache (no additional op calls)
	p2, err := backend.List("")
	if err != nil {
		t.Fatalf("second List() failed: %v", err)
	}
	if len(p2) != 1 {
		t.Fatalf("expected 1 path from cache, got %d", len(p2))
	}

	// op was called twice for first list (item list + item get), zero for second
	countData, _ := os.ReadFile(counterFile)
	if string(countData) != "2\n" {
		t.Fatalf("expected op called 2 times total (list + get), counter: %q", string(countData))
	}
}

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
	keep := []string{"LOGIN", "PASSWORD", "API_CREDENTIAL", "SECURE_NOTE"}

	for _, cat := range skip {
		if !skipCategory(cat) {
			t.Errorf("expected skipCategory(%q) = true", cat)
		}
	}
	for _, cat := range keep {
		if skipCategory(cat) {
			t.Errorf("expected skipCategory(%q) = false", cat)
		}
	}
}

func TestIsSecretField(t *testing.T) {
	secret := []string{"CONCEALED", "STRING", "PASSWORD", "EMAIL", "URL"}
	notSecret := []string{"OTP", "SECTION_HEADER", "MENU", "REFERENCE"}

	for _, ft := range secret {
		if !isSecretField(ft) {
			t.Errorf("expected isSecretField(%q) = true", ft)
		}
	}
	for _, ft := range notSecret {
		if isSecretField(ft) {
			t.Errorf("expected isSecretField(%q) = false", ft)
		}
	}
}

// R1-2: Metadata must not run op at all; the API calls it once per listed
// path, and with caching off each op call is a full vault walk.
func TestOPBackendMetadataRunsNoOP(t *testing.T) {
	fakeOP := writeFakeOP(t, `echo "op must not run" >&2; exit 1`)
	t.Setenv("OP_SERVICE_ACCOUNT_TOKEN", "test-token")

	backend := NewOPBackend(op.New("", op.WithOPPath(fakeOP)), "Vault", 0)
	m, err := backend.Metadata("ns/key")
	if err != nil {
		t.Fatalf("Metadata() ran op or failed: %v", err)
	}
	if m.Description != "1Password field" {
		t.Fatalf("description = %q", m.Description)
	}
	if _, err := backend.Metadata("no-slash"); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("invalid path: %v", err)
	}
}
