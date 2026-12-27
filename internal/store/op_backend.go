package store

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/phoenixsec/phoenix/internal/op"
)

// OPBackend reads secrets from 1Password via the op CLI.
// It is read-only — Set and Delete return ErrReadOnly.
type OPBackend struct {
	client   *op.Client
	vault    string
	cacheTTL time.Duration

	mu    sync.Mutex
	cache *opIndex
}

// One index binds each unique Phoenix path to the item and field that
// produced it. Only values actually requested are cached, for at most the
// lifetime of that listing.
type opIndex struct {
	expires time.Time
	groups  map[string]*opGroup
}

// Only items with the same title slug can contribute to a path. Load
// their fields together so an unrelated item never delays a single read.
type opGroup struct {
	items  []op.Item
	mu     sync.Mutex
	fields map[string]*opField
}

type opField struct {
	itemID, fieldID string
	mu              sync.Mutex
	secret          *Secret
}

// NewOPBackend creates a read-only 1Password backend. A zero TTL disables
// caching between requests.
func NewOPBackend(client *op.Client, vault string, cacheTTL time.Duration) *OPBackend {
	return &OPBackend{client: client, vault: vault, cacheTTL: cacheTTL}
}

// Get uses the same field lookup as a batch of references.
func (b *OPBackend) Get(path string) (*Secret, error) {
	return b.NewReader()(path)
}

// NewReader shares one listing across a resolve request, even with caching
// off. Load it only after the first reference passes access checks.
func (b *OPBackend) NewReader() func(string) (*Secret, error) {
	index := sync.OnceValues(b.index)
	return func(path string) (*Secret, error) {
		if err := ValidatePath(path); err != nil {
			return nil, err
		}
		idx, err := index()
		if err != nil {
			return nil, err
		}
		title, _, _ := strings.Cut(path, "/")
		group := idx.groups[title]
		if group == nil {
			return nil, ErrSecretNotFound
		}
		fields, err := group.load(b, path)
		if err != nil {
			return nil, err
		}
		f := fields[path]
		if f == nil {
			return nil, ErrSecretNotFound
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.secret != nil {
			return f.secret, nil
		}
		// Never let op interpret a Phoenix slug as a title, ID, section
		// or field selector. Recheck the name and IDs on the item that
		// supplies the value, in case it changed since the listing.
		item, err := b.client.GetItem(b.vault, f.itemID)
		if err != nil {
			return nil, fmt.Errorf("reading 1Password item: %w", err)
		}
		if item.ID != f.itemID || skipCategory(item.Category) || item.Fields == nil {
			return nil, errors.New("unexpected 1Password item while reading field")
		}
		var match *op.Field
		for i, field := range item.Fields {
			samePath, sameID := opPath(item, field) == path, field.ID == f.fieldID
			if !samePath && !sameID {
				continue
			}
			if match != nil || !samePath || !sameID {
				return nil, ErrSecretNotFound
			}
			match = &item.Fields[i]
		}
		if match == nil {
			return nil, ErrSecretNotFound
		}
		f.secret = b.secret(path, match.Value)
		return f.secret, nil
	}
}

// secret preserves the trimming used by the previous op read path.
func (b *OPBackend) secret(path, value string) *Secret {
	meta, _ := b.Metadata(path) // the path was validated before lookup
	return &Secret{Path: path, Value: strings.TrimSpace(value), Metadata: *meta}
}

// Metadata does not invoke op or claim that slugs are op selectors.
// Callers use List for existence.
func (b *OPBackend) Metadata(path string) (*SecretMetadata, error) {
	if err := ValidatePath(path); err != nil {
		return nil, err
	}
	return &SecretMetadata{Description: "1Password field"}, nil
}

// List exposes only names that select exactly one readable field.
func (b *OPBackend) List(prefix string) ([]string, error) {
	return b.list(prefix, nil)
}

// ListExcept is List without the items that skip names by title. Their fields
// are never fetched, so one that can't be read does not fail the listing.
func (b *OPBackend) ListExcept(prefix string, skip func(title string) bool) ([]string, error) {
	return b.list(prefix, func(title string) bool { return !skip(title) })
}

// ListForPaths limits an approval lookup to the selected items while
// sharing one item listing, even when caching is off.
func (b *OPBackend) ListForPaths(paths []string) ([]string, error) {
	titles := make(map[string]bool)
	for _, path := range paths {
		title, _, _ := strings.Cut(path, "/")
		titles[title] = true
	}
	return b.list("", func(title string) bool { return titles[title] })
}

// list fetches fields only for title groups that can match the selection. A nil
// want takes every title.
func (b *OPBackend) list(prefix string, want func(title string) bool) ([]string, error) {
	idx, err := b.index()
	if err != nil {
		return nil, err
	}
	var paths []string
	for title, group := range idx.groups {
		if want != nil && !want(title) {
			continue
		}
		if !strings.HasPrefix(title+"/", prefix) && !strings.HasPrefix(prefix, title+"/") {
			continue
		}
		fields, err := group.load(b, "")
		if err != nil {
			return nil, err
		}
		for p, f := range fields {
			if f != nil && strings.HasPrefix(p, prefix) {
				paths = append(paths, p)
			}
		}
	}
	slices.Sort(paths)
	return paths, nil
}

// index groups item IDs by title without fetching any field values.
func (b *OPBackend) index() (*opIndex, error) {
	if b.cacheTTL > 0 {
		b.mu.Lock()
		defer b.mu.Unlock()
		if b.cache != nil && time.Now().Before(b.cache.expires) {
			return b.cache, nil
		}
		b.cache = nil
	}
	items, err := b.client.ListItems(b.vault)
	if err != nil {
		return nil, fmt.Errorf("listing 1Password items: %w", err)
	}
	if items == nil {
		return nil, errors.New("missing 1Password listing")
	}
	idx := &opIndex{groups: make(map[string]*opGroup)}
	seenItems := make(map[string]bool)
	for _, item := range items {
		if skipCategory(item.Category) {
			continue
		}
		if item.ID == "" || seenItems[item.ID] {
			return nil, errors.New("missing or duplicate 1Password item ID")
		}
		seenItems[item.ID] = true
		title := slugify(item.Title)
		if title == "" {
			continue
		}
		g := idx.groups[title]
		if g == nil {
			g = &opGroup{}
			idx.groups[title] = g
		}
		g.items = append(g.items, op.Item{ID: item.ID, Title: item.Title})
	}
	if b.cacheTTL > 0 {
		idx.expires = time.Now().Add(b.cacheTTL)
		b.cache = idx
	}
	return idx, nil
}

// load publishes fields only after checking every possible collision.
// On a cold read keep just the requested value, avoiding a second fetch.
func (g *opGroup) load(b *OPBackend, want string) (map[string]*opField, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.fields != nil {
		return g.fields, nil
	}
	fields := make(map[string]*opField)
	for _, item := range g.items {
		full, err := b.client.GetItem(b.vault, item.ID)
		if err != nil {
			return nil, fmt.Errorf("listing 1Password fields: %w", err)
		}
		if full.ID != item.ID || full.Title != item.Title || skipCategory(full.Category) || full.Fields == nil {
			return nil, errors.New("1Password item changed during listing")
		}
		ids := make(map[string]bool)
		for _, field := range full.Fields {
			if field.ID != "" && ids[field.ID] {
				return nil, errors.New("duplicate 1Password field ID")
			}
			ids[field.ID] = true
			path := opPath(full, field)
			if path == "" {
				continue
			}
			if _, seen := fields[path]; seen || field.ID == "" {
				fields[path] = nil // stays ambiguous even on a third occurrence
				continue
			}
			f := &opField{itemID: item.ID, fieldID: field.ID}
			if path == want {
				f.secret = b.secret(path, field.Value)
			}
			fields[path] = f
		}
	}
	g.fields = fields
	return fields, nil
}

// IsOPPath checks the shape of a listed path without disclosing membership.
func IsOPPath(path string) bool {
	title, label, ok := strings.Cut(path, "/")
	return ok && title != "" && label != "" && title == slugify(title) && label == slugify(label)
}

// opPath is the sole spelling Phoenix accepts for a brokered field.
func opPath(item *op.Item, field op.Field) string {
	if !isSecretField(field.Type) {
		return ""
	}
	title, label := slugify(item.Title), slugify(field.Label)
	if title == "" || label == "" {
		return ""
	}
	return title + "/" + label
}

// Set is not supported — 1Password backend is read-only.
func (b *OPBackend) Set(path, value, createdBy, description string, tags []string) error {
	return ErrReadOnly
}

// Write is not supported — 1Password backend is read-only.
func (b *OPBackend) Write(path, value, by string, ch MetadataChange, mode WriteMode) error {
	return ErrReadOnly
}

// Describe is not supported — 1Password backend is read-only.
func (b *OPBackend) Describe(path string, ch MetadataChange) error {
	return ErrReadOnly
}

// Delete is not supported — 1Password backend is read-only.
func (b *OPBackend) Delete(path string) error {
	return ErrReadOnly
}

// Count returns -1 (unknown) for 1Password backend since counting
// requires listing all items which may be expensive.
func (b *OPBackend) Count() int {
	return -1
}

// ReadOnly returns true.
func (b *OPBackend) ReadOnly() bool {
	return true
}

// Name returns "1password".
func (b *OPBackend) Name() string {
	return "1password"
}

// skipCategory returns true for 1Password categories that shouldn't
// be treated as secrets.
func skipCategory(category string) bool {
	switch strings.ToUpper(category) {
	case "SSH_KEY", "DOCUMENT", "CREDIT_CARD", "BANK_ACCOUNT":
		return true
	}
	return false
}

// isSecretField returns true for field types that contain secret values.
func isSecretField(fieldType string) bool {
	switch strings.ToUpper(fieldType) {
	case "CONCEALED", "STRING", "PASSWORD", "EMAIL", "URL":
		return true
	}
	return false
}

// slugify converts a string to a Phoenix-compatible path segment:
// lowercase, spaces to hyphens, strip non-alphanumeric except - and _.
func slugify(s string) string {
	s = strings.ToLower(s)
	s = strings.ReplaceAll(s, " ", "-")
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	return b.String()
}
