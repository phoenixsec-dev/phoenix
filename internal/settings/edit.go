package settings

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"regexp"
	"strings"

	"github.com/phoenixsec/phoenix/internal/ca"
	"github.com/phoenixsec/phoenix/internal/config"
)

// A config line the page suggests is first tried on a copy of the real file,
// with the startup check (Config.Validate, which --check-config runs too). When
// the server would refuse the result, the row names what to fix instead of
// showing a line that would stop Phoenix from starting.

// hashStandIn takes the place of the password hash only its owner can make.
const hashStandIn = "$2a$10$standinstandinstandinstandinstandinstandinstandinstandi"

// checkEdits replaces the line of every feature whose edit the server would
// refuse, or that can't be tried on this file, with what to do instead.
func checkEdits(cfg *config.Config, groups []Group) {
	// A file the check refuses already (a certificate gone since the start):
	// every change waits for that.
	already := ""
	if cfg.Raw() != nil {
		already = refused(cfg.Raw(), cfg.File(), nil)
	}
	for _, g := range groups {
		for i, f := range g.Features {
			if f.Line == "" {
				continue
			}
			edited, ok := applyEdit(cfg.Raw(), f)
			if !ok {
				g.Features[i].How = fmt.Sprintf("Change %s in the config file by hand, then run phoenix-server --check-config: the page could not try the change on this file.", f.Key)
				g.Features[i].Line = ""
				continue
			}
			edited = []byte(strings.ReplaceAll(string(edited), "<from phoenix-server --hash-password>", hashStandIn))
			setting := already
			if setting == "" {
				setting = refused(edited, cfg.File(), cfg)
			}
			if setting != "" {
				g.Features[i].How = fmt.Sprintf("First fix %s in the config file: with this change the server would refuse the config. phoenix-server --check-config says why.", setting)
				g.Features[i].Line = ""
			}
		}
	}
}

// settingName is the setting a startup error starts with ("session.ttl: ...").
// Only the first two parts: a third can be a name the owner chose (a role, a
// machine), which the list must not repeat.
var settingName = regexp.MustCompile(`^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)?`)

// refused runs the checks --check-config runs that need no secrets (Validate,
// and the HTTPS certificate when it is on) and names the setting the server
// would refuse, or "". Never the error itself: it can quote what was typed in
// the file, and this list reaches agents.
//
// before is the config as it is: a certificate or key path the suggestion
// brought in (a /path/to/ one that before does not have) is a placeholder, so
// that file is not looked at, and the pair is not loaded.
func refused(data []byte, file string, before *config.Config) string {
	c, err := config.Parse(data, file)
	if err != nil {
		return "the file's JSON"
	}
	if err := c.Validate(); err != nil {
		if name := settingName.FindString(err.Error()); name != "" {
			return name
		}
		return "a setting"
	}
	hl := c.HTTPSListener
	if !hl.Enabled {
		return ""
	}
	var was config.HTTPSListenerConfig
	if before != nil {
		was = before.HTTPSListener
	}
	brought := func(p, had string) bool { return before != nil && strings.HasPrefix(p, "/path/to/") && p != had }
	certNew, keyNew := brought(hl.Cert, was.Cert), brought(hl.Key, was.Key)
	// Each file that is really there must be a file: reading a pipe would hang
	// the page.
	for _, f := range []struct {
		path, name string
		new        bool
	}{{hl.Cert, "https_listener.cert", certNew}, {hl.Key, "https_listener.key", keyNew}} {
		if fi, err := os.Stat(f.path); !f.new && (err != nil || !fi.Mode().IsRegular()) {
			return f.name
		}
	}
	switch {
	case !certNew && !keyNew:
		if _, _, err := ca.LoadServerPair(hl.Cert, hl.Key); err != nil {
			return "https_listener.cert and https_listener.key"
		}
	case !certNew && !holds(hl.Cert, "CERTIFICATE"):
		return "https_listener.cert"
	case !keyNew && !holds(hl.Key, "PRIVATE KEY"):
		return "https_listener.key"
	}
	return ""
}

// holds reports whether the file at path would do as a certificate or a
// private key for Go's TLS loader (tls.X509KeyPair), judged on its own, for
// when its partner is not known yet. It follows that loader: the first
// CERTIFICATE block is the one used; the first block named "PRIVATE KEY" or
// "... PRIVATE KEY" is the key, of a kind TLS can sign with.
func holds(path, kind string) bool {
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	for {
		var b *pem.Block
		if b, data = pem.Decode(data); b == nil {
			return false
		}
		switch {
		case kind == "CERTIFICATE" && b.Type == "CERTIFICATE":
			c, err := x509.ParseCertificate(b.Bytes)
			if err != nil {
				return false
			}
			switch c.PublicKey.(type) {
			case *rsa.PublicKey, *ecdsa.PublicKey, ed25519.PublicKey:
				return true
			}
			return false
		case kind == "PRIVATE KEY" && (b.Type == "PRIVATE KEY" || strings.HasSuffix(b.Type, " PRIVATE KEY")):
			if _, err := x509.ParsePKCS1PrivateKey(b.Bytes); err == nil {
				return true
			}
			if k, err := x509.ParsePKCS8PrivateKey(b.Bytes); err == nil {
				switch k.(type) {
				case *rsa.PrivateKey, *ecdsa.PrivateKey, ed25519.PrivateKey:
					return true
				}
				return false
			}
			_, err := x509.ParseECPrivateKey(b.Bytes)
			return err == nil
		}
	}
}

// topLevel counts the file's top-level keys that the decoder reads as name.
func topLevel(raw []byte, name string) int {
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return 0
	}
	n := 0
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return n
		}
		if k, _ := tok.(string); strings.EqualFold(k, name) {
			n++
		}
		var skip json.RawMessage
		if dec.Decode(&skip) != nil {
			return n
		}
	}
	return n
}

// applyEdit does what f.How and f.Line say to raw, to the letter. ok is false
// when it can't tell where (a file written in an unusual way).
func applyEdit(raw []byte, f Feature) (out []byte, ok bool) {
	content := string(raw)
	block, _, _ := strings.Cut(f.Key, ".")
	// A block written twice (in any case, or escaped): the decoder merges them,
	// a person could edit either. Not tried.
	if topLevel(raw, block) > 1 {
		return nil, false
	}
	name := regexp.MustCompile(`"(\w+)":`).FindStringSubmatch(f.Line)
	if name == nil {
		return nil, false
	}
	line := f.Line
	switch {
	case strings.Contains(f.How, "replacing what is there"):
		var all, set map[string]map[string]json.RawMessage
		if json.Unmarshal(raw, &all) != nil || json.Unmarshal([]byte(`{"x": {`+line+`}}`), &set) != nil {
			return nil, false
		}
		// The block's name as the file spells it; the decoder ignores case.
		name := ""
		for k := range all {
			if strings.EqualFold(k, block) {
				if name != "" {
					return nil, false // spelled two ways: can't tell which counts
				}
				name = k
			}
		}
		if name == "" || all[name] == nil {
			return nil, false
		}
		for k, v := range set["x"] {
			for old := range all[name] {
				if strings.EqualFold(old, k) {
					delete(all[name], old)
				}
			}
			all[name][k] = v
		}
		b, err := json.Marshal(all)
		return b, err == nil
	case strings.Contains(f.How, "Put this in the file"):
		return []byte(line), true
	case strings.Contains(f.How, "after the first {"):
		at := strings.Index(content, "{")
		if at < 0 {
			return nil, false
		}
		return []byte(content[:at] + "{" + line + content[at+1:]), true
	}
	// The other edits are in the top-level block, never in something nested
	// that happens to have the same name.
	key, val, ok := member(raw, 0, block)
	if !ok {
		return nil, false
	}
	switch {
	case strings.Contains(f.How, ": null to"):
		if strings.TrimSpace(content[val.start:val.end]) != "null" {
			return nil, false
		}
		return []byte(content[:key] + line + content[val.end:]), true
	case strings.Contains(f.How, "change \""):
		fkey, fval, ok := member(raw[:val.end], val.start, name[1])
		if !ok {
			return nil, false
		}
		return []byte(content[:fkey] + line + content[fval.end:]), true
	case strings.Contains(f.How, "right after \""), strings.Contains(f.How, "which is empty"):
		if content[val.start] != '{' {
			return nil, false
		}
		return []byte(content[:val.start+1] + line + content[val.start+1:]), true
	}
	return nil, false
}

// span is where a value is in the file.
type span struct{ start, end int }

// member finds, in the object that starts at from, the direct member the
// decoder reads as name (any case): where its key starts, and its value. ok is
// false when there is none, or the object can't be read.
func member(raw []byte, from int, name string) (key int, val span, ok bool) {
	dec := json.NewDecoder(bytes.NewReader(raw[from:]))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return 0, span{}, false
	}
	found := false
	for dec.More() {
		before := from + int(dec.InputOffset())
		tok, err := dec.Token()
		if err != nil {
			return 0, span{}, false
		}
		var v json.RawMessage
		if dec.Decode(&v) != nil {
			return 0, span{}, false
		}
		end := from + int(dec.InputOffset())
		if k, _ := tok.(string); strings.EqualFold(k, name) {
			if found {
				return 0, span{}, false // twice: can't tell which counts
			}
			found = true
			key = before + strings.IndexByte(string(raw[before:end]), '"')
			val = span{end - len(v), end}
		}
	}
	return key, val, found
}
