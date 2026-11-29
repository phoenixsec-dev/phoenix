package settings

import (
	"encoding/json"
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
	if !certNew && !keyNew {
		if _, _, err := ca.LoadServerPair(hl.Cert, hl.Key); err != nil {
			return "https_listener.cert and https_listener.key"
		}
	}
	return ""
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
	var at regexp.Regexp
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
	case strings.Contains(f.How, ": null to"):
		at = *regexp.MustCompile(`(?i)"` + block + `"\s*:\s*null`)
	case strings.Contains(f.How, "change \""):
		start := regexp.MustCompile(`(?i)"` + block + `"\s*:\s*\{`).FindStringIndex(content)
		if start == nil {
			return nil, false
		}
		loc := regexp.MustCompile(`(?i)"` + name[1] + `"\s*:\s*(\[[^\]]*\]|"[^"]*"|[^,}\s]+)`).FindStringIndex(content[start[1]:])
		if loc == nil {
			return nil, false
		}
		return []byte(content[:start[1]+loc[0]] + line + content[start[1]+loc[1]:]), true
	case strings.Contains(f.How, "right after \""), strings.Contains(f.How, "which is empty"):
		at, line = *regexp.MustCompile(`(?i)"` + block + `"\s*:\s*\{`), `"`+block+`": {`+line
	case strings.Contains(f.How, "after the first {"):
		at, line = *regexp.MustCompile(`\{`), "{"+line
	default:
		return nil, false
	}
	loc := at.FindStringIndex(content)
	if loc == nil {
		return nil, false
	}
	return []byte(content[:loc[0]] + line + content[loc[1]:]), true
}
