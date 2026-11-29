package settings

import (
	"encoding/json"
	"fmt"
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
	// A file the check refuses already (a certificate gone since the start)
	// would make every change look refused: then nothing is said.
	if cfg.Raw() != nil && refused(cfg.Raw(), cfg.File()) != "" {
		return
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
			if setting := refused(edited, cfg.File()); setting != "" {
				g.Features[i].How = fmt.Sprintf("First fix %s in the config file: with this change the server would refuse the config. phoenix-server --check-config says why.", setting)
				g.Features[i].Line = ""
			}
		}
	}
}

// settingName is the setting a startup error starts with ("session.ttl: ...").
var settingName = regexp.MustCompile(`^[a-z][a-z0-9_]*(\.[a-z0-9_]+)*`)

// refused runs the checks --check-config runs that need no secrets (Validate,
// and the HTTPS certificate when it is on) and names the setting the server
// would refuse, or "". Never the error itself: it can quote what was typed in
// the file, and this list reaches agents.
func refused(data []byte, file string) string {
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
	if hl.Enabled && !strings.HasPrefix(hl.Cert, "/path/to/") && !strings.HasPrefix(hl.Key, "/path/to/") {
		if _, _, err := ca.LoadServerPair(hl.Cert, hl.Key); err != nil {
			return "https_listener.cert and https_listener.key"
		}
	}
	return ""
}

// applyEdit does what f.How and f.Line say to raw, to the letter. ok is false
// when it can't tell where (a file written in an unusual way).
func applyEdit(raw []byte, f Feature) (out []byte, ok bool) {
	content := string(raw)
	block, _, _ := strings.Cut(f.Key, ".")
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
