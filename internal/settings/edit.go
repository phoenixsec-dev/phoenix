package settings

import (
	"encoding/json"
	"regexp"
	"strings"

	"github.com/phoenixsec/phoenix/internal/config"
)

// A config line the page suggests is first tried on a copy of the real file,
// with the startup check (Config.Validate, which --check-config runs too). When
// the server would refuse the result, the row names what to fix instead of
// showing a line that would stop Phoenix from starting.

// hashStandIn takes the place of the password hash only its owner can make.
const hashStandIn = "$2a$10$standinstandinstandinstandinstandinstandinstandinstandi"

// checkEdits replaces the line of every feature whose edit the server would
// refuse.
func checkEdits(cfg *config.Config, groups []Group) {
	for _, g := range groups {
		for i, f := range g.Features {
			if f.Line == "" {
				continue
			}
			edited, ok := applyEdit(cfg.Raw(), f)
			if !ok {
				continue
			}
			edited = []byte(strings.ReplaceAll(string(edited), "<from phoenix-server --hash-password>", hashStandIn))
			c, err := config.Parse(edited, cfg.File())
			if err == nil {
				err = c.Validate()
			}
			if err != nil {
				g.Features[i].How = "First fix what the server would refuse after this change: " + err.Error() + "."
				g.Features[i].Line = ""
			}
		}
	}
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
		if json.Unmarshal(raw, &all) != nil || json.Unmarshal([]byte(`{"x": {`+line+`}}`), &set) != nil || all[block] == nil {
			return nil, false
		}
		for k, v := range set["x"] {
			all[block][k] = v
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
