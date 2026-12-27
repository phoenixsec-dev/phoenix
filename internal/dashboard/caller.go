package dashboard

import (
	"strings"

	"github.com/phoenixsec/phoenix/internal/recognize"
)

// callerText says on the audit page what a caller without a token or a socket of
// its own was recognized as, or taken for, "" for every other line.
func callerText(md map[string]string) string {
	how := map[string]string{
		recognize.ByFile:    "a name tag, not a wall",
		recognize.ByScript:  "a weaker name tag: known by its command line only",
		recognize.ByLogin:   "",
		recognize.ByNothing: "its program is unclear",
	}
	note, ok := how[md["match"]]
	if !ok {
		return ""
	}
	var parts []string
	for _, p := range recognize.Programs {
		if p.ID == md["program"] {
			parts = append(parts, p.Name)
		}
	}
	if len(parts) == 0 && md["program"] != "" {
		parts = append(parts, md["program"])
	}
	if md["outer_program"] != "" {
		parts = append(parts, "started by "+md["outer_program"])
	}
	for _, k := range []string{"login", "uid", "unit", "folder"} {
		if v := md[k]; v != "" && !(k == "uid" && md["login"] != "") {
			parts = append(parts, map[string]string{"login": "login ", "uid": "user number ", "unit": "unit ", "folder": "in "}[k]+v)
		}
	}
	if note != "" {
		parts = append(parts, note)
	}
	return cleanDisplayText(strings.Join(parts, ", "), 600)
}
