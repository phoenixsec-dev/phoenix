// Package localops is the explicit list of requests a machine's local service
// may make. The service and the server both refuse anything else.
package localops

import (
	"encoding/json"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Op is one allowed operation.
type Op struct {
	ID        string
	Method    string
	Targets   []string // exact targets or the three validated patterns below
	Headers   []string // caller headers passed on with it
	Body      bool     // has a JSON body
	Forwarded bool     // false for what the service asks for itself
}

// Operation IDs.
const (
	Resolve  = "resolve"
	Whoami   = "whoami"
	Config   = "config"
	Metadata = "metadata"
	Request  = "request"
	Status   = "status"
	Grants   = "grants"
	Revoke   = "revoke"
)

const (
	dryRunTarget   = "/v1/resolve?dry_run=true"
	metadataTarget = "/v1/metadata/{path}"
	statusTarget   = "/v1/access-requests/{id}"
	revokeTarget   = "/v1/grants/{id}/revoke"
)

var ops = []Op{
	{ID: Resolve, Method: "POST", Targets: []string{"/v1/resolve", dryRunTarget, "/v1/resolve-look"}, Headers: []string{"X-Phoenix-Seal-Key"}, Body: true, Forwarded: true},
	{ID: Whoami, Method: "GET", Targets: []string{"/v1/whoami"}, Forwarded: true},
	{ID: Metadata, Method: "GET", Targets: []string{metadataTarget}, Headers: []string{"X-Phoenix-Seal-Key"}, Forwarded: true},
	{ID: Request, Method: "POST", Targets: []string{"/v1/access-requests"}, Body: true, Forwarded: true},
	{ID: Status, Method: "GET", Targets: []string{statusTarget}, Forwarded: true},
	{ID: Grants, Method: "GET", Targets: []string{"/v1/grants", "/v1/grants?include=inactive"}, Forwarded: true},
	{ID: Revoke, Method: "POST", Targets: []string{revokeTarget}, Forwarded: true},
	{ID: Config, Method: "GET", Targets: []string{"/v1/machine/config"}},
}

var (
	statusRE = regexp.MustCompile(`^/v1/access-requests/req_[0-9a-f]{32}$`)
	revokeRE = regexp.MustCompile(`^/v1/grants/gnt_[0-9a-f]{32}/revoke$`)
)

// Match compares the method and raw request target without path cleaning.
func Match(method, target string) (Op, bool) {
	for _, op := range ops {
		if op.Method != method {
			continue
		}
		for _, t := range op.Targets {
			var ok bool
			switch t {
			case statusTarget:
				ok = statusRE.MatchString(target)
			case revokeTarget:
				ok = revokeRE.MatchString(target)
			case metadataTarget:
				ok = metadata(target)
			default:
				ok = t == target
			}
			if ok {
				return op, true
			}
		}
	}
	return Op{}, false
}

// metadata permits the CLI's canonical path segments and one optional tag on
// lists. Reject aliases, escaped separators and anything the mux would redirect.
func metadata(target string) bool {
	raw, ok := strings.CutPrefix(target, "/v1/metadata/")
	if !ok || len(raw) > 16<<10 {
		return false
	}
	path, q, query := strings.Cut(raw, "?")
	if query {
		v, ok := strings.CutPrefix(q, "tag=")
		tag, err := url.QueryUnescape(v)
		if !ok || err != nil || tag == "" || !utf8.ValidString(tag) || url.QueryEscape(tag) != v || path != "" && !strings.HasSuffix(path, "/") {
			return false
		}
	}
	if path == "" {
		return true
	}
	for _, part := range strings.Split(strings.TrimSuffix(path, "/"), "/") {
		name, err := url.PathUnescape(part)
		if err != nil || name == "" || name == "." || name == ".." || !utf8.ValidString(name) || strings.ContainsAny(name, "/\\\x00\r\n") || url.PathEscape(name) != part {
			return false
		}
	}
	return true
}

// ReadRequest allows asking to use a secret or for a look at it. It excludes SSH requests and seal key registration before forwarding.
// The server independently checks the decoded request before creating it.
func ReadRequest(body []byte) bool {
	var r struct {
		Action string `json:"action"`
		Key    string `json:"seal_public_key"`
	}
	return json.Unmarshal(body, &r) == nil && (r.Action == "" || r.Action == "read_value" || r.Action == "look") && r.Key == ""
}

// MayChange identifies calls whose lost answer could hide a change or spent use.
func (op Op) MayChange(target string) bool {
	return op.ID == Request || op.ID == Revoke || op.ID == Resolve && target != dryRunTarget
}
