// Package localops is the list of requests a machine's local service may make.
// The service's router and the server's front gate both use it, so the two
// cannot disagree. Anything not listed is refused.
package localops

// Op is one allowed operation.
type Op struct {
	ID      string
	Method  string
	Targets []string // raw request targets, compared byte for byte
	Headers []string // caller headers passed on with it
	Body    bool     // has a JSON body
	// Forwarded: a caller on a socket may ask for it. False for what the
	// service asks for itself.
	Forwarded bool
}

// Operation IDs.
const (
	Resolve = "resolve"
	Whoami  = "whoami"
	Config  = "config"
)

var ops = []Op{
	{ID: Resolve, Method: "POST", Targets: []string{"/v1/resolve", "/v1/resolve?dry_run=true"}, Headers: []string{"X-Phoenix-Seal-Key"}, Body: true, Forwarded: true},
	{ID: Whoami, Method: "GET", Targets: []string{"/v1/whoami"}, Forwarded: true},
	{ID: Config, Method: "GET", Targets: []string{"/v1/machine/config"}},
}

// Match returns the operation for a method and raw request target
// (r.RequestURI). Nothing is cleaned or decoded, so there is nothing for two
// sides to read differently.
func Match(method, target string) (Op, bool) {
	for _, op := range ops {
		if op.Method != method {
			continue
		}
		for _, t := range op.Targets {
			if t == target {
				return op, true
			}
		}
	}
	return Op{}, false
}
