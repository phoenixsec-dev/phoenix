package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/phoenixsec/phoenix/internal/acl"
	"github.com/phoenixsec/phoenix/internal/change"
	"github.com/phoenixsec/phoenix/internal/policy"
)

// Changing permissions and rules for secrets while the server runs:
//
//	phoenix agent permissions <name> [add|remove|set <rules>]
//	phoenix policy rules | set <path> ... | remove <path>
//	phoenix changes [status <chr_id> | undo <chg_id>]
//	phoenix reload <acl|policy>
//
// A change applies at once for an admin, or waits for a person on the
// dashboard (the server says which and why). docs/permission-changes.md.

const serverTooOldForChanges = "this server can't change permissions live (it is older than this phoenix); update it, or edit the file and restart it"

// partialRules is shown with rules read without admin on "policy". The server
// always says so then, whether or not it left any out.
const partialRules = "There may be rules you are not shown: those that name hidden secrets need admin on \"policy\"."

// changeReply is the server's answer to a change.
type changeReply struct {
	Status  string          `json:"status"`
	Message string          `json:"message"`
	Change  *change.Change  `json:"change"`
	Request *change.Request `json:"request"`
	Warning string          `json:"warning"`
}

// ownCall sends one request about changes as the agent itself (admin routes
// refuse a role's session token) and returns the status and body. A route this
// server does not have is serverTooOldForChanges.
func ownCall(method, path string, body any) (int, []byte, error) {
	var b []byte
	if body != nil {
		var err error
		if b, err = json.Marshal(body); err != nil {
			return 0, nil, err
		}
	}
	resp, err := ownIdentityRequest(method, path, b, nil)
	if err != nil {
		return 0, nil, fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()
	const maxReply = 4 << 20
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxReply+1))
	if err != nil {
		return resp.StatusCode, nil, fmt.Errorf("reading the answer: %w", err)
	}
	if len(raw) > maxReply {
		return resp.StatusCode, nil, errors.New("the server's answer is too long to read; ask for fewer with -n")
	}
	if (resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusMethodNotAllowed) && !strings.Contains(string(raw), `"error"`) {
		return resp.StatusCode, nil, errors.New(serverTooOldForChanges)
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusAccepted {
		var e struct{ Error string }
		if json.Unmarshal(raw, &e) == nil && e.Error != "" {
			return resp.StatusCode, nil, errors.New(withHint(fmt.Sprintf("HTTP %d: %s", resp.StatusCode, cleanServerText(e.Error)), "  ", statusHint(resp.StatusCode)))
		}
		return resp.StatusCode, nil, errors.New(withHint(fmt.Sprintf("HTTP %d", resp.StatusCode), "  ", statusHint(resp.StatusCode)))
	}
	return resp.StatusCode, raw, nil
}

// ownJSON is ownCall that decodes the answer into out.
func ownJSON(method, path string, body, out any) error {
	_, raw, err := ownCall(method, path, body)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("decoding response: %w", err)
	}
	return nil
}

// sendChange posts a change and returns the answer: applied, unchanged, or
// waiting for a person.
func sendChange(path string, body any) (changeReply, error) {
	var reply changeReply
	err := ownJSON("POST", path, body, &reply)
	return reply, err
}

// printChange prints the answer to a change.
func printChange(r changeReply) { fmt.Print(changeText(r)) }

// changeText is the answer to a change in words, for the CLI and MCP.
func changeText(r changeReply) string {
	out := ""
	switch r.Status {
	case "applied":
		out += fmt.Sprintf("Applied: %s\nChange:  %s\n", cleanServerText(r.Change.Summary), r.Change.ID)
	case "asked":
		out += fmt.Sprintf("Asked:   %s\nRequest: %s\n", cleanServerText(r.Request.Summary), r.Request.ID)
	}
	out += cleanServerText(r.Message) + "\n"
	if r.Warning != "" {
		out += "WARNING: " + cleanServerText(r.Warning) + "\n"
	}
	return out
}

// cmdAgentPermissions: phoenix agent permissions <name> [add|remove|set <rules>] [--reason R].
func cmdAgentPermissions(args []string) error {
	usage := errors.New("usage: " + cmdSpecs["agent permissions"].usage)
	var pos []string
	reason := ""
	for i := 0; i < len(args); i++ {
		if args[i] == "--reason" || args[i] == "-r" {
			if i+1 >= len(args) {
				return usage
			}
			reason = args[i+1]
			i++
			continue
		}
		pos = append(pos, args[i])
	}
	if len(pos) != 1 && len(pos) != 3 {
		return usage
	}
	if err := requireAuth(); err != nil {
		return err
	}
	name := pos[0]
	if len(pos) == 1 {
		return showPermissions(name)
	}
	op := pos[1]
	if op != "add" && op != "remove" && op != "set" {
		return usage
	}
	perms, err := parseACLSpec(pos[2], op == "remove")
	if err != nil {
		return err
	}
	reply, err := sendChange("/v1/agents/"+escapeSegment(name)+"/permissions", map[string]any{"op": op, "permissions": perms, "reason": reason})
	if err != nil {
		return err
	}
	printChange(reply)
	return nil
}

// showPermissions prints one identity's rules.
func showPermissions(name string) error {
	var v struct {
		Agent       string           `json:"agent"`
		Permissions []acl.Permission `json:"permissions"`
		Always      []acl.Permission `json:"always"`
	}
	if err := ownJSON("GET", "/v1/agents/"+escapeSegment(name)+"/permissions", nil, &v); err != nil {
		return err
	}
	fmt.Printf("Agent: %s\n", cleanPath(v.Agent))
	if len(v.Permissions) == 0 {
		fmt.Println("  (no rules)")
	}
	for _, p := range v.Permissions {
		fmt.Printf("  %s:%s\n", cleanPath(p.Path), actionList(p.Actions))
	}
	for _, p := range v.Always {
		fmt.Printf("  %s:%s   (always, from %s; remove it on the Requests page)\n", cleanPath(p.Path), actionList(p.Actions), p.Always.RequestID)
	}
	return nil
}

func actionList(acts []acl.Action) string {
	out := make([]string, len(acts))
	for i, a := range acts {
		out[i] = string(a)
	}
	return strings.Join(out, ",")
}

// cmdPolicyRules: phoenix policy rules — the rules in force on the server.
func cmdPolicyRules(args []string) error {
	if len(args) != 0 {
		return errors.New("usage: " + cmdSpecs["policy rules"].usage)
	}
	if err := requireAuth(); err != nil {
		return err
	}
	var v struct {
		Rules map[string]policy.Rule `json:"rules"`
		File  string                 `json:"file"`
		// Partial: rules that name hidden secrets are not in it.
		Partial bool `json:"partial"`
	}
	if err := ownJSON("GET", "/v1/policy/rules", nil, &v); err != nil {
		return err
	}
	if v.File == "" {
		fmt.Println("This server has no policy file; set policy.path in its config to change rules live.")
	} else {
		fmt.Printf("File: %s\n", cleanPath(v.File))
	}
	keys := make([]string, 0, len(v.Rules))
	for k := range v.Rules {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if len(keys) == 0 && !v.Partial {
		fmt.Println("No rules.")
	}
	for _, k := range keys {
		r := v.Rules[k]
		fmt.Printf("%s\n", cleanPath(k))
		printPolicyRule(&r)
		if r.AllowUnseal {
			fmt.Printf("  allow_unseal: true\n")
		}
		if r.RequestOnly {
			fmt.Printf("  request_only: true\n")
		}
		if r.Hidden {
			fmt.Printf("  hidden: true\n")
		}
	}
	if v.Partial {
		fmt.Println(partialRules)
	}
	return nil
}

// cmdPolicySet: phoenix policy set <path> [--source-ip a,b] [--require-sealed]
// [--allow-unseal] [--request-only] [--hidden] [--reason R]. It sets the whole rule on
// that path.
func cmdPolicySet(args []string) error {
	usage := errors.New("usage: " + cmdSpecs["policy set"].usage)
	var path, reason string
	rule := policy.Rule{}
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--source-ip":
			if i+1 >= len(args) {
				return usage
			}
			for _, ip := range strings.Split(args[i+1], ",") {
				if ip = strings.TrimSpace(ip); ip != "" {
					rule.AllowedIPs = append(rule.AllowedIPs, ip)
				}
			}
			i++
		case "--require-sealed":
			rule.RequireSealed = true
		case "--allow-unseal":
			rule.AllowUnseal = true
		case "--request-only":
			rule.RequestOnly = true
		case "--hidden":
			rule.Hidden = true
		case "--reason", "-r":
			if i+1 >= len(args) {
				return usage
			}
			reason = args[i+1]
			i++
		default:
			if path != "" {
				return usage
			}
			path = args[i]
		}
	}
	if path == "" {
		return usage
	}
	if err := requireAuth(); err != nil {
		return err
	}
	reply, err := sendChange("/v1/policy/rules", map[string]any{"op": "set", "path": path, "rule": rule, "reason": reason})
	if err != nil {
		return err
	}
	printChange(reply)
	return nil
}

// cmdPolicyAddSourceIP: phoenix policy add-source-ip <path> <ip,...>
// [--reason R]. Adds addresses to the rule on exactly that path and keeps the
// rest of it; the server does the adding, so the caller need not know the
// addresses already allowed. It is what an address-rule denial suggests.
func cmdPolicyAddSourceIP(args []string) error {
	usage := errors.New("usage: " + cmdSpecs["policy add-source-ip"].usage)
	var pos []string
	var reason string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--reason", "-r":
			if i+1 >= len(args) {
				return usage
			}
			reason = args[i+1]
			i++
		default:
			pos = append(pos, args[i])
		}
	}
	if len(pos) != 2 {
		return usage
	}
	var ips []string
	for _, ip := range strings.Split(pos[1], ",") {
		if ip = strings.TrimSpace(ip); ip != "" {
			ips = append(ips, ip)
		}
	}
	if len(ips) == 0 {
		return usage
	}
	if err := requireAuth(); err != nil {
		return err
	}
	reply, err := sendChange("/v1/policy/rules", map[string]any{"op": "add_source_ip", "path": pos[0], "rule": policy.Rule{AllowedIPs: ips}, "reason": reason})
	if err != nil {
		return err
	}
	printChange(reply)
	return nil
}

// cmdPolicyRemove: phoenix policy remove <path> [--reason R].
func cmdPolicyRemove(args []string) error {
	usage := errors.New("usage: " + cmdSpecs["policy remove"].usage)
	path, reason, err := oneArgReason(args, usage)
	if err != nil {
		return err
	}
	if err := requireAuth(); err != nil {
		return err
	}
	reply, err := sendChange("/v1/policy/rules", map[string]any{"op": "remove", "path": path, "reason": reason})
	if err != nil {
		return err
	}
	printChange(reply)
	return nil
}

// oneArgReason reads "<arg> [--reason R]".
func oneArgReason(args []string, usage error) (arg, reason string, err error) {
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--reason" || args[i] == "-r":
			if i+1 >= len(args) {
				return "", "", usage
			}
			reason = args[i+1]
			i++
		case arg == "":
			arg = args[i]
		default:
			return "", "", usage
		}
	}
	if arg == "" {
		return "", "", usage
	}
	return arg, reason, nil
}

// cmdChanges: phoenix changes [-n N] | status <chr_id> | undo <chg_id>.
func cmdChanges(args []string) error {
	if len(args) > 0 {
		switch args[0] {
		case "status":
			return cmdChangeStatus(args[1:])
		case "undo":
			return cmdChangeUndo(args[1:])
		}
	}
	n := "20"
	for i := 0; i < len(args); i++ {
		if (args[i] == "-n" || args[i] == "--last") && i+1 < len(args) {
			n = args[i+1]
			i++
			continue
		}
		return errors.New("usage: " + cmdSpecs["changes"].usage)
	}
	if err := requireAuth(); err != nil {
		return err
	}
	var v struct {
		Changes  []change.Change  `json:"changes"`
		Requests []change.Request `json:"requests"`
	}
	if err := ownJSON("GET", "/v1/changes?n="+url.QueryEscape(n), nil, &v); err != nil {
		return err
	}
	waiting := 0
	for _, r := range v.Requests {
		if r.Status == change.Pending {
			if waiting == 0 {
				fmt.Println("Waiting for a person:")
			}
			waiting++
			fmt.Printf("  %s  %s asks: %s\n", r.ID, cleanPath(r.Agent), cleanServerText(r.Summary))
		}
	}
	if len(v.Changes) > 0 {
		fmt.Println("Applied, newest first:")
	}
	for _, c := range v.Changes {
		by := cleanPath(c.By)
		if c.ApprovedBy != "" {
			by += ", approved by " + cleanServerText(c.ApprovedBy)
		}
		fmt.Printf("  %s  %s  %s (%s)\n", c.ID, localStamp(c.At), cleanServerText(c.Summary), by)
	}
	if waiting == 0 && len(v.Changes) == 0 {
		fmt.Println("No changes.")
	}
	return nil
}

// cmdChangeStatus: phoenix changes status <chr_id>.
func cmdChangeStatus(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: " + cmdSpecs["changes status"].usage)
	}
	if err := requireAuth(); err != nil {
		return err
	}
	var v struct {
		Request change.Request `json:"request"`
	}
	if err := ownJSON("GET", "/v1/changes/requests/"+escapeSegment(args[0]), nil, &v); err != nil {
		return err
	}
	r := v.Request
	fmt.Printf("Request: %s\nAsked:   %s by %s\nStatus:  %s\n", r.ID, cleanServerText(r.Summary), cleanPath(r.Agent), r.Status)
	if r.DecidedBy != "" {
		fmt.Printf("By:      %s at %s\n", cleanServerText(r.DecidedBy), localStamp(r.DecidedAt))
	}
	if r.ChangeID != "" {
		fmt.Printf("Change:  %s\n", r.ChangeID)
	}
	if r.Note != "" {
		fmt.Printf("Note:    %s\n", cleanServerText(r.Note))
	}
	return nil
}

// cmdChangeUndo: phoenix changes undo <chg_id> [--reason R].
func cmdChangeUndo(args []string) error {
	usage := errors.New("usage: " + cmdSpecs["changes undo"].usage)
	id, reason, err := oneArgReason(args, usage)
	if err != nil {
		return err
	}
	if err := requireAuth(); err != nil {
		return err
	}
	reply, err := sendChange("/v1/changes/"+escapeSegment(id)+"/undo", map[string]any{"reason": reason})
	if err != nil {
		return err
	}
	printChange(reply)
	return nil
}

// cmdReload: phoenix reload <acl|policy> [--reason R]. Loads a file edited by
// hand, after the checks a start runs, without a restart.
func cmdReload(args []string) error {
	usage := errors.New("usage: " + cmdSpecs["reload"].usage)
	file, reason, err := oneArgReason(args, usage)
	if err != nil {
		return err
	}
	if file != "acl" && file != "policy" {
		return usage
	}
	if err := requireAuth(); err != nil {
		return err
	}
	reply, err := sendChange("/v1/reload", map[string]any{"file": file, "reason": reason})
	if err != nil {
		return err
	}
	printChange(reply)
	return nil
}
