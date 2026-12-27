package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"sort"
	"strings"

	"github.com/phoenixsec/phoenix/internal/acl"
	"github.com/phoenixsec/phoenix/internal/change"
	"github.com/phoenixsec/phoenix/internal/policy"
)

// mcpChangeTools change permissions and rules for secrets while the server
// runs, with the agent's own identity (never a role session). They return no
// secret and no token. The server decides whether a change applies at once
// or waits for a person, and says which.
var mcpChangeTools = []mcpTool{
	{
		Name:        "phoenix_permissions",
		Description: "Show or change what a Phoenix identity may do, when the user asks for that; it needs no restart and no edit of acl.json. The answer says whether the change is in force or waits for a person; check a waiting one with phoenix_changes op=status.",
		InputSchema: json.RawMessage(`{
			"type": "object",
			"properties": {
				"agent": {"type": "string", "description": "Identity name"},
				"op": {"type": "string", "enum": ["show", "add", "remove", "set"], "description": "show (default), add rules or actions, remove rules or actions, or set the whole list"},
				"rules": {"type": "array", "items": {"type": "object", "properties": {"path": {"type": "string"}, "actions": {"type": "array", "items": {"type": "string", "enum": ["list", "read_value", "write", "delete", "admin", "ask"]}}}, "required": ["path"]}, "description": "Required for add, remove and set. Rules like {\"path\": \"app/**\", \"actions\": [\"list\", \"read_value\"]}. For remove, leave out actions to remove the whole rule on that path. Rules from an Always answer stay: a person removes those on the Requests page. For set, [] clears every other rule."},
				"reason": {"type": "string", "description": "Why, shown to the person who approves (max 300 characters)"}
			},
			"required": ["agent"]
		}`),
	},
	{
		Name:        "phoenix_policy_rule",
		Description: "List or change the rules for secrets (which machines may read, request-only, hidden, sealed), when the user asks for that; it needs no restart. The answer says whether the change is in force or waits for a person; check a waiting one with phoenix_changes op=status.",
		InputSchema: json.RawMessage(`{
			"type": "object",
			"properties": {
				"op": {"type": "string", "enum": ["list", "set", "add_source_ip", "remove"], "description": "list (default). set replaces the whole rule on that path, so list first and repeat the limits it has. add_source_ip adds addresses and keeps the rest. remove takes the rule off"},
				"path": {"type": "string", "description": "Path pattern such as app/* or infra/**"},
				"source_ip": {"type": "array", "items": {"type": "string"}, "description": "Addresses or CIDR ranges allowed to read (set: the whole list, leave out for any; add_source_ip: the ones to add)"},
				"require_sealed": {"type": "boolean", "description": "Values only sealed (for phoenix exec)"},
				"allow_unseal": {"type": "boolean", "description": "Let the MCP unseal tool show values on this path"},
				"request_only": {"type": "boolean", "description": "Only an approved access request (once or for a time) reads these secrets; no standing permission does. Taking it off always needs a person"},
				"hidden": {"type": "boolean", "description": "Leave these secrets out of every agent's lists. An agent that knows the exact path can still request one"},
				"reason": {"type": "string", "description": "Why, shown to the person who approves"}
			}
		}`),
	},
	{
		Name:        "phoenix_changes",
		Description: "List permission and rule changes, check one you asked for (op=status), or take one back (op=undo). While one waits for a person, don't ask for it again.",
		InputSchema: json.RawMessage(`{
			"type": "object",
			"properties": {
				"op": {"type": "string", "enum": ["list", "status", "undo"], "description": "list (default), status or undo"},
				"id": {"type": "string", "description": "chr_... for status, chg_... for undo. An undo is refused when something changed the same thing since, may wait for a person, and cannot take back a reload"},
				"reason": {"type": "string", "description": "Why, for undo"}
			}
		}`),
	},
	{
		Name:        "phoenix_reload",
		Description: "Load acl.json or the policy file after someone edited it by hand, instead of a restart; it cannot be undone. To make a change yourself, use phoenix_permissions or phoenix_policy_rule.",
		InputSchema: json.RawMessage(`{
			"type": "object",
			"properties": {
				"file": {"type": "string", "enum": ["acl", "policy"]},
				"reason": {"type": "string"}
			},
			"required": ["file"]
		}`),
	},
}

// mcpErr is a tool answer that is an error.
func mcpErr(err error) (string, bool) { return errorText(err, ""), true }

// mcpToolPermissions handles phoenix_permissions.
func mcpToolPermissions(args json.RawMessage, logger *log.Logger) (string, bool) {
	var p struct {
		Agent  string           `json:"agent"`
		Op     string           `json:"op"`
		Rules  []acl.Permission `json:"rules"`
		Reason string           `json:"reason"`
	}
	// Strictly: a misspelled field in a rule ("action") must not read as a
	// rule without actions, which remove takes as the whole rule.
	dec := json.NewDecoder(bytes.NewReader(args))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil || p.Agent == "" {
		return "Invalid arguments (agent is required; a rule has only path and actions)", true
	}
	if p.Op == "" || p.Op == "show" {
		var v struct {
			Permissions []acl.Permission `json:"permissions"`
			Always      []acl.Permission `json:"always"`
		}
		if err := ownJSON("GET", "/v1/agents/"+escapeSegment(p.Agent)+"/permissions", nil, &v); err != nil {
			return mcpErr(err)
		}
		// Paths are shown whole and exact (listPath), so two long or
		// look-alike rules never print the same.
		lines := []string{"agent: " + cleanPath(p.Agent)}
		for _, r := range v.Permissions {
			lines = append(lines, "rule: "+listPath(r.Path)+":"+actionList(r.Actions))
		}
		for _, r := range v.Always {
			lines = append(lines, "always: "+listPath(r.Path)+":"+actionList(r.Actions)+" (removed only on the Requests page)")
		}
		return strings.Join(lines, "\n"), false
	}
	if p.Rules == nil {
		// Never null: the server would refuse it, and a set without a list
		// must never read as "clear everything". [] is a deliberate clear.
		return "rules is required for " + p.Op + " (for set, [] clears every rule on purpose, except those from an Always answer)", true
	}
	reply, err := sendChange("/v1/agents/"+escapeSegment(p.Agent)+"/permissions", map[string]any{"op": p.Op, "permissions": p.Rules, "reason": p.Reason})
	if err != nil {
		return mcpErr(err)
	}
	return changeText(reply), false
}

// mcpToolPolicyRule handles phoenix_policy_rule.
func mcpToolPolicyRule(args json.RawMessage, logger *log.Logger) (string, bool) {
	var p struct {
		Op            string   `json:"op"`
		Path          string   `json:"path"`
		SourceIP      []string `json:"source_ip"`
		RequireSealed bool     `json:"require_sealed"`
		AllowUnseal   bool     `json:"allow_unseal"`
		RequestOnly   bool     `json:"request_only"`
		Hidden        bool     `json:"hidden"`
		Reason        string   `json:"reason"`
	}
	// Strictly: a misspelled limit ("source_ips") must not read as no limit.
	dec := json.NewDecoder(bytes.NewReader(args))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return fmt.Sprintf("Invalid arguments: %v", err), true
	}
	switch p.Op {
	case "", "list":
		var v struct {
			Rules map[string]policy.Rule `json:"rules"`
			File  string                 `json:"file"`
			// Partial: rules that name hidden secrets are not in it.
			Partial bool `json:"partial"`
		}
		if err := ownJSON("GET", "/v1/policy/rules", nil, &v); err != nil {
			return mcpErr(err)
		}
		// One line per rule, each field cleaned on its own, so a long list
		// is never cut short. Keys are shown whole and exact (listPath).
		lines := []string{"file: " + cleanPath(v.File)}
		keys := make([]string, 0, len(v.Rules))
		for k := range v.Rules {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			r := v.Rules[k]
			ips := "any"
			if len(r.AllowedIPs) > 0 {
				ips = cleanList(r.AllowedIPs, ",")
			}
			lines = append(lines, fmt.Sprintf("rule %s: source_ip=%s require_sealed=%v allow_unseal=%v request_only=%v hidden=%v", listPath(k), ips, r.RequireSealed, r.AllowUnseal, r.RequestOnly, r.Hidden))
		}
		if len(keys) == 0 && !v.Partial {
			lines = append(lines, "no rules")
		}
		if v.Partial {
			lines = append(lines, partialRules)
		}
		return strings.Join(lines, "\n"), false
	case "set":
		rule := policy.Rule{AllowedIPs: p.SourceIP, RequireSealed: p.RequireSealed, AllowUnseal: p.AllowUnseal, RequestOnly: p.RequestOnly, Hidden: p.Hidden}
		reply, err := sendChange("/v1/policy/rules", map[string]any{"op": "set", "path": p.Path, "rule": rule, "reason": p.Reason})
		if err != nil {
			return mcpErr(err)
		}
		return changeText(reply), false
	case "add_source_ip":
		if p.RequireSealed || p.AllowUnseal || p.RequestOnly || p.Hidden {
			return "add_source_ip takes only path, source_ip and reason", true
		}
		reply, err := sendChange("/v1/policy/rules", map[string]any{"op": "add_source_ip", "path": p.Path, "rule": policy.Rule{AllowedIPs: p.SourceIP}, "reason": p.Reason})
		if err != nil {
			return mcpErr(err)
		}
		return changeText(reply), false
	case "remove":
		reply, err := sendChange("/v1/policy/rules", map[string]any{"op": "remove", "path": p.Path, "reason": p.Reason})
		if err != nil {
			return mcpErr(err)
		}
		return changeText(reply), false
	}
	return "op must be list, set, add_source_ip or remove", true
}

// mcpToolChanges handles phoenix_changes.
func mcpToolChanges(args json.RawMessage, logger *log.Logger) (string, bool) {
	var p struct {
		Op     string `json:"op"`
		ID     string `json:"id"`
		Reason string `json:"reason"`
	}
	if err := json.Unmarshal(args, &p); err != nil {
		return fmt.Sprintf("Invalid arguments: %v", err), true
	}
	switch p.Op {
	case "", "list":
		var v struct {
			Changes  []change.Change  `json:"changes"`
			Requests []change.Request `json:"requests"`
		}
		if err := ownJSON("GET", "/v1/changes?n=20", nil, &v); err != nil {
			return mcpErr(err)
		}
		var lines []string
		for _, r := range v.Requests {
			lines = append(lines, fmt.Sprintf("request %s %s: %s", r.ID, r.Status, cleanServerText(r.Summary)))
		}
		for _, c := range v.Changes {
			lines = append(lines, fmt.Sprintf("change %s %s by %s: %s", c.ID, c.At.UTC().Format("2006-01-02 15:04"), cleanPath(c.By), cleanServerText(c.Summary)))
		}
		if len(lines) == 0 {
			return "No changes.", false
		}
		return strings.Join(lines, "\n"), false
	case "status":
		var v struct {
			Request change.Request `json:"request"`
		}
		if err := ownJSON("GET", "/v1/changes/requests/"+escapeSegment(p.ID), nil, &v); err != nil {
			return mcpErr(err)
		}
		r := v.Request
		out := fmt.Sprintf("request_id: %s\nstatus: %s\nchange: %s\n", r.ID, r.Status, cleanServerText(r.Summary))
		if r.ChangeID != "" {
			out += "applied_as: " + r.ChangeID + "\n"
		}
		if r.Note != "" {
			out += "note: " + cleanServerText(r.Note) + "\n"
		}
		if r.Status == change.Pending {
			out += "next: wait; a person answers on the dashboard. Do not ask again.\n"
		}
		return out, false
	case "undo":
		reply, err := sendChange("/v1/changes/"+escapeSegment(p.ID)+"/undo", map[string]any{"reason": p.Reason})
		if err != nil {
			return mcpErr(err)
		}
		return changeText(reply), false
	}
	return "op must be list, status or undo", true
}

// mcpToolReload handles phoenix_reload.
func mcpToolReload(args json.RawMessage, logger *log.Logger) (string, bool) {
	var p struct {
		File   string `json:"file"`
		Reason string `json:"reason"`
	}
	if err := json.Unmarshal(args, &p); err != nil || (p.File != "acl" && p.File != "policy") {
		return "Invalid arguments: file must be acl or policy", true
	}
	reply, err := sendChange("/v1/reload", map[string]any{"file": p.File, "reason": p.Reason})
	if err != nil {
		return mcpErr(err)
	}
	return changeText(reply), false
}
