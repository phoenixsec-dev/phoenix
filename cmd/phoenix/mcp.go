// MCP (Model Context Protocol) server for Phoenix.
//
// Runs as a stdio JSON-RPC server, bridging MCP tool calls to the Phoenix HTTP API.
// Agents interact with secrets through phoenix:// references without handling raw values
// in their prompts or configs.
//
// Usage:
//
//	phoenix mcp-server
//
// Configure in Claude Code / Claude Desktop:
//
//	{
//	  "mcpServers": {
//	    "phoenix": {
//	      "command": "phoenix",
//	      "args": ["mcp-server"],
//	      "env": {
//	        "PHOENIX_SERVER": "https://phoenix:9443",
//	        "PHOENIX_TOKEN": "..."
//	      }
//	    }
//	  }
//	}
package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/phoenixsec/phoenix/internal/crypto"
	"github.com/phoenixsec/phoenix/internal/version"
)

// mcpSealPrivKey holds the loaded seal private key for MCP sealed mode.
// Set during cmdMCP startup if PHOENIX_SEAL_KEY is configured.
var mcpSealPrivKey *[32]byte

// JSON-RPC wire types.

type mcpRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type mcpResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  interface{}     `json:"result,omitempty"`
	Error   *mcpError       `json:"error,omitempty"`
}

type mcpError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// MCP result types.

type mcpInitializeResult struct {
	ProtocolVersion string                 `json:"protocolVersion"`
	Capabilities    map[string]interface{} `json:"capabilities"`
	ServerInfo      mcpServerInfo          `json:"serverInfo"`
}

type mcpServerInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type mcpTool struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"inputSchema"`
}

type mcpListToolsResult struct {
	Tools []mcpTool `json:"tools"`
}

type mcpContentItem struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type mcpCallToolResult struct {
	Content []mcpContentItem `json:"content"`
	IsError bool             `json:"isError"`
}

type mcpCallToolParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

// Tool definitions with JSON Schema input schemas.

var mcpBaseTools = []mcpTool{
	{
		Name:        "phoenix_resolve",
		Description: "Show the values behind phoenix:// references (sealed tokens, where a seal key is set). Rarely what you need: to use a secret, run phoenix exec in a shell, and only if using it is impossible, ask for one look with phoenix_request_use and look: true, which shows the value itself.",
		InputSchema: json.RawMessage(`{
			"type": "object",
			"properties": {
				"refs": {
					"type": "array",
					"items": {"type": "string"},
					"description": "List of phoenix:// references to resolve"
				}
			},
			"required": ["refs"]
		}`),
	},
	{
		Name:        "phoenix_get",
		Description: "Show one secret's value by its path (a sealed token, where a seal key is set). Rarely what you need: to use a secret, run phoenix exec in a shell, and only if using it is impossible, ask for one look with phoenix_request_use and look: true, which shows the value itself.",
		InputSchema: json.RawMessage(`{
			"type": "object",
			"properties": {
				"path": {
					"type": "string",
					"description": "Secret path (e.g. 'myapp/api-key')"
				}
			},
			"required": ["path"]
		}`),
	},
	{
		Name:        "phoenix_generate",
		Description: "Make a new random password or key and store it; you get its path back, never the value. Use this instead of making one up yourself, then use the secret with phoenix exec in a shell.",
		InputSchema: json.RawMessage(`{
			"type": "object",
			"properties": {
				"path": {"type": "string", "description": "Where to store it (e.g. 'myapp/db-password')"},
				"description": {"type": "string", "description": "What it is for, so people and agents can find it"},
				"length": {"type": "integer", "description": "Characters (default 24, or 64 for hex)"},
				"characters": {"type": "string", "enum": ["safe", "alnum", "symbols", "hex"], "description": "safe (default): letters, digits, - and _. alnum: letters and digits. symbols: also punctuation. hex: 0-9a-f"},
				"overwrite": {"type": "boolean", "description": "Replace the secret if it exists. The old value is lost"},
				"tags": {"type": "array", "items": {"type": "string"}},
				"username": {"type": "string", "description": "The login it goes with (not secret)"},
				"url": {"type": "string", "description": "The page it is for (not secret)"}
			},
			"required": ["path"]
		}`),
	},
	{
		Name:        "phoenix_list",
		Description: "Find a secret: the paths you can see, with what each is for, never a value. Then use it in a shell, piped in and never in a program's arguments: phoenix exec --redact-output --env 'NAME=phoenix://<path>' -- sh -c 'printf \"Authorization: Bearer %s\" \"$NAME\" | curl -sS -H @- <url>'; if a refusal says to request it, use phoenix_request_use.",
		InputSchema: json.RawMessage(`{
			"type": "object",
			"properties": {
				"prefix": {
					"type": "string",
					"description": "Optional folder to list, e.g. 'myapp/' ('myapp' and 'myapp/*' mean the same; other wildcards are refused; if ? or [ is part of the folder's name, end it with /). Omit it to list everything you can see. A secret that is missing may be hidden from you: ask the user for its exact path."
				},
				"tag": {
					"type": "string",
					"description": "Optional tag; only secrets carrying it are listed."
				}
			}
		}`),
	},
}

var mcpSessionTools = []mcpTool{
	{
		Name:        "phoenix_session_list",
		Description: "List active Phoenix sessions with their role and expiry: your own, or all if you are an admin. Only needed to find the id of one to end with phoenix_session_revoke.",
		InputSchema: json.RawMessage(`{
			"type": "object",
			"properties": {}
		}`),
	},
	{
		Name:        "phoenix_session_revoke",
		Description: "End a Phoenix session at once, by its id from phoenix_session_list. Only when the user asks for it: whatever uses that session loses its access.",
		InputSchema: json.RawMessage(`{
			"type": "object",
			"properties": {
				"session_id": {
					"type": "string",
					"description": "Session ID to revoke (e.g. 'ses_...')"
				}
			},
			"required": ["session_id"]
		}`),
	},
}

// mcpAccessTools let an agent ask a human for temporary use of a secret it
// was denied (request-use grants), check on the request, and see its own
// identity. The grant itself is used through phoenix exec, never through
// these tools, and they never return a secret value.
var mcpAccessTools = []mcpTool{
	{
		Name:        "phoenix_request_use",
		Description: "Ask a person to let you use secrets, by their exact paths, when a refusal says to request them. Tell the user what you asked for, then check with phoenix_request_status; after a no, don't ask again.",
		InputSchema: json.RawMessage(`{
			"type": "object",
			"properties": {
				"paths": {"type": "array", "items": {"type": "string"}, "description": "Exact secret paths, e.g. ['infra/b2/app-key'] (max 10, no wildcards)"},
				"reason": {"type": "string", "description": "Why you need it, shown to the human as unverified (max 300 characters)"},
				"look": {"type": "boolean", "description": "Ask to SEE the values once instead of using them; they will then be in this conversation. Only when using them is impossible"},
				"ttl": {"type": "string", "description": "Optional grant length like '30m' (default 1h; the human may shorten it)"}
			},
			"required": ["paths", "reason"]
		}`),
	},
	{
		Name:        "phoenix_request_status",
		Description: "See whether a person answered your request (req_...), how far a yes goes, and the command to run next. Check when the user says they answered, or every few minutes.",
		InputSchema: json.RawMessage(`{
			"type": "object",
			"properties": {
				"request_id": {"type": "string", "description": "Request ID (req_...)"}
			},
			"required": ["request_id"]
		}`),
	},
	{
		Name:        "phoenix_whoami",
		Description: "Show who you are to Phoenix, which paths you may read or write, and your open requests and approvals (not in a role session). Use it to find where phoenix_generate may store a secret; for a login on another machine, run phoenix ssh --list in a shell.",
		InputSchema: json.RawMessage(`{"type": "object", "properties": {}}`),
	},
}

var mcpUnsealTool = mcpTool{
	Name:        "phoenix_unseal",
	Description: "Show the value inside a PHOENIX_SEALED: token, where a rule allows it and agents may see values here; the value then stays in this conversation. To use a secret, run phoenix exec in a shell instead.",
	InputSchema: json.RawMessage(`{
		"type": "object",
		"properties": {
			"sealed": {
				"type": "string",
				"description": "Sealed token (PHOENIX_SEALED:...)"
			}
		},
		"required": ["sealed"]
	}`),
}

// mcpGetTools returns the tool list, including optional tools based on config.
func mcpGetTools() []mcpTool {
	tools := make([]mcpTool, len(mcpBaseTools))
	copy(tools, mcpBaseTools)
	tools = append(tools, mcpSessionTools...)
	tools = append(tools, mcpAccessTools...)
	tools = append(tools, mcpChangeTools...)
	if mcpSealPrivKey != nil {
		tools = append(tools, mcpUnsealTool)
	}
	return tools
}

// mcpHandleRequest processes a single JSON-RPC request and writes the
// response to enc. Notifications (no id) are silently ignored.
func mcpHandleRequest(req mcpRequest, enc *json.Encoder, logger *log.Logger) {
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}

	// Notifications have no id — do not respond.
	if req.ID == nil {
		return
	}

	switch req.Method {
	case "initialize":
		mcpSendResult(enc, req.ID, mcpInitializeResult{
			ProtocolVersion: "2024-11-05",
			Capabilities:    map[string]interface{}{"tools": map[string]interface{}{}},
			ServerInfo:      mcpServerInfo{Name: "phoenix", Version: version.Version},
		})

	case "tools/list":
		mcpSendResult(enc, req.ID, mcpListToolsResult{Tools: mcpGetTools()})

	case "tools/call":
		var params mcpCallToolParams
		if err := json.Unmarshal(req.Params, &params); err != nil {
			mcpSendError(enc, req.ID, -32602, "Invalid params")
			return
		}
		text, isErr := mcpDispatchTool(params.Name, params.Arguments, logger)
		mcpSendResult(enc, req.ID, mcpCallToolResult{
			Content: []mcpContentItem{{Type: "text", Text: text}},
			IsError: isErr,
		})

	default:
		mcpSendError(enc, req.ID, -32601, fmt.Sprintf("Method not found: %s", req.Method))
	}
}

// cmdMCP runs the MCP stdio server.
func cmdMCP(args []string) error {
	if err := requireAuth(); err != nil {
		return err
	}

	// Load seal key if configured (supports role-bound session keys). A key kept
	// by phoenix request is not used here: it would turn every value these tools
	// return into a sealed token. Approved secrets go through phoenix exec.
	sealKey, err := configuredSealKey()
	if err != nil {
		return fmt.Errorf("loading seal key: %w", err)
	}
	mcpSealPrivKey = sealKey

	// All logging goes to stderr — stdout is the MCP protocol channel.
	logger := log.New(os.Stderr, "phoenix-mcp: ", 0)
	if mcpSealPrivKey != nil {
		logger.Println("sealed mode enabled")
	}

	// Start background session renewal if using a session token
	if os.Getenv("PHOENIX_ROLE") != "" && strings.HasPrefix(token, "phxs_") {
		go sessionRenewalLoop(logger)
	}

	logger.Println("server starting (stdio)")

	dec := json.NewDecoder(os.Stdin)
	enc := json.NewEncoder(os.Stdout)

	for {
		var req mcpRequest
		if err := dec.Decode(&req); err != nil {
			if err == io.EOF {
				logger.Println("stdin closed, shutting down")
				return nil
			}
			mcpSendError(enc, nil, -32700, "Parse error")
			continue
		}
		mcpHandleRequest(req, enc, logger)
	}
}

// mcpDispatchTool routes a tool call to the appropriate handler.
// logger may be nil (e.g. in tests); tool handlers must handle this.
func mcpDispatchTool(name string, args json.RawMessage, logger *log.Logger) (string, bool) {
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}
	switch name {
	case "phoenix_resolve":
		return mcpToolResolve(args, logger)
	case "phoenix_get":
		return mcpToolGet(args, logger)
	case "phoenix_generate":
		return mcpToolGenerate(args, logger)
	case "phoenix_list":
		return mcpToolList(args, logger)
	case "phoenix_unseal":
		return mcpToolUnseal(args, logger)
	case "phoenix_session_list":
		return mcpToolSessionList(args, logger)
	case "phoenix_session_revoke":
		return mcpToolSessionRevoke(args, logger)
	case "phoenix_request_use":
		return mcpToolRequestUse(args, logger)
	case "phoenix_request_status":
		return mcpToolRequestStatus(args, logger)
	case "phoenix_permissions":
		return mcpToolPermissions(args, logger)
	case "phoenix_policy_rule":
		return mcpToolPolicyRule(args, logger)
	case "phoenix_changes":
		return mcpToolChanges(args, logger)
	case "phoenix_reload":
		return mcpToolReload(args, logger)
	case "phoenix_whoami":
		return mcpToolWhoami(args, logger)
	default:
		return fmt.Sprintf("Unknown tool: %s", name), true
	}
}

// mcpToolResolve handles the phoenix_resolve tool.
func mcpToolResolve(args json.RawMessage, logger *log.Logger) (string, bool) {
	var params struct {
		Refs []string `json:"refs"`
	}
	if err := json.Unmarshal(args, &params); err != nil {
		return fmt.Sprintf("Invalid arguments: %v", err), true
	}
	if len(params.Refs) == 0 {
		return "No references provided", true
	}

	body, err := json.Marshal(map[string]interface{}{"refs": params.Refs})
	if err != nil {
		return fmt.Sprintf("Internal error: %v", err), true
	}

	hdrs := map[string]string{}
	if mcpSealPrivKey != nil {
		for k, v := range sealHeaders(mcpSealPrivKey) {
			hdrs[k] = v
		}
	}

	resp, err := apiRequestWithHeaders("POST", "/v1/resolve", strings.NewReader(string(body)), hdrs)
	if err != nil {
		return mcpErr(fmt.Errorf("request failed: %w", err))
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		respBody, _ := io.ReadAll(resp.Body)
		return mcpFormatDenial(respBody, resp.StatusCode), true
	}

	// Sealed mode: return opaque PHOENIX_SEALED: tokens
	if mcpSealPrivKey != nil {
		var result struct {
			SealedValues map[string]interface{} `json:"sealed_values"`
			Errors       map[string]string      `json:"errors"`
			ErrorCodes   map[string]refDenial   `json:"error_codes"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
			return fmt.Sprintf("Failed to decode response: %v", err), true
		}
		looks := map[string]string{} // approved by a human: shown, not sealed
		addApprovedLooks(params.Refs, looks, result.Errors, result.ErrorCodes)

		if len(result.SealedValues)+len(looks) == 0 && len(result.Errors) > 0 {
			var msgs []string
			for ref, errMsg := range result.Errors {
				msgs = append(msgs, fmt.Sprintf("%s: %s", displayRef(ref), formatRefError(ref, errMsg, result.ErrorCodes)))
			}
			return strings.Join(msgs, "\n") + mcpWays(result.Errors, result.ErrorCodes), true
		}

		var lines []string
		hasErrors := len(result.Errors) > 0
		for _, ref := range params.Refs {
			if value, ok := looks[ref]; ok {
				lines = append(lines, fmt.Sprintf("%s = %s", ref, value))
			} else if raw, ok := result.SealedValues[ref]; ok {
				if envMap, ok := raw.(map[string]interface{}); ok {
					if envRef, _ := envMap["ref"].(string); envRef != ref {
						lines = append(lines, fmt.Sprintf("%s: ERROR: sealed envelope ref mismatch (envelope has %q)", ref, envRef))
						hasErrors = true
						continue
					}
				}
				envJSON, _ := json.Marshal(raw)
				sealToken := "PHOENIX_SEALED:" + base64.StdEncoding.EncodeToString(envJSON)
				lines = append(lines, fmt.Sprintf("%s = %s", ref, sealToken))
			} else if errMsg, ok := result.Errors[ref]; ok {
				lines = append(lines, fmt.Sprintf("%s: ERROR: %s", ref, formatRefError(ref, errMsg, result.ErrorCodes)))
			} else {
				lines = append(lines, fmt.Sprintf("%s: ERROR: no value returned by server", ref))
				hasErrors = true
			}
		}

		logger.Printf("resolved %d/%d refs (sealed)", len(result.SealedValues), len(params.Refs))
		return strings.Join(lines, "\n") + mcpWays(result.Errors, result.ErrorCodes), hasErrors
	}

	// Plaintext mode
	var result struct {
		Values     map[string]string    `json:"values"`
		Errors     map[string]string    `json:"errors"`
		ErrorCodes map[string]refDenial `json:"error_codes"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return fmt.Sprintf("Failed to decode response: %v", err), true
	}
	if result.Values == nil {
		result.Values = map[string]string{}
	}
	addApprovedLooks(params.Refs, result.Values, result.Errors, result.ErrorCodes)

	if len(result.Values) == 0 && len(result.Errors) > 0 {
		var msgs []string
		for ref, errMsg := range result.Errors {
			msgs = append(msgs, fmt.Sprintf("%s: %s", displayRef(ref), formatRefError(ref, errMsg, result.ErrorCodes)))
		}
		return strings.Join(msgs, "\n") + mcpWays(result.Errors, result.ErrorCodes), true
	}

	var lines []string
	for _, ref := range params.Refs {
		if val, ok := result.Values[ref]; ok {
			lines = append(lines, fmt.Sprintf("%s = %s", ref, val))
		} else if errMsg, ok := result.Errors[ref]; ok {
			lines = append(lines, fmt.Sprintf("%s: ERROR: %s", ref, formatRefError(ref, errMsg, result.ErrorCodes)))
		}
	}

	logger.Printf("resolved %d/%d refs", len(result.Values), len(params.Refs))
	hasErrors := len(result.Errors) > 0
	return strings.Join(lines, "\n") + mcpWays(result.Errors, result.ErrorCodes), hasErrors
}

// mcpToolGet handles the phoenix_get tool.
func mcpToolGet(args json.RawMessage, logger *log.Logger) (string, bool) {
	var params struct {
		Path string `json:"path"`
	}
	if err := json.Unmarshal(args, &params); err != nil {
		return fmt.Sprintf("Invalid arguments: %v", err), true
	}
	if params.Path == "" {
		return "Path is required", true
	}

	hdrs := map[string]string{}
	if mcpSealPrivKey != nil {
		for k, v := range sealHeaders(mcpSealPrivKey) {
			hdrs[k] = v
		}
	}

	resp, err := apiRequestWithHeaders("GET", "/v1/secrets/"+escapeName(params.Path), nil, hdrs)
	if err != nil {
		return mcpErr(fmt.Errorf("request failed: %w", err))
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		body, _ := io.ReadAll(resp.Body)
		if d, _ := parseServerDenial(body); mayHaveLook(d.Code, d.lookInfo) {
			if value, ok, err := approvedLook(params.Path); err != nil {
				return fmt.Sprintf("%s: %v", params.Path, err), true
			} else if ok {
				logger.Printf("get %s (a look a human approved)", params.Path)
				return value, false
			}
		}
		return fmt.Sprintf("%s: %s", params.Path, mcpFormatDenialForPath(body, resp.StatusCode, params.Path)), true
	}

	// Sealed mode: return opaque PHOENIX_SEALED: token
	if mcpSealPrivKey != nil {
		var sealed struct {
			SealedValue interface{} `json:"sealed_value"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&sealed); err != nil {
			return fmt.Sprintf("Failed to decode response: %v", err), true
		}
		if sealed.SealedValue == nil {
			return fmt.Sprintf("%s: expected sealed_value in response", params.Path), true
		}
		if envMap, ok := sealed.SealedValue.(map[string]interface{}); ok {
			if envPath, _ := envMap["path"].(string); envPath != params.Path {
				return fmt.Sprintf("%s: sealed envelope path mismatch (envelope has %q)", params.Path, envPath), true
			}
		}
		envJSON, _ := json.Marshal(sealed.SealedValue)
		token := "PHOENIX_SEALED:" + base64.StdEncoding.EncodeToString(envJSON)
		logger.Printf("get %s (sealed)", params.Path)
		return token, false
	}

	var result struct {
		Path  string `json:"path"`
		Value string `json:"value"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return fmt.Sprintf("Failed to decode response: %v", err), true
	}

	logger.Printf("get %s", params.Path)
	return result.Value, false
}

// mcpToolList handles the phoenix_list tool: one line per secret,
// "path — description [tags] (username: ...) (link: ...)". Against a server without /v1/metadata it
// falls back to bare paths.
func mcpToolList(args json.RawMessage, logger *log.Logger) (string, bool) {
	var params struct {
		Prefix string `json:"prefix"`
		Tag    string `json:"tag"`
	}
	if err := json.Unmarshal(args, &params); err != nil {
		return fmt.Sprintf("Invalid arguments: %v", err), true
	}

	prefix, err := listFolder(params.Prefix)
	if err != nil {
		return err.Error(), true
	}

	path := "/v1/metadata/" + escapeName(prefix)
	if params.Tag != "" {
		path += "?tag=" + url.QueryEscape(params.Tag)
	}
	resp, err := apiRequest("GET", path, nil)
	if err != nil {
		return mcpErr(fmt.Errorf("request failed: %w", err))
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(resp.Body)

	if isMissingRoute(resp, respBody) {
		if params.Tag != "" {
			return errNoMetadataRoute.Error(), true
		}
		return mcpToolListPaths(prefix, logger)
	}
	if resp.StatusCode != 200 {
		return mcpFormatDenial(respBody, resp.StatusCode), true
	}

	var result struct {
		Secrets []secretInfo `json:"secrets"`
	}
	if err := json.Unmarshal(respBody, &result); err != nil {
		return fmt.Sprintf("Failed to decode response: %v", err), true
	}
	if len(result.Secrets) == 0 {
		return noSecretsSeen, false
	}

	logger.Printf("listed %d secrets", len(result.Secrets))
	lines := make([]string, len(result.Secrets))
	for i, si := range result.Secrets {
		desc := "(no description)"
		if si.Description != "" {
			desc = listPath(si.Description)
		}
		if len(si.Tags) > 0 {
			desc += " [" + listPath(strings.Join(si.Tags, ", ")) + "]"
		}
		if si.Username != "" {
			desc += " (username: " + listPath(si.Username) + ")"
		}
		if si.URL != "" {
			desc += " (link: " + listPath(si.URL) + ")"
		}
		lines[i] = listPath(si.Path) + " — " + desc
	}
	return strings.Join(lines, "\n"), false
}

// mcpToolListPaths is phoenix_list for servers that predate /v1/metadata:
// bare paths from the list route.
func mcpToolListPaths(prefix string, logger *log.Logger) (string, bool) {
	resp, err := apiRequest("GET", "/v1/secrets/"+escapeName(prefix), nil)
	if err != nil {
		return mcpErr(fmt.Errorf("request failed: %w", err))
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		respBody, _ := io.ReadAll(resp.Body)
		return mcpFormatDenial(respBody, resp.StatusCode), true
	}

	var result struct {
		Paths []string `json:"paths"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return fmt.Sprintf("Failed to decode response: %v", err), true
	}

	if len(result.Paths) == 0 {
		return noSecretsSeen, false
	}

	logger.Printf("listed %d secrets", len(result.Paths))
	paths := make([]string, len(result.Paths))
	for i, p := range result.Paths {
		paths[i] = listPath(p)
	}
	return strings.Join(paths, "\n"), false
}

// mcpToolUnseal decrypts a sealed secret token locally.
func mcpToolUnseal(args json.RawMessage, logger *log.Logger) (string, bool) {
	if mcpSealPrivKey == nil {
		return "Sealed mode is not enabled (PHOENIX_SEAL_KEY not set)", true
	}

	var params struct {
		Sealed string `json:"sealed"`
	}
	if err := json.Unmarshal(args, &params); err != nil {
		return fmt.Sprintf("Invalid arguments: %v", err), true
	}

	const prefix = "PHOENIX_SEALED:"
	if !strings.HasPrefix(params.Sealed, prefix) {
		return "Invalid sealed token: must start with PHOENIX_SEALED:", true
	}

	envJSON, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(params.Sealed, prefix))
	if err != nil {
		return fmt.Sprintf("Invalid sealed token: bad base64: %v", err), true
	}

	var env crypto.SealedEnvelope
	if err := json.Unmarshal(envJSON, &env); err != nil {
		return fmt.Sprintf("Invalid sealed envelope: %v", err), true
	}

	// Check allow_unseal via server policy (authoritative source)
	allowed, err := mcpCheckAllowUnseal(env.Path)
	if err != nil {
		return mcpErr(fmt.Errorf("policy check failed: %w", err))
	}
	if !allowed {
		return "Unseal denied: allow_unseal is not set for this path, or agents on this server use secrets without seeing them. Use it with phoenix exec, or ask for one look with phoenix_request_use and look: true", true
	}

	payload, err := crypto.OpenSealedEnvelope(&env, mcpSealPrivKey)
	if err != nil {
		return fmt.Sprintf("Decryption failed: %v", err), true
	}

	logger.Printf("unseal %s (value now visible in conversation)", env.Path)
	return payload.Value, false
}

// mcpCheckAllowUnseal queries the server's authoritative policy for
// allow_unseal. An answer about any other path is an error, never a yes.
func mcpCheckAllowUnseal(path string) (bool, error) {
	resp, err := apiRequestWithHeaders("GET", "/v1/policy/check?path="+url.QueryEscape(path)+"&check=allow_unseal", nil, sealHeaders(mcpSealPrivKey))
	if err != nil {
		return false, fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return false, handleError(resp)
	}

	var result struct {
		Path    string `json:"path"`
		Allowed bool   `json:"allowed"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return false, fmt.Errorf("decoding response: %w", err)
	}
	// Every server that has this route says which path it answered about.
	if result.Path != path {
		return false, fmt.Errorf("the server answered about %q, not %q", result.Path, path)
	}
	return result.Allowed, nil
}

// sessionRenewalLoop runs in the background during MCP server mode,
// periodically renewing the session token before it expires.
func sessionRenewalLoop(logger *log.Logger) {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for range ticker.C {
		renewSessionIfNeeded()
		if logger != nil {
			logger.Println("session renewal check complete")
		}
	}
}

// mcpWay is the line that says which tool asks a person, for an agent that has
// these tools and maybe no shell. "" when asking is not the next step. It goes by
// the denial's code and step, never by text that a path or a note could imitate.
func mcpWay(code, step string, look lookInfo) string {
	switch {
	case code == "USE_OR_ASK" && look.LookRequestable:
		return "\nwith MCP: phoenix_request_use with look: true asks for one look"
	case knownDenialCodes[code] && step == "request_use":
		return "\nwith MCP: phoenix_request_use asks for it"
	}
	return ""
}

// mcpWays is mcpWay for the refs of a resolve that were refused, each line once.
func mcpWays(errs map[string]string, codes map[string]refDenial) string {
	var ways []string
	for ref, d := range codes {
		if way := mcpWay(d.Code, d.NextStep, d.lookInfo); errs[ref] != "" && !slices.Contains(ways, way) {
			ways = append(ways, way)
		}
	}
	slices.Sort(ways)
	return strings.Join(ways, "")
}

// mcpFormatDenial parses a structured denial response body and returns
// a formatted error string for the agent.
func mcpFormatDenial(body []byte, statusCode int) string {
	return mcpFormatDenialForPath(body, statusCode, "")
}

// mcpFormatDenialForPath is mcpFormatDenial for one secret path, so a
// request_use hint names the exact phoenix request command.
func mcpFormatDenialForPath(body []byte, statusCode int, path string) string {
	denial, ok := parseServerDenial(body)
	if ok {
		return formatDenialForPath(denial, "", path) + mcpWay(denial.Code, denial.NextStep, denial.lookInfo)
	}
	if denial.Error != "" {
		return withHint(cleanServerText(denial.Error), "", statusHint(statusCode))
	}
	return withHint(fmt.Sprintf("HTTP %d", statusCode), "", statusHint(statusCode))
}

// mcpToolSessionList handles the phoenix_session_list tool.
func mcpToolSessionList(args json.RawMessage, logger *log.Logger) (string, bool) {
	resp, err := apiRequest("GET", "/v1/sessions", nil)
	if err != nil {
		return mcpErr(fmt.Errorf("request failed: %w", err))
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		body, _ := io.ReadAll(resp.Body)
		return mcpFormatDenial(body, resp.StatusCode), true
	}

	var result struct {
		Sessions []struct {
			SessionID string `json:"session_id"`
			Role      string `json:"role"`
			Agent     string `json:"agent"`
			CreatedAt string `json:"created_at"`
			ExpiresAt string `json:"expires_at"`
			SourceIP  string `json:"source_ip"`
		} `json:"sessions"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return fmt.Sprintf("Failed to decode response: %v", err), true
	}

	if len(result.Sessions) == 0 {
		return "No active sessions.", false
	}

	var lines []string
	for _, s := range result.Sessions {
		lines = append(lines, fmt.Sprintf("%s  role=%s  agent=%s  expires=%s  ip=%s",
			s.SessionID, s.Role, s.Agent, s.ExpiresAt, s.SourceIP))
	}
	logger.Printf("listed %d sessions", len(result.Sessions))
	return strings.Join(lines, "\n"), false
}

// mcpToolSessionRevoke handles the phoenix_session_revoke tool.
func mcpToolSessionRevoke(args json.RawMessage, logger *log.Logger) (string, bool) {
	var params struct {
		SessionID string `json:"session_id"`
	}
	if err := json.Unmarshal(args, &params); err != nil {
		return fmt.Sprintf("Invalid arguments: %v", err), true
	}
	if params.SessionID == "" {
		return "session_id is required", true
	}

	resp, err := apiRequest("POST", "/v1/sessions/"+escapeSegment(params.SessionID)+"/revoke", strings.NewReader("{}"))
	if err != nil {
		return mcpErr(fmt.Errorf("request failed: %w", err))
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		body, _ := io.ReadAll(resp.Body)
		return mcpFormatDenial(body, resp.StatusCode), true
	}

	logger.Printf("revoked session %s", params.SessionID)
	return fmt.Sprintf("Session %s revoked.", params.SessionID), false
}

// mcpToolRequestUse handles phoenix_request_use: POST /v1/access-requests.
func mcpToolRequestUse(args json.RawMessage, logger *log.Logger) (string, bool) {
	var params struct {
		Paths  []string `json:"paths"`
		Reason string   `json:"reason"`
		TTL    string   `json:"ttl"`
		Look   bool     `json:"look"`
	}
	if err := json.Unmarshal(args, &params); err != nil {
		return fmt.Sprintf("Invalid arguments: %v", err), true
	}
	if len(params.Paths) == 0 || strings.TrimSpace(params.Reason) == "" {
		return "paths and reason are required", true
	}
	for i, p := range params.Paths {
		params.Paths[i] = strings.TrimPrefix(p, "phoenix://")
	}
	key, err := keyForRequest()
	if err != nil {
		return err.Error(), true
	}
	action := "read_value"
	if params.Look {
		action = "look"
	}
	body, _ := json.Marshal(readRequestBody(params.Paths, action, params.Reason, params.TTL, key))
	resp, err := ownIdentityRequest("POST", "/v1/access-requests", body, nil)
	if err != nil {
		return mcpErr(fmt.Errorf("request failed: %w", err))
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(resp.Body)
	note := ""
	if key.note != "" {
		note = "\nnote: " + key.note
	}
	if resp.StatusCode != 200 && resp.StatusCode != 201 {
		return mcpFormatDenial(respBody, resp.StatusCode) + note, true
	}
	var rq accessRequestView
	if err := json.Unmarshal(respBody, &rq); err != nil {
		return fmt.Sprintf("Failed to decode response: %v", err), true
	}
	if line := newKeyLine(rq, key); line != "" {
		note = "\nkey: " + line
	}
	logger.Printf("access request %s (%d paths)", cleanServerText(rq.ID), len(rq.Paths))
	return mcpRequestText(rq) + note, false
}

// mcpToolRequestStatus handles phoenix_request_status.
func mcpToolRequestStatus(args json.RawMessage, logger *log.Logger) (string, bool) {
	var params struct {
		RequestID string `json:"request_id"`
	}
	if err := json.Unmarshal(args, &params); err != nil {
		return fmt.Sprintf("Invalid arguments: %v", err), true
	}
	if !requestIDPattern.MatchString(params.RequestID) {
		return "request_id must look like req_ followed by 32 hex characters", true
	}
	resp, err := ownIdentityRequest("GET", "/v1/access-requests/"+escapeSegment(params.RequestID), nil, nil)
	if err != nil {
		return mcpErr(fmt.Errorf("request failed: %w", err))
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		return mcpFormatDenial(respBody, resp.StatusCode), true
	}
	var rq accessRequestView
	if err := json.Unmarshal(respBody, &rq); err != nil {
		return fmt.Sprintf("Failed to decode response: %v", err), true
	}
	if !mcpOwnRequest(rq) {
		return formatDenial(serverDenial{Code: "NOT_FOUND", Detail: "request not found", NextStep: "none"}, ""), true
	}
	return mcpRequestText(rq), false
}

// mcpOwnRequest guards the one way a role could see another agent's request:
// the status tool asks with the agent's own token, and an agent that is an
// approver may see everybody's. The server names the owner only to approvers.
func mcpOwnRequest(rq accessRequestView) bool {
	if ownToken() == "" || rq.Agent == "" {
		return true
	}
	resp, err := ownIdentityRequest("GET", "/v1/whoami", nil, nil)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	var me struct {
		Agent string `json:"agent"`
	}
	return resp.StatusCode == 200 && json.NewDecoder(resp.Body).Decode(&me) == nil && me.Agent == rq.Agent
}

// mcpRequestText renders a request for the model: cleaned server facts plus
// a client-authored next step.
func mcpRequestText(rq accessRequestView) string {
	lines := []string{
		"request_id: " + cleanServerText(rq.ID),
		"status: " + cleanServerText(rq.Status),
		"paths: " + cleanList(rq.Paths, ", "),
	}
	if len(rq.GrantedPaths) > 0 {
		lines = append(lines, "granted: "+cleanList(rq.GrantedPaths, ", ")+", "+grantedLimit(rq))
	}
	if rq.Note != "" {
		lines = append(lines, "note: "+cleanServerText(rq.Note))
	}
	lines = append(lines, "next: "+requestNextHint(rq))
	text := strings.Join(lines, "\n")
	switch {
	case rq.Action == "look" && rq.NextStep == "use_exec":
		text += "\nwith MCP: phoenix_get"
	case rq.Action == "look" && rq.NextStep == "request_use":
		text += mcpWay("USE_OR_ASK", rq.NextStep, lookInfo{LookRequestable: true})
	case rq.Action != "ssh_login":
		text += mcpWay("GRANT_EXPIRED", rq.NextStep, lookInfo{})
	}
	return text
}

// mcpToolWhoami handles phoenix_whoami: the caller's identity and access
// summary, passed through as cleaned JSON.
func mcpToolWhoami(args json.RawMessage, logger *log.Logger) (string, bool) {
	resp, err := apiRequest("GET", "/v1/whoami", nil)
	if err != nil {
		return mcpErr(fmt.Errorf("request failed: %w", err))
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		return mcpFormatDenial(respBody, resp.StatusCode), true
	}
	var v any
	if err := json.Unmarshal(respBody, &v); err != nil {
		return fmt.Sprintf("Failed to decode response: %v", err), true
	}
	out, _ := json.MarshalIndent(cleanJSONStrings(v), "", "  ")
	return string(out), false
}

// cleanJSONStrings runs cleanServerText over every string (keys included)
// in a decoded JSON value.
func cleanJSONStrings(v any) any {
	switch t := v.(type) {
	case string:
		return cleanServerText(t)
	case []any:
		for i := range t {
			t[i] = cleanJSONStrings(t[i])
		}
		return t
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			out[cleanServerText(k)] = cleanJSONStrings(val)
		}
		return out
	}
	return v
}

// mcpSendResult sends a successful JSON-RPC response.
func mcpSendResult(enc *json.Encoder, id json.RawMessage, result interface{}) {
	if err := enc.Encode(mcpResponse{JSONRPC: "2.0", ID: id, Result: result}); err != nil {
		log.New(os.Stderr, "phoenix-mcp: ", 0).Printf("encode error: %v", err)
	}
}

// mcpSendError sends a JSON-RPC error response.
func mcpSendError(enc *json.Encoder, id json.RawMessage, code int, msg string) {
	if err := enc.Encode(mcpResponse{JSONRPC: "2.0", ID: id, Error: &mcpError{Code: code, Message: msg}}); err != nil {
		log.New(os.Stderr, "phoenix-mcp: ", 0).Printf("encode error: %v", err)
	}
}

// listPath shows one listed path. Ordinary paths print as they are. A path
// with control or invisible formatting characters prints as a Go-quoted
// string ("ns/a\u200db"), so it cannot add lines or terminal escapes to the
// output, yet stays exact and distinct from similar-looking paths. A path
// that itself starts with a double quote is quoted too, so a quoted line
// always means "decode me" and never collides with a literal path.
func listPath(p string) string {
	if strings.HasPrefix(p, `"`) {
		return strconv.QuoteToASCII(p)
	}
	for _, r := range p {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return strconv.QuoteToASCII(p)
		}
	}
	return p
}
