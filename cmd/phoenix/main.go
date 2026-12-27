// Phoenix CLI — client for the Phoenix secrets management API.
//
// Usage:
//
//	phoenix get <path>
//	phoenix set <path> [--description <desc>] [--tags <t1,t2>]   (hidden prompt)
//	phoenix set <path> --multiline [--description <desc>]        (hidden, ends with Ctrl-D)
//	phoenix set <path> --value-stdin [--description <desc>] [--tags <t1,t2>]
//	phoenix delete <path>
//	phoenix list [folder/] [--names] [--tag <tag>]
//	phoenix info <path>
//	phoenix describe <path> [-d <desc>] [--tags <t1,t2>] [--username <name>] [--url <link>]
//	phoenix export <folder/> --format env
//	phoenix import <file> --prefix <prefix>
//	phoenix audit [--last N] [--agent <name>] [--since <RFC3339>] [--who W] [--host H] [--authority A]
//	phoenix agent create <name> [--acl <path:actions,...>|none] [--token-stdin] [--force]
//	phoenix agent set <name> [--who W] [--authority A] [--kind K] [--formerly old1,old2]
//	phoenix agent show [name]
//	phoenix agent list
//	phoenix resolve <ref> [ref...]
//	phoenix openclaw-exec-provider
//	phoenix exec --env KEY=phoenix://ns/secret [--timeout <dur>] [--mask-env] [--redact-output] -- <command> [args...]
//	phoenix request <path>... --reason "..." [--ttl 30m] [--wait]
//	phoenix request status <req_id>
//	phoenix ssh <machine> [--reason "..."] [--ttl 15m] [-- command...]
//	phoenix ssh --list
//	phoenix whoami | pending | grants [--all] | grants revoke <gnt_id>
//	phoenix approve <req_id> | deny <req_id>
//	phoenix verify <file> [--dry-run]
//	phoenix status
//	phoenix token mint <agent>
//	phoenix policy show <path>
//	phoenix policy test --agent <name> --ip <ip> [--time <RFC3339>] <path>
//	phoenix init <dir>
//	phoenix mcp-server
package main

import (
	"bufio"
	"bytes"
	"context"
	sha256pkg "crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"

	"github.com/phoenixsec/phoenix/internal/acl"
	"github.com/phoenixsec/phoenix/internal/crypto"
	"github.com/phoenixsec/phoenix/internal/policy"
	"github.com/phoenixsec/phoenix/internal/store"
	"github.com/phoenixsec/phoenix/internal/transport"
	"github.com/phoenixsec/phoenix/internal/version"
	"github.com/phoenixsec/phoenix/phoenix-skill"
)

var (
	serverURL  string
	token      string
	tokenMu    sync.RWMutex // guards token in concurrent MCP mode
	httpClient *http.Client // made by the first request; see apiClient
	clientMu   sync.Mutex
)

func init() {
	serverURL = os.Getenv("PHOENIX_SERVER")
	if serverURL == "" {
		serverURL = "http://127.0.0.1:9090"
	}
	token = os.Getenv("PHOENIX_TOKEN")
}

// apiClient is the client for token requests. It is made by the first one, so
// a run that uses a socket never reads PHOENIX_CA_CERT or warns about it.
func apiClient() *http.Client {
	clientMu.Lock()
	defer clientMu.Unlock()
	if httpClient == nil {
		httpClient = buildHTTPClient()
	}
	return httpClient
}

// buildHTTPClient creates an HTTP client with optional TLS configuration.
// Set PHOENIX_CA_CERT to trust the Phoenix CA for TLS connections.
// HTTPS_PROXY and NO_PROXY apply with and without it.
func buildHTTPClient() *http.Client {
	caCertPath := os.Getenv("PHOENIX_CA_CERT")
	if os.Getenv("PHOENIX_CLIENT_CERT") != "" || os.Getenv("PHOENIX_CLIENT_KEY") != "" {
		fmt.Fprintln(os.Stderr, clientCertRemovedNote)
	}

	// No TLS config needed if no CA cert specified
	if caCertPath == "" {
		return http.DefaultClient
	}

	caCert, err := os.ReadFile(caCertPath)
	if err != nil {
		return noHTTPSClient(fmt.Errorf("cannot read PHOENIX_CA_CERT: %w", err))
	}

	rootPool := x509.NewCertPool()
	if !rootPool.AppendCertsFromPEM(caCert) {
		return noHTTPSClient(fmt.Errorf("PHOENIX_CA_CERT %q contains no valid certificates", caCertPath))
	}

	tlsCfg := &tls.Config{
		RootCAs:    rootPool,
		MinVersion: tls.VersionTLS12,
	}

	// Copy the default transport instead of starting from an empty one: an
	// empty transport ignores the proxy variables and has no dial timeout.
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = tlsCfg
	tr.Proxy = proxyHTTPSOnly
	return &http.Client{Transport: tr}
}

// proxyHTTPSOnly is the proxy choice for a client with Phoenix's CA: HTTPS
// requests follow the environment. Plain http ones always go direct, as they
// did before, so a token for a host-local server is never handed to a proxy.
func proxyHTTPSOnly(r *http.Request) (*url.URL, error) {
	if r.URL.Scheme != "https" {
		return nil, nil
	}
	return http.ProxyFromEnvironment(r)
}

// noHTTPSClient is the client when PHOENIX_CA_CERT is set but unusable: https
// fails with err instead of trusting every public CA. Plain http does not use
// the certificate, so it works as before.
func noHTTPSClient(err error) *http.Client {
	return &http.Client{Transport: noHTTPS{err}}
}

type noHTTPS struct{ err error }

func (n noHTTPS) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme == "https" {
		return nil, n.err
	}
	return http.DefaultTransport.RoundTrip(r)
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}

	cmd := os.Args[1]
	args := os.Args[2:]

	// Warn (never fail) when the configured server is plaintext HTTP on a
	// non-loopback address: bearer tokens and secret values would cross the
	// network unencrypted. Loopback plaintext is the supported default.
	// PHOENIX_ALLOW_PLAINTEXT=<host> opts out for hosts the operator knows
	// are only reached over a host-local network (see PlaintextAllowed).
	switch cmd {
	case "skill", "version", "--version", "-V", "help", "--help", "-h":
		// No server contact.
	default:
		// Commands that need no server do not ask how to reach it.
		if cmd != "policy" && cmd != "emergency" && usesSocket() {
			break
		}
		if w := transport.ClientPlaintextWarning(serverURL, os.Getenv("PHOENIX_ALLOW_PLAINTEXT")); w != "" {
			fmt.Fprintln(os.Stderr, w)
		}
	}

	checkRemovedCommand(cmd, args)
	args = checkArgs(cmd, args)
	currentCommand = commandName(cmd, args)

	var err error
	switch cmd {
	case "get":
		err = cmdGet(args)
	case "set":
		err = cmdSet(args)
	case "delete":
		err = cmdDelete(args)
	case "list":
		err = cmdList(args)
	case "info":
		err = cmdInfo(args)
	case "describe":
		err = cmdDescribe(args)
	case "export":
		err = cmdExport(args)
	case "import":
		err = cmdImport(args)
	case "audit":
		err = cmdAudit(args)
	case "agent":
		if len(args) < 1 {
			fmt.Fprintln(os.Stderr, "usage: phoenix agent <create|set|show|list|delete|set-token|remove-token|permissions>")
			os.Exit(1)
		}
		switch args[0] {
		case "create":
			err = cmdAgentCreate(args[1:])
		case "set":
			err = cmdAgentSet(args[1:])
		case "show":
			err = cmdAgentShow(args[1:])
		case "list":
			err = cmdAgentList()
		case "delete":
			err = cmdAgentDelete(args[1:])
		case "set-token":
			err = cmdAgentSetToken(args[1:])
		case "remove-token":
			err = cmdAgentRemoveToken(args[1:])
		case "permissions":
			err = cmdAgentPermissions(args[1:])
		default:
			fmt.Fprintf(os.Stderr, "unknown agent subcommand: %s\n", args[0])
			os.Exit(1)
		}
	case "machine":
		err = cmdMachine(args)
	case "generate":
		err = cmdGenerate(args)
	case "resolve":
		err = cmdResolve(args)
	case "openclaw-exec-provider":
		err = cmdOpenClawExecProvider(args)
	case "exec":
		err = cmdExec(args)
	case "verify":
		err = cmdVerify(args)
	case "status":
		err = cmdStatus(args)
	case "policy":
		if len(args) < 1 {
			fmt.Fprintln(os.Stderr, "usage: phoenix policy <rules|show|set|add-source-ip|remove|test>")
			os.Exit(1)
		}
		switch args[0] {
		case "rules":
			err = cmdPolicyRules(args[1:])
		case "set":
			err = cmdPolicySet(args[1:])
		case "remove":
			err = cmdPolicyRemove(args[1:])
		case "add-source-ip":
			err = cmdPolicyAddSourceIP(args[1:])
		case "show":
			err = cmdPolicyShow(args[1:])
		case "test":
			err = cmdPolicyTest(args[1:])
		default:
			fmt.Fprintf(os.Stderr, "unknown policy subcommand: %s\n", args[0])
			os.Exit(1)
		}
	case "changes":
		err = cmdChanges(args)
	case "reload":
		err = cmdReload(args)
	case "rotate-master":
		err = cmdRotateMaster()
	case "emergency":
		if len(args) < 1 {
			fmt.Fprintln(os.Stderr, "usage: phoenix emergency get <path> --data-dir <dir>")
			os.Exit(1)
		}
		switch args[0] {
		case "get":
			err = cmdEmergencyGet(args[1:])
		default:
			fmt.Fprintf(os.Stderr, "unknown emergency subcommand: %s\n", args[0])
			os.Exit(1)
		}
	case "sessions":
		if len(args) < 1 {
			fmt.Fprintln(os.Stderr, "usage: phoenix sessions <list|info|revoke>")
			os.Exit(1)
		}
		switch args[0] {
		case "list":
			err = cmdSessionList(args[1:])
		case "info":
			err = cmdSessionInfo(args[1:])
		case "revoke":
			err = cmdSessionRevoke(args[1:])
		default:
			fmt.Fprintf(os.Stderr, "unknown sessions subcommand: %s\n", args[0])
			os.Exit(1)
		}
	case "approve":
		err = cmdApprove(args)
	case "deny":
		err = cmdDeny(args)
	case "request":
		err = cmdRequest(args)
	case "ssh":
		err = cmdSSH(args)
	case "pending":
		err = cmdPending(args)
	case "whoami":
		err = cmdWhoami(args)
	case "grants":
		err = cmdGrants(args)
	case "mcp-server":
		err = cmdMCP(args)
	case "keypair":
		if len(args) < 1 {
			fmt.Fprintln(os.Stderr, "usage: phoenix keypair <generate|show>")
			os.Exit(1)
		}
		switch args[0] {
		case "generate":
			err = cmdKeypairGenerate(args[1:])
		case "show":
			err = cmdKeypairShow(args[1:])
		default:
			fmt.Fprintf(os.Stderr, "unknown keypair subcommand: %s\n", args[0])
			os.Exit(1)
		}
	case "skill":
		if len(args) != 0 {
			usageExit("skill", cmdSpecs["skill"], "takes no arguments")
		}
		_, err = fmt.Print(skill.Guide)
	case "version", "--version", "-V":
		fmt.Printf("phoenix %s\n", version.Version)
	case "help", "--help", "-h":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", cmd)
		usage()
		os.Exit(1)
	}

	var exitCode exitCodeError
	if errors.As(err, &exitCode) {
		// phoenix exec --redact-output: pass the child's exit code through.
		os.Exit(int(exitCode))
	}
	var own *cliError
	if errors.As(err, &own) {
		fmt.Fprintf(os.Stderr, "error: %v\n", own)
		os.Exit(own.exit)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error: "+errorText(err, "  "))
		os.Exit(1)
	}
}

func usage() {
	fmt.Println(`phoenix — secrets management CLI

Usage:
  phoenix skill                               Print this version's agent guide (SKILL.md)
  phoenix get <path>                          Read a secret
  phoenix set <path> [--new | --overwrite] [-d desc] [--username name] [--url link]
                                              Create/update a secret (hidden prompt)
  phoenix set <path> --multiline              Hidden multi-line paste (PEM keys), end with Ctrl-D
  phoenix set <path> --value-stdin            Read secret value from stdin
  phoenix generate <path> [--length N] [--chars safe|alnum|symbols|hex] [--overwrite] [-d desc]
                                              Store a new random secret without showing it
  phoenix delete <path>                       Delete a secret
  phoenix list [folder/] [--tag <tag>]        List secrets in a folder with their descriptions
                                              (folder, folder/ or folder/* all list folder/)
  phoenix list [folder/] --names              Bare paths only, one per line (for scripts)
  phoenix info <path>                         Description, tags, username, link, dates; never the value
  phoenix describe <path> [-d desc] [--tags t1,t2] [--username name] [--url link]
                                              Change those without reading or writing the value
  phoenix export <folder/> -f env              Export as .env format
  phoenix import <file> -p <prefix>           Import from .env file
  phoenix import --from 1password --vault <v> --prefix <p> [--item <name>] [--dry-run] [--skip-existing]
  phoenix audit [-n N] [-a agent] [-s time] [--who W] [--host H] [--authority A]
                                              Query audit log
  phoenix audit --would-refuse                Identities that read values now and would be refused if
                                              agents had to use secrets without seeing them
  phoenix agent create <name> [--acl <path:actions;path:actions>] [--token-stdin] [--force]
                                              ACL path globs: ns/* = one level, ns/** = recursive.
                                              Without --acl it sees every secret's name and
                                              description, never a value; --acl none: nothing
  phoenix agent set <name> [--who W] [--authority A] [--kind K] [--formerly old1,old2]
                                              Describe an identity; its token and sessions carry on
  phoenix agent show [name]                   Show who, authority, kind and former names
  phoenix agent list                          List agents
  phoenix agent delete <name>                 Delete an agent
  phoenix agent create <name> --no-token [--acl ...]
                                              An identity for a machine's socket; no token logs in as it
  phoenix agent set-token <name> [--token-stdin]
                                              Give an agent a (new) token; nothing else changes
  phoenix agent remove-token <name>           Take its token away; its access and sockets stay
  phoenix agent permissions <name> [add|remove|set "<path:actions;...>"] [--reason "why"]
                                              Show or change an agent's permissions, no token or
                                              restart needed; at once, or waits for a person
  phoenix machine add <name> [--again]        Add a machine (or give it a new key): prints a one-time code
  phoenix machine confirm <name> <string> [--new-address]
                                              Confirm it by what its own screen shows
  phoenix machine allow <name> --socket <s> --as <identity>
  phoenix machine disallow <name> --socket <s>
                                              Say which identity a machine's socket is, or that it is off
  phoenix machine recognize <name> --login <l> [--program <p>] [--folder <f>]... [--unit <u>] --as <identity>
  phoenix machine forget <name> --rule <id>   Recognize a coding agent on a machine by its login, and by its
                                              program, folder or systemd unit, without a token; or stop.
                                              A program or folder is a name tag, not a wall
  phoenix machine list | remove <name> | addresses <name> <ip>...|any
  phoenix resolve <ref> [ref...]               Resolve phoenix:// references to values
  phoenix openclaw-exec-provider               OpenClaw SecretRef exec provider (stdin/stdout JSON)
  phoenix ssh <machine> [-r "why"] [-- cmd]   Log in to a machine with a human's temporary approval
  phoenix ssh <machine> --request-only -r "why"  Ask and return the request id
  phoenix ssh <machine> --request-id <req_id> [-- cmd]  Use just this approval
  phoenix ssh --list                          Machines you can ask to log in to, and your approvals
  phoenix exec --env K=phoenix://n/s -- cmd   Run command with resolved secrets as env
  phoenix exec --timeout 5s --env ...         Fail if resolution exceeds duration
  phoenix exec --mask-env --env ...           Strip phoenix:// refs from child env
  phoenix exec --redact-output --env ...      Replace secret values in the command's output with
                                              [REDACTED:NAME]; guards against accidental echo,
                                              not a hostile command; values under 4 bytes are not
                                              redacted; exit code is passed through
  phoenix verify <file> [--dry-run]           Check phoenix:// refs in file are resolvable
  phoenix status                              Show server health, secrets, agents, policy (status:list)
  phoenix policy rules                        The rules for secrets in force on the server
  phoenix policy set <path> [--source-ip ip,cidr] [--require-sealed] [--allow-unseal] [--request-only] [--hidden]
  phoenix policy add-source-ip <path> <ip>    Let one more address read; keeps the rest of the rule
  phoenix policy remove <path>                Change a rule live (no restart); at once or waits for a person
  phoenix changes [-n N]                      Permission and rule changes: waiting and applied
  phoenix changes status <chr_id>             Has a person answered a change you asked for?
  phoenix changes undo <chg_id>               Undo one change, if nothing changed the same thing since
  phoenix reload <acl|policy>                 Load a hand-edited acl.json or policy file without a restart
  phoenix policy show <path> [--file f]       The rule that applies to path (live; --file: a policy file)
  phoenix policy test -a <agent> -i <ip> [-t time] <p>  Dry-run attestation check
  phoenix rotate-master                       Rotate master encryption key
  phoenix emergency get <path> --data-dir <d> [--confirm]  Break-glass offline secret retrieval
  phoenix keypair generate <name> [-o path]    Generate X25519 seal key pair
  phoenix keypair show <name>                 Show public key for a seal key pair
  phoenix sessions list [--role R] [--agent A]  List active sessions
  phoenix sessions info <session-id>            Show session details
  phoenix sessions revoke <session-id>          Revoke a session
  phoenix request <path>... --reason "..." [--look] [--ttl 30m] [--wait]
                                              Ask a human for temporary use of exact secrets;
                                              --look: to see their values once (get, resolve, export)
  phoenix request status <req_id>              Show a request's state and what to do next
  phoenix whoami                               Show identity, ACL rules, grants, pending requests
  phoenix pending                              List access requests waiting for a human (approver)
  phoenix approve <req_id> [--ttl 15m] [--uses N] [--path p ...] [--yes]
                                              Approve an access request (approver; may narrow)
  phoenix deny <req_id> [--note "..."]         Deny an access request
  phoenix grants [--all] [--agent <name>]      List grants (own; approvers see all)
  phoenix grants revoke <gnt_id>               Revoke a grant now
  phoenix mcp-server                          Run MCP server (stdio JSON-RPC)
  (Initialize a server data directory with: phoenix-server --init <dir>)

Environment:
  PHOENIX_SERVER       Server URL (default: http://127.0.0.1:9090)
  PHOENIX_TOKEN        Bearer token for authentication
  PHOENIX_AUTH         socket or token: which to use (default: a token or role if set, else the socket)
  PHOENIX_SOCKET       The local service's socket (default: /run/phoenix/phoenix.sock)
  PHOENIX_SOCKET_WAIT  Seconds to wait for it and begin another try (default: 10)
  PHOENIX_CA_CERT      CA certificate for TLS verification
  PHOENIX_ALLOW_PLAINTEXT Hosts (comma list) to skip the plaintext http:// warning for
  PHOENIX_SEAL_KEY     Seal private key file (enables sealed mode)
  PHOENIX_KEY_DIR      Where phoenix request keeps the key it makes (default ~/.config/phoenix/keys)
  PHOENIX_POLICY       Path to attestation policy file (JSON)
  PHOENIX_ROLE         Role name for auto-mint session identity`)
}

// requireAnyAuth is for the commands that also work over a local service's
// socket, which needs nothing configured. All others use requireAuth.
func requireAnyAuth() error {
	if usesSocket() {
		return nil
	}
	return requireAuth()
}

// requireAuth checks that an auth method is configured: PHOENIX_ROLE (a
// session minted with PHOENIX_TOKEN) or PHOENIX_TOKEN itself. Over a socket it
// refuses: nothing was sent.
func requireAuth() error {
	if err := refuseInSocketMode(); err != nil {
		return err
	}
	// PHOENIX_ROLE takes precedence: always mint a scoped session token,
	// even when PHOENIX_TOKEN is set (the broad token is used only for bootstrap).
	if os.Getenv("PHOENIX_ROLE") != "" {
		if err := autoMintSession(); err != nil {
			return fmt.Errorf("session auto-mint: %w", err)
		}
		renewSessionIfNeeded()
		return nil
	}

	// Already have a token (bootstrap bearer or session from env)
	if token != "" {
		if strings.HasPrefix(token, "phxs_") {
			renewSessionIfNeeded()
		}
		return nil
	}

	return errors.New(withHint("no auth configured: set PHOENIX_TOKEN (and optionally PHOENIX_ROLE)", "  ", noLoginHint))
}

func apiRequest(method, path string, body io.Reader) (*http.Response, error) {
	return apiRequestWithHeaders(method, path, body, nil)
}

func apiRequestWithHeaders(method, path string, body io.Reader, headers map[string]string) (*http.Response, error) {
	return apiRequestCtx(context.Background(), method, path, body, headers)
}

// apiRequestCtx sends one API request with the current token. If a role
// session token gets 401 SESSION_INVALID or SESSION_EXPIRED (for example a
// session from before a server restart), it drops the cached session, mints
// a new one with PHOENIX_TOKEN and retries the request exactly once. A second
// failure is returned to the caller as is. SESSION_REVOKED is never retried:
// the cached session is dropped so the next run mints fresh.
func apiRequestCtx(ctx context.Context, method, path string, body io.Reader, headers map[string]string) (*http.Response, error) {
	var payload []byte
	if body != nil {
		b, err := io.ReadAll(body)
		if err != nil {
			return nil, err
		}
		payload = b
	}

	tok := currentToken()
	if usesSocket() {
		tok = "" // and so no session either
	}
	resp, err := sendAPIRequest(ctx, tok, method, path, payload, body != nil, headers)
	if err != nil || resp.StatusCode != http.StatusUnauthorized || !canRemintSession(tok) {
		return resp, err
	}

	var code string
	code, resp = peekDenialCode(resp)
	role := os.Getenv("PHOENIX_ROLE")
	switch code {
	case "SESSION_INVALID", "SESSION_EXPIRED":
	case "SESSION_REVOKED":
		dropCachedSession(role)
		return resp, nil
	default:
		return resp, nil
	}

	newTok, mintErr := remintSession(ctx, role, tok)
	if mintErr != nil {
		fmt.Fprintf(os.Stderr, "warning: role session %s got %s and a new one could not be minted: %s\n", role, code, errorText(mintErr, "  "))
		return resp, nil
	}
	resp.Body.Close()
	fmt.Fprintf(os.Stderr, "note: role session %s got %s; minted a new one and retried\n", role, code)
	return sendAPIRequest(ctx, newTok, method, path, payload, body != nil, headers)
}

// sendAPIRequest sends exactly one request authenticated with tok. No retry. Over
// a local service's socket, tok is not sent and that service may be asked again.
func sendAPIRequest(ctx context.Context, tok, method, path string, payload []byte, hasBody bool, headers map[string]string) (*http.Response, error) {
	var body io.Reader
	if hasBody {
		body = bytes.NewReader(payload)
	}
	if sock, err := authMode(); err != nil {
		return nil, err
	} else if sock != "" {
		return sendOverSocket(ctx, sock, method, path, payload, hasBody, headers)
	}
	req, err := http.NewRequestWithContext(ctx, method, serverURL+path, body)
	if err != nil {
		return nil, err
	}
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	if hasBody {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	return apiClient().Do(req)
}

// currentToken returns the token requests are sent with right now.
func currentToken() string {
	tokenMu.RLock()
	defer tokenMu.RUnlock()
	return token
}

// canRemintSession reports whether a failed request sent with tok may be
// retried on a fresh role session: tok must be a session token, and
// PHOENIX_ROLE plus a non-session PHOENIX_TOKEN must be set to mint with.
func canRemintSession(tok string) bool {
	boot := os.Getenv("PHOENIX_TOKEN")
	return strings.HasPrefix(tok, "phxs_") && os.Getenv("PHOENIX_ROLE") != "" &&
		boot != "" && !strings.HasPrefix(boot, "phxs_")
}

// peekDenialCode reads the denial code from a response body and gives back a
// response whose body can still be read in full by the caller.
func peekDenialCode(resp *http.Response) (string, *http.Response) {
	d, resp := peekDenial(resp)
	return d.Code, resp
}

// peekDenial is peekDenialCode for the whole denial.
func peekDenial(resp *http.Response) (serverDenial, *http.Response) {
	data, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(data))
	d, _ := parseServerDenial(data)
	return d, resp
}

func cmdGet(args []string) error {
	if err := requireAuth(); err != nil {
		return err
	}
	if len(args) < 1 {
		return fmt.Errorf("usage: phoenix get <path>")
	}

	sealPrivKey, err := loadSealKeyForRequest()
	if err != nil {
		return fmt.Errorf("loading seal key: %w", err)
	}

	resp, err := apiRequestWithHeaders("GET", "/v1/secrets/"+escapeName(args[0]), nil, sealHeaders(sealPrivKey))
	if err != nil {
		return fmt.Errorf("request failed: %w", err)
	}
	defer func() { resp.Body.Close() }()

	if resp.StatusCode != 200 {
		var d serverDenial
		if d, resp = peekDenial(resp); mayHaveLook(d.Code, d.lookInfo) {
			if value, ok, err := approvedLook(args[0]); err != nil {
				return err
			} else if ok {
				fmt.Print(value)
				return nil
			}
		}
		return handleErrorForPath(resp, args[0])
	}

	value, err := readSecretValue(resp.Body, args[0], sealPrivKey)
	if err != nil {
		return err
	}
	fmt.Print(value)
	return nil
}

// promptSecretValue asks for a secret on the terminal with echo off, so a
// pasted value never lands in shell history, `ps`, or the scrollback.
// Surrounding whitespace is trimmed because clipboard copies often carry a
// stray newline or space. Prints the length and a fingerprint (maskedPreview)
// to stderr so the user can tell they pasted the right thing. With multiline set it
// reads until Ctrl-D, for PEM keys and certs.
func promptSecretValue(path string, multiline bool) (string, error) {
	var raw string
	var err error
	if multiline {
		raw, err = crypto.PromptHiddenMultiline(fmt.Sprintf("Paste value for %s, then press Ctrl-D (input hidden): ", path))
	} else {
		raw, err = crypto.PromptPassphraseAllowEmpty(fmt.Sprintf("Value for %s (input hidden): ", path))
	}
	if err != nil {
		return "", err
	}
	value := strings.TrimSpace(raw)
	if value == "" {
		return "", fmt.Errorf("no value entered")
	}
	if multiline {
		fmt.Fprintf(os.Stderr, "Received %d lines, %d chars\n", strings.Count(value, "\n")+1, len([]rune(value)))
	} else {
		fmt.Fprintf(os.Stderr, "Received %s\n", maskedPreview(value))
	}
	return value, nil
}

// maskedPreview describes a secret without showing any of it, so nothing of
// the value lands in an agent's transcript: always the length, and for values
// of 20+ characters the first 8 hex digits of its SHA-256, to check a paste
// against a known copy. Shorter values get no fingerprint: 32 bits of hash
// would let anyone who sees it guess a short value offline.
func maskedPreview(v string) string {
	r := []rune(v)
	if len(r) < 20 {
		return fmt.Sprintf("%d chars", len(r))
	}
	sum := sha256pkg.Sum256([]byte(v))
	return fmt.Sprintf("%d chars, sha256 %x…", len(r), sum[:4])
}

// writeRequest presents the same public key as a read. MCP may already
// have loaded its configured key, or a recent approval may have registered one.
func writeRequest(method, path string, body io.Reader) (*http.Response, error) {
	key := mcpSealPrivKey
	if key == nil {
		var err error
		key, err = loadSealKeyForRequest()
		if err != nil {
			return nil, fmt.Errorf("loading seal key: %w", err)
		}
	}
	return apiRequestWithHeaders(method, path, body, sealHeaders(key))
}

func cmdSet(args []string) error {
	if err := requireAuth(); err != nil {
		return err
	}

	var path, value, desc string
	var tags []string
	var login loginOptions
	var valueStdin, multiline, newOnly, overwrite bool

	i := 0
	if i < len(args) && !isOption("set", args[i]) {
		path = args[i]
		i++
	}

	for i < len(args) {
		switch args[i] {
		case "--new":
			newOnly = true
		case "--overwrite":
			overwrite = true
		case "--value-stdin":
			valueStdin = true
		case "--multiline":
			multiline = true
		case "-d", "--description":
			i++
			if i < len(args) {
				desc = args[i]
			}
		case "--tags":
			i++
			if i < len(args) {
				tags = strings.Split(args[i], ",")
			}
		case "--username", "--url":
			i++
			if i < len(args) {
				login.take(args[i-1], args[i])
			}
		}
		i++
	}

	if newOnly && overwrite {
		return errors.New("choose either --new or --overwrite")
	}
	if multiline && valueStdin {
		return fmt.Errorf("--multiline is an interactive prompt; it cannot be combined with --value-stdin")
	}

	if valueStdin {
		data, err := io.ReadAll(os.Stdin)
		if err != nil {
			return fmt.Errorf("reading stdin: %w", err)
		}
		value = strings.TrimSuffix(string(data), "\n")
		if value == "" {
			return fmt.Errorf("stdin was empty — no secret value provided")
		}
	}

	setUsage := fmt.Errorf("usage: phoenix set <path> [--new | --overwrite] [-d description] [--tags t1,t2] [--username name] [--url link]   (hidden prompt)\n       phoenix set <path> --multiline [-d description]   (hidden, ends with Ctrl-D)\n       phoenix set <path> --value-stdin [-d description] [--tags t1,t2]")
	if path == "" {
		return setUsage
	}

	if multiline && !crypto.IsTerminal() {
		return fmt.Errorf("--multiline needs a terminal; scripts should use --value-stdin")
	}

	// No value given and a person is at the keyboard: ask for it with echo off.
	if value == "" && !valueStdin && crypto.IsTerminal() {
		v, err := promptSecretValue(path, multiline)
		if err != nil {
			return err
		}
		value = v
	}

	if value == "" {
		return setUsage
	}

	body := map[string]interface{}{
		"value":       value,
		"description": desc,
		"tags":        tags,
	}
	method := http.MethodPut
	if newOnly {
		method = http.MethodPost
	} else if overwrite {
		body["overwrite"] = true
	}
	login.addTo(body)
	bodyBytes, _ := json.Marshal(body)

	resp, err := writeRequest(method, "/v1/secrets/"+escapeName(path), strings.NewReader(string(bodyBytes)))
	if err != nil {
		return fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return handleWriteError(resp)
	}

	fmt.Printf("ok: %s\n", path)
	// Nudge, never fail: the server reports has_description (older servers,
	// and callers without list access, get no field, and then we stay quiet).
	var result struct {
		HasDescription *bool    `json:"has_description"`
		Changed        []string `json:"changed"`
	}
	if json.NewDecoder(resp.Body).Decode(&result) == nil {
		if missing := login.notIn(result.Changed); missing != "" {
			return fmt.Errorf("the value was saved, but this Phoenix server is too old to store the %s; update phoenix-server", missing)
		}
		if result.HasDescription != nil && !*result.HasDescription {
			fmt.Fprintf(os.Stderr, "note: %s has no description, so nobody can find it by what it is for. Add one: phoenix describe %s -d \"what it is for\"\n", path, path)
		}
	}
	return nil
}

func cmdDelete(args []string) error {
	if err := requireAuth(); err != nil {
		return err
	}
	if len(args) < 1 {
		return fmt.Errorf("usage: phoenix delete <path>")
	}

	resp, err := writeRequest("DELETE", "/v1/secrets/"+escapeName(args[0]), nil)
	if err != nil {
		return fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return handleWriteError(resp)
	}

	fmt.Printf("deleted: %s\n", args[0])
	return nil
}

// cmdList implements `phoenix list [prefix] [--names] [--tag <tag>]`. By
// default each path is followed by its description; --names prints bare
// paths, one per line, exactly as before (for scripts). --tag keeps only
// secrets carrying that tag.
func cmdList(args []string) error {
	listUsage := fmt.Errorf("usage: phoenix list [folder/] [--names] [--tag <tag>]")
	prefix, tag := "", ""
	namesOnly := false
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case a == "--names":
			namesOnly = true
		case a == "--tag":
			i++
			if i >= len(args) || args[i] == "" {
				return listUsage
			}
			tag = args[i]
		case strings.HasPrefix(a, "-"):
			return fmt.Errorf("unknown option %q\n%v", a, listUsage)
		case prefix == "":
			prefix = a
		default:
			return listUsage
		}
	}
	// "folder", "folder/" and "folder/*" all mean folder/; other wildcards
	// are a usage error before anything is sent.
	prefix, err := listFolder(prefix)
	if err != nil {
		usageExit("list", cmdSpecs["list"], err.Error())
		return err
	}

	if err := requireAnyAuth(); err != nil {
		return err
	}

	if namesOnly && tag == "" && !usesSocket() {
		paths, err := fetchListPaths(prefix)
		if err != nil {
			return err
		}
		noteIfEmpty(len(paths))
		for _, p := range paths {
			fmt.Println(p)
		}
		return nil
	}

	infos, err := fetchSecretInfos(prefix, tag)
	if err == errNoMetadataRoute && tag == "" && !usesSocket() {
		// Older server: still list the names rather than fail.
		fmt.Fprintln(os.Stderr, "note: "+err.Error()+"; showing names only")
		namesOnly = true
		var paths []string
		if paths, err = fetchListPaths(prefix); err == nil {
			for _, p := range paths {
				infos = append(infos, secretInfo{Path: p})
			}
		}
	}
	if err != nil {
		return err
	}
	if namesOnly {
		noteIfEmpty(len(infos))
		for _, si := range infos {
			fmt.Println(si.Path)
		}
		return nil
	}
	formatSecretList(os.Stdout, infos)
	return nil
}

// fetchListPaths returns the bare paths from the list route (GET
// /v1/secrets/<prefix>), which every server version has.
func fetchListPaths(prefix string) ([]string, error) {
	sealPrivKey, err := loadSealKeyForRequest()
	if err != nil {
		return nil, fmt.Errorf("loading seal key: %w", err)
	}

	resp, err := apiRequestWithHeaders("GET", "/v1/secrets/"+escapeName(prefix), nil, sealHeaders(sealPrivKey))
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return nil, handleError(resp)
	}

	var result struct {
		Paths []string `json:"paths"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("decoding response: %w", err)
	}
	return result.Paths, nil
}

func cmdExport(args []string) error {
	if err := requireAuth(); err != nil {
		return err
	}

	sealPrivKey, err := loadSealKeyForRequest()
	if err != nil {
		return fmt.Errorf("loading seal key: %w", err)
	}

	var prefix string
	format := "env"
	i := 0
	if i < len(args) && !isOption("export", args[i]) {
		prefix = args[i]
		i++
	}
	for i < len(args) {
		switch args[i] {
		case "-f", "--format":
			i++
			if i < len(args) {
				format = args[i]
			}
		}
		i++
	}

	// Anything else would export nothing and look like a success. A path without
	// a slash at the end is one secret: asking for it would read it.
	if format != "env" && format != "json" {
		return fmt.Errorf("unknown format %q (supported: env, json)", format)
	}
	if prefix != "" && !strings.HasSuffix(prefix, "/") {
		return fmt.Errorf("export takes a folder, with a slash at the end: %q. For one secret use phoenix get", prefix)
	}

	// Get list of paths
	resp, err := apiRequestWithHeaders("GET", "/v1/secrets/"+escapeName(prefix), nil, sealHeaders(sealPrivKey))
	if err != nil {
		return fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return handleError(resp)
	}

	var listResult struct {
		Paths []string `json:"paths"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&listResult); err != nil {
		return fmt.Errorf("decoding list response: %w", err)
	}

	// Checked before any value is read, so a refusal costs nothing.
	names := map[string]string{}
	for _, path := range listResult.Paths {
		name := exportName(path)
		if format == "env" && !fitsEnv(name) {
			return fmt.Errorf("a .env file cannot hold the name of %q: it would be read back as something else. Nothing was exported; use -f json, which takes every name that is still unique, or export another folder", path)
		}
		if other, taken := names[name]; taken {
			return fmt.Errorf("%q and %q would both be exported as %q, and only one would be read back. Nothing was exported; use phoenix get for them, or export another folder", other, path, name)
		}
		names[name] = path
	}

	// Printed as it is read: a read can spend an approval, so its value must not
	// be held back for something that may fail later.
	var looks map[string]string // by reference, once something was refused
	for i, path := range listResult.Paths {
		value, shown := looks["phoenix://"+path]
		if !shown {
			resp, err := apiRequestWithHeaders("GET", "/v1/secrets/"+escapeName(path), nil, sealHeaders(sealPrivKey))
			if err != nil {
				return fmt.Errorf("request failed for %q: %w", path, err)
			}
			d, resp := peekDenial(resp)
			switch {
			case resp.StatusCode == 200:
				if value, err = readSecretValue(resp.Body, path, sealPrivKey); err != nil {
					return fmt.Errorf("exporting %q: %w", path, err)
				}
			case looks == nil && (d.Code == "USE_OR_ASK" || mayHaveLook(d.Code, d.lookInfo)):
				later, err := refusedLater(listResult.Paths[i+1:], sealPrivKey)
				if err != nil {
					return err
				}
				if looks, err = approvedExport(append([]string{path}, later...), d.Code, handleErrorForPath(resp, path)); err != nil {
					return err
				}
				value = looks["phoenix://"+path]
			default:
				return fmt.Errorf("exporting %q: %w", path, handleErrorForPath(resp, path))
			}
		}

		envName := exportName(path)
		var err error
		switch format {
		case "env":
			_, err = fmt.Printf("%s=%s\n", envName, value)
		case "json":
			name, _ := json.Marshal(envName) // strings always encode
			val, _ := json.Marshal(value)
			_, err = fmt.Printf("{%s: %s}\n", name, val)
		}
		if err != nil {
			return fmt.Errorf("writing %q: %w", path, err)
		}
	}
	return nil
}

// exportName is the variable name a secret is exported under: openclaw/api-key
// becomes API_KEY.
func exportName(path string) string {
	if _, rest, ok := strings.Cut(path, "/"); ok {
		path = rest
	}
	return strings.ToUpper(strings.NewReplacer("-", "_", "/", "_").Replace(path))
}

// fitsEnv reports whether a .env line can start with name and be read back as
// that name: "=" ends it, a leading "#" makes it a comment, and spaces or line
// breaks break it up.
func fitsEnv(name string) bool {
	return name != "" && name[0] != '#' && !strings.Contains(name, "=") &&
		!strings.ContainsFunc(name, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) })
}

// readSecretValue reads the value from the answer for the secret at path, opening
// it with sealKey if the request sent one. An answer without the value that was
// asked for is an error, never an empty value.
func readSecretValue(body io.Reader, path string, sealKey *[32]byte) (string, error) {
	var secret struct {
		Value       *string `json:"value"`
		SealedValue any     `json:"sealed_value"`
	}
	if err := json.NewDecoder(body).Decode(&secret); err != nil {
		return "", fmt.Errorf("decoding response: %w", err)
	}
	if sealKey != nil {
		if secret.SealedValue == nil {
			return "", fmt.Errorf("expected sealed_value in response but got none")
		}
		// Opening proves the path the envelope says it is for.
		if env, _ := secret.SealedValue.(map[string]any); env["path"] != path {
			return "", fmt.Errorf("sealed envelope is for another secret")
		}
		return decryptSealedValue(secret.SealedValue, sealKey)
	}
	if secret.Value == nil {
		return "", fmt.Errorf("the server's answer has no value")
	}
	return *secret.Value, nil
}

// Finish the batch, but let scripts distinguish refused replacements from success.
var errImportConflict = errors.New("existing secrets were kept. To replace one deliberately, use phoenix set <path> --overwrite")

func cmdImport(args []string) error {
	if err := requireAuth(); err != nil {
		return err
	}

	var filePath, prefix, from, vault, item string
	var dryRun, skipExisting bool

	i := 0
	// First positional arg is file path (for env import)
	if i < len(args) && !isOption("import", args[i]) {
		filePath = args[i]
		i++
	}
	for i < len(args) {
		switch args[i] {
		case "-p", "--prefix":
			i++
			if i < len(args) {
				prefix = args[i]
			}
		case "--from":
			i++
			if i < len(args) {
				from = args[i]
			}
		case "--vault":
			i++
			if i < len(args) {
				vault = args[i]
			}
		case "--item":
			i++
			if i < len(args) {
				item = args[i]
			}
		case "--dry-run":
			dryRun = true
		case "--skip-existing":
			skipExisting = true
		}
		i++
	}

	switch from {
	case "1password":
		if vault == "" || prefix == "" {
			return fmt.Errorf("usage: phoenix import --from 1password --vault <vault> --prefix <prefix> [--item <name>] [--dry-run] [--skip-existing]")
		}
		return import1Password(vault, item, prefix, dryRun, skipExisting)
	case "", "env":
		if dryRun || skipExisting {
			return fmt.Errorf("--dry-run and --skip-existing only work with --from 1password; nothing was imported")
		}
		return importEnvFile(filePath, prefix)
	default:
		return fmt.Errorf("unknown import source %q (supported: 1password, env)", from)
	}
}

func importEnvFile(filePath, prefix string) error {
	if filePath == "" || prefix == "" {
		return fmt.Errorf("usage: phoenix import <file> -p <prefix>")
	}

	f, err := os.Open(filePath)
	if err != nil {
		return fmt.Errorf("opening file: %w", err)
	}
	defer f.Close()

	var conflict error
	scanner := bufio.NewScanner(f)
	count := 0
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}

		key := strings.TrimSpace(parts[0])
		value := strings.TrimSpace(parts[1])
		// Remove quotes if present
		value = strings.Trim(value, "\"'")

		secretPath := prefix + strings.ToLower(strings.ReplaceAll(key, "_", "-"))

		body, _ := json.Marshal(map[string]interface{}{
			"value":       value,
			"description": fmt.Sprintf("Imported from %s", filePath),
		})

		resp, err := writeRequest("PUT", "/v1/secrets/"+escapeName(secretPath), strings.NewReader(string(body)))
		if err != nil {
			fmt.Fprintf(os.Stderr, "warning: failed to import %s: %v\n", key, err)
			continue
		}
		resp.Body.Close()

		if resp.StatusCode == 200 {
			fmt.Printf("imported: %s → %s\n", key, secretPath)
			count++
		} else if resp.StatusCode == http.StatusConflict {
			fmt.Fprintf(os.Stderr, "already exists: %s (kept)\n", cleanPath(secretPath))
			conflict = errImportConflict
		} else {
			fmt.Fprintf(os.Stderr, "warning: failed to import %s (HTTP %d)\n", key, resp.StatusCode)
		}
	}

	fmt.Printf("\nimported %d secrets\n", count)
	return conflict
}

// maxAuditEntries is the most the server returns for one query.
const maxAuditEntries = 10000

func cmdAudit(args []string) error {
	if err := requireAuth(); err != nil {
		return err
	}

	params := url.Values{}
	i := 0
	for i < len(args) {
		switch args[i] {
		case "-n", "--last":
			i++
			if i < len(args) {
				params.Set("limit", args[i])
			}
		case "-a", "--agent":
			i++
			if i < len(args) {
				params.Set("agent", args[i])
			}
		case "-s", "--since":
			i++
			if i < len(args) {
				params.Set("since", args[i])
			}
		case "--would-refuse":
			params.Set("would_refuse", "true")
		case "--who", "--host", "--authority":
			if i+1 < len(args) {
				params.Set(strings.TrimPrefix(args[i], "--"), args[i+1])
				i++
			}
		}
		i++
	}

	path := "/v1/audit"
	if qs := params.Encode(); qs != "" {
		path += "?" + qs
	}

	resp, err := apiRequest("GET", path, nil)
	if err != nil {
		return fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return handleError(resp)
	}

	var result struct {
		Entries []struct {
			Timestamp string `json:"ts"`
			Agent     string `json:"agent"`
			Action    string `json:"action"`
			Path      string `json:"path"`
			Status    string `json:"status"`
			IP        string `json:"ip"`
			Reason    string `json:"reason"`
			auditCaller
		} `json:"entries"`
		Truncated       bool `json:"truncated"`
		IdentityFilters bool `json:"identity_filters"`
		WouldRefuse     bool `json:"would_refuse_filter"`
	}
	json.NewDecoder(resp.Body).Decode(&result)
	if !result.IdentityFilters && (params.Has("who") || params.Has("host") || params.Has("authority")) {
		return errors.New(serverTooOldForIdentity) // it ignored the filter
	}

	if params.Has("would_refuse") {
		if !result.WouldRefuse {
			return errors.New("this server is too old to say who would be refused; update phoenix-server")
		}
		readers := map[string]*wouldRefuse{}
		for _, e := range result.Entries {
			w := readers[e.Agent]
			if w == nil {
				w = &wouldRefuse{}
				readers[e.Agent] = w
			}
			w.reads, w.lastTime, w.lastPath = w.reads+1, e.Timestamp, e.Path // oldest first
		}
		printWouldRefuse(os.Stdout, readers)
		if len(result.Entries) >= maxAuditEntries {
			fmt.Fprintf(os.Stderr, "note: only the newest %d of these reads were counted, so an identity that reads rarely may be missing; label the ones above first and run this again later, or look at one with -a <agent>\n", len(result.Entries))
		}
		result.Entries = nil
	}
	for _, e := range result.Entries {
		status := e.Status
		if e.Reason != "" {
			status += " (" + e.Reason + ")"
		}
		fmt.Printf("%s  %-10s %-8s %-40s %s  %s%s%s\n",
			auditTime(e.Timestamp), e.Agent, e.Action, e.Path, status, e.IP, e.suffix(), e.changeSuffix())
	}
	if result.Truncated {
		fmt.Fprintln(os.Stderr, "note: only the newest part of the audit log was searched; older entries may match (see the archived audit-*.log files)")
	}
	return nil
}

// parseACLSpec reads rules written as "openclaw/*:list,read_value;courier/*:list":
// rules split by ";", actions within a rule by ",". With pathOnly a rule may be
// just a path (for removing a whole rule).
func parseACLSpec(spec string, pathOnly bool) ([]acl.Permission, error) {
	permissions := []acl.Permission{}
	for _, rule := range strings.Split(spec, ";") {
		rule = strings.TrimSpace(rule)
		if rule == "" {
			continue // allow trailing semicolons
		}
		path, acts, hasActs := strings.Cut(rule, ":")
		path = strings.TrimSpace(path)
		if pathOnly && !hasActs && path != "" {
			permissions = append(permissions, acl.Permission{Path: path})
			continue
		}
		if !hasActs || path == "" || strings.TrimSpace(acts) == "" {
			return nil, fmt.Errorf("malformed ACL rule %q: expected format path:action[,action]", rule)
		}
		var actions []acl.Action
		for _, a := range strings.Split(acts, ",") {
			a = strings.TrimSpace(a)
			if a == "read" {
				return nil, fmt.Errorf("ACL rule %q: action \"read\" was removed; write list,read_value (or just list)", rule)
			}
			if !acl.ValidActions[acl.Action(a)] {
				return nil, fmt.Errorf("invalid action %q in ACL rule %q (valid: list, read_value, write, delete, admin, ask)", a, rule)
			}
			actions = append(actions, acl.Action(a))
		}
		permissions = append(permissions, acl.Permission{Path: path, Actions: actions})
	}
	return permissions, nil
}

func cmdAgentCreate(args []string) error {
	if err := requireAuth(); err != nil {
		return err
	}

	var name, agentToken, aclStr string
	var force, noToken, tokenStdin, tokenGiven, aclGiven bool
	labels := map[string]any{}
	i := 0
	if i < len(args) && !isOption("agent create", args[i]) {
		name = args[i]
		i++
	}
	for i < len(args) {
		switch args[i] {
		case "-t", "--token":
			i++
			if i < len(args) {
				agentToken, tokenGiven = args[i], true
			}
		case "--token-stdin":
			tokenStdin = true
		case "--acl":
			i++
			if i < len(args) {
				aclStr, aclGiven = args[i], true
			}
		case "--force":
			force = true
		case "--no-token":
			noToken = true
		default:
			if i+1 < len(args) {
				ok, err := labelOption(labels, args[i], args[i+1])
				if err != nil {
					return err
				}
				if ok {
					i++
				}
			}
		}
		i++
	}

	if name == "" {
		return errAgentCreateUsage
	}
	if noToken && (tokenGiven || tokenStdin || force) {
		return errors.New("--no-token makes a new identity without a token; leave out -t, --token-stdin and --force (to take a token away: phoenix agent remove-token)")
	}
	if tokenGiven && tokenStdin {
		return errors.New("--token-stdin reads the token from stdin; leave out -t")
	}
	if tokenGiven && agentToken == "" {
		return errAgentCreateUsage
	}

	// "none" is no rules at all, on purpose. Leaving --acl out leaves the
	// choice to the server: names and descriptions, no values.
	if strings.TrimSpace(aclStr) == "none" {
		aclStr = ""
	}
	permissions, err := parseACLSpec(aclStr, false)
	if err != nil {
		return err
	}

	// Last, so nobody types a token only to hear that the ACL is wrong.
	if !tokenGiven && !noToken {
		t, err := readAgentToken(name, tokenStdin, errAgentCreateUsage, "nothing was created")
		if err != nil {
			return err
		}
		agentToken = t
	}

	reqBody := map[string]interface{}{
		"name":        name,
		"token":       agentToken,
		"permissions": permissions,
	}
	if !aclGiven {
		delete(reqBody, "permissions")
	}
	if noToken {
		delete(reqBody, "token")
		reqBody["no_token"] = true
	}
	maps.Copy(reqBody, labels)
	body, _ := json.Marshal(reqBody)

	endpoint := "/v1/agents"
	if force {
		endpoint += "?force=true"
	}

	resp, err := apiRequest("POST", endpoint, strings.NewReader(string(body)))
	if err != nil {
		return fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return handleError(resp)
	}

	var created struct {
		Identity    *identityView    `json:"identity"`
		Permissions []acl.Permission `json:"permissions"` // nil from an older server
	}
	json.NewDecoder(resp.Body).Decode(&created)

	if force {
		fmt.Printf("agent created/updated: %s\n", name)
	} else {
		fmt.Printf("agent created: %s\n", name)
	}
	if len(permissions) == 0 {
		fmt.Println("  " + startingAccess(name, aclGiven, created.Permissions))
	}
	if len(labels) > 0 && created.Identity == nil {
		return fmt.Errorf("the agent was saved, but not its %s: %s", strings.Join(slices.Sorted(maps.Keys(labels)), ", "), serverTooOldForIdentity)
	}
	return nil
}

// startingAccess says what an agent made without rules can do. got is what the
// server says it has now: nil when it is too old to say.
func startingAccess(name string, aclGiven bool, got []acl.Permission) string {
	add := fmt.Sprintf("phoenix agent permissions %s add \"*:list\"", shellQuote(name))
	switch {
	case acl.SamePermissions(got, acl.NewAgentPermissions()):
		return "It can see every secret's name and description, and read no values. For an agent that sees nothing: --acl none"
	case got == nil && !aclGiven:
		return "This server is older than this phoenix, so the agent starts with no access. To let it see names and descriptions: " + add
	}
	return "It has no access: it sees no names and reads nothing. To let it see names and descriptions: " + add
}

func cmdAgentList() error {
	if err := requireAuth(); err != nil {
		return err
	}

	resp, err := apiRequest("GET", "/v1/agents", nil)
	if err != nil {
		return fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return handleError(resp)
	}

	var result struct {
		Agents     []string `json:"agents"`
		Identities []struct {
			Name     string `json:"name"`
			HasToken *bool  `json:"has_token"`
		} `json:"identities"`
	}
	json.NewDecoder(resp.Body).Decode(&result)

	noToken := map[string]bool{}
	for _, id := range result.Identities {
		noToken[id.Name] = id.HasToken != nil && !*id.HasToken
	}
	for _, name := range result.Agents {
		if noToken[name] {
			name += "  (no token)"
		}
		fmt.Println(name)
	}
	return nil
}

func cmdAgentDelete(args []string) error {
	if err := requireAuth(); err != nil {
		return err
	}

	if len(args) < 1 {
		return fmt.Errorf("usage: phoenix agent delete <name>")
	}
	name := args[0]

	resp, err := apiRequest("DELETE", "/v1/agents/"+escapeSegment(name), nil)
	if err != nil {
		return fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return handleError(resp)
	}

	fmt.Printf("agent deleted: %s\n", name)
	return nil
}

type openClawExecProviderRequest struct {
	ProtocolVersion int      `json:"protocolVersion"`
	Provider        string   `json:"provider"`
	IDs             []string `json:"ids"`
}

type openClawExecProviderError struct {
	Message string `json:"message"`
}

type openClawExecProviderResponse struct {
	ProtocolVersion int                                  `json:"protocolVersion"`
	Values          map[string]string                    `json:"values"`
	Errors          map[string]openClawExecProviderError `json:"errors,omitempty"`
}

func parseOpenClawExecProviderRequest(r io.Reader) (*openClawExecProviderRequest, error) {
	var req openClawExecProviderRequest
	dec := json.NewDecoder(r)
	if err := dec.Decode(&req); err != nil {
		return nil, fmt.Errorf("decoding OpenClaw exec provider request: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("OpenClaw exec provider request contains trailing data")
	}
	if req.ProtocolVersion != 1 {
		return nil, fmt.Errorf("OpenClaw exec provider protocolVersion must be 1")
	}
	if req.Provider == "" {
		return nil, fmt.Errorf("OpenClaw exec provider request missing provider")
	}
	if req.Provider != "phoenix" {
		return nil, fmt.Errorf("OpenClaw exec provider request provider must be phoenix")
	}
	if req.IDs == nil {
		return nil, fmt.Errorf("OpenClaw exec provider request missing ids")
	}
	for _, id := range req.IDs {
		if strings.TrimSpace(id) == "" {
			return nil, fmt.Errorf("OpenClaw exec provider request contains empty id")
		}
	}
	return &req, nil
}

func openClawIDToPhoenixRef(id string) string {
	trimmed := strings.TrimSpace(id)
	if strings.HasPrefix(trimmed, "phoenix://") {
		return trimmed
	}
	return "phoenix://" + strings.TrimPrefix(trimmed, "/")
}

func cmdOpenClawExecProvider(args []string) error {
	if len(args) != 0 {
		return fmt.Errorf("usage: phoenix openclaw-exec-provider")
	}
	if err := requireAnyAuth(); err != nil {
		return err
	}

	req, err := parseOpenClawExecProviderRequest(os.Stdin)
	if err != nil {
		return err
	}

	if len(req.IDs) == 0 {
		enc := json.NewEncoder(os.Stdout)
		return enc.Encode(openClawExecProviderResponse{
			ProtocolVersion: 1,
			Values:          make(map[string]string),
		})
	}

	refs := make([]string, 0, len(req.IDs))
	seenRefs := make(map[string]bool, len(req.IDs))
	for _, id := range req.IDs {
		ref := openClawIDToPhoenixRef(id)
		if !seenRefs[ref] {
			refs = append(refs, ref)
			seenRefs[ref] = true
		}
	}

	sealPrivKey, err := loadSealKeyForRequest()
	if err != nil {
		return fmt.Errorf("loading seal key: %w", err)
	}

	body, _ := json.Marshal(map[string]interface{}{"refs": refs, "purpose": "openclaw"})
	resp, err := apiRequestWithHeaders("POST", "/v1/resolve", strings.NewReader(string(body)), sealHeaders(sealPrivKey))
	if err != nil {
		return fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return handleError(resp)
	}

	values := make(map[string]string)
	var errs map[string]string
	var errCodes map[string]refDenial
	if sealPrivKey != nil {
		var result struct {
			SealedValues map[string]interface{} `json:"sealed_values"`
			Errors       map[string]string      `json:"errors"`
			ErrorCodes   map[string]refDenial   `json:"error_codes"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
			return fmt.Errorf("decoding response: %w", err)
		}
		errs = result.Errors
		errCodes = result.ErrorCodes
		for ref, raw := range result.SealedValues {
			if envMap, ok := raw.(map[string]interface{}); ok {
				if envRef, _ := envMap["ref"].(string); envRef != ref {
					return fmt.Errorf("sealed envelope ref mismatch: map key %q, envelope %q", ref, envRef)
				}
			}
			val, err := decryptSealedValue(raw, sealPrivKey)
			if err != nil {
				return fmt.Errorf("decrypting %s: %w", displayRef(ref), err)
			}
			values[ref] = val
		}
	} else {
		var result struct {
			Values     map[string]string    `json:"values"`
			Errors     map[string]string    `json:"errors"`
			ErrorCodes map[string]refDenial `json:"error_codes"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
			return fmt.Errorf("decoding response: %w", err)
		}
		values = result.Values
		errs = result.Errors
		errCodes = result.ErrorCodes
	}

	out := openClawExecProviderResponse{
		ProtocolVersion: 1,
		Values:          make(map[string]string),
	}
	for _, id := range req.IDs {
		ref := openClawIDToPhoenixRef(id)
		if errMsg, ok := errs[ref]; ok {
			if out.Errors == nil {
				out.Errors = make(map[string]openClawExecProviderError)
			}
			out.Errors[id] = openClawExecProviderError{Message: formatRefError(ref, errMsg, errCodes)}
			continue
		}
		val, ok := values[ref]
		if !ok {
			if out.Errors == nil {
				out.Errors = make(map[string]openClawExecProviderError)
			}
			out.Errors[id] = openClawExecProviderError{Message: "no value returned by Phoenix"}
			continue
		}
		out.Values[id] = val
	}

	enc := json.NewEncoder(os.Stdout)
	return enc.Encode(out)
}

func cmdResolve(args []string) error {
	if err := requireAnyAuth(); err != nil {
		return err
	}

	refs := append([]string(nil), args...)

	if len(refs) < 1 {
		return fmt.Errorf("usage: phoenix resolve <phoenix://ns/secret> [ref...]")
	}

	sealPrivKey, err := loadSealKeyForRequest()
	if err != nil {
		return fmt.Errorf("loading seal key: %w", err)
	}

	bodyMap := map[string]interface{}{"refs": refs}
	body, _ := json.Marshal(bodyMap)
	resp, err := apiRequestWithHeaders("POST", "/v1/resolve", strings.NewReader(string(body)), sealHeaders(sealPrivKey))
	if err != nil {
		return fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return handleError(resp)
	}

	// Decode response — handle sealed or plaintext
	var values map[string]string
	var errs map[string]string
	var errCodes map[string]refDenial

	if sealPrivKey != nil {
		var result struct {
			SealedValues map[string]interface{} `json:"sealed_values"`
			Errors       map[string]string      `json:"errors"`
			ErrorCodes   map[string]refDenial   `json:"error_codes"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
			return fmt.Errorf("decoding response: %w", err)
		}
		errs = result.Errors
		errCodes = result.ErrorCodes
		values = make(map[string]string)
		for ref, raw := range result.SealedValues {
			if envMap, ok := raw.(map[string]interface{}); ok {
				if envRef, _ := envMap["ref"].(string); envRef != ref {
					return fmt.Errorf("sealed envelope ref mismatch: map key %q, envelope %q", ref, envRef)
				}
			}
			val, err := decryptSealedValue(raw, sealPrivKey)
			if err != nil {
				return fmt.Errorf("decrypting %s: %w", displayRef(ref), err)
			}
			values[ref] = val
		}
	} else {
		var result struct {
			Values     map[string]string    `json:"values"`
			Errors     map[string]string    `json:"errors"`
			ErrorCodes map[string]refDenial `json:"error_codes"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
			return fmt.Errorf("decoding response: %w", err)
		}
		values = result.Values
		errs = result.Errors
		errCodes = result.ErrorCodes
	}

	if values == nil {
		values = map[string]string{}
	}
	addApprovedLooks(refs, values, errs, errCodes)

	// Single ref: output raw value for piping
	if len(refs) == 1 {
		if errMsg, ok := errs[refs[0]]; ok {
			return fmt.Errorf("%s: %s", refs[0], formatRefError(refs[0], errMsg, errCodes))
		}
		if _, ok := values[refs[0]]; !ok {
			return fmt.Errorf("%s: no value returned by server", refs[0])
		}
		fmt.Print(values[refs[0]])
		return nil
	}

	// Multiple refs: output ref → value pairs
	var hasErr bool
	for _, ref := range refs {
		if errMsg, ok := errs[ref]; ok {
			fmt.Fprintf(os.Stderr, "%s: error: %s\n", ref, formatRefError(ref, errMsg, errCodes))
			hasErr = true
			continue
		}
		if _, ok := values[ref]; !ok {
			fmt.Fprintf(os.Stderr, "%s: error: no value returned by server\n", ref)
			hasErr = true
			continue
		}
		fmt.Printf("%s\t%s\n", ref, values[ref])
	}
	if hasErr {
		return fmt.Errorf("some references failed to resolve")
	}
	return nil
}

func cmdExec(args []string) error {
	if err := requireAnyAuth(); err != nil {
		return err
	}

	sealPrivKey, sealErr := loadSealKeyForRequest()
	if sealErr != nil {
		return fmt.Errorf("loading seal key: %w", sealErr)
	}

	// Parse --env flags before "--", command after "--"
	var envMappings []string
	var cmdArgs []string
	var timeoutStr string
	var maskEnv, redactOutput bool
	seenSep := false

	for i := 0; i < len(args); i++ {
		if args[i] == "--" {
			cmdArgs = args[i+1:]
			seenSep = true
			break
		}
		switch args[i] {
		case "--env", "-e":
			i++
			if i < len(args) {
				envMappings = append(envMappings, args[i])
			}
		case "--timeout":
			i++
			if i >= len(args) {
				return fmt.Errorf("--timeout requires a duration value (e.g. 5s, 30s)")
			}
			timeoutStr = args[i]
		case "--mask-env":
			maskEnv = true
		case "--redact-output":
			redactOutput = true
		}
	}

	if !seenSep || len(cmdArgs) == 0 {
		return fmt.Errorf("usage: phoenix exec --env KEY=phoenix://ns/secret [--timeout <duration>] [--mask-env] [--redact-output] -- <command> [args...]")
	}
	if len(envMappings) == 0 {
		return fmt.Errorf("at least one --env mapping is required")
	}

	// Parse env mappings: KEY=phoenix://ns/secret
	type envMapping struct {
		envVar string
		ref    string
	}
	var mappings []envMapping
	var refs []string

	for _, m := range envMappings {
		parts := strings.SplitN(m, "=", 2)
		if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
			return fmt.Errorf("invalid env mapping %q: expected KEY=phoenix://ns/secret", m)
		}
		if !strings.HasPrefix(parts[1], "phoenix://") {
			return fmt.Errorf("invalid env mapping %q: value must be a phoenix:// reference", m)
		}
		mappings = append(mappings, envMapping{envVar: parts[0], ref: parts[1]})
		refs = append(refs, parts[1])
	}

	// Resolve all refs in one batch
	var timeout time.Duration
	if timeoutStr != "" {
		var parseErr error
		timeout, parseErr = time.ParseDuration(timeoutStr)
		if parseErr != nil {
			return fmt.Errorf("invalid --timeout value %q: %w", timeoutStr, parseErr)
		}
		if timeout <= 0 {
			return fmt.Errorf("--timeout must be a positive duration (e.g. 5s), got %s", timeout)
		}
	}

	ctx := context.Background()
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	// Look for the command first: a typo in it must not cost a one-time use.
	binary, err := exec.LookPath(cmdArgs[0])
	if err != nil {
		return fmt.Errorf("command not found: %s (a line for the shell goes in single quotes: -- sh -c '...')", cmdArgs[0])
	}
	resolved, err := resolveForExec(ctx, refs, sealPrivKey)
	if err != nil {
		return err
	}
	resolvedValues, resolveErrors, resolveErrorCodes := resolved.values, resolved.errs, resolved.codes

	// Check for resolution errors
	if len(resolveErrors) > 0 {
		sealed := false
		for ref, errMsg := range resolveErrors {
			if d := resolveErrorCodes[ref]; d.Code == "SEALED_REQUIRED" {
				sealed = true
				d.NextStep = "ask_user" // this is phoenix exec: missingKeyHint says what is wrong
				resolveErrorCodes[ref] = d
			}
			fmt.Fprintf(os.Stderr, "error resolving %s: %s\n", displayRef(ref), formatRefError(ref, errMsg, resolveErrorCodes))
		}
		if sealed {
			if hint := missingKeyHint(ctx); hint != "" {
				fmt.Fprintln(os.Stderr, hint)
			}
		}
		return fmt.Errorf("failed to resolve %d reference(s)", len(resolveErrors))
	}

	// Build env: inherit current env but strip Phoenix credentials
	// to prevent the child from escalating access beyond mapped refs.
	env := childEnv(os.Environ(), maskEnv)
	var values []redactValue
	for _, m := range mappings {
		val, ok := resolvedValues[m.ref]
		if !ok {
			return fmt.Errorf("no value returned for %s", m.ref)
		}
		env = append(env, m.envVar+"="+val)
		values = append(values, redactValue{Name: m.envVar, Value: val})
	}

	if redactOutput {
		// Stay as the parent and filter the child's output (redact.go).
		for _, v := range values {
			if len(v.Value) < minRedactLen {
				fmt.Fprintf(os.Stderr, "phoenix exec: warning: %s is shorter than %d bytes and is not redacted\n", v.Name, minRedactLen)
			}
		}
		code, runErr := runRedacted(binary, cmdArgs, env, values, os.Stdin, os.Stdout, os.Stderr)
		if runErr != nil {
			return runErr
		}
		if code != 0 {
			return exitCodeError(code)
		}
		return nil
	}
	// Exec into the child process (replaces current process)
	return syscall.Exec(binary, cmdArgs, env)
}

func cmdRotateMaster() error {
	if err := requireAuth(); err != nil {
		return err
	}

	resp, err := apiRequest("POST", "/v1/rotate-master", nil)
	if err != nil {
		return fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return handleError(resp)
	}

	var result struct {
		Rotated *int   `json:"rotated"`
		Backup  string `json:"backup"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil || result.Rotated == nil {
		return fmt.Errorf("the server accepted the rotation but its answer could not be read; check the audit log for rotate-master before trying again")
	}

	if *result.Rotated == 0 {
		fmt.Println("Nothing to rotate: the store has no namespaces yet, so the key was kept")
		return nil
	}
	fmt.Printf("Master key rotated successfully\n")
	fmt.Printf("  Namespaces re-wrapped: %d\n", *result.Rotated)
	fmt.Printf("  Old key backed up to: %s\n", result.Backup)
	return nil
}

// --- Seal key helpers ---

// loadSealKey loads the seal private key from PHOENIX_SEAL_KEY env var.
// Returns nil, nil if the env var is not set (unsealed mode).
func loadSealKey() (*[32]byte, error) {
	keyPath := os.Getenv("PHOENIX_SEAL_KEY")
	if keyPath == "" {
		return nil, nil
	}
	return crypto.LoadSealPrivateKey(keyPath)
}

// loadSealKeyForRequest loads the seal private key for normal CLI requests: the
// one set up, or the one phoenix request made for this agent (keptkey.go).
func loadSealKeyForRequest() (*[32]byte, error) {
	if os.Getenv("PHOENIX_ROLE") != "" || usesSocket() {
		return configuredSealKey()
	}
	return ownSealKey()
}

// configuredSealKey loads the seal private key somebody set up.
//
// For role-bound sessions, this includes the per-role session key location
// (~/.phoenix/session-seal-<role>.key) so request headers match session binding.
func configuredSealKey() (*[32]byte, error) {
	if role := os.Getenv("PHOENIX_ROLE"); role != "" && !usesSocket() {
		priv, _, err := ensureSealKey(role)
		if err != nil {
			return nil, err
		}
		return priv, nil
	}
	return loadSealKey()
}

// sealHeaders returns HTTP headers for sealed requests.
// Returns nil if no seal key is loaded.
func sealHeaders(privKey *[32]byte) map[string]string {
	if privKey == nil {
		return nil
	}
	pubKey := crypto.DeriveSealPublicKey(privKey)
	return map[string]string{
		"X-Phoenix-Seal-Key": crypto.EncodeSealKey(pubKey),
	}
}

// decryptSealedValue decrypts a sealed envelope from a raw JSON object.
func decryptSealedValue(raw interface{}, privKey *[32]byte) (string, error) {
	envJSON, err := json.Marshal(raw)
	if err != nil {
		return "", fmt.Errorf("marshaling sealed envelope: %w", err)
	}
	var env crypto.SealedEnvelope
	if err := json.Unmarshal(envJSON, &env); err != nil {
		return "", fmt.Errorf("parsing sealed envelope: %w", err)
	}
	payload, err := crypto.OpenSealedEnvelope(&env, privKey)
	if err != nil {
		return "", fmt.Errorf("decrypting sealed value: %w", err)
	}
	return payload.Value, nil
}

// --- Keypair commands ---

// cmdKeypairGenerate makes an agent's seal key pair on this machine, writes
// the private key to a 0600 file, and registers only the public key with the
// server (POST /v1/keypair). The server never sees the private half.
func cmdKeypairGenerate(args []string) error {
	var name, output string
	force := false
	i := 0
	if i < len(args) && !isOption("keypair generate", args[i]) {
		name = args[i]
		i++
	}
	for i < len(args) {
		switch args[i] {
		case "-o", "--output":
			i++
			if i < len(args) {
				output = args[i]
			} else {
				return fmt.Errorf("usage: phoenix keypair generate <agent-name> [--output <path>] [--force]")
			}
		case "--force":
			force = true
		}
		i++
	}

	if name == "" {
		return fmt.Errorf("usage: phoenix keypair generate <agent-name> [--output <path>] [--force]")
	}
	if output != "" {
		if output == string(os.PathSeparator) || strings.HasSuffix(output, string(os.PathSeparator)) {
			return fmt.Errorf("usage: output must be a file path, not a directory: %q", output)
		}
		if fi, err := os.Stat(output); err == nil && fi.IsDir() {
			return fmt.Errorf("usage: output must be a file path, not a directory: %q", output)
		}
	}

	if err := requireAuth(); err != nil {
		return err
	}

	kp, err := crypto.GenerateSealKeyPair()
	if err != nil {
		return fmt.Errorf("generating seal key pair: %w", err)
	}
	pubEncoded := crypto.EncodeSealKey(&kp.PublicKey)

	// Determine output path
	if output == "" {
		home, _ := os.UserHomeDir()
		dir := filepath.Join(home, ".config", "phoenix", "keys")
		if err := os.MkdirAll(dir, 0700); err != nil {
			return fmt.Errorf("creating key directory: %w", err)
		}
		output = filepath.Join(dir, name+".seal.key")
	}

	// Ensure parent directory has correct permissions
	dir := filepath.Dir(output)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("creating key directory: %w", err)
	}

	// Write the private key to a fresh, uniquely named file beside its final
	// name (created exclusively with mode 0600, so a planted file or symlink
	// is never written through), then register the public key, then rename.
	// The temp file is deleted only when the server clearly refused the key
	// (a 4xx answer, or it registered a different key); after a lost answer,
	// a server error or a failed rename it may hold our key, so the
	// file is kept and named, because it is the only matching private key.
	tmpFile, err := os.CreateTemp(dir, filepath.Base(output)+".*.tmp")
	if err != nil {
		return fmt.Errorf("writing private key: %w", err)
	}
	tmp := tmpFile.Name()
	_, err = tmpFile.WriteString(crypto.EncodeSealKey(&kp.PrivateKey))
	if err == nil {
		err = tmpFile.Sync()
	}
	if cerr := tmpFile.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp)
		return fmt.Errorf("writing private key: %w", err)
	}
	keep := func(err error) error {
		return fmt.Errorf("%w; the server may have registered the new public key, so its private key was kept at %s (move it to %s if keypair show prints %s)", err, tmp, output, pubEncoded)
	}

	urlPath := "/v1/keypair"
	if force {
		urlPath += "?force=true"
	}
	body, _ := json.Marshal(map[string]string{"agent_name": name, "seal_public_key": pubEncoded})
	resp, err := apiRequest("POST", urlPath, strings.NewReader(string(body)))
	if err != nil {
		return keep(fmt.Errorf("request failed: %w", err))
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 500 {
		// A server error can follow a registration the server already
		// holds (it updates the ACL in memory before saving the file).
		return keep(handleError(resp))
	}
	if resp.StatusCode != 200 {
		os.Remove(tmp)
		return handleError(resp)
	}
	var result struct {
		SealPublicKey string `json:"seal_public_key"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return keep(fmt.Errorf("decoding response: %w", err))
	}
	// A server older than this CLI ignores the public key we sent and
	// registers one it generated itself; ours would then never match.
	if result.SealPublicKey != pubEncoded {
		os.Remove(tmp)
		return fmt.Errorf("the server registered a different public key than this CLI made: it is older than this CLI and generated the pair itself. Update phoenix-server, then run this again with --force")
	}

	if err := os.Rename(tmp, output); err != nil {
		return keep(fmt.Errorf("saving private key: %w", err))
	}

	fmt.Printf("Seal keypair generated for agent %q (on this machine; only the public key went to the server)\n", name)
	fmt.Printf("  private key: %s\n", output)
	fmt.Printf("  public key:  %s\n", pubEncoded)
	fmt.Println()
	fmt.Printf("Set PHOENIX_SEAL_KEY=%s to enable sealed mode\n", output)
	return nil
}

func cmdKeypairShow(args []string) error {
	if err := requireAuth(); err != nil {
		return err
	}

	if len(args) < 1 {
		return fmt.Errorf("usage: phoenix keypair show <agent-name>")
	}
	name := args[0]

	resp, err := apiRequest("GET", "/v1/agents/"+escapeSegment(name)+"/seal-key", nil)
	if err != nil {
		return fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return handleError(resp)
	}

	var result struct {
		AgentName     string `json:"agent_name"`
		SealPublicKey string `json:"seal_public_key"`
	}
	json.NewDecoder(resp.Body).Decode(&result)

	if result.AgentName != name {
		return fmt.Errorf("the server answered about agent %q, not %q", result.AgentName, name)
	}
	fmt.Printf("Agent: %s\n", result.AgentName)
	if result.SealPublicKey == "" {
		fmt.Println("Seal key: (none)")
	} else {
		fmt.Printf("Seal key: %s\n", result.SealPublicKey)
	}
	return nil
}

// cmdPolicyShow: phoenix policy show <secret-path> [--file policy.json].
// Without --file it shows the rule in force on the server for that path (as
// phoenix policy rules does for all of them; it needs admin or ask on
// "policy"). --file reads a policy file instead, for checking one offline.
func cmdPolicyShow(args []string) error {
	usage := errors.New("usage: " + cmdSpecs["policy show"].usage)
	var path, file string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--file":
			// An empty value must not quietly switch to the live server.
			if i+1 >= len(args) || args[i+1] == "" {
				return usage
			}
			file = args[i+1]
			i++
		default:
			if path != "" {
				return usage
			}
			path = strings.TrimPrefix(args[i], "phoenix://")
		}
	}
	if path == "" {
		return usage
	}
	var pe *policy.Engine
	partial := false
	if file != "" {
		data, err := os.ReadFile(file)
		if err != nil {
			return fmt.Errorf("reading policy file: %w", err)
		}
		if pe, err = policy.Load(data); err != nil {
			return fmt.Errorf("loading policy: %w", err)
		}
	} else {
		if os.Getenv("PHOENIX_POLICY") != "" {
			// It used to be read here; say so rather than ignore it.
			fmt.Fprintln(os.Stderr, `Note: policy show no longer reads PHOENIX_POLICY; this is the server's live rule. For the file: phoenix policy show <path> --file "$PHOENIX_POLICY"`)
		}
		if err := requireAuth(); err != nil {
			return err
		}
		var v struct {
			Rules   map[string]policy.Rule `json:"rules"`
			Partial bool                   `json:"partial"`
		}
		if err := ownJSON("GET", "/v1/policy/rules", nil, &v); err != nil {
			return err
		}
		partial = v.Partial
		data, err := json.Marshal(map[string]any{"attestation": v.Rules})
		if err != nil {
			return err
		}
		if pe, err = policy.Load(data); err != nil {
			return fmt.Errorf("reading the server's rules: %w", err)
		}
	}
	rule, pattern := pe.RuleFor(path)
	roPattern, ro := pe.RequestOnly(path)
	hidPattern, hid := pe.Hidden(path)
	if partial {
		defer fmt.Println(partialRules)
	}
	if rule == nil && !ro && !hid && partial {
		fmt.Printf("No rule you are shown matches %s.\n", cleanPath(path))
		return nil
	}
	if rule == nil && !ro && !hid {
		fmt.Printf("No rule matches %s: no address or sealing limit applies to it.\n", cleanPath(path))
		return nil
	}
	if rule != nil {
		fmt.Printf("Pattern: %s\n", cleanPath(pattern))
		printPolicyRule(rule)
		if rule.AllowUnseal {
			fmt.Printf("  allow_unseal: true\n")
		}
	}
	// Any matching rule makes it request-only, not only the one above.
	if ro {
		fmt.Printf("Request-only (rule %s): agents read it only through a request a person approves (phoenix request).\n", cleanPath(roPattern))
	}
	if hid {
		fmt.Printf("Hidden (rule %s): left out of what agents can list; people see it on the dashboard.\n", cleanPath(hidPattern))
	}
	return nil
}

func printPolicyRule(rule *policy.Rule) {
	if len(rule.AllowedIPs) > 0 {
		b, _ := json.Marshal(rule.AllowedIPs)
		fmt.Printf("  source_ip: %s\n", string(b))
	}
	if rule.RequireSealed {
		fmt.Printf("  require_sealed: true\n")
	}
}

func cmdPolicyTest(args []string) error {
	var agent, ip, path string
	i := 0
	for i < len(args) {
		switch args[i] {
		case "-a", "--agent":
			i++
			if i < len(args) {
				agent = args[i]
			}
		case "-i", "--ip":
			i++
			if i < len(args) {
				ip = args[i]
			}
		default:
			if path == "" {
				path = args[i]
			}
		}
		i++
	}

	if path == "" {
		return fmt.Errorf("usage: phoenix policy test --agent <name> --ip <ip> <secret-path>")
	}

	policyPath := os.Getenv("PHOENIX_POLICY")
	if policyPath == "" {
		return fmt.Errorf("PHOENIX_POLICY environment variable not set")
	}

	// Load policy using the real engine for full evaluation
	pe, err := policy.LoadFile(policyPath)
	if err != nil {
		return fmt.Errorf("loading policy: %w", err)
	}

	// Show matching rule info
	rule, pattern := pe.RuleFor(path)

	fmt.Printf("Testing attestation for path %q\n", path)
	if agent != "" {
		fmt.Printf("  Agent: %s\n", agent)
	}
	if ip != "" {
		fmt.Printf("  Source IP: %s\n", ip)
	}
	fmt.Println()

	// Said first: it holds whatever the address and sealing checks say.
	if roPattern, ro := pe.RequestOnly(path); ro {
		fmt.Printf("Request-only (rule %s): only an approved request reads it, whatever the agent's permissions.\n", roPattern)
	}
	if hidPattern, hid := pe.Hidden(path); hid {
		fmt.Printf("Hidden (rule %s): agents do not see it in lists; this does not limit reading it.\n", hidPattern)
	}
	if rule == nil {
		fmt.Printf("No address or sealing check applies to %q.\n", path)
		return nil
	}

	fmt.Printf("Matched policy: %s\n", pattern)

	// Show rule details
	if len(rule.AllowedIPs) > 0 {
		if ip == "" {
			fmt.Printf("  [SKIP] source_ip: %v (no --ip provided)\n", rule.AllowedIPs)
		} else {
			fmt.Printf("  [INFO] source_ip: %v (evaluated by engine)\n", rule.AllowedIPs)
		}
	}

	testCtx := &policy.RequestContext{SourceIP: ip}

	err = pe.Evaluate(path, testCtx)
	if err != nil {
		fmt.Printf("  Result: FAIL — %v\n", err)
		return nil
	}

	fmt.Printf("  Result: PASS (testable checks passed)\n")
	return nil
}

// tokenCacheEntry is one cached session token (key: sessionCacheKey).
type tokenCacheEntry struct {
	Token     string    `json:"token"`
	Agent     string    `json:"agent"`
	ExpiresAt time.Time `json:"expires_at"`
}

// tokenCachePath returns the path to the token cache file.
func tokenCachePath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".phoenix", "token-cache.json")
}

// loadTokenCache reads cached tokens from disk.
func loadTokenCache() (map[string]*tokenCacheEntry, error) {
	path := tokenCachePath()
	if path == "" {
		return make(map[string]*tokenCacheEntry), nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return make(map[string]*tokenCacheEntry), nil
	}
	var cache map[string]*tokenCacheEntry
	if err := json.Unmarshal(data, &cache); err != nil {
		return make(map[string]*tokenCacheEntry), nil
	}
	return cache, nil
}

// saveTokenCache writes cached tokens to disk.
func saveTokenCache(cache map[string]*tokenCacheEntry) error {
	path := tokenCachePath()
	if path == "" {
		return fmt.Errorf("cannot determine home directory for token cache")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cache, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0600)
}

// getCachedToken returns a valid cached token for the agent, or empty string if expired/missing.
func getCachedToken(agentName string, ttlBuffer time.Duration) string {
	cache, _ := loadTokenCache()
	entry, ok := cache[agentName]
	if !ok {
		return ""
	}
	// Check if token is still valid with buffer
	if time.Now().Add(ttlBuffer).After(entry.ExpiresAt) {
		return ""
	}
	return entry.Token
}

// sessionCacheKey returns a cache key scoped to both role and server URL,
// preventing collisions when the same role name is used across different servers.
func sessionCacheKey(role string) string {
	h := sha256pkg.Sum256([]byte(serverURL))
	return fmt.Sprintf("session:%s@%.8x", role, h[:4])
}

// getCachedSessionToken returns a valid cached session token for the role, or empty string.
func getCachedSessionToken(role string, ttlBuffer time.Duration) string {
	return getCachedToken(sessionCacheKey(role), ttlBuffer)
}

// cacheSessionToken stores a session token in the cache.
func cacheSessionToken(role, tok string, expiresAt time.Time) {
	cache, _ := loadTokenCache()
	key := sessionCacheKey(role)
	cache[key] = &tokenCacheEntry{
		Token:     tok,
		Agent:     "session:" + role,
		ExpiresAt: expiresAt,
	}
	if err := saveTokenCache(cache); err != nil {
		fmt.Fprintf(os.Stderr, "warning: could not cache session token: %v\n", err)
	}
}

// loadRoleKey reads a per-role key file. Only the format keypair generate
// writes: one the CLI kept for an agent may sit at the same path when
// PHOENIX_KEY_DIR points here, and is that agent's, not the role's.
func loadRoleKey(path string) (*[32]byte, error) {
	data, err := crypto.ReadSealKeyFile(path, nil)
	if err != nil {
		return nil, err
	}
	return crypto.DecodeSealKey(string(data))
}

// ensureSealKey resolves the seal key for session binding.
// Priority: PHOENIX_SEAL_KEY env > ~/.phoenix/session-seal-<role>.key > none.
func ensureSealKey(role string) (*[32]byte, string, error) {
	// Check env first
	envPath := os.Getenv("PHOENIX_SEAL_KEY")
	if envPath != "" {
		priv, err := crypto.LoadSealPrivateKey(envPath)
		if err != nil {
			return nil, "", fmt.Errorf("loading PHOENIX_SEAL_KEY: %w", err)
		}
		pub := crypto.DeriveSealPublicKey(priv)
		return priv, crypto.EncodeSealKey(pub), nil
	}

	// Check per-role key file. If the home directory cannot be determined,
	// treat it the same as no key file: mint without seal binding.
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, "", nil
	}
	keyDir := filepath.Join(home, ".phoenix")
	keyPath := filepath.Join(keyDir, "session-seal-"+role+".key")

	if _, statErr := os.Stat(keyPath); statErr == nil {
		priv, loadErr := loadRoleKey(keyPath)
		if loadErr != nil {
			return nil, "", fmt.Errorf("loading seal key %s: %w", keyPath, loadErr)
		}
		pub := crypto.DeriveSealPublicKey(priv)
		return priv, crypto.EncodeSealKey(pub), nil
	}

	// No explicit key configured — mint without seal binding.
	// To enable sealed sessions, set PHOENIX_SEAL_KEY or place a key at
	// ~/.phoenix/session-seal-<role>.key.
	return nil, "", nil
}

// mintSessionViaAPI calls POST /v1/session/mint and returns the session token.
func mintSessionViaAPI(ctx context.Context, role, sealPubKeyB64 string) (string, time.Time, error) {
	body := map[string]string{"role": role}
	if sealPubKeyB64 != "" {
		body["seal_public_key"] = sealPubKeyB64
	}
	bodyBytes, _ := json.Marshal(body)

	resp, err := sendAPIRequest(ctx, os.Getenv("PHOENIX_TOKEN"), "POST", "/v1/session/mint", bodyBytes, true, nil)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("session mint request: %w", err)
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(resp.Body)

	if resp.StatusCode != 200 {
		if d, ok := parseServerDenial(respBody); ok {
			return "", time.Time{}, fmt.Errorf("session mint: %s", formatDenial(d, "  "))
		} else if d.Error != "" {
			return "", time.Time{}, errors.New(withHint("session mint: "+cleanServerText(d.Error), "  ", statusHint(resp.StatusCode)))
		}
		return "", time.Time{}, errors.New(withHint(fmt.Sprintf("session mint: HTTP %d", resp.StatusCode), "  ", statusHint(resp.StatusCode)))
	}

	var result struct {
		SessionToken string `json:"session_token"`
		ExpiresAt    string `json:"expires_at"`
	}
	if err := json.Unmarshal(respBody, &result); err != nil {
		return "", time.Time{}, fmt.Errorf("parsing mint response: %w", err)
	}
	exp, err := time.Parse(time.RFC3339, result.ExpiresAt)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("parsing expires_at: %w", err)
	}
	return result.SessionToken, exp, nil
}

// autoMintSession checks PHOENIX_ROLE and auto-mints a session token.
func autoMintSession() error {
	role := os.Getenv("PHOENIX_ROLE")
	if role == "" {
		return fmt.Errorf("PHOENIX_ROLE not set")
	}

	// Check cache first. Keep a valid cached session token as long as it is still
	// valid; renewal is handled separately when remaining lifetime is low.
	if cached := getCachedSessionToken(role, 0); cached != "" {
		tokenMu.Lock()
		token = cached
		tokenMu.Unlock()
		return nil
	}

	// Need bootstrap auth to mint
	if os.Getenv("PHOENIX_TOKEN") == "" {
		return errors.New(withHint(fmt.Sprintf("PHOENIX_ROLE=%s set but no bootstrap auth available (set PHOENIX_TOKEN)", role), "  ", noLoginHint))
	}
	_, err := mintAndCacheSession(context.Background(), role)
	return err
}

// mintAndCacheSession mints a role session with PHOENIX_TOKEN (sealed if a
// seal key is set up), caches it and makes it the current token.
func mintAndCacheSession(ctx context.Context, role string) (string, error) {
	_, sealPubB64, err := ensureSealKey(role)
	if err != nil {
		// Non-fatal: mint without seal key
		fmt.Fprintf(os.Stderr, "warning: seal key unavailable: %v\n", err)
		sealPubB64 = ""
	}

	sessionToken, expiresAt, err := mintSessionViaAPI(ctx, role, sealPubB64)
	if err != nil {
		return "", err
	}

	cacheSessionToken(role, sessionToken, expiresAt)
	tokenMu.Lock()
	token = sessionToken
	tokenMu.Unlock()
	return sessionToken, nil
}

// remintMu makes concurrent requests (MCP mode) that all hit a dead session
// share one re-mint instead of each minting its own.
var remintMu sync.Mutex

// remintSession replaces the dead session token stale with a fresh one and
// returns it. If another request already replaced it, that token is reused.
func remintSession(ctx context.Context, role, stale string) (string, error) {
	remintMu.Lock()
	defer remintMu.Unlock()
	if cur := currentToken(); cur != stale {
		return cur, nil
	}
	dropCachedSession(role)
	return mintAndCacheSession(ctx, role)
}

// dropCachedSession removes the role's cached session token from
// ~/.phoenix/token-cache.json so the next run mints a new one.
func dropCachedSession(role string) {
	cache, _ := loadTokenCache()
	key := sessionCacheKey(role)
	if _, ok := cache[key]; !ok {
		return
	}
	delete(cache, key)
	if err := saveTokenCache(cache); err != nil {
		fmt.Fprintf(os.Stderr, "warning: could not update token cache: %v\n", err)
	}
}

// renewSessionViaAPI calls POST /v1/session/renew with the current session token.
func renewSessionViaAPI() (string, time.Time, error) {
	resp, err := apiRequest("POST", "/v1/session/renew", strings.NewReader("{}"))
	if err != nil {
		return "", time.Time{}, fmt.Errorf("session renew request: %w", err)
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(resp.Body)

	if resp.StatusCode != 200 {
		if d, ok := parseServerDenial(respBody); ok {
			return "", time.Time{}, fmt.Errorf("session renew: %s", formatDenial(d, "  "))
		}
		return "", time.Time{}, errors.New(withHint(fmt.Sprintf("session renew: HTTP %d", resp.StatusCode), "  ", statusHint(resp.StatusCode)))
	}

	var result struct {
		SessionToken string `json:"session_token"`
		ExpiresAt    string `json:"expires_at"`
	}
	if err := json.Unmarshal(respBody, &result); err != nil {
		return "", time.Time{}, fmt.Errorf("parsing renew response: %w", err)
	}
	exp, err := time.Parse(time.RFC3339, result.ExpiresAt)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("parsing expires_at: %w", err)
	}
	return result.SessionToken, exp, nil
}

// renewSessionIfNeeded checks if the current session token is nearing expiry
// and renews it if so (within 10 minutes of expiry).
func renewSessionIfNeeded() {
	if !strings.HasPrefix(token, "phxs_") {
		return
	}
	role := os.Getenv("PHOENIX_ROLE")
	if role == "" {
		return
	}

	// Check if cached token is nearing expiry
	cache, _ := loadTokenCache()
	entry, ok := cache[sessionCacheKey(role)]
	if !ok {
		return
	}
	if time.Until(entry.ExpiresAt) > 10*time.Minute {
		return // still plenty of time
	}

	newToken, newExpiry, err := renewSessionViaAPI()
	if err != nil {
		fmt.Fprintf(os.Stderr, "warning: session renewal failed: %s\n", errorText(err, "  "))
		return
	}

	cacheSessionToken(role, newToken, newExpiry)
	tokenMu.Lock()
	token = newToken
	tokenMu.Unlock()
}

// emergencyAuditEntry is the structured audit log entry for emergency access.
type emergencyAuditEntry struct {
	Timestamp string `json:"ts"`
	Agent     string `json:"agent"`
	Action    string `json:"action"`
	Path      string `json:"path"`
	Status    string `json:"status"`
	IP        string `json:"ip"`
}

func cmdEmergencyGet(args []string) error {
	var dataDir, secretPath string
	var passphraseStdin, confirmed bool

	i := 0
	for i < len(args) {
		switch args[i] {
		case "--data-dir":
			i++
			if i < len(args) {
				dataDir = args[i]
			}
		case "--passphrase-stdin":
			passphraseStdin = true
		case "--confirm":
			confirmed = true
		default:
			if secretPath == "" {
				secretPath = args[i]
			}
		}
		i++
	}

	if secretPath == "" || dataDir == "" {
		return fmt.Errorf("usage: phoenix emergency get <path> --data-dir <dir> [--confirm] [--passphrase-stdin]")
	}

	// Reject wildcards / batch patterns
	if strings.Contains(secretPath, "*") || strings.HasSuffix(secretPath, "/") {
		return fmt.Errorf("emergency access is single-secret only — no wildcards or prefixes")
	}

	// Confirmation is always required — either via TTY prompt or --confirm flag
	fmt.Fprintf(os.Stderr, "\n*** EMERGENCY ACCESS ***\n")
	fmt.Fprintf(os.Stderr, "Secret:   %s\n", secretPath)
	fmt.Fprintf(os.Stderr, "Data dir: %s\n", dataDir)
	fmt.Fprintf(os.Stderr, "This bypasses the server and will be logged to the audit trail.\n")

	if !confirmed {
		fmt.Fprintf(os.Stderr, "Continue? [y/N] ")
		reader := bufio.NewReader(os.Stdin)
		confirmStr, _ := reader.ReadString('\n')
		confirmStr = strings.TrimSpace(strings.ToLower(confirmStr))
		if confirmStr != "y" && confirmStr != "yes" {
			return fmt.Errorf("aborted")
		}
	} else {
		fmt.Fprintln(os.Stderr, "Confirmed via --confirm flag.")
	}

	keyPath := filepath.Join(dataDir, "master.key")
	storePath := filepath.Join(dataDir, "store.json")
	auditPath := filepath.Join(dataDir, "audit.log")

	// Load master key
	key, err := crypto.LoadMasterKey(keyPath)
	if err == crypto.ErrPassphraseRequired {
		passphrase, ppErr := crypto.ReadPassphrase(passphraseStdin)
		if ppErr != nil {
			return fmt.Errorf("master key is passphrase-protected: %w", ppErr)
		}
		key, err = crypto.LoadMasterKeyWithPassphrase(keyPath, passphrase)
		if err != nil {
			return fmt.Errorf("decrypting master key: %w", err)
		}
	} else if err != nil {
		return fmt.Errorf("loading master key: %w", err)
	}

	// Open store directly
	provider, err := crypto.NewFileKeyProvider(key)
	if err != nil {
		return fmt.Errorf("creating key provider: %w", err)
	}

	s, err := store.NewExisting(storePath, provider)
	if err != nil {
		return fmt.Errorf("opening store: %w", err)
	}

	secret, err := s.Get(secretPath)
	if err != nil {
		return fmt.Errorf("reading secret: %w", err)
	}

	// Append structured audit entry
	entry := emergencyAuditEntry{
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Agent:     "emergency-local",
		Action:    "read",
		Path:      secretPath,
		Status:    "allowed",
		IP:        "local",
	}
	auditJSON, _ := json.Marshal(entry)
	f, err := os.OpenFile(auditPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		fmt.Fprintf(os.Stderr, "warning: could not write audit log: %v\n", err)
	} else {
		f.Write(auditJSON)
		f.Write([]byte("\n"))
		f.Close()
	}

	fmt.Fprintf(os.Stderr, "\n*** Access logged to %s ***\n", auditPath)

	// Print secret value to stdout
	fmt.Print(secret.Value)
	return nil
}

func handleError(resp *http.Response) error {
	return handleErrorForPath(resp, "")
}

// handleErrorForPath is handleError for a request about one secret path:
// a request_use denial then names the exact phoenix request command.
func handleErrorForPath(resp *http.Response, path string) error {
	body, _ := io.ReadAll(resp.Body)

	structured, ok := parseServerDenial(body)
	if ok {
		return fmt.Errorf("HTTP %d %s", resp.StatusCode, formatDenialForPath(structured, "  ", path))
	}
	if structured.Error != "" {
		return errors.New(withHint(fmt.Sprintf("HTTP %d: %s", resp.StatusCode, cleanServerText(structured.Error)), "  ", statusHint(resp.StatusCode)))
	}
	return errors.New(withHint(fmt.Sprintf("HTTP %d", resp.StatusCode), "  ", statusHint(resp.StatusCode)))
}

// handleWriteError is handleError for a write. A path that is only served sealed
// can refuse one, and phoenix exec, the usual hint for that, writes nothing.
func handleWriteError(resp *http.Response) error {
	body, _ := io.ReadAll(resp.Body)
	if d, ok := parseServerDenial(body); ok && d.Code == "SEALED_REQUIRED" {
		d.NextStep = "ask_user"
		return fmt.Errorf("HTTP %d %s", resp.StatusCode, formatDenial(d, "  "))
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	return handleError(resp)
}

func cmdSessionList(args []string) error {
	if err := requireAuth(); err != nil {
		return err
	}

	queryParams := ""
	for i := 0; i < len(args); i++ {
		switch {
		case (args[i] == "--role" || args[i] == "-r") && i+1 < len(args):
			if queryParams == "" {
				queryParams = "?"
			} else {
				queryParams += "&"
			}
			queryParams += "role=" + url.QueryEscape(args[i+1])
			i++
		case (args[i] == "--agent" || args[i] == "-a") && i+1 < len(args):
			if queryParams == "" {
				queryParams = "?"
			} else {
				queryParams += "&"
			}
			queryParams += "agent=" + url.QueryEscape(args[i+1])
			i++
		}
	}

	resp, err := apiRequest("GET", "/v1/sessions"+queryParams, nil)
	if err != nil {
		return fmt.Errorf("listing sessions: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return handleError(resp)
	}

	var result struct {
		Sessions []struct {
			SessionID       string `json:"session_id"`
			Role            string `json:"role"`
			Agent           string `json:"agent"`
			BootstrapMethod string `json:"bootstrap_method"`
			SourceIP        string `json:"source_ip"`
			CreatedAt       string `json:"created_at"`
			ExpiresAt       string `json:"expires_at"`
		} `json:"sessions"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return fmt.Errorf("decoding response: %w", err)
	}

	if len(result.Sessions) == 0 {
		fmt.Println("No active sessions.")
		return nil
	}

	fmt.Printf("%-36s  %-10s  %-12s  %-20s  %-20s  %-15s\n",
		"SESSION_ID", "ROLE", "AGENT", "CREATED", "EXPIRES", "SOURCE_IP")
	for _, s := range result.Sessions {
		fmt.Printf("%-36s  %-10s  %-12s  %-20s  %-20s  %-15s\n",
			s.SessionID, s.Role, s.Agent, s.CreatedAt, s.ExpiresAt, s.SourceIP)
	}
	return nil
}

func cmdSessionInfo(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: phoenix sessions info <session-id>")
	}
	if err := requireAuth(); err != nil {
		return err
	}

	sessionID := args[0]
	resp, err := apiRequest("GET", "/v1/sessions/"+escapeSegment(sessionID), nil)
	if err != nil {
		return fmt.Errorf("fetching session: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return handleError(resp)
	}

	var sess struct {
		SessionID       string   `json:"session_id"`
		Role            string   `json:"role"`
		Agent           string   `json:"agent"`
		Namespaces      []string `json:"namespaces"`
		Actions         []string `json:"actions"`
		BootstrapMethod string   `json:"bootstrap_method"`
		SourceIP        string   `json:"source_ip"`
		CreatedAt       string   `json:"created_at"`
		ExpiresAt       string   `json:"expires_at"`
		Revoked         bool     `json:"revoked"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&sess); err != nil {
		return fmt.Errorf("decoding response: %w", err)
	}

	fmt.Printf("Session ID:       %s\n", sess.SessionID)
	fmt.Printf("Role:             %s\n", sess.Role)
	fmt.Printf("Agent:            %s\n", sess.Agent)
	fmt.Printf("Namespaces:       %s\n", strings.Join(sess.Namespaces, ", "))
	fmt.Printf("Actions:          %s\n", strings.Join(sess.Actions, ", "))
	fmt.Printf("Bootstrap Method: %s\n", sess.BootstrapMethod)
	fmt.Printf("Source IP:        %s\n", sess.SourceIP)
	fmt.Printf("Created At:       %s\n", sess.CreatedAt)
	fmt.Printf("Expires At:       %s\n", sess.ExpiresAt)
	fmt.Printf("Revoked:          %v\n", sess.Revoked)
	return nil
}

func cmdSessionRevoke(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: phoenix sessions revoke <session-id>")
	}
	if err := requireAuth(); err != nil {
		return err
	}

	sessionID := args[0]
	resp, err := apiRequest("POST", "/v1/sessions/"+escapeSegment(sessionID)+"/revoke", strings.NewReader("{}"))
	if err != nil {
		return fmt.Errorf("revoking session: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return handleError(resp)
	}

	var result struct {
		Status    string `json:"status"`
		SessionID string `json:"session_id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return fmt.Errorf("decoding response: %w", err)
	}

	fmt.Printf("Session %s revoked.\n", result.SessionID)
	return nil
}

// readFromTTY reads a line from /dev/tty (works even when stdin is piped).
func readFromTTY() (string, error) {
	tty, err := os.Open("/dev/tty")
	if err != nil {
		// Fallback to stdin
		scanner := bufio.NewScanner(os.Stdin)
		if scanner.Scan() {
			return scanner.Text(), nil
		}
		return "", fmt.Errorf("no input available")
	}
	defer tty.Close()
	scanner := bufio.NewScanner(tty)
	if scanner.Scan() {
		return scanner.Text(), nil
	}
	return "", fmt.Errorf("no input from /dev/tty")
}
