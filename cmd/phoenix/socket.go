package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/phoenixsec/phoenix/internal/localops"
)

// Using Phoenix without a token, through a socket of the machine's own service
// (phoenix-local). Nothing that could log in is sent there: the socket itself
// says who is calling. See docs/local-service.md.

// defaultSocket is where a container or a unit finds its socket. Only a test
// changes it.
var defaultSocket = "/run/phoenix/phoenix.sock"

// exitNotAnswering is the exit status when the local service does not answer.
const exitNotAnswering = 69

// maxSocketAnswer is more than the service ever answers.
const maxSocketAnswer = 16 << 20

// How a request over the socket is tried again.
const (
	refusedPause = 200 * time.Millisecond
	busyPause    = 500 * time.Millisecond
	maxAgain     = 2
)

// socketTry is the longest one try may take; the service itself always answers
// sooner. Only a test changes it.
var socketTry = 60 * time.Second

// A lost reply may hide a spent use, a new request or a revocation.
const answerLost = "The server may have acted. Check phoenix whoami and phoenix grants before trying again."
const noAnswer = "No answer from the Phoenix server. Nothing was changed. Try again."

// cliError is an error with its own exit status.
type cliError struct {
	text string
	exit int
}

func (e *cliError) Error() string { return e.text }

// currentCommand is the command being run, as a person types it.
var currentCommand string

// socketChoice remembers that this run uses a socket, and which. A run that
// began without its token must not go looking for one half-way.
var socketChoice struct {
	sync.Mutex
	path string
}

// chooseSocket says which socket to use; "" means a token (or nothing). It only
// looks.
func chooseSocket() (string, error) {
	path := os.Getenv("PHOENIX_SOCKET")
	if path == "" {
		path = defaultSocket
	}
	switch os.Getenv("PHOENIX_AUTH") {
	case "socket":
		return path, nil
	case "token":
		return "", nil
	case "":
	default:
		// Not its value: it may be a token that landed in the wrong variable.
		return "", &cliError{"PHOENIX_AUTH must be socket or token", 2}
	}
	if currentToken() != "" || os.Getenv("PHOENIX_TOKEN") != "" || os.Getenv("PHOENIX_ROLE") != "" {
		return "", nil
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode()&os.ModeSocket == 0 {
		return "", nil
	}
	return path, nil
}

// authMode returns the socket this run uses, or "" for token mode. It is asked
// the first time something needs a credential.
func authMode() (string, error) {
	socketChoice.Lock()
	defer socketChoice.Unlock()
	if socketChoice.path != "" {
		return socketChoice.path, nil
	}
	path, err := chooseSocket()
	socketChoice.path = path
	return path, err
}

// usesSocket reports whether this run uses a socket.
func usesSocket() bool {
	path, err := authMode()
	return err == nil && path != ""
}

// refuseInSocketMode is for commands that need a token: a socket cannot administer Phoenix.
func refuseInSocketMode() error {
	path, err := authMode()
	if err != nil || path == "" {
		return err
	}
	return notAvailable()
}

// notAvailable is what a command that needs a token says.
func notAvailable() error {
	return &cliError{fmt.Sprintf("`phoenix %s` is not available through the local Phoenix service yet. Use a secret with `phoenix exec`; for anything else ask the user or Phoenix operator.", currentCommand), 2}
}

// socketWait is how long to wait and begin other tries.
func socketWait() (time.Duration, error) {
	s := os.Getenv("PHOENIX_SOCKET_WAIT")
	if s == "" {
		return 10 * time.Second, nil
	}
	n, err := strconv.ParseUint(s, 10, 16)
	if err != nil {
		return 0, &cliError{"PHOENIX_SOCKET_WAIT must be a whole number of seconds up to 65535", 2}
	}
	return time.Duration(n) * time.Second, nil
}

// notAnswering is what to say when nothing was sent.
func notAnswering(path, reason string) error {
	return &cliError{fmt.Sprintf("Phoenix's local service isn't answering on this machine (%s: %s). Nothing was sent.", path, reason), exitNotAnswering}
}

// notDialed is what to say when the socket could not be connected to. "Operation
// not permitted" does not come from the socket's owner or its file permissions but
// from a limit on this very program, so the service is not the thing to look at.
func notDialed(path string, err error) error {
	if !errors.Is(err, syscall.EPERM) {
		return notAnswering(path, dialReason(err))
	}
	return &cliError{withHint(fmt.Sprintf("This program is not allowed to open the socket of Phoenix's local service (%s: operation not permitted). Most likely it runs in a sandbox, such as the one a coding agent can put around its commands. Nothing was sent.", path), "  ", sandboxHint), exitNotAnswering}
}

// serviceCodes are the refusals the local service writes itself.
var serviceCodes = map[string]bool{"NOT_RECOGNIZED": true, "NOT_SET_UP": true, "OPERATION_NOT_AVAILABLE": true,
	"REQUEST_REFUSED": true, "CALLER_UNCLEAR": true, "AGENT_IN_AGENT": true, "RECOGNIZING_OFF": true, "BUSY": true, "SERVER_UNREACHABLE": true, "NO_ANSWER": true}

// sendOverSocket sends one request to the local service, waiting for it and
// trying again within one budget: a try that begins within it may still take
// socketTry. Only retry an ambiguous result if the call cannot spend a grant or write.
func sendOverSocket(ctx context.Context, path, method, target string, payload []byte, hasBody bool, headers map[string]string) (*http.Response, error) {
	op, ok := localops.Match(method, target)
	if !ok || !op.Forwarded {
		return nil, notAvailable() // whoever asked; nothing is sent
	}
	budget, err := socketWait()
	if err != nil {
		return nil, err
	}
	end := time.Now().Add(budget) // ctx may end it sooner
	for again := 0; ; {
		resp, code, err := askSocketOnce(ctx, path, method, target, payload, hasBody, headers)
		pause := busyPause
		var dial *net.OpError
		switch {
		case op.MayChange(target) && (code == "NO_ANSWER" || code == "ANSWER_LOST"):
			return nil, &cliError{answerLost, 1}
		case err == nil && code != "BUSY" && code != "NO_ANSWER":
			if serviceCodes[code] {
				return nil, &cliError{cleanServerText(serviceText(resp)), 1}
			}
			return resp, nil
		case err == nil:
			err = &cliError{cleanServerText(serviceText(resp)), 1}
			again++
		case errors.As(err, &dial) && dial.Op == "dial":
			err = notDialed(path, err)
			if !errors.Is(dial, syscall.ECONNREFUSED) {
				return nil, err
			}
			pause = refusedPause
		case ctx.Err() != nil:
			return nil, ctx.Err()
		default:
			if op.MayChange(target) {
				return nil, &cliError{answerLost, 1}
			}
			err = &cliError{noAnswer, 1}
			again++
		}
		if again > maxAgain || time.Now().Add(pause).After(end) {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, err
		case <-time.After(pause):
		}
		// The retry timer and the command deadline can fire together.
		if ctx.Err() != nil || time.Now().After(end) {
			return nil, err
		}
	}
}

// dialReason is why a socket could not be connected to, in plain words.
func dialReason(err error) string {
	switch {
	case errors.Is(err, syscall.ENOENT):
		return "there is no such socket"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "nothing is listening"
	case errors.Is(err, syscall.EACCES):
		return "permission denied"
	}
	var no syscall.Errno
	if errors.As(err, &no) {
		return no.Error()
	}
	return "it cannot be connected to"
}

// askSocketOnce sends the request on a connection of its own and reads the
// whole answer. code is the answer's denial code, if it is a refusal.
func askSocketOnce(ctx context.Context, path, method, target string, payload []byte, hasBody bool, headers map[string]string) (*http.Response, string, error) {
	ctx, cancel := context.WithTimeout(ctx, socketTry)
	defer cancel()
	var body io.Reader
	if hasBody {
		body = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://phoenix-local"+target, body)
	if err != nil {
		return nil, "", err
	}
	if hasBody {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	// Dial before handing this one request to HTTP. Otherwise a deadline
	// can hide a failed dial, making it unclear whether anything was sent.
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", path)
	if err != nil {
		return nil, "", err
	}
	defer conn.Close()
	tr := &http.Transport{DisableKeepAlives: true, DisableCompression: true,
		DialContext: func(context.Context, string, string) (net.Conn, error) { return conn, nil }}
	client := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxSocketAnswer+1))
	if err == nil && len(data) > maxSocketAnswer {
		err = errors.New("the answer is too large")
	}
	if err != nil {
		return nil, "", err
	}
	resp.Body = io.NopCloser(bytes.NewReader(data))
	if resp.StatusCode < 400 {
		return resp, "", nil
	}
	code, resp := peekDenialCode(resp)
	return resp, code, nil
}

// serviceText is the sentence in one of the service's own refusals.
func serviceText(resp *http.Response) string {
	data, _ := io.ReadAll(resp.Body)
	d, _ := parseServerDenial(data)
	if d.Detail == "" {
		return d.Code
	}
	return d.Detail
}

// whoamiOverSocket prints who the server says this socket is.
func whoamiOverSocket() error {
	var w struct {
		Agent   string              `json:"agent"`
		Pending []accessRequestView `json:"pending_requests"`
		Grants  []grantView         `json:"grants"`
		callerOrigin
		Authority string `json:"authority"`
		ACL       []struct {
			Path    string   `json:"path"`
			Actions []string `json:"actions"`
		} `json:"acl"`
	}
	if _, err := apiJSON("GET", "/v1/whoami", nil, &w); err != nil {
		return err
	}
	// Trimmed before it is cut to length: a name of blanks is none.
	clean := func(s string) string { return cleanServerText(strings.TrimSpace(cleanTextMax(s, len(s)))) }
	agent, machine, socket := clean(w.Agent), clean(w.Machine), clean(w.Socket)
	rule := clean(w.Rule)
	if agent == "" || machine == "" || socket == "" && rule == "" {
		return errors.New("the answer does not say who this is; is that a socket of the local Phoenix service?")
	}
	identity := agent
	if w.Authority != "" {
		identity += "   (authority " + cleanServerText(w.Authority) + ")"
	}
	from := "socket:    " + socket
	if rule != "" {
		from = "login:     " + cleanServerText(w.login()) + "\nprogram:   " + orDash(w.Program) + "\nfolder:    " + orDash(w.Folder) + "\nrule:      " + rule
	}
	fmt.Printf("auth:      local service\nmachine:   %s\n%s\nidentity:  %s\n", machine, from, identity)
	if w.Program != "" {
		fmt.Println("           " + nameTagNote)
	}
	for _, r := range w.ACL {
		fmt.Printf("access:    %s  %s\n", cleanPath(r.Path), cleanList(r.Actions, ","))
	}
	for _, r := range w.Pending {
		fmt.Printf("pending:   %s  %s\n", cleanServerText(r.ID), cleanList(r.Paths, ", "))
	}
	for _, g := range w.Grants {
		look := ""
		if g.Action == "look" {
			look = "  (to see the value once)"
		}
		fmt.Printf("grant:     %s  %s%s\n", cleanServerText(g.ID), cleanList(g.Paths, ", "), look)
	}
	return nil
}

// commandName is the command as a person types it, with its subcommand.
func commandName(cmd string, args []string) string {
	if len(args) > 0 {
		if _, ok := cmdSpecs[cmd+" "+args[0]]; ok {
			return cmd + " " + args[0]
		}
	}
	return cmd
}
