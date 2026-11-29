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

// noAnswer is the service's own text for an answer that did not arrive, used
// also when it was the service that fell silent.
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

// refuseInSocketMode is for commands that need a token: a socket only reads.
func refuseInSocketMode() error {
	path, err := authMode()
	if err != nil || path == "" {
		return err
	}
	return notAvailable()
}

// notAvailable is what a command that needs a token says.
func notAvailable() error {
	return &cliError{fmt.Sprintf("`phoenix %s` is not available through the local Phoenix service yet. Use `phoenix exec`, or a token (PHOENIX_TOKEN).", currentCommand), 2}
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

// serviceCodes are the refusals the local service writes itself.
var serviceCodes = map[string]bool{"NOT_RECOGNIZED": true, "NOT_SET_UP": true, "OPERATION_NOT_AVAILABLE": true,
	"REQUEST_REFUSED": true, "BUSY": true, "SERVER_UNREACHABLE": true, "NO_ANSWER": true}

// sendOverSocket sends one request to the local service, waiting for it and
// trying again within one budget: a try that begins within it may still take
// socketTry. Both things it can ask for are reads, so asking twice is safe.
func sendOverSocket(ctx context.Context, path, method, target string, payload []byte, hasBody bool, headers map[string]string) (*http.Response, error) {
	if op, ok := localops.Match(method, target); !ok || !op.Forwarded {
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
		case err == nil && code != "BUSY" && code != "NO_ANSWER":
			if serviceCodes[code] {
				return nil, &cliError{cleanServerText(serviceText(resp)), 1}
			}
			return resp, nil
		case err == nil:
			err = &cliError{cleanServerText(serviceText(resp)), 1}
			again++
		case errors.As(err, &dial) && dial.Op == "dial":
			err = notAnswering(path, dialReason(err))
			if !errors.Is(dial, syscall.ECONNREFUSED) {
				return nil, err
			}
			pause = refusedPause
		case ctx.Err() != nil:
			return nil, ctx.Err()
		default:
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
		if time.Now().After(end) {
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
	tr := &http.Transport{DisableKeepAlives: true, DisableCompression: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", path)
		}}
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
		Agent     string `json:"agent"`
		Machine   string `json:"machine"`
		Socket    string `json:"socket"`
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
	if agent == "" || machine == "" || socket == "" {
		return errors.New("the answer does not say who this is; is that a socket of the local Phoenix service?")
	}
	identity := agent
	if w.Authority != "" {
		identity += "   (authority " + cleanServerText(w.Authority) + ")"
	}
	fmt.Printf("auth:      local service\nmachine:   %s\nsocket:    %s\nidentity:  %s\n", machine, socket, identity)
	for _, r := range w.ACL {
		fmt.Printf("access:    %s  %s\n", cleanPath(r.Path), cleanList(r.Actions, ","))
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
