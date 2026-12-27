//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"regexp"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/phoenixsec/phoenix/internal/localops"
	"github.com/phoenixsec/phoenix/internal/machine"
	"github.com/phoenixsec/phoenix/internal/version"
)

// The one server this machine talks to.

const (
	upstreamTimeout = 30 * time.Second
	maxAnswer       = 8 << 20

	denialHeader = "X-Phoenix-Denial-Origin"
	denialOrigin = "machine-gate"
	sealHeader   = "X-Phoenix-Seal-Key"
)

// credential is one enrolment in use. It is never changed, so comparing
// pointers tells an answer for an older one apart.
type credential struct {
	file   *machineFile
	client *http.Client
}

// newCredential prepares the connection settings for an enrolment.
func newCredential(m *machineFile) (*credential, error) {
	pool, err := certPool(m.CAPEM)
	if err != nil {
		return nil, err
	}
	return &credential{file: m, client: &http.Client{
		Timeout:       upstreamTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			Proxy:                  nil, // whatever the environment says
			DialContext:            (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
			TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool},
			TLSHandshakeTimeout:    10 * time.Second,
			DisableCompression:     true,
			MaxResponseHeaderBytes: 64 << 10,
			IdleConnTimeout:        30 * time.Second,
			MaxIdleConnsPerHost:    4,
		},
	}}, nil
}

// answer is a complete response from the server.
type answer struct {
	status int
	header http.Header
	body   []byte
}

// denial is the code and reference of a refusal's body.
func (a *answer) denial() (code, ref, detail string) {
	var d struct{ Code, Ref, Detail string }
	json.Unmarshal(a.body, &d)
	return d.Code, d.Ref, d.Detail
}

// fromGate reports whether the server's front gate refused the whole request,
// rather than a handler answering it.
func (a *answer) fromGate() bool { return a.header.Get(denialHeader) == denialOrigin }

// keyUnknown and notConfirmed report a refusal of this machine's key itself. A
// code counts only from the gate and with its own status.
func (a *answer) keyUnknown() bool {
	code, _, _ := a.denial()
	return a.fromGate() && a.status == http.StatusUnauthorized && code == "MACHINE_UNKNOWN"
}

func (a *answer) notConfirmed() bool {
	code, _, _ := a.denial()
	return a.fromGate() && a.status == http.StatusForbidden && code == "MACHINE_NOT_CONFIRMED"
}

var (
	errUnreachable = errors.New("the server cannot be reached")
	errNoAnswer    = errors.New("no usable answer from the server")
)

// do sends one request built here and reads the whole answer. The error is
// errUnreachable when no connection was made, else errNoAnswer.
func (c *credential) do(ctx context.Context, method, target string, body []byte, set func(http.Header)) (*answer, error) {
	var connected atomic.Bool
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { connected.Store(true) }})
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	fail := func(why string) (*answer, error) {
		if connected.Load() {
			return nil, fmt.Errorf("%w: %s", errNoAnswer, why)
		}
		return nil, fmt.Errorf("%w: %s", errUnreachable, why)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.file.Server+target, rd)
	if err != nil {
		return fail("the request cannot be made")
	}
	req.Header = http.Header{"Accept-Encoding": {"identity"}, "User-Agent": {"phoenix-local/" + version.Version}}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	set(req.Header)
	resp, err := c.client.Do(req)
	if err != nil {
		return fail(reason(err))
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		return fail("the server answered with a redirect")
	case len(resp.Header.Values("Content-Encoding")) > 0:
		return fail("the server's answer is encoded")
	case resp.ContentLength > maxAnswer:
		return fail("the server's answer is too long")
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
	if err != nil {
		return fail(reason(err))
	}
	if len(data) > maxAnswer {
		return fail("the server's answer is too long")
	}
	return &answer{status: resp.StatusCode, header: resp.Header, body: data}, nil
}

// reason says in our own words why a request failed. The error itself may quote
// what the other side sent.
func reason(err error) string {
	var errno syscall.Errno
	var ne net.Error
	switch {
	case errors.As(err, new(*tls.CertificateVerificationError)), errors.As(err, new(x509.UnknownAuthorityError)), errors.As(err, new(x509.HostnameError)), errors.As(err, new(x509.CertificateInvalidError)):
		return "its certificate is not accepted"
	case errors.As(err, new(*net.DNSError)):
		return "its name cannot be looked up"
	case errors.Is(err, context.Canceled):
		return "the request was given up"
	case errors.As(err, &ne) && ne.Timeout():
		return "it took too long"
	case errors.As(err, &errno):
		return errno.Error()
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "the connection was closed early"
	}
	return "the exchange failed"
}

// authorize sets the machine's own credential.
func (c *credential) authorize(h http.Header) {
	h.Set("Authorization", "PhoenixMachine "+c.file.MachineID+":"+c.file.Key)
}

// forward sends one caller's request. target is the exact one from the table,
// body its JSON (nil for none), seal the seal header as the caller sent it, and
// facts what this service says about the caller.
func (c *credential) forward(ctx context.Context, op localops.Op, target string, body []byte, seal []string, facts string) (*answer, error) {
	return c.do(ctx, op.Method, target, body, func(h http.Header) {
		c.authorize(h)
		h.Set("X-Phoenix-Caller", facts)
		for _, name := range op.Headers {
			if name == sealHeader && len(seal) == 1 {
				h[http.CanonicalHeaderKey(sealHeader)] = seal
			}
		}
	})
}

// socketFacts says which named socket a caller came in on.
func socketFacts(socket string, uid uint32) string {
	return base64.RawURLEncoding.EncodeToString(fmt.Appendf(nil, `{"v":1,"socket":%q,"uid":%d}`, socket, uid))
}

// configState is what the server says about this machine.
type configState int

const (
	configNonsense     configState = iota // an answer nobody can use, or a 5xx
	configFailed                          // no answer
	configRefused                         // another refusal, such as "too often" or "not from this address"
	configActive                          // confirmed
	configAwaiting                        // enrolled, not confirmed yet
	configUnknown                         // the key is not (or no longer) known
	configNotConfirmed                    // known, but the server takes no data for it
)

// config is one answer to "what am I".
type config struct {
	state   configState
	name    string
	sockets []string
	// recognize: the server has rules for callers on the common socket.
	recognize bool
	why       string // for a person, when there is nothing better to say
}

// fetchConfig asks the server about this machine.
func (c *credential) fetchConfig(ctx context.Context) config {
	a, err := c.do(ctx, http.MethodGet, "/v1/machine/config", nil, c.authorize)
	if err != nil {
		return config{state: configFailed, why: err.Error()}
	}
	if a.status != http.StatusOK {
		code, _, _ := a.denial()
		why := fmt.Sprintf("the server answered %d %s", a.status, cleanCode(code))
		switch {
		case !a.fromGate() || a.status >= 500:
			return config{state: configNonsense, why: why}
		case a.keyUnknown():
			return config{state: configUnknown, why: "the server does not know this machine's key"}
		case a.notConfirmed():
			return config{state: configNotConfirmed, why: "the machine is not confirmed yet"}
		}
		return config{state: configRefused, why: why}
	}
	var r struct {
		Status  string   `json:"status"`
		Name    string   `json:"name"`
		Sockets []string `json:"sockets"`
		// Not there from a server that has no rules, or does not know of any.
		Recognize bool `json:"recognize"`
	}
	nonsense := config{state: configNonsense, why: "the server's answer makes no sense"}
	if json.Unmarshal(a.body, &r) != nil {
		return nonsense
	}
	if !machine.ValidName(r.Name) {
		r.Name = ""
	}
	switch r.Status {
	case "active":
		if r.Sockets == nil {
			return nonsense // not the same as none
		}
		return config{state: configActive, name: r.Name, sockets: r.Sockets, recognize: r.Recognize}
	case "awaiting_confirm":
		return config{state: configAwaiting, name: r.Name, why: "the machine is not confirmed yet"}
	}
	return nonsense
}

// enrolled is the answer to redeeming a code.
type enrolled struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	EnrolmentID string `json:"enrolment_id"`
	Warning     string `json:"warning"`
}

// refusedError is a refusal by the server.
type refusedError struct {
	status int
	code   string
}

func (e *refusedError) Error() string {
	if t := enrolRefusals[e.code]; t != "" {
		return e.code + ": " + t
	}
	return fmt.Sprintf("the server answered %d %s", e.status, e.code)
}

// enrolRefusals are our words for what the server may say to a code.
var enrolRefusals = map[string]string{
	"ENROL_CODE_INVALID":      "the code is wrong or has expired; get a new one with 'phoenix machine add'",
	"ENROL_CODE_USED":         "the code was already used with another key; if nobody here did that, somebody else has the code",
	"MACHINE_RATE_LIMITED":    "too many wrong codes or keys from this address; wait a minute",
	"MACHINE_REQUEST_INVALID": "the server did not understand this; are both the same version?",
	"SAVE_FAILED":             "the server could not save it; try again when its disk is fixed",
}

// enroll redeems a code for this credential's key. Only the key's hash is sent.
func (c *credential) enroll(ctx context.Context, code, keyHash, hostname string) (enrolled, error) {
	body, err := json.Marshal(map[string]string{"code": code, "key_hash": keyHash, "hostname": hostname})
	if err != nil {
		return enrolled{}, err
	}
	a, err := c.do(ctx, http.MethodPost, "/v1/machine/enroll", body, func(http.Header) {})
	if err != nil {
		return enrolled{}, err
	}
	if a.status != http.StatusOK {
		code, _, _ := a.denial()
		return enrolled{}, &refusedError{a.status, cleanCode(code)}
	}
	var en enrolled
	if json.Unmarshal(a.body, &en) != nil || !machine.ValidID(en.ID) || !machine.ValidName(en.Name) {
		return enrolled{}, fmt.Errorf("%w: it makes no sense", errNoAnswer)
	}
	if !enrolmentID.MatchString(en.EnrolmentID) {
		return enrolled{}, fmt.Errorf("%w: it makes no sense", errNoAnswer)
	}
	return en, nil
}

var enrolmentID = regexp.MustCompile(`^[0-9a-f]{8}$`)

// knownCodes are the codes a log line may name. Anything else the server says
// stays out of it.
var knownCodes = map[string]bool{}

func init() {
	for _, c := range strings.Fields(`MACHINE_TLS_REQUIRED MACHINE_REQUEST_INVALID CALLER_FACTS_INVALID MACHINE_UNKNOWN MACHINE_NOT_CONFIRMED
		MACHINE_ADDRESS LOCAL_SERVICE_OFF NOT_RECOGNIZED IDENTITY_CHANGED CALLER_UNCLEAR AGENT_IN_AGENT OPERATION_NOT_AVAILABLE MACHINE_RATE_LIMITED ENROL_CODE_INVALID ENROL_CODE_USED
		ENROL_FINGERPRINT_MISMATCH ENROL_NOT_PENDING ENROL_ADDRESS_NEW SAVE_FAILED ACL_DENIED REQUEST_ONLY SEALED_REQUIRED ATTESTATION_REQUIRED INVALID_REF NOT_FOUND INTERNAL_ERROR`) {
		knownCodes[c] = true
	}
}

// cleanCode keeps a code only if it is one we know.
func cleanCode(s string) string {
	if knownCodes[s] {
		return s
	}
	return "(no known code)"
}
