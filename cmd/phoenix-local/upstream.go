//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"sync/atomic"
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
	fail := func(err error) (*answer, error) {
		if connected.Load() {
			return nil, fmt.Errorf("%w: %v", errNoAnswer, err)
		}
		return nil, fmt.Errorf("%w: %v", errUnreachable, err)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.file.Server+target, rd)
	if err != nil {
		return fail(err)
	}
	req.Header = http.Header{"Accept-Encoding": {"identity"}, "User-Agent": {"phoenix-local/" + version.Version}}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	set(req.Header)
	resp, err := c.client.Do(req)
	if err != nil {
		return fail(err)
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		return fail(errors.New("the server answered with a redirect"))
	case len(resp.Header.Values("Content-Encoding")) > 0:
		return fail(errors.New("the server's answer is encoded"))
	case resp.ContentLength > maxAnswer:
		return fail(errors.New("the server's answer is too long"))
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
	if err != nil {
		return fail(err)
	}
	if len(data) > maxAnswer {
		return fail(errors.New("the server's answer is too long"))
	}
	return &answer{status: resp.StatusCode, header: resp.Header, body: data}, nil
}

// authorize sets the machine's own credential.
func (c *credential) authorize(h http.Header) {
	h.Set("Authorization", "PhoenixMachine "+c.file.MachineID+":"+c.file.Key)
}

// forward sends one caller's request. target is the exact one from the table,
// body its JSON (nil for none), seal what the caller sent or "".
func (c *credential) forward(ctx context.Context, op localops.Op, target string, body []byte, seal, socket string, uid uint32) (*answer, error) {
	facts := base64.RawURLEncoding.EncodeToString(fmt.Appendf(nil, `{"v":1,"socket":%q,"uid":%d}`, socket, uid))
	return c.do(ctx, op.Method, target, body, func(h http.Header) {
		c.authorize(h)
		h.Set("X-Phoenix-Caller", facts)
		for _, name := range op.Headers {
			if name == sealHeader && seal != "" {
				h.Set(sealHeader, seal)
			}
		}
	})
}

// configState is what the server says about this machine.
type configState int

const (
	configOther    configState = iota // any other answer; nothing is known
	configFailed                      // no answer
	configActive                      // confirmed
	configAwaiting                    // enrolled, not confirmed yet
	configUnknown                     // the key is not (or no longer) known
)

// config is one answer to "what am I".
type config struct {
	state   configState
	name    string
	sockets []string
	why     string // for a person, when there is nothing better to say
}

// fetchConfig asks the server about this machine.
func (c *credential) fetchConfig(ctx context.Context) config {
	a, err := c.do(ctx, http.MethodGet, "/v1/machine/config", nil, c.authorize)
	if err != nil {
		return config{state: configFailed, why: err.Error()}
	}
	if a.status != http.StatusOK {
		code, _, _ := a.denial()
		if a.fromGate() && (code == "MACHINE_UNKNOWN" || code == "MACHINE_NOT_CONFIRMED") {
			return config{state: configUnknown, why: "the server does not know this machine's key"}
		}
		return config{state: configOther, why: fmt.Sprintf("the server answered %d %s", a.status, cleanCode(code))}
	}
	var r struct {
		Status  string   `json:"status"`
		Name    string   `json:"name"`
		Sockets []string `json:"sockets"`
	}
	if json.Unmarshal(a.body, &r) != nil {
		return config{state: configOther, why: "the server's answer makes no sense"}
	}
	if !machine.ValidName(r.Name) {
		r.Name = ""
	}
	switch r.Status {
	case "active":
		return config{state: configActive, name: r.Name, sockets: r.Sockets}
	case "awaiting_confirm":
		return config{state: configAwaiting, name: r.Name, why: "the machine is not confirmed yet"}
	}
	return config{state: configOther, why: "the server's answer makes no sense"}
}

// enrolled is the answer to redeeming a code.
type enrolled struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	EnrolmentID string `json:"enrolment_id"`
	Warning     string `json:"warning"`
}

// refusedError is a refusal by the server, with words for a person.
type refusedError struct{ code, detail string }

func (e *refusedError) Error() string { return e.code + ": " + e.detail }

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
		code, _, detail := a.denial()
		return enrolled{}, &refusedError{cleanCode(code), cleanText(detail)}
	}
	var en enrolled
	if json.Unmarshal(a.body, &en) != nil || !machine.ValidID(en.ID) || !machine.ValidName(en.Name) {
		return enrolled{}, fmt.Errorf("%w: it makes no sense", errNoAnswer)
	}
	if _, _, ok := machine.SplitConfirmation(en.EnrolmentID + machine.Fingerprint(keyHash)); !ok {
		return enrolled{}, fmt.Errorf("%w: it makes no sense", errNoAnswer)
	}
	en.Warning = cleanText(en.Warning)
	return en, nil
}

// cleanCode keeps a code only if it looks like one.
func cleanCode(s string) string {
	for _, r := range s {
		if !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_') {
			return ""
		}
	}
	return s[:min(len(s), 64)]
}

// cleanText makes the server's words safe to print.
func cleanText(s string) string {
	var b bytes.Buffer
	for _, r := range s {
		if r >= ' ' && r <= '~' && b.Len() < 300 {
			b.WriteRune(r)
		}
	}
	return b.String()
}
