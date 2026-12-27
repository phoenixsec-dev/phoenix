//go:build linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"

	"github.com/phoenixsec/phoenix/internal/localops"
	"github.com/phoenixsec/phoenix/internal/looker"
)

// What a caller on a socket can ask, and what it is told. A caller never sees
// the server's own words for a machine-level problem.

const (
	maxBody       = 1 << 20
	maxHeader     = 16 << 10
	callerTimeout = 10 * time.Second
)

// limits on connections at the same time.
type limits struct{ total, perUID int }

var defaultLimits = limits{total: 16, perUID: 8}

// gauge counts open connections.
type gauge struct {
	mu    sync.Mutex
	max   limits
	total int
	uid   map[uint32]int
}

func newGauge(l limits) *gauge { return &gauge{max: l, uid: map[uint32]int{}} }

// take counts one more connection, unless that is too many.
func (g *gauge) take(uid uint32) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.total >= g.max.total || g.uid[uid] >= g.max.perUID {
		return false
	}
	g.total++
	g.uid[uid]++
	return true
}

func (g *gauge) give(uid uint32) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.total--
	if g.uid[uid]--; g.uid[uid] == 0 {
		delete(g.uid, uid)
	}
}

// callerConn is one caller's connection: which user it is, as the kernel says.
type callerConn struct {
	*net.UnixConn
	uid  uint32
	who  *looker.Handle // the process, on the common socket only
	once sync.Once
	done func()
}

func (c *callerConn) Close() error {
	c.once.Do(func() { c.done(); c.who.Close() })
	return c.UnixConn.Close()
}

// peerUID asks the kernel who connected.
func peerUID(c *net.UnixConn) (uint32, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *syscall.Ucred
	var cerr error
	if err := raw.Control(func(fd uintptr) {
		cred, cerr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if cerr != nil {
		return 0, cerr
	}
	return cred.Uid, nil
}

// callerListener accepts callers on one socket and turns away the ones over
// the limit before any work is done for them.
type callerListener struct {
	*net.UnixListener
	gauge *gauge
	look  bool // the common socket: keep hold of who the caller is
	log   func(uid uint32, code, ref string)
	busy  chan struct{} // how many are being told so at once
}

func (l *callerListener) Accept() (net.Conn, error) {
	for {
		c, err := l.AcceptUnix()
		if err != nil {
			return nil, err
		}
		uid, err := peerUID(c)
		var who *looker.Handle
		if err == nil && l.look {
			// A caller that has ended already is dropped. Without a handle for
			// any caller, the check has turned recognizing off.
			if _, who, err = looker.Caller(c); errors.Is(err, looker.ErrNoHandle) {
				err = nil
			}
		}
		if err != nil {
			c.Close()
			continue
		}
		if l.gauge.take(uid) {
			return &callerConn{UnixConn: c, uid: uid, who: who, done: func() { l.gauge.give(uid) }}, nil
		}
		who.Close()
		l.log(uid, "BUSY", "")
		select {
		case l.busy <- struct{}{}:
			go func() {
				defer func() { <-l.busy }()
				tellBusy(c)
			}()
		default:
			sayBusy(c) // no time left to let it finish sending
			c.Close()
		}
	}
}

// tellBusy answers 503 without reading a request, then lets the caller finish
// sending for a moment so that it gets to see the answer.
func tellBusy(c *net.UnixConn) {
	defer c.Close()
	sayBusy(c)
	c.SetDeadline(time.Now().Add(time.Second))
	c.CloseWrite()
	io.Copy(io.Discard, io.LimitReader(c, maxHeader+maxBody))
}

// sayBusy writes the answer, which always fits the socket's buffer.
func sayBusy(c *net.UnixConn) {
	body := callerError("BUSY", "The local Phoenix service is busy. Try again.", "")
	c.SetDeadline(time.Now().Add(100 * time.Millisecond))
	io.WriteString(c, "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: "+
		strconv.Itoa(len(body))+"\r\n\r\n"+string(body))
}

// callerError is the body of an answer of the service's own.
func callerError(code, text, ref string) []byte {
	d := map[string]string{"error": "request_failed", "code": code, "detail": text, "next_step": "ask_user"}
	if ref != "" {
		d["detail"] = text + " (ref " + ref + ")"
		d["ref"] = ref
	}
	b, _ := json.Marshal(d)
	return append(b, '\n')
}

// callerKey is the context key for the *callerConn of a request.
type callerKey struct{}

// newSocketServer serves callers on one socket, one request per connection.
func (k *keeper) newSocketServer(e *endpoint) *http.Server {
	s := &http.Server{
		Handler:                      http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { k.serveCaller(w, r, e) }),
		DisableGeneralOptionsHandler: true, // "OPTIONS *" is refused like anything else
		ReadHeaderTimeout:            callerTimeout,
		ReadTimeout:                  callerTimeout,
		MaxHeaderBytes:               maxHeader,
		ErrorLog:                     log.New(io.Discard, "", 0), // may quote what a caller sent
		ConnContext:                  func(ctx context.Context, c net.Conn) context.Context { return context.WithValue(ctx, callerKey{}, c) },
	}
	s.SetKeepAlivesEnabled(false)
	return s
}

// reply writes one whole answer. A caller that does not read it is dropped.
func reply(w http.ResponseWriter, status int, contentType, cache string, body []byte) {
	http.NewResponseController(w).SetWriteDeadline(time.Now().Add(callerTimeout))
	h := w.Header()
	if contentType != "" {
		h.Set("Content-Type", contentType)
	} else {
		h["Content-Type"] = nil // none, rather than a guess
	}
	if cache == "" {
		cache = "no-store"
	}
	h.Set("Cache-Control", cache)
	h.Set("Connection", "close")
	h.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	w.Write(body)
}

// refuse answers in the service's own words and logs it.
func (k *keeper) refuse(w http.ResponseWriter, socket string, uid uint32, status int, code, text, ref string) {
	k.logCaller(socket, uid, code, ref)
	reply(w, status, "application/json", "", callerError(code, text, ref))
}

const (
	textNotRecognized   = "Phoenix doesn't recognize this caller. Nothing was read. Ask your human to allow it."
	textNotSetUp        = "This machine's Phoenix service is not set up for this. Nothing was read. Ask your human."
	textNotAvailable    = "That isn't available through the local Phoenix service yet. Use `phoenix exec`, or a token."
	textUnreachable     = "The Phoenix server can't be reached from this machine. Nothing was sent."
	textTooManyRefusals = "Phoenix refused this login too often in the last minute. Nothing was read. Wait a minute, then try once; if it is refused again, tell your human."
	textNoAnswer        = "No answer from the Phoenix server. Nothing was changed. Try again."
)

// requestRule returns why a request may not be passed on, or "". Nothing of the
// body has been read yet, so no "100 Continue" was sent either.
func requestRule(r *http.Request, op localops.Op) string {
	h := r.Header
	switch {
	case len(r.TransferEncoding) > 0:
		return "Transfer-Encoding is not accepted"
	case len(h.Values("Upgrade")) > 0:
		return "Upgrade is not accepted"
	case len(h.Values("Expect")) > 0:
		return "Expect is not accepted"
	case len(h.Values("Trailer")) > 0 || len(r.Trailer) > 0:
		return "Trailer is not accepted"
	case len(h.Values(sealHeader)) > 1 || len(h.Get(sealHeader)) > 256:
		return "send one " + sealHeader + " of at most 256 bytes"
	case op.Body && (r.ContentLength < 1 || r.ContentLength > maxBody):
		return "send a Content-Length of 1 to 1048576"
	case !op.Body && r.ContentLength != 0:
		return "send no body"
	}
	return ""
}

// serveCaller handles one request on one socket.
func (k *keeper) serveCaller(w http.ResponseWriter, r *http.Request, e *endpoint) {
	socket := e.name
	conn, ok := r.Context().Value(callerKey{}).(*callerConn)
	if !ok {
		return
	}
	uid := conn.uid
	if r.ProtoMajor != 1 || r.ProtoMinor != 1 {
		k.refuse(w, socket, uid, http.StatusBadRequest, "REQUEST_REFUSED", "send an HTTP/1.1 request", "")
		return
	}
	op, ok := localops.Match(r.Method, r.RequestURI)
	if !ok || !op.Forwarded {
		k.refuse(w, socket, uid, http.StatusForbidden, "OPERATION_NOT_AVAILABLE", textNotAvailable, "")
		return
	}
	if why := requestRule(r, op); why != "" {
		k.refuse(w, socket, uid, http.StatusBadRequest, "REQUEST_REFUSED", why, "")
		return
	}
	var body []byte
	if op.Body {
		body = make([]byte, r.ContentLength)
		if _, err := io.ReadFull(r.Body, body); err != nil {
			k.refuse(w, socket, uid, http.StatusBadRequest, "REQUEST_REFUSED", "the body did not arrive", "")
			return
		}
	}
	if op.ID == localops.Request && !localops.ReadRequest(body) {
		k.refuse(w, socket, uid, http.StatusForbidden, "OPERATION_NOT_AVAILABLE", "Ask for read_value or look only. An admin sets up the identity's seal key.", "")
		return
	}
	cred, gen := k.admit(e)
	if cred == nil {
		k.refuse(w, socket, uid, http.StatusServiceUnavailable, "NOT_SET_UP", textNotSetUp, "")
		return
	}
	facts, key := "", uint32(0)
	if socket == common {
		login, _ := loginName(uid)
		if key = refusalKey(uid, login); k.refusals.full(key) {
			// Not logged: that would only move the endless lines here.
			reply(w, http.StatusServiceUnavailable, "application/json", "", callerError("BUSY", textTooManyRefusals, ""))
			return
		}
		if facts, ok = k.look(w, conn); !ok {
			return
		}
	} else {
		facts = socketFacts(socket, uid)
	}
	a, err := cred.forward(r.Context(), op, r.RequestURI, body, r.Header.Values(sealHeader), facts)
	if socket == common && err == nil && a.fromGate() {
		k.refusals.add(key)
	}
	if socket == common && !conn.who.Alive() {
		k.logCaller(socket, uid, "the caller has ended; its answer is dropped", "")
		conn.Close() // whoever holds the other end now is not who asked
		return
	}
	switch {
	case errors.Is(err, errUnreachable):
		k.refuse(w, socket, uid, http.StatusBadGateway, "SERVER_UNREACHABLE", textUnreachable, "")
	case err != nil && op.MayChange(r.RequestURI):
		k.refuse(w, socket, uid, http.StatusGatewayTimeout, "ANSWER_LOST", "The server may have acted. Check phoenix whoami and phoenix grants before trying again.", "")
	case err != nil:
		k.refuse(w, socket, uid, http.StatusGatewayTimeout, "NO_ANSWER", textNoAnswer, "")
	case a.fromGate():
		if a.keyUnknown() || a.notConfirmed() {
			k.stopForwarding(cred, gen)
		}
		k.gateRefusal(w, socket, uid, a)
	default:
		if a.status >= 400 {
			code, ref, _ := a.denial()
			k.logCaller(socket, uid, cleanCode(code), cleanRef(ref))
		}
		reply(w, a.status, a.header.Get("Content-Type"), a.header.Get("Cache-Control"), a.body)
	}
}

// gateRefusal translates a refusal by the server's gate. Which rule it was
// stays between the two.
func (k *keeper) gateRefusal(w http.ResponseWriter, socket string, uid uint32, a *answer) {
	code, ref, why := a.denial()
	ref = cleanRef(ref)
	switch code {
	case "NOT_RECOGNIZED":
		k.refuse(w, socket, uid, http.StatusForbidden, code, textNotRecognized, ref)
	case "OPERATION_NOT_AVAILABLE":
		k.refuse(w, socket, uid, http.StatusForbidden, code, textNotAvailable, ref)
	case "CALLER_UNCLEAR", "AGENT_IN_AGENT":
		// The one text of the server's that a caller gets: it says what to start
		// differently, and holds nothing but what was seen of the caller itself.
		k.refuse(w, socket, uid, http.StatusForbidden, code, cleanDetail(why), ref)
	default:
		k.logCaller(socket, uid, "NOT_SET_UP from "+cleanCode(code), ref)
		reply(w, http.StatusServiceUnavailable, "application/json", "", callerError("NOT_SET_UP", textNotSetUp, ref))
	}
}

// cleanDetail makes one short printable line of a text.
func cleanDetail(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == unicode.ReplacementChar {
			return ' '
		}
		return r
	}, s)
	if r := []rune(s); len(r) > 600 {
		s = string(r[:600]) + "..."
	}
	return s + " Nothing was read."
}

// cleanRef keeps a reference only if it is one: 8 hex characters.
func cleanRef(s string) string {
	if len(s) != 8 {
		return ""
	}
	for _, r := range s {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return ""
		}
	}
	return s
}
