//go:build linux

package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// T-OPS-6, A-DRY-1, 2, A-ID-1: what is sent on, and nothing else of the caller's.
func TestForwardedRequests(t *testing.T) {
	junk := []string{
		"Authorization: Bearer x", "X-Phoenix-Caller: eyJ2IjoxfQ", "X-Phoenix-Who: admin", "X-Phoenix-Host: other",
		"X-Phoenix-Denial-Origin: machine-gate", "Cookie: a=b", "Accept: text/html", "User-Agent: mine", "Accept-Encoding: gzip", "X-Forwarded-For: 192.0.2.1",
	}
	for _, c := range []struct {
		method, target, body string
		seal                 bool
		sealValue            string
		headers              []string
	}{
		{"POST", "/v1/resolve", oneRef, false, "", []string{"Content-Type"}},
		{"POST", "/v1/resolve", oneRef, true, "c2VhbA==", []string{"Content-Type", sealHeader}},
		{"POST", "/v1/resolve", oneRef, true, "", []string{"Content-Type", sealHeader}},
		{"POST", "/v1/resolve?dry_run=true", oneRef, true, "b3RoZXI=", []string{"Content-Type", sealHeader}},
		{"POST", "/v1/resolve?dry_run=true", oneRef, false, "", []string{"Content-Type"}},
		// What a read is for travels in the body and reaches the server as sent.
		{"POST", "/v1/resolve", `{"all_or_nothing":true,"purpose":"exec","refs":["phoenix://a/b"]}`, false, "", []string{"Content-Type"}},
		{"POST", "/v1/resolve-look", oneRef, true, "c2VhbA==", []string{"Content-Type", sealHeader}},
		{"POST", "/v1/access-requests", `{"action":"look","paths":["a"],"reason":"job"}`, false, "", []string{"Content-Type"}},
		{"GET", "/v1/whoami", "", false, "", nil},
		{"GET", "/v1/metadata/app/?tag=blue", "", true, "c2VhbA==", []string{sealHeader}},
		{"POST", "/v1/access-requests", `{"action":"read_value","paths":["a"],"reason":"job"}`, true, "junk", []string{"Content-Type"}},
		{"GET", "/v1/access-requests/req_" + strings.Repeat("a", 32), "", true, "junk", nil},
		{"GET", "/v1/grants", "", true, "junk", nil},
		{"POST", "/v1/grants/gnt_" + strings.Repeat("a", 32) + "/revoke", "", true, "junk", nil},
		{"GET", "/v1/whoami", "", true, "c2VhbA==", nil},
	} {
		r, f := ready(t, "a")
		headers := slices.Clone(junk)
		if c.seal {
			headers = append(headers, sealHeader+": "+c.sealValue)
		}
		key := r.k.live.file.Key
		r.want(r.ask("a", c.method, c.target, c.body, headers...), 200, "")
		reqs, bodies := f.seen()
		if len(reqs) != 1 || reqs[0].Method != c.method || reqs[0].RequestURI != c.target || bodies[0] != c.body {
			t.Fatalf("%s %s: %d requests", c.method, c.target, len(reqs))
		}
		got := reqs[0]
		want := append([]string{"Accept-Encoding", "Authorization", "User-Agent", "X-Phoenix-Caller"}, c.headers...)
		if c.method == "POST" {
			want = append(want, "Content-Length")
		}
		facts, _ := base64.RawURLEncoding.DecodeString(got.Header.Get("X-Phoenix-Caller"))
		if string(facts) != fmt.Sprintf(`{"v":1,"socket":"a","uid":%d}`, os.Getuid()) || len(got.Header.Values("X-Phoenix-Caller")) != 1 {
			t.Errorf("%s: the facts are not the service's own", c.target)
		}
		names := slices.Sorted(maps.Keys(got.Header))
		slices.Sort(want)
		if !slices.Equal(names, want) {
			t.Errorf("%s: headers %v, want %v", c.target, names, want)
		}
		if slices.Contains(c.headers, sealHeader) && !slices.Equal(got.Header.Values(sealHeader), []string{c.sealValue}) {
			t.Errorf("%s: another seal key was sent", c.target)
		}
		if got.Header.Get("Authorization") != "PhoenixMachine "+testID+":"+key || len(got.Header.Values("Authorization")) != 1 ||
			got.Header.Get("Accept-Encoding") != "identity" || !strings.HasPrefix(got.Header.Get("User-Agent"), "phoenix-local/") || got.Host != strings.TrimPrefix(f.ts.URL, "https://") {
			t.Errorf("%s: a header is not the service's own", c.target)
		}
	}
}

// T-OPS-7: everything else is refused here and nothing is sent.
func TestNotForwarded(t *testing.T) {
	r, f := ready(t, "a")
	asked := f.total()
	for _, c := range []string{
		"POST /v1/session/mint", "POST /v1/session/renew", "POST /v1/agent-tokens/set", "POST /v1/keypair", "POST /v1/agents", "PATCH /v1/agents/a/identity", "DELETE /v1/agents/a",
		"PUT /v1/secrets/a", "POST /v1/secrets/a", "DELETE /v1/secrets/a", "PATCH /v1/metadata/a", "POST /v1/ssh/sign", "GET /v1/access-requests",
		"POST /v1/access-requests/req_" + strings.Repeat("a", 32) + "/approve", "POST /v1/access-requests/x/approve-limited", "POST /v1/access-requests/x/deny",
		"POST /v1/machines", "POST /v1/machines/a/confirm", "DELETE /v1/machines/a", "PUT /v1/machines/a/addresses", "PUT /v1/machines/a/sockets/a", "DELETE /v1/machines/a/sockets/a",
		"PUT /v1/policy/rules/a", "POST /v1/reload", "GET /v1/agents", "GET /v1/secrets/a", "GET /v1/machine/config", "POST /v1/machine/enroll", "GET /v1/unknown",
		"POST /v1/agent-tokens/remove", "POST /v1/resolve-approved", "GET /v1/whoami/", "GET /v1/whoami?x=1", "GET //v1/whoami", "POST /v1/resolve?dry_run=false",
		"POST http://other.example/v1/resolve", "OPTIONS *", "GET /v1/health",
	} {
		g := parse(r.raw("a", c+" HTTP/1.1\r\nHost: x\r\n\r\n"))
		r.want(g, 403, "OPERATION_NOT_AVAILABLE")
	}
	for _, body := range []string{`{"action":"ssh_login"}`, `{"action":"write"}`, `{"seal_public_key":"junk"}`} {
		r.want(r.ask("a", "POST", "/v1/access-requests", body), 403, "OPERATION_NOT_AVAILABLE")
	}
	head := r.raw("a", "HEAD /v1/whoami HTTP/1.1\r\nHost: x\r\n\r\n")
	if !strings.HasPrefix(head, "HTTP/1.1 403 ") || !strings.HasSuffix(head, "\r\n\r\n") {
		t.Error("HEAD was not a 403 without a body")
	}
	if f.total() != asked { // config questions count too
		t.Errorf("%d requests were sent", f.total()-asked)
	}
}

// A-HTTP-1, A-SEAL-2: odd requests reach nobody.
func TestOddRequests(t *testing.T) {
	const head = "POST /v1/resolve HTTP/1.1\r\nHost: x\r\n"
	long := strings.Repeat("a", 300)
	r, f := ready(t, "a")
	for name, text := range map[string]string{
		"chunked":            head + "Transfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n",
		"expect continue":    head + "Expect: 100-continue\r\nContent-Length: 24\r\n\r\n",
		"expect other":       head + "Expect: other\r\nContent-Length: 2\r\n\r\n{}",
		"upgrade":            head + "Upgrade: websocket\r\nConnection: Upgrade\r\nContent-Length: 2\r\n\r\n{}",
		"trailer":            head + "Trailer: x\r\nContent-Length: 2\r\n\r\n{}",
		"chunked trailer":    head + "Trailer: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nx: y\r\n\r\n",
		"body on whoami":     "GET /v1/whoami HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\n{}",
		"no length":          head + "\r\n",
		"length 0":           head + "Content-Length: 0\r\n\r\n",
		"too long":           head + "Content-Length: 1048577\r\n\r\n",
		"two lengths":        head + "Content-Length: 2\r\nContent-Length: 3\r\n\r\n{}x",
		"length and chunked": head + "Content-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
		"HTTP/1.0":           "GET /v1/whoami HTTP/1.0\r\nHost: x\r\n\r\n",
		"HTTP/2":             "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
		"two seal keys":      head + sealHeader + ": a\r\n" + sealHeader + ": b\r\nContent-Length: 2\r\n\r\n{}",
		"long seal key":      head + sealHeader + ": " + long + "\r\nContent-Length: 2\r\n\r\n{}",
		"not HTTP":           "hello\r\n\r\n",
		"no host":            "GET /v1/whoami HTTP/1.1\r\n\r\n",
		"big headers":        "GET /v1/whoami HTTP/1.1\r\nHost: x\r\nX: " + strings.Repeat("a", 24<<10) + "\r\n\r\n",
	} {
		start := time.Now()
		got := r.raw("a", text)
		if d := time.Since(start); d > 12*time.Second {
			t.Errorf("%s: took %v", name, d)
		}
		if strings.Contains(got, "100 Continue") || strings.HasPrefix(got, "HTTP/1.1 2") {
			t.Errorf("%s: accepted", name)
		}
	}
	if reqs, _ := f.seen(); len(reqs) != 0 {
		t.Errorf("%d requests were sent", len(reqs))
	}
	r.want(r.ask("a", "POST", "/v1/resolve", "{}", sealHeader+": a", sealHeader+": b"), 400, "REQUEST_REFUSED")
	r.want(r.ask("a", "POST", "/v1/resolve", "{}", sealHeader+": "+long), 400, "REQUEST_REFUSED")
}

// A-HTTP-2, 3: one request per connection; the Host header is ignored.
func TestOneRequestPerConnection(t *testing.T) {
	r, f := ready(t, "a")
	one := "GET /v1/whoami HTTP/1.1\r\nHost: other.example\r\n\r\n"
	got := r.raw("a", one+one)
	if strings.Count(got, "HTTP/1.1 ") != 1 || !strings.Contains(got, "Connection: close") {
		t.Errorf("%d answers", strings.Count(got, "HTTP/1.1 "))
	}
	if reqs, _ := f.seen(); len(reqs) != 1 || reqs[0].Host == "other.example" {
		t.Errorf("%d requests were sent", len(reqs))
	}
}

// A-HTTP-4: a slow body is cut off, and nobody else waits for it.
func TestSlowCaller(t *testing.T) {
	t.Parallel()
	r, f := ready(t, "a")
	c, err := net.Dial("unix", r.p.sock("a"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	start := time.Now()
	fmt.Fprintf(c, "POST /v1/resolve HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\n")
	go func() {
		for range 100 {
			if _, err := c.Write([]byte(" ")); err != nil {
				return
			}
			time.Sleep(time.Second)
		}
	}()
	r.want(r.ask("a", "GET", "/v1/whoami", ""), 200, "")
	c.SetReadDeadline(time.Now().Add(15 * time.Second))
	_, err = io.ReadAll(c)
	if ne, ok := err.(net.Error); ok && ne.Timeout() || time.Since(start) > 12*time.Second {
		t.Errorf("held for %v", time.Since(start))
	}
	if reqs, _ := f.seen(); len(reqs) != 1 {
		t.Errorf("%d requests were sent, want the other caller's", len(reqs))
	}
}

// A-HTTP-5: only these headers of the server's reach a caller.
func TestAnswerHeaders(t *testing.T) {
	r, f := ready(t, "a")
	f.set(func() {
		f.data = func(w http.ResponseWriter, _ *http.Request) {
			for k, v := range map[string]string{"Set-Cookie": "a=b", "Location": "/x", "X-Anything": "y", "Content-Type": "application/json", "Cache-Control": "private", denialHeader: "other"} {
				w.Header().Set(k, v)
			}
			io.WriteString(w, "{}")
		}
	})
	g := r.ask("a", "GET", "/v1/whoami", "")
	r.want(g, 200, "")
	names := slices.Sorted(maps.Keys(g.header)) // Go's reader takes Connection out
	raw := r.raw("a", "GET /v1/whoami HTTP/1.1\r\nHost: x\r\n\r\n")
	if !slices.Equal(names, []string{"Cache-Control", "Content-Length", "Content-Type", "Date"}) || g.header.Get("Cache-Control") != "private" || strings.Count(raw, "\r\nConnection: close\r\n") != 1 {
		t.Errorf("headers %v", names)
	}
	f.set(func() { f.data = func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "{}") } })
	if g := r.ask("a", "GET", "/v1/whoami", ""); g.header.Get("Cache-Control") != "no-store" {
		t.Errorf("cache %q", g.header.Get("Cache-Control"))
	}
}

// T-K-9, A-DOS-3: limits per user and in total.
func TestLimits(t *testing.T) {
	f := newFake(t, "a")
	r := newRig(t)
	r.write(r.p.machine, f.enrolment(testID))
	r.opt.limits = limits{total: 4, perUID: 2}
	r.start(true)
	var held []net.Conn
	for range 2 {
		c, err := net.Dial("unix", r.p.sock("a"))
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, c)
	}
	uid := uint32(os.Getuid())
	count := func() int { r.k.gauge.mu.Lock(); defer r.k.gauge.mu.Unlock(); return r.k.gauge.uid[uid] }
	r.eventually("two counted", func() bool { return count() == 2 })
	for range 3 {
		r.want(r.ask("a", "GET", "/v1/whoami", ""), 503, "BUSY")
	}
	r.want(r.ask("a", "POST", "/v1/resolve", strings.Repeat(" ", 100<<10)), 503, "BUSY")
	held[0].Close()
	r.eventually("one free", func() bool { return count() == 1 })
	r.want(r.ask("a", "GET", "/v1/whoami", ""), 200, "")
	held[1].Close()

	r.eventually("none left", func() bool { return count() == 0 })
	// Far over the limit at once: each is told so, none is just dropped.
	for range 2 {
		c, err := net.Dial("unix", r.p.sock("a"))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
	}
	r.eventually("two counted", func() bool { return count() == 2 })
	var wg sync.WaitGroup
	var told atomic.Int32
	for range 100 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := net.Dial("unix", r.p.sock("a"))
			if err != nil {
				return
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(5 * time.Second))
			buf := make([]byte, 4096) // say nothing, so the slots stay taken
			n, _ := c.Read(buf)
			if strings.Contains(string(buf[:n]), `"BUSY"`) {
				told.Add(1)
			}
			time.Sleep(200 * time.Millisecond)
		}()
	}
	wg.Wait()
	if told.Load() != 100 {
		t.Errorf("%d of 100 were told", told.Load())
	}

	g := newGauge(limits{total: 4, perUID: 2})
	ok := []bool{g.take(1), g.take(1), g.take(1), g.take(2), g.take(2), g.take(3)}
	if !slices.Equal(ok, []bool{true, true, false, true, true, false}) {
		t.Errorf("counter %v", ok)
	}
	for _, u := range []uint32{1, 1, 2, 2} {
		g.give(u)
	}
	if g.total != 0 || len(g.uid) != 0 || !g.take(3) {
		t.Error("the counter does not come back to nothing")
	}
}

// T-K-10: whatever goes wrong with the server, a caller gets one whole answer.
func TestServerFailures(t *testing.T) {
	redirected := 0
	elsewhere := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { redirected++ }))
	defer elsewhere.Close()
	hijack := func(text string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			c, _, _ := w.(http.Hijacker).Hijack()
			io.WriteString(c, text)
			c.Close()
		}
	}
	for name, h := range map[string]http.HandlerFunc{
		"closes": hijack(""),
		"redirect": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", elsewhere.URL)
			w.WriteHeader(302)
		},
		"gzip": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Encoding", "gzip")
			io.WriteString(w, "x")
		},
		"9 MiB": func(w http.ResponseWriter, _ *http.Request) { w.Write(make([]byte, 9<<20)) },
		"9 MiB, chunked": func(w http.ResponseWriter, _ *http.Request) {
			for range 9 {
				w.Write(make([]byte, 1<<20))
				w.(http.Flusher).Flush()
			}
		},
		"short":    hijack("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n0123456789"),
		"cut off":  hijack("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n01234\r\n"),
		"nonsense": hijack("hello\r\n\r\n"),
	} {
		r, f := ready(t, "a")
		f.set(func() { f.data = h })
		g := r.ask("a", "GET", "/v1/whoami", "")
		r.want(g, 504, "NO_ANSWER")
		if name == "closes" {
			r.want(r.ask("a", "POST", "/v1/resolve", oneRef), 504, "ANSWER_LOST")
			r.want(r.ask("a", "POST", "/v1/access-requests", `{"paths":["app/x"],"reason":"job"}`), 504, "ANSWER_LOST")
		}
		if g.header.Get("Content-Length") != fmt.Sprint(len(g.body)) || !json.Valid([]byte(g.body)) {
			t.Errorf("%s: not one whole answer", name)
		}
		if !strings.Contains(r.logs.String(), fmt.Sprintf("socket a uid %d: NO_ANSWER", os.Getuid())) {
			t.Errorf("%s: not logged", name)
		}
	}
	if redirected != 0 {
		t.Error("a redirect was followed")
	}

	// No connection: refused, or a certificate from somebody else.
	r, f := ready(t, "a")
	other := f.enrolment(testID)
	other.CAPEM = newOtherCA(t)
	r.write(r.p.machine, other)
	r.reload()
	r.want(r.ask("a", "GET", "/v1/whoami", ""), 502, "SERVER_UNREACHABLE")
	if reqs, _ := f.seen(); len(reqs) != 0 {
		t.Error("a request was sent to a server whose certificate is not the enrolled CA's")
	}
	r, f = ready(t, "a")
	f.ts.CloseClientConnections()
	f.ts.Close()
	r.eventually("unreachable", func() bool { return r.ask("a", "GET", "/v1/whoami", "").code() == "SERVER_UNREACHABLE" })
}

// T-K-11, A-INFO-1: every refusal by the gate looks the same to a caller.
func TestGateRefusals(t *testing.T) {
	const ref = "a1b2c3d4"
	var first string
	for _, c := range []struct {
		status int
		code   string
	}{{403, "MACHINE_ADDRESS"}, {403, "IDENTITY_CHANGED"}, {401, "MACHINE_UNKNOWN"}, {403, "MACHINE_NOT_CONFIRMED"}, {429, "MACHINE_RATE_LIMITED"},
		{400, "CALLER_FACTS_INVALID"}, {400, "MACHINE_TLS_REQUIRED"}, {403, "SOME_FUTURE_CODE"}} {
		r, f := ready(t, "a")
		f.set(func() { f.data = gate(c.status, c.code, ref) })
		g := r.ask("a", "POST", "/v1/resolve", oneRef)
		r.want(g, 503, "NOT_SET_UP")
		if !strings.Contains(g.body, textNotSetUp+" (ref "+ref+")") || strings.Contains(g.body, c.code) || strings.Contains(g.body, "DETAIL") || g.header.Get(denialHeader) != "" {
			t.Errorf("%s: the caller learns too much, or no ref", c.code)
		}
		if first == "" {
			first = g.body
		}
		if g.body != first {
			t.Errorf("%s: differs from the others", c.code)
		}
		logged := c.code
		if c.code == "SOME_FUTURE_CODE" {
			logged = "(no known code)"
		}
		if !strings.Contains(r.logs.String(), logged+" ref "+ref) {
			t.Errorf("%s: not in the log", c.code)
		}
	}
	r, f := ready(t, "a")
	f.set(func() { f.data = gate(403, "NOT_RECOGNIZED", ref) })
	g := r.ask("a", "GET", "/v1/whoami", "")
	if r.want(g, 403, "NOT_RECOGNIZED"); !strings.Contains(g.body, "Nothing was read. Ask your human to allow it. (ref "+ref+")") {
		t.Error("the text")
	}
	f.set(func() { f.data = gate(403, "OPERATION_NOT_AVAILABLE", ref) })
	r.want(r.ask("a", "GET", "/v1/whoami", ""), 403, "OPERATION_NOT_AVAILABLE")
	// A ref that is not one is not passed on.
	f.set(func() { f.data = gate(403, "NOT_RECOGNIZED", "x\u202ey 1234") })
	if g := r.ask("a", "GET", "/v1/whoami", ""); strings.Contains(g.body, "ref") {
		t.Error("a bad ref reached the caller")
	}
}

// A-INFO-2: a socket the server dropped and one it never had, served from a
// stale cache, look alike.
func TestDroppedAndUnknownSocketLookAlike(t *testing.T) {
	f := newFake(t, "dropped")
	r := newRig(t)
	r.write(r.p.machine, f.enrolment(testID))
	r.start(true) // "dropped" was the server's once
	r.cancel()
	r.cache(testID, "dropped", "never")
	r.start(false)
	f.set(func() { f.data = gate(403, "NOT_RECOGNIZED", "a1b2c3d4") })
	if a, b := r.ask("dropped", "GET", "/v1/whoami", ""), r.ask("never", "GET", "/v1/whoami", ""); a.body != b.body || a.status != b.status || a.code() != "NOT_RECOGNIZED" {
		t.Error("they differ")
	}
}

// T-K-12: what a handler answered goes through untouched.
func TestHandlerAnswersPassThrough(t *testing.T) {
	r, f := ready(t, "a")
	for name, c := range map[string]struct {
		status int
		body   string
	}{
		"resolve":  {200, `{"values":{},"errors":{"phoenix://a/b":"x"},"error_codes":{"phoenix://a/b":{"code":"ACL_DENIED"},"phoenix://c/d":{"code":"IDENTITY_CHANGED"}}}` + "\n"},
		"seal":     {400, `{"error":"seal key does not match registered key"}` + "\n"},
		"swapped":  {403, `{"code":"IDENTITY_CHANGED","detail":"d"}` + "\n"},
		"not json": {500, "oops"},
	} {
		f.set(func() {
			f.data = func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(c.status); io.WriteString(w, c.body) }
		})
		if g := r.ask("a", "POST", "/v1/resolve", oneRef); g.status != c.status || g.body != c.body || g.header.Get(denialHeader) != "" {
			t.Errorf("%s: %d, %d bytes", name, g.status, len(g.body))
		}
	}
	// The same bytes with the marker are the gate's.
	const same = `{"code":"IDENTITY_CHANGED","detail":"d"}` + "\n"
	for _, marked := range []bool{false, true} {
		f.set(func() {
			f.data = func(w http.ResponseWriter, _ *http.Request) {
				if marked {
					w.Header().Set(denialHeader, denialOrigin)
				}
				w.WriteHeader(403)
				io.WriteString(w, same)
			}
		})
		g := r.ask("a", "POST", "/v1/resolve", oneRef)
		if (g.body == same) == marked || (g.code() == "NOT_SET_UP") != marked || g.header.Get(denialHeader) != "" {
			t.Errorf("marked %v: %d %s", marked, g.status, g.code())
		}
	}
}

// T-K-14: a caller that goes away ends its request at the server.
func TestCallerGoesAway(t *testing.T) {
	for name, text := range map[string]string{
		"whoami": "GET /v1/whoami HTTP/1.1\r\nHost: x\r\n\r\n", "resolve": "POST /v1/resolve HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\n{}",
	} {
		r, f := ready(t, "a")
		gone := make(chan struct{})
		f.set(func() {
			f.data = func(_ http.ResponseWriter, req *http.Request) {
				select {
				case <-req.Context().Done():
					close(gone)
				case <-time.After(8 * time.Second):
				}
			}
		})
		c, err := net.Dial("unix", r.p.sock("a"))
		if err != nil {
			t.Fatal(err)
		}
		io.WriteString(c, text)
		r.eventually("under way", func() bool { reqs, _ := f.seen(); return len(reqs) == 1 })
		c.Close()
		select {
		case <-gone:
		case <-time.After(5 * time.Second):
			t.Errorf("%s: the request carried on", name)
		}
	}
}

// A server that thinks longer than the read timeout is still waited for.
func TestSlowServer(t *testing.T) {
	t.Parallel()
	r, f := ready(t, "a")
	f.set(func() {
		f.data = func(w http.ResponseWriter, _ *http.Request) {
			time.Sleep(callerTimeout + time.Second)
			io.WriteString(w, "{}")
		}
	})
	var wg sync.WaitGroup
	for _, c := range [][3]string{{"GET", "/v1/whoami", ""}, {"POST", "/v1/resolve", oneRef}} {
		wg.Add(1)
		go func() { defer wg.Done(); r.want(r.ask("a", c[0], c[1], c[2]), 200, "") }()
	}
	wg.Wait()
}

// T-K-15: a caller that never reads is dropped; others are served meanwhile.
func TestCallerNeverReads(t *testing.T) {
	t.Parallel()
	r, f := ready(t, "a")
	f.set(func() {
		f.data = func(w http.ResponseWriter, req *http.Request) {
			if req.Method == "POST" {
				w.Write(make([]byte, 4<<20))
			}
		}
	})
	c, err := net.Dial("unix", r.p.sock("a"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fmt.Fprintf(c, "POST /v1/resolve HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\n{}")
	r.eventually("under way", func() bool { reqs, _ := f.seen(); return len(reqs) == 1 })
	r.want(r.ask("a", "GET", "/v1/whoami", ""), 200, "")
	uid := uint32(os.Getuid())
	start := time.Now()
	for time.Since(start) < 12*time.Second {
		r.k.gauge.mu.Lock()
		n := r.k.gauge.uid[uid]
		r.k.gauge.mu.Unlock()
		if n == 0 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Error("the connection is still open")
}

// A-DOS-2: many callers when the machine was removed: no more requests than
// were already admitted.
func TestManyCallersAfterRemoval(t *testing.T) {
	r, f := ready(t, "a")
	f.set(func() { f.data, f.config = gate(401, "MACHINE_UNKNOWN", ""), gate(401, "MACHINE_UNKNOWN", "") })
	var wg sync.WaitGroup
	for range 500 {
		wg.Add(1)
		go func() { defer wg.Done(); r.raw1("a") }()
	}
	wg.Wait()
	if reqs, _ := f.seen(); len(reqs) == 0 || len(reqs) > defaultLimits.total {
		t.Errorf("%d requests were sent, want 1 to %d", len(reqs), defaultLimits.total)
	}
}

// T-K-21: the log of a good request and of every kind of failure holds no
// secret, and nothing the server said in its own words, whatever it looks like.
// Run as a program, so that this is everything it writes anywhere.
func TestLogHoldsNothing(t *testing.T) {
	f := newFake(t, "a")
	m := f.enrolment(testID)
	r := newRig(t)
	r.write(r.p.machine, m)
	c := program("run", "--poll-interval", "1h", "--machine-file", r.p.machine, "--state-dir", r.p.state, "--strict-paths=false")
	c.Stdout, c.Stderr = r.logs, r.logs
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	defer c.Process.Kill()
	r.eventually("served", func() bool { return r.raw1("a") != "" })
	reload := func() {
		n := f.total()
		c.Process.Signal(syscall.SIGHUP)
		r.eventually("asked again", func() bool { return f.total() > n })
	}
	const value, seal, shout = "dummy-value-1", "c2VhbC1rZXk=", "DUMMYVALUE"
	hijack := func(text string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			c, _, _ := w.(http.Hijacker).Hijack()
			io.WriteString(c, text)
			c.Close()
		}
	}
	for _, h := range []http.HandlerFunc{
		func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintf(w, `{"values":{"phoenix://a/b":%q}}`, value) },
		func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(400)
			fmt.Fprintf(w, `{"error":%q,"code":%q}`, value, value)
		},
		gate(403, "NOT_RECOGNIZED", "a1b2c3d4"), gate(403, value, value),
		func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Encoding", "gzip")
			fmt.Fprint(w, value)
		},
		func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(403)
			fmt.Fprintf(w, `{"code":%q,"ref":%q}`, shout, shout)
		},
		gate(403, shout, shout), gate(403, "MACHINE_ADDRESS", value), gate(429, "MACHINE_RATE_LIMITED", ""), gate(400, "CALLER_FACTS_INVALID", ""),
		func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", "https://"+value+"/")
			w.WriteHeader(302)
		},
		hijack(""), hijack(value + " " + shout + "\r\n\r\n"), hijack("HTTP/1.1 200 OK\r\n" + value + "\r\n\r\n"),
		hijack("HTTP/1.1 " + value + "\r\n\r\n"), hijack("HTTP/1.1 200 OK\r\nContent-Length: " + value + "\r\n\r\n"), hijack("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n" + value),
		func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte(strings.Repeat(value, 1<<20))) },
	} {
		f.set(func() { f.data = h })
		if n := f.total(); r.ask("a", "POST", "/v1/resolve", oneRef, sealHeader+": "+seal).status == 0 || f.total() == n {
			t.Error("a request was not passed on")
		}
		f.set(func() { f.config = h })
		reload()
		f.set(func() { f.config = nil })
		reload()
	}
	r.raw("a", "POST /v1/resolve HTTP/1.1\r\nHost: x\r\n"+sealHeader+": "+seal+"\r\nBad Header\r\n\r\n")
	f.ts.Close()
	r.ask("a", "POST", "/v1/resolve", oneRef, sealHeader+": "+seal)
	c.Process.Signal(syscall.SIGTERM)
	if err := c.Wait(); err != nil {
		t.Error(err)
	}
	for _, s := range []string{value, seal, shout, m.Key, m.Key[len(m.Key)-43:], "phoenix://a/b", oneRef} {
		if strings.Contains(r.logs.String(), s) {
			t.Error("the log holds something it must not")
		}
	}
	if r.logs.String() == "" {
		t.Error("nothing was logged, so this proved nothing")
	}
}
