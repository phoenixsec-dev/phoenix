package webpush

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	push "github.com/SherClockHolmes/webpush-go"
)

const origin = "https://dashboard.example.org"

// fixture uses an isolated identity and a synthetic subscription.
func fixture(t *testing.T) (*Service, Edit, *ecdh.PrivateKey) {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "push.json"))
	if err != nil {
		t.Fatal(err)
	}
	// Stop workers so tests can drive attempts deterministically.
	s.Close()
	if s.Setup(origin, "mailto:ops@example.org") == nil {
		t.Fatal("accepted mailto prefix")
	}
	if err := s.Setup(origin, "ops@example.org"); err != nil {
		t.Fatal(err)
	}
	key, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal("key generation failed")
	}
	auth := make([]byte, 16)
	rand.Read(auth)
	sub := Subscription{Endpoint: "https://fcm.googleapis.com/fcm/send/" + rand.Text(), Keys: push.Keys{Auth: base64.RawURLEncoding.EncodeToString(auth), P256dh: base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())}}
	v, _ := s.View(origin, sub)
	e := Edit{Origin: origin, Action: "enroll", Name: "Phone", Sub: sub, Revision: v.Revision, Preferences: Preferences{Requests: true}}
	id, err := s.Apply(e)
	if err != nil {
		t.Fatal(err)
	}
	v, _ = s.View(origin, sub)
	e.Revision, e.ID = v.Revision, id
	return s, e, key
}

// TestPrivateState exercises restart, possession, revision and file protection.
func TestPrivateState(t *testing.T) {
	s, e, _ := fixture(t)
	restored, err := Open(s.path)
	if err != nil {
		t.Fatal(err)
	}
	restored.Close()
	if _, err = restored.View("https://other.example.org", e.Sub); err == nil {
		t.Fatal("cross origin")
	}
	v, err := restored.View(origin, e.Sub)
	if err != nil || v.Current != e.ID || v.Public != s.current.Load().Public {
		t.Fatal("lost identity")
	}
	b, _ := json.Marshal(v)
	for _, secret := range []string{e.Sub.Endpoint, e.Sub.Keys.Auth, e.Sub.Keys.P256dh, s.current.Load().Private} {
		if bytes.Contains(b, []byte(secret)) {
			t.Fatal("private material in view")
		}
	}
	if _, err = s.Apply(e); err == nil {
		t.Fatal("duplicate enrollment")
	}
	bad := e
	bad.Action = "update"
	bad.Sub.Keys.Auth = ""
	if _, err = s.Apply(bad); err == nil {
		t.Fatal("unproven edit")
	}
	e.Action = "remove"
	e.Sub = Subscription{}
	if _, err = s.Apply(e); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Apply(bad); err != ErrStale {
		t.Fatal("stale edit")
	}
	if err = os.Chmod(s.path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err = load(s.path); err != ErrState {
		t.Fatal("unsafe permissions")
	}
}

// TestProviderBoundary checks the subscription and DNS allowlists separately.
func TestProviderBoundary(t *testing.T) {
	for _, path := range []string{"fcm.googleapis.com/fcm/send/x:y", "web.push.apple.com/xyz", "updates.push.services.mozilla.com/wpush/v2/abc"} {
		if !endpointOK("https://" + path) {
			t.Fatal("supported endpoint rejected")
		}
		for _, bad := range []string{"http://" + path, "https://user@" + path, "https://" + path + "?x", "https://" + path + "#", "https://" + path + "/..", "https://" + strings.Replace(path, "/", "%.evil/", 1), "https://" + strings.Replace(path, "/", ":8443/", 1)} {
			if endpointOK(bad) {
				t.Fatal("unsafe endpoint")
			}
		}
	}
	for _, ip := range []string{"::1", "::ffff:127.0.0.1", "169.254.169.254", "10.1.2.3", "192.168.1.1", "100.64.0.1", "2001:db8::1", "2002:7f00:1::1", "64:ff9b::7f00:1", "fc00::1", "fe80::1"} {
		if publicIP(netip.MustParseAddr(ip)) {
			t.Fatal("special IP allowed")
		}
	}
	for _, ip := range []string{"8.8.8.8", "2606:4700:4700::1111"} {
		if !publicIP(netip.MustParseAddr(ip)) {
			t.Fatal("public IP blocked")
		}
	}
	c := providerClient()
	if c.Transport.(*http.Transport).Proxy != nil || c.CheckRedirect(nil, nil) != http.ErrUseLastResponse {
		t.Fatal("proxy or redirect enabled")
	}
}

// receive is the synthetic browser side of one RFC 8291 record, using
// standard-library primitives only. Production encryption is library-only.
func receive(t *testing.T, body []byte, key *ecdh.PrivateKey, sub Subscription) []byte {
	t.Helper()
	if len(body) != 4096 || body[20] != 65 {
		t.Fatal("bad framing")
	}
	server, err := ecdh.P256().NewPublicKey(body[21:86])
	if err != nil {
		t.Fatal("bad ephemeral key")
	}
	shared, err := key.ECDH(server)
	if err != nil {
		t.Fatal("agreement failed")
	}
	info := "WebPush: info\x00" + string(key.PublicKey().Bytes()) + string(server.Bytes())
	ikm, _ := hkdf.Key(sha256.New, shared, decode(sub.Keys.Auth), info, 32)
	cek, _ := hkdf.Key(sha256.New, ikm, body[:16], "Content-Encoding: aes128gcm\x00", 16)
	nonce, _ := hkdf.Key(sha256.New, ikm, body[:16], "Content-Encoding: nonce\x00", 12)
	block, _ := aes.NewCipher(cek)
	aead, _ := cipher.NewGCM(block)
	data, err := aead.Open(nil, nonce, body[86:], nil)
	if err != nil {
		t.Fatal("cannot decrypt")
	}
	return bytes.TrimSuffix(bytes.TrimRight(data, "\x00"), []byte{2})
}

type localProvider struct{ *httptest.Server }

// Do redirects only the test transport to loopback, keeping the VAPID audience.
func (p localProvider) Do(r *http.Request) (*http.Response, error) {
	r.URL, _ = url.Parse(p.URL)
	return p.Client().Do(r)
}

// TestEncryptedDelivery checks the real wire format over isolated HTTPS.
func TestEncryptedDelivery(t *testing.T) {
	s, e, key := fixture(t)
	var body []byte
	var header http.Header
	provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ = io.ReadAll(r.Body)
		header = r.Header.Clone()
		w.WriteHeader(201)
	}))
	defer provider.Close()
	s.client = localProvider{provider}
	event := Event{Action: Login, ID: "req_" + strings.Repeat("1", 32), Agent: "Courier", Expiry: time.Now().Add(time.Minute), Pending: func() bool { return true }}
	if !s.Notify(event) {
		t.Fatal("not queued")
	}
	s.deliver(t.Context(), <-s.queue)
	provider.Close()
	if header.Get("Content-Encoding") != "aes128gcm" || header.Get("Urgency") != "high" || header.Get("TTL") == "" || header.Get("TTL") == "0" {
		t.Fatal("bad delivery headers")
	}
	jwt := strings.Split(header.Get("Authorization"), ".")
	if len(jwt) < 3 || !bytes.Contains(decode(jwt[1]), []byte(`"sub":"mailto:ops@example.org"`)) || !bytes.Contains(decode(jwt[1]), []byte(`"aud":"https://fcm.googleapis.com"`)) {
		t.Fatal("invalid VAPID claims")
	}
	got := receive(t, body, key, e.Sub)
	if string(got) != `{"kind":"request","id":"`+event.ID+`"}` {
		t.Fatal("generic preview leaked details")
	}
	if !bytes.Contains(event.payload(true), []byte(`"agent":"Courier"`)) {
		t.Fatal("detailed preview missing")
	}
	event.Agent = "host.example.org/path"
	if bytes.Contains(event.payload(true), []byte("agent")) {
		t.Fatal("unsafe label")
	}
}

type fakeClient func(*http.Request) (*http.Response, error)

// Do captures traffic without using the network.
func (f fakeClient) Do(r *http.Request) (*http.Response, error) { return f(r) }

// TestRetryAndRevoke verifies that queued sends never revive removed devices.
func TestRetryAndRevoke(t *testing.T) {
	s, e, _ := fixture(t)
	calls := 0
	s.client = fakeClient(func(r *http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 503, Body: http.NoBody}, nil
	})
	event := Event{Action: Access, ID: "req_" + strings.Repeat("a", 32), Expiry: time.Now().Add(time.Minute), Pending: func() bool { return calls == 0 }}
	if s.Notify(Event{Action: Passkey}) || !s.Notify(event) {
		t.Fatal("wrong defaults")
	}
	s.deliver(context.Background(), <-s.queue)
	if calls != 1 {
		t.Fatal("retried answered request")
	}
	event.Pending = func() bool { return true }
	event.Expiry = time.Now()
	if s.Notify(event) {
		t.Fatal("queued expired request")
	}
	e.Action = "test"
	if _, err := s.Apply(e); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Apply(e); err != ErrBusy {
		t.Fatal("no test limit")
	}
	e.Action = "remove"
	if _, err := s.Apply(e); err != nil {
		t.Fatal(err)
	}
	s.deliver(t.Context(), <-s.queue)
	if calls != 1 {
		t.Fatal("sent after revoke")
	}
}

// TestRetirement distinguishes provider failures from permanently gone devices.
func TestRetirement(t *testing.T) {
	s, e, _ := fixture(t)
	status := 429
	calls := 0
	s.client = fakeClient(func(r *http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: status, Header: http.Header{"Retry-After": {"90"}}, Body: http.NoBody}, nil
	})
	e.Action = "update"
	e.Security = true
	if _, err := s.Apply(e); err != nil {
		t.Fatal(err)
	}
	for _, code := range []int{429, 403, 410} {
		status = code
		if !s.Notify(Event{Action: Setting}) {
			t.Fatal("dropped active device")
		}
		s.deliver(t.Context(), <-s.queue)
	}
	st, err := load(s.path)
	if calls != 3 || err != nil || len(st.Devices) != 0 {
		t.Fatal("retry or retirement failed")
	}
}

// TestPushCorruption never silently replaces the server key.
func TestPushCorruption(t *testing.T) {
	s, e, _ := fixture(t)
	st := *s.current.Load()
	st.Public = e.Sub.Keys.P256dh
	data, _ := json.Marshal(st)
	if err := os.WriteFile(s.path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := load(s.path); err != ErrState {
		t.Fatal("accepted mismatched signing pair")
	}
	e.Action = "remove"
	if _, err := s.Apply(e); err != ErrState || s.Enabled(true) {
		t.Fatal("did not pause on corruption")
	}
}

// TestFirstSendRetirement keeps a safe explanation after the device is gone.
func TestFirstSendRetirement(t *testing.T) {
	for _, code := range []int{404, 410} {
		s, e, _ := fixture(t)
		e.Action = "update"
		e.Security = true
		if _, err := s.Apply(e); err != nil {
			t.Fatal(err)
		}
		s.client = fakeClient(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: code, Body: http.NoBody}, nil
		})
		if !s.Notify(Event{Action: Setting}) {
			t.Fatal("first send not queued")
		}
		s.deliver(t.Context(), <-s.queue)
		v, err := s.View(origin, e.Sub)
		if err != nil || v.Current != "" || len(v.Devices) != 0 || !strings.Contains(v.Retired, "HTTP "+strconv.Itoa(code)) || !strings.Contains(v.Retired, "sending TTL") {
			t.Fatal("retirement missing")
		}
		for _, private := range []string{e.Name, e.ID, e.Sub.Endpoint, e.Sub.Keys.Auth, e.Sub.Keys.P256dh} {
			if strings.Contains(v.Retired, private) {
				t.Fatal("private retirement data")
			}
		}
		if _, err := s.Apply(e); err != ErrStale {
			t.Fatal("stale save revived retired entry")
		}
		e.Action = "enroll"
		e.Revision = v.Revision
		if _, err := s.Apply(e); err != nil {
			t.Fatal(err)
		}
		v, _ = s.View(origin, e.Sub)
		if v.Current == "" || v.Current == e.ID || !v.Devices[0].Security || v.Devices[0].Details || v.Devices[0].Status != "" {
			t.Fatal("reconnect inherited old status or lost choices")
		}
	}
}

// TestLateProviderResponse races an in-flight test with revocation and reuse.
func TestLateProviderResponse(t *testing.T) {
	s, e, _ := fixture(t)
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	s.client = fakeClient(func(*http.Request) (*http.Response, error) {
		close(entered)
		<-release
		return &http.Response{StatusCode: 410, Body: http.NoBody}, nil
	})
	e.Action = "test"
	if _, err := s.Apply(e); err != nil {
		t.Fatal(err)
	}
	go func() { defer close(done); s.deliver(t.Context(), <-s.queue) }()
	<-entered
	e.Action = "remove"
	if _, err := s.Apply(e); err != nil {
		t.Fatal(err)
	}
	v, _ := s.View(origin, e.Sub)
	e.Action = "enroll"
	e.Revision = v.Revision
	id, err := s.Apply(e)
	if err != nil {
		t.Fatal(err)
	}
	close(release)
	<-done
	v, _ = s.View(origin, e.Sub)
	if v.Current != id || v.Retired != "" || v.Devices[0].Status != "" {
		t.Fatal("stale result affected replacement")
	}
}

// TestDeliveryHistory checks enqueue order, bounds and redaction on errors.
func TestDeliveryHistory(t *testing.T) {
	s, e, _ := fixture(t)
	event := Event{Action: Access, Agent: "Courier", ID: "req_" + strings.Repeat("a", 32), Expiry: time.Now().Add(time.Hour), Pending: func() bool { return true }}
	for range 7 {
		s.Notify(event)
	}
	first, second := <-s.queue, <-s.queue
	s.client = fakeClient(func(*http.Request) (*http.Response, error) { return nil, errors.New(e.Sub.Endpoint) })
	s.deliver(t.Context(), second)
	s.client = fakeClient(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 201, Body: http.NoBody}, nil
	})
	s.deliver(t.Context(), first)
	v, _ := s.View(origin, e.Sub)
	recent := v.Devices[0].Recent
	if len(recent) != 6 || strings.Count(recent[5], "No response") != 2 || !strings.HasSuffix(v.Devices[0].Status, "High queued") {
		t.Fatal("history order, retry or bound")
	}
	data, _ := os.ReadFile(s.path)
	if bytes.Contains(data, []byte("queued")) {
		t.Fatal("persisted diagnostics")
	}
	for _, sensitive := range []string{event.Agent, event.ID, e.Sub.Endpoint, e.Sub.Keys.Auth, e.ID} {
		if strings.Contains(strings.Join(recent, ""), sensitive) {
			t.Fatal("diagnostic leak")
		}
	}
}

// TestConcurrentPreferences lets only one writer save the viewed revision.
func TestConcurrentPreferences(t *testing.T) {
	s, e, _ := fixture(t)
	event := Event{Action: Access, ID: "req_" + strings.Repeat("a", 32), Expiry: time.Now().Add(time.Hour), Pending: func() bool { return true }}
	s.Notify(event)
	e.Action = "update"
	e.Security, e.Requests = true, false
	results := make(chan error, 2)
	for range 2 {
		go func() { _, err := s.Apply(e); results <- err }()
	}
	a, b := <-results, <-results
	if !(a == nil && b == ErrStale || b == nil && a == ErrStale) {
		t.Fatal("lost concurrent save")
	}
	s.client = fakeClient(func(*http.Request) (*http.Response, error) { t.Fatal("sent after opt-out"); return nil, nil })
	s.deliver(t.Context(), <-s.queue)
	v, _ := s.View(origin, e.Sub)
	if !strings.Contains(v.Devices[0].Status, "disabled") || s.Enabled(true) || !s.Enabled(false) {
		t.Fatal("stale preference")
	}
}
