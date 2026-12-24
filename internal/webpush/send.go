package webpush

import (
	"context"
	"crypto/rand"
	"encoding/json"
	jitter "math/rand/v2"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"sync"
	"time"

	push "github.com/SherClockHolmes/webpush-go"
)

// Action is independent of the webhook body and human-readable audit text.
type Action string

const (
	Access  Action = "access"
	Login   Action = "ssh"
	Change  Action = "change"
	Applied Action = "applied"
	Passkey Action = "passkey"
	Setting Action = "setting"
	Reveal  Action = "reveal"
	Test    Action = "test"
)

// Event is created only after the relevant operator switches admit it.
type Event struct {
	Action    Action
	Agent, ID string
	Expiry    time.Time
	Pending   func() bool
}

type job struct {
	device string
	event  Event
	trace  *delivery
}

var requestID = regexp.MustCompile(`^req_[0-9a-f]{32}$`)
var changeID = regexp.MustCompile(`^chr_[0-9a-f]{32}$`)

// requests distinguishes alerts waiting for an answer from security notices.
func (e Event) requests() bool { return e.Action == Access || e.Action == Login || e.Action == Change }

// accepts rechecks device opt-ins even for queued messages.
func (d device) accepts(e Event) bool {
	if e.requests() {
		return d.Requests
	}
	return e.Action == Test || d.Security
}

// payload is the complete lock-screen contract. No sender-supplied body or URL.
func (e Event) payload(details bool) []byte {
	msg := struct {
		Kind   string `json:"kind"`
		ID     string `json:"id"`
		Action Action `json:"action,omitempty"`
		Agent  string `json:"agent,omitempty"`
	}{Kind: "security", ID: e.ID}
	if e.requests() {
		msg.Kind = "request"
	} else if e.Action == Test {
		msg.Kind = "test"
	}
	if details {
		msg.Action = e.Action
		if e.requests() && label.MatchString(e.Agent) {
			msg.Agent = e.Agent
		}
	}
	b, _ := json.Marshal(msg)
	return b[:len(b):len(b)] // v1.4.0 appends padding to its argument
}

// Enabled reports active destinations of one class, without any device data.
func (s *Service) Enabled(requests bool) bool {
	if s == nil {
		return false
	}
	st := s.current.Load()
	return st != nil && slices.ContainsFunc(st.Devices, func(d device) bool {
		if requests {
			return d.Requests
		}
		return d.Security
	})
}

// Notify queues one job per eligible device, without waiting on a provider.
// A false result means no alert was queued or some devices missed it.
func (s *Service) Notify(e Event) bool {
	if s == nil {
		return false
	}
	st := s.current.Load()
	if st == nil || len(st.Devices) == 0 {
		return false
	}
	switch e.Action {
	case Access, Login:
		if !requestID.MatchString(e.ID) {
			return false
		}
	case Change:
		if !changeID.MatchString(e.ID) {
			return false
		}
	case Applied, Passkey, Setting, Reveal:
		e.ID = rand.Text()
		e.Agent = ""
		e.Expiry = time.Now().Add(5 * time.Minute)
	default:
		return false
	}
	if e.requests() && (e.Pending == nil || time.Until(e.Expiry) < time.Second) {
		return false
	}
	any, all := false, true
	for _, d := range st.Devices {
		if d.accepts(e) {
			any = true
			if !s.offer(d, e) {
				all = false
			}
		}
	}
	return any && all
}

// offer drops excess work instead of holding up an access decision.
func (s *Service) offer(d device, e Event) bool {
	kind := "Normal"
	if e.requests() {
		kind = "High"
	} else if e.Action == Test {
		kind = "Test"
	}
	trace := d.history.begin(kind)
	j := job{d.ID, e, trace}
	select {
	case s.queue <- j:
		return true
	default:
		trace.add("queue full, skipped")
		return false
	}
}

// run owns no session and stops when the server shuts down.
func (s *Service) run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case j := <-s.queue:
			s.deliver(ctx, j)
		}
	}
}

// deliver checks revocation, preference changes and request expiry before each send.
func (s *Service) deliver(ctx context.Context, j job) {
	e := j.event
	for attempt := 0; attempt < 2; attempt++ {
		if ctx.Err() != nil || e.Pending != nil && !e.Pending() {
			j.trace.add("no longer pending, skipped")
			return
		}
		st := s.current.Load()
		if st == nil {
			return
		}
		i := slices.IndexFunc(st.Devices, func(d device) bool { return d.ID == j.device })
		if i < 0 {
			return
		}
		d := st.Devices[i]
		if !d.accepts(e) || !endpointOK(d.Sub.Endpoint) {
			j.trace.add("disabled, skipped")
			return
		}
		ttl := min(86400, int(time.Until(e.Expiry)/time.Second))
		if ttl <= 0 {
			j.trace.add("expired, skipped")
			return
		}
		urgency := push.UrgencyNormal
		if e.requests() {
			urgency = push.UrgencyHigh
		}
		deadline, cancel := context.WithDeadline(ctx, minTime(e.Expiry, time.Now().Add(5*time.Second)))
		j.trace.add("sending TTL " + strconv.Itoa(ttl) + "s")
		resp, err := push.SendNotificationWithContext(deadline, e.payload(d.Details), &d.Sub, &push.Options{
			HTTPClient: s.client, Subscriber: st.Contact, VAPIDPrivateKey: st.Private, VAPIDPublicKey: st.Public, TTL: ttl, Urgency: urgency,
		})
		code, retry := 0, ""
		if err == nil {
			code, retry = resp.StatusCode, resp.Header.Get("Retry-After")
			// Connections are never reused. Do not wait on a provider error body.
			resp.Body.Close()
		}
		cancel() // discard errors entirely: they may contain the endpoint
		j.trace.add(outcome(code))
		if attempt == 0 && (code == 0 || code == 408 || code == 429 || code >= 500) {
			wait := retryDelay(retry)
			if wait <= 5*time.Second && time.Until(e.Expiry) > wait+time.Second {
				select {
				case <-ctx.Done():
					return
				case <-time.After(wait):
					continue
				}
			}
		}
		if code == 404 || code == 410 {
			s.retire(d.ID, j.trace)
		}
		return
	}
}

// minTime keeps an attempt within the request lifetime.
func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// retryDelay honors the provider's lower bound, skipping long delays entirely.
func retryDelay(header string) time.Duration {
	delay := time.Duration(250+jitter.IntN(500)) * time.Millisecond
	if header == "" {
		return delay
	}
	if n, err := strconv.ParseUint(header, 10, 32); err == nil {
		return delay + time.Duration(n)*time.Second
	}
	if at, err := http.ParseTime(header); err == nil {
		return delay + max(0, time.Until(at))
	}
	return time.Minute
}

// retire removes only this enrollment. An old response cannot remove a
// replacement, even if the browser gave it the very same endpoint.
func (s *Service) retire(id string, trace *delivery) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.current.Load()
	if st == nil {
		return
	}
	i := slices.IndexFunc(st.Devices, func(d device) bool { return d.ID == id })
	if i < 0 {
		return
	}
	next := *st
	next.Devices = slices.Delete(slices.Clone(st.Devices), i, i+1)
	if s.save(next) == nil {
		s.retired = trace.text()
	}
}

// outcome admits only the HTTP code and fixed text, never provider data.
func outcome(code int) string {
	if code == 0 {
		return "No response. Check connectivity."
	}
	prefix := "HTTP " + strconv.Itoa(code) + " "
	switch {
	case code == 404 || code == 410:
		return prefix + "Subscription gone. Disconnect and enable again on that device."
	case code >= 200 && code < 300:
		return prefix + "Accepted by provider. Check the device."
	case code == 401 || code == 403:
		return prefix + "Signing rejected. Check clock, contact and keys."
	default:
		return prefix + "Delivery failed. Check connectivity or reconnect."
	}
}

// history keeps the last six jobs in enqueue order. It never takes the
// state file lock on the request path or holds a reference to an Event.
type history struct {
	mu     sync.Mutex
	recent [6]*delivery
}

type delivery struct {
	mu   sync.Mutex
	line string
}

// begin allocates a separate slot for each job so late results cannot
// overwrite a newer send. Each job has at most two attempts.
func (h *history) begin(kind string) *delivery {
	d := &delivery{}
	h.mu.Lock()
	defer h.mu.Unlock()
	d.add(kind + " queued")
	copy(h.recent[1:], h.recent[:])
	h.recent[0] = d
	return d
}

// add stamps a bounded delivery stage in UTC.
func (d *delivery) add(stage string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.line != "" {
		d.line += " · "
	}
	d.line += time.Now().UTC().Format("2006-01-02 15:04:05.000Z") + " " + stage
}

// text returns a consistent copy while an attempt may be in flight.
func (d *delivery) text() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.line
}

// snapshot copies only the fixed diagnostic lines, newest job first.
func (h *history) snapshot() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	var lines []string
	for _, d := range h.recent {
		if d != nil {
			lines = append(lines, d.text())
		}
	}
	return lines
}
