// Package webpush delivers opt-in dashboard notifications. Subscription
// capabilities and signing material stay in one private server file.
package webpush

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/mail"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	push "github.com/SherClockHolmes/webpush-go"
	"github.com/phoenixsec/phoenix/internal/fsutil"
)

const maxDevices = 16

var (
	ErrState   = errors.New("push state unavailable")
	ErrStale   = errors.New("stale device list")
	ErrInvalid = errors.New("invalid device or subscription")
	ErrBusy    = errors.New("push queue or test limit reached")
	ErrContact = errors.New("invalid provider contact")
	ErrOrigin  = errors.New("wrong push origin")
	ErrLimit   = errors.New("device limit reached")
	idPattern  = regexp.MustCompile("^[A-Z2-7]{26}$")
)

// Preferences are explicit. Neither security nor details follow permission alone.
type Preferences struct {
	Requests bool `json:"requests"`
	Security bool `json:"security"`
	Details  bool `json:"details"`
}

// Subscription is supplied only by the browser that owns it.
type Subscription = push.Subscription

type device struct {
	ID   string
	Name string
	Preferences
	Sub     Subscription
	history *history // runtime only, shared across preference edits
}

type state struct {
	Version                                    int
	Revision, Origin, Contact, Private, Public string
	Devices                                    []device
}

// View is the only push state returned to the dashboard.
type View struct {
	Public   string   `json:"public"`
	Revision string   `json:"revision"`
	Current  string   `json:"current"`
	Devices  []Device `json:"devices"`
	Retired  string   `json:"retired,omitempty"`
}

// Device contains no capability or fingerprint.
type Device struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Preferences
	Status string   `json:"status"`
	Recent []string `json:"recent,omitempty"`
}

// Service publishes immutable snapshots so an alert never waits on disk.
type Service struct {
	path     string
	mu       sync.Mutex
	current  atomic.Pointer[state]
	retired  string
	nextTest time.Time
	queue    chan job
	client   push.HTTPClient
	cancel   context.CancelFunc
	done     sync.WaitGroup
}

// Open starts a bounded sender, or leaves push unavailable on damaged state.
// A missing file never creates an identity.
func Open(path string) (*Service, error) {
	s := &Service{path: path, queue: make(chan job, 128), client: providerClient()}
	st, err := load(path)
	if err != nil {
		return nil, ErrState
	}
	for i := range st.Devices {
		st.Devices[i].history = new(history)
	}
	s.current.Store(st)
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	for range 4 {
		s.done.Go(func() { s.run(ctx) })
	}
	return s, nil
}

// Close stops workers before the server releases its data locks.
func (s *Service) Close() { s.cancel(); s.done.Wait() }

// load checks permissions and all stored capabilities before allowing sends.
func load(path string) (*state, error) {
	f, info, err := fsutil.OpenRegular(path)
	if errors.Is(err, os.ErrNotExist) {
		return &state{}, nil
	}
	if err != nil {
		return nil, ErrState
	}
	defer f.Close()
	if info.Mode().Perm() != 0600 || !fsutil.TrustedOwner(info) || info.Size() > 128<<10 {
		return nil, ErrState
	}
	data, err := io.ReadAll(io.LimitReader(f, 128<<10+1))
	var st state
	if err != nil || len(data) > 128<<10 || json.Unmarshal(data, &st) != nil || !st.valid() {
		return nil, ErrState
	}
	return &st, nil
}

// valid verifies the signing pair and rejects ambiguous or broken records.
func (st state) valid() bool {
	priv, err := ecdh.P256().NewPrivateKey(decode(st.Private))
	if err != nil || !bytes.Equal(priv.PublicKey().Bytes(), decode(st.Public)) || st.Version != 1 || !idPattern.MatchString(st.Revision) || !validSetup(st.Origin, st.Contact) || len(st.Devices) > maxDevices {
		return false
	}
	for i, d := range st.Devices {
		if !idPattern.MatchString(d.ID) || !d.valid() {
			return false
		}
		for _, other := range st.Devices[:i] {
			if d.ID == other.ID || d.Sub.Endpoint == other.Sub.Endpoint {
				return false
			}
		}
	}
	return true
}

// validSetup accepts a bare contact because the library adds mailto: itself.
func validSetup(origin, contact string) bool {
	u, err := url.Parse(origin)
	a, e := mail.ParseAddress(contact)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && origin == "https://"+u.Host && len(origin) <= 512 && e == nil && a.Address == contact && len(contact) <= 254 && !strings.ContainsAny(contact, ": /?#%\r\n")
}

// decode requires canonical unpadded base64url.
func decode(v string) []byte {
	b, err := base64.RawURLEncoding.DecodeString(v)
	if err != nil || base64.RawURLEncoding.EncodeToString(b) != v {
		return nil
	}
	return b
}

var label = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9 _-]{0,39}$")

// valid checks both browser keys, including the P-256 point.
func (d device) valid() bool {
	_, err := ecdh.P256().NewPublicKey(decode(d.Sub.Keys.P256dh))
	return err == nil && len(decode(d.Sub.Keys.Auth)) == 16 && endpointOK(d.Sub.Endpoint) && label.MatchString(d.Name) && (d.Requests || d.Security)
}

// save commits a distinct copy and never re-creates a lost file from memory.
func (s *Service) save(st state) error {
	st.Revision = rand.Text()
	data, err := json.Marshal(st)
	if err != nil {
		return ErrState
	}
	if s.current.Load().Version == 0 {
		err = fsutil.WriteFileNew(s.path, data, 0600)
	} else {
		old, e := load(s.path)
		if e != nil || old.Revision != s.current.Load().Revision {
			s.current.Store(nil)
			return ErrState
		}
		err = fsutil.WriteFileAtomicStrict(s.path, data, 0600)
	}
	if err != nil {
		s.current.Store(nil)
		return ErrState
	}
	s.current.Store(&st)
	return nil
}

// Setup is the only operation allowed to create a signing identity.
func (s *Service) Setup(origin, contact string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if st := s.current.Load(); st == nil || st.Version != 0 {
		return ErrStale
	}
	if !validSetup(origin, contact) {
		return ErrContact
	}
	private, public, err := push.GenerateVAPIDKeys()
	if err != nil {
		return ErrState
	}
	return s.save(state{Version: 1, Origin: origin, Contact: contact, Private: private, Public: public})
}

// View recognizes this browser by the complete subscription, never by a listed ID.
func (s *Service) View(origin string, sub Subscription) (View, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.current.Load()
	if st == nil {
		return View{}, ErrState
	}
	if st.Version != 0 && st.Origin != origin {
		return View{}, ErrOrigin
	}
	v := View{Public: st.Public, Revision: st.Revision, Devices: []Device{}, Retired: s.retired}
	for _, d := range st.Devices {
		if d.Sub == sub {
			v.Current = d.ID
		}
		recent := d.history.snapshot()
		item := Device{ID: d.ID, Name: d.Name, Preferences: d.Preferences, Recent: recent}
		if len(recent) > 0 {
			item.Status = recent[0]
		}
		v.Devices = append(v.Devices, item)
	}
	return v, nil
}

// Edit is a verified dashboard operation against a specific list revision.
type Edit struct {
	Origin, Revision, Action, ID, Name string
	Sub                                Subscription
	Preferences
}

// Apply enrolls once, updates only a proven local subscription, or revokes
// a device by opaque ID. A stale edit cannot undo a remote revocation.
func (s *Service) Apply(e Edit) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	before := s.current.Load()
	if before == nil || before.Version == 0 || before.Origin != e.Origin || before.Revision != e.Revision {
		return "", ErrStale
	}
	st := *before
	st.Devices = slices.Clone(st.Devices)
	i := slices.IndexFunc(st.Devices, func(d device) bool { return d.ID == e.ID })
	if e.Action != "enroll" && i < 0 {
		return "", ErrStale
	}
	switch e.Action {
	case "enroll":
		if len(st.Devices) >= maxDevices {
			return "", ErrLimit
		}
		for _, d := range st.Devices {
			if d.Sub.Endpoint == e.Sub.Endpoint {
				return "", ErrStale
			}
		}
		e.ID = rand.Text()
		d := device{e.ID, e.Name, e.Preferences, e.Sub, new(history)}
		if !d.valid() {
			return "", ErrInvalid
		}
		st.Devices = append(st.Devices, d)
	case "update":
		d := &st.Devices[i]
		if d.Sub != e.Sub {
			return "", ErrStale
		}
		d.Name, d.Preferences = e.Name, e.Preferences
		if !d.valid() {
			return "", ErrInvalid
		}
	case "remove":
		st.Devices = slices.Delete(st.Devices, i, i+1)
	case "test":
		if st.Devices[i].Sub != e.Sub {
			return "", ErrStale
		}
		if time.Now().Before(s.nextTest) || !s.offer(st.Devices[i], Event{Action: Test, ID: rand.Text(), Expiry: time.Now().Add(time.Minute)}) {
			return "", ErrBusy
		}
		s.nextTest = time.Now().Add(10 * time.Second)
		return e.ID, nil
	default:
		return "", ErrInvalid
	}
	return e.ID, s.save(st)
}
