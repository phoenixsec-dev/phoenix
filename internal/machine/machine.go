// Package machine keeps the machines that run Phoenix's local service: their
// keys, how they enrol, and which identity each of their sockets is.
//
// A machine has an active key, a pending enrolment, or both. The pending one
// replaces the active key in one step when an admin confirms it. Keys and
// codes are only kept as hashes. Nothing here knows about HTTP or the ACL.
package machine

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"time"
)

const (
	// CodeTTL is how long an enrolment code can be redeemed.
	CodeTTL = 600 * time.Second
	// ConfirmTTL is how long a redeemed enrolment waits to be confirmed.
	ConfirmTTL = 600 * time.Second

	keyPrefix    = "phxm_"
	idPrefix     = "mch_"
	codeAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ" // Crockford base32
	codeLen      = 16
)

// Error codes. The API answers with these as they are.
const (
	CodeMachineExists       = "MACHINE_EXISTS"
	CodeMachineNotFound     = "MACHINE_NOT_FOUND"
	CodeMachineIDMismatch   = "MACHINE_ID_MISMATCH"
	CodeEnrolInvalid        = "ENROL_CODE_INVALID"
	CodeEnrolUsed           = "ENROL_CODE_USED"
	CodeEnrolNotPending     = "ENROL_NOT_PENDING"
	CodeFingerprintMismatch = "ENROL_FINGERPRINT_MISMATCH"
	CodeEnrolAddressNew     = "ENROL_ADDRESS_NEW"
	CodeSocketNotFound      = "NOT_FOUND"
	CodeInvalid             = "MACHINE_REQUEST_INVALID"
	CodeSaveFailed          = "SAVE_FAILED"
)

// Error is a refused change: a code for programs and text for people.
type Error struct {
	Code string
	Msg  string
	Err  error // what the disk said; for the server's log only
}

func (e *Error) Error() string { return e.Msg }
func (e *Error) Unwrap() error { return e.Err }

func fail(code, format string, args ...any) error {
	return &Error{Code: code, Msg: fmt.Sprintf(format, args...)}
}

// Active is the key a machine works with.
type Active struct {
	EnrolmentID string    `json:"enrolment_id"`
	KeyHash     string    `json:"key_hash"`
	Fingerprint string    `json:"fingerprint"`
	ConfirmedAt time.Time `json:"confirmed_at"`
	ConfirmedBy string    `json:"confirmed_by"`
}

// Pending is an enrolment under way. KeyHash is empty until the code is
// redeemed.
type Pending struct {
	EnrolmentID  string    `json:"enrolment_id"`
	CodeHash     string    `json:"code_hash"`
	CodeExpires  time.Time `json:"code_expires"`
	KeyHash      string    `json:"key_hash"`
	Fingerprint  string    `json:"fingerprint"`
	EnrolAddress string    `json:"enrol_address"`
	ConfirmBy    time.Time `json:"confirm_by,omitzero"`
}

// expired reports whether nothing can come of the enrolment any more.
func (p *Pending) expired(now time.Time) bool {
	if p.KeyHash == "" {
		return !now.Before(p.CodeExpires)
	}
	return !now.Before(p.ConfirmBy)
}

// Socket is what a named socket stands for: one identity, not just its name.
type Socket struct {
	Identity  string `json:"identity"`
	Serial    string `json:"serial"`
	MappingID string `json:"mapping_id,omitempty"` // empty on mappings made before socket grants
}

// Binding identifies one mapping under one enrolment. Include the full key
// hash because the eight-digit confirmation ID alone can repeat.
func (m Machine) Binding(socket string) string {
	so, ok := m.Sockets[socket]
	if !ok || m.Active == nil || so.Serial == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(strings.Join([]string{"phoenix/socket/v1", m.ID, m.Active.EnrolmentID, m.Active.KeyHash, socket, so.MappingID, so.Serial}, "\x00")))
	return hex.EncodeToString(sum[:])
}

// Machine is one record. Values the Store returns are copies.
type Machine struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Hostname  string    `json:"hostname"`
	CreatedAt time.Time `json:"created_at"`
	Active    *Active   `json:"active,omitempty"`
	Pending   *Pending  `json:"pending,omitempty"`
	// AddressLock limits the key to AllowedAddresses.
	AddressLock         bool              `json:"address_lock"`
	AllowedAddresses    []string          `json:"allowed_addresses"`
	AddressesSetByAdmin bool              `json:"addresses_set_by_admin"`
	Sockets             map[string]Socket `json:"sockets"`
}

// AddressAllowed reports whether the active key may be used from addr, which
// must come from NormalizeAddress.
func (m *Machine) AddressAllowed(addr string) bool {
	if !m.AddressLock {
		return true
	}
	for _, a := range m.AllowedAddresses {
		if a == addr {
			return true
		}
	}
	return false
}

// Status is the word shown for where a machine's enrolment stands.
func (m *Machine) Status() string {
	switch {
	case m.Active != nil && m.Pending != nil:
		return "active_replacing"
	case m.Active != nil:
		return "active"
	case m.Pending != nil && m.Pending.KeyHash != "":
		return "awaiting_confirm"
	}
	return "pending_code"
}

// live returns a copy as it stands now, without an expired enrolment, or nil
// when that leaves nothing of the record.
func (m *Machine) live(now time.Time) *Machine {
	c := m.clone()
	if c.Pending != nil && c.Pending.expired(now) {
		c.Pending = nil
	}
	if c.Active == nil && c.Pending == nil {
		return nil
	}
	return c
}

func (m *Machine) clone() *Machine {
	c := *m
	if m.Active != nil {
		a := *m.Active
		c.Active = &a
	}
	if m.Pending != nil {
		p := *m.Pending
		c.Pending = &p
	}
	c.AllowedAddresses = append([]string{}, m.AllowedAddresses...)
	c.Sockets = make(map[string]Socket, len(m.Sockets))
	for k, v := range m.Sockets {
		c.Sockets[k] = v
	}
	return &c
}

var (
	mappingRE     = regexp.MustCompile(`^[0-9a-f]{32}$`)
	nameRE        = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,62}$`)
	socketRE      = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,47}$`)
	idRE          = regexp.MustCompile(`^mch_[0-9a-f]{12}$`)
	keyRE         = regexp.MustCompile(`^phxm_[A-Za-z0-9_-]{43}$`)
	hostnameRE    = regexp.MustCompile(`^[A-Za-z0-9.-]{1,253}$`)
	enrolmentRE   = regexp.MustCompile(`^[0-9a-f]{8}$`)
	fingerprintRE = regexp.MustCompile(`^[0-9a-f]{12}$`)
)

// ValidName, ValidSocket, ValidID, ValidKey and ValidHostname check the form
// of each value (exact, no cleaning).
func ValidName(s string) bool     { return nameRE.MatchString(s) }
func ValidSocket(s string) bool   { return socketRE.MatchString(s) }
func ValidID(s string) bool       { return idRE.MatchString(s) }
func ValidKey(s string) bool      { return keyRE.MatchString(s) }
func ValidHostname(s string) bool { return hostnameRE.MatchString(s) }

// keyHashBytes returns the SHA-256 inside a key hash (crypto.HashToken form).
func keyHashBytes(h string) ([]byte, bool) {
	enc, ok := strings.CutPrefix(h, "sha256:")
	if !ok || len(enc) != 44 {
		return nil, false
	}
	b, err := base64.StdEncoding.Strict().DecodeString(enc)
	return b, err == nil && len(b) == sha256.Size
}

// ValidKeyHash checks the form of a key hash.
func ValidKeyHash(h string) bool {
	_, ok := keyHashBytes(h)
	return ok
}

// Fingerprint is the short form of a key people compare: the first 6 bytes of
// its SHA-256, taken from the key's hash. Empty for a malformed hash.
func Fingerprint(keyHash string) string {
	b, ok := keyHashBytes(keyHash)
	if !ok {
		return ""
	}
	return hex.EncodeToString(b[:6])
}

// NewKey returns a new machine key. Every enrolment gets its own.
func NewKey() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b) // never fails on Go 1.24+
	return keyPrefix + base64.RawURLEncoding.EncodeToString(b)
}

// ConfirmationString joins an enrolment id and a fingerprint the way the
// machine prints them: e7c1-90ab-4f2a-91c3-07be.
func ConfirmationString(enrolmentID, fingerprint string) string {
	return group4(enrolmentID + fingerprint)
}

// SplitConfirmation is the reverse, for what an admin typed. Dashes, spaces
// and case are ignored.
func SplitConfirmation(s string) (enrolmentID, fingerprint string, ok bool) {
	s = plainHex(s)
	if len(s) != 20 || !enrolmentRE.MatchString(s[:8]) || !fingerprintRE.MatchString(s[8:]) {
		return "", "", false
	}
	return s[:8], s[8:], true
}

// FormatFingerprint is a fingerprint as it is shown: 4f2a-91c3-07be.
func FormatFingerprint(fp string) string { return group4(fp) }

func plainHex(s string) string {
	return strings.ToLower(strings.NewReplacer("-", "", " ", "").Replace(strings.TrimSpace(s)))
}

// group4 puts a dash after every four characters.
func group4(s string) string {
	var b strings.Builder
	for i, r := range s {
		if i > 0 && i%4 == 0 {
			b.WriteByte('-')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// newCode returns a new enrolment code (80 random bits), without dashes.
func newCode() string {
	b := make([]byte, codeLen)
	_, _ = rand.Read(b)
	for i := range b {
		b[i] = codeAlphabet[b[i]&31]
	}
	return string(b)
}

// FormatCode is a code as it is shown: K7QD-3M9X-P2JT-88VA.
func FormatCode(code string) string { return group4(code) }

// NormalizeCode turns a typed code into the form that is hashed. ok is false
// when it cannot be a code.
func NormalizeCode(s string) (code string, ok bool) {
	s = strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(strings.TrimSpace(s)))
	s = strings.NewReplacer("I", "1", "L", "1", "O", "0").Replace(s)
	if len(s) != codeLen {
		return "", false
	}
	for _, r := range s {
		if !strings.ContainsRune(codeAlphabet, r) {
			return "", false
		}
	}
	return s, true
}

// NormalizeAddress returns one spelling for an IP address, so that the same
// address always compares equal.
func NormalizeAddress(s string) (string, error) {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return "", err
	}
	return a.Unmap().String(), nil
}

// newHex returns n random bytes as hex.
func newHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
