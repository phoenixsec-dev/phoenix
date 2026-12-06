package passkey

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
)

// RP is the "relying party": the dashboard as the browser sees it.
type RP struct {
	// ID is the host name passkeys are tied to, such as
	// "phoenix.example.com". Never an IP address: browsers refuse those.
	ID string
	// Origin is the exact address the dashboard is opened at, such as
	// "https://phoenix.example.com" (with ":port" if it is not 443).
	Origin string
	// UserID is the user handle passkeys were registered with. A sign-in
	// that names another one is refused.
	UserID []byte
}

// Credential is what is kept about one registered passkey: never a secret,
// only the public half and the counter.
type Credential struct {
	ID             []byte // the authenticator's name for the key
	PublicKey      []byte // the COSE key exactly as registered
	Alg            int
	SignCount      uint32
	BackupEligible bool   // may be synced (iCloud, Google); fixed for the key's life
	BackedUp       bool   // the authenticator's latest word: it is backed up now
	AAGUID         []byte // which kind of authenticator, as it claims; unverified
	// UserID is the user handle it was registered for; empty = RP.UserID.
	UserID []byte
}

// Authenticator data flags (WebAuthn §6.1).
const (
	flagUP = 0x01 // user present: someone touched it
	flagUV = 0x04 // user verified: fingerprint, face or device PIN
	flagBE = 0x08 // backup eligible
	flagBS = 0x10 // backed up
	flagAT = 0x40 // attested credential data follows
	flagED = 0x80 // extensions follow
)

// maxCredentialID is WebAuthn's limit on a credential ID's length.
const maxCredentialID = 1023

// Errors a caller may want to tell apart. Every failure is a refusal; these
// only change what gets logged.
var (
	ErrChallenge = errors.New("passkey: wrong or used challenge")
	ErrOrigin    = errors.New("passkey: wrong origin")
	ErrRPID      = errors.New("passkey: signed for another site")
	ErrNoUser    = errors.New("passkey: no fingerprint, face or PIN was checked")
	ErrSignature = errors.New("passkey: bad signature")
	ErrCounter   = errors.New("passkey: counter went backwards (a copied key?)")
	ErrMalformed = errors.New("passkey: malformed answer from the browser")
	ErrUser      = errors.New("passkey: belongs to another user")
)

// clientData is the browser's own record of the ceremony. The authenticator
// signs a hash of it, so the browser's view of the origin is covered.
type clientData struct {
	Type        string `json:"type"`
	Challenge   string `json:"challenge"`
	Origin      string `json:"origin"`
	CrossOrigin bool   `json:"crossOrigin"`
	TopOrigin   string `json:"topOrigin"`
}

// checkClientData verifies type, challenge and origin (WebAuthn §7.1 steps
// 7-10, §7.2 steps 10-13).
func (rp RP) checkClientData(raw []byte, wantType string, challenge []byte) error {
	var cd clientData
	if err := json.Unmarshal(raw, &cd); err != nil {
		return fmt.Errorf("%w: client data: %v", ErrMalformed, err)
	}
	if cd.Type != wantType {
		return fmt.Errorf("%w: type %q", ErrMalformed, cd.Type)
	}
	got, err := base64.RawURLEncoding.DecodeString(cd.Challenge)
	if err != nil || len(challenge) == 0 || !bytes.Equal(got, challenge) {
		return ErrChallenge
	}
	// The dashboard is never framed (frame-ancestors 'none'), so a cross-origin
	// ceremony is never ours.
	if cd.Origin != rp.Origin || cd.CrossOrigin || cd.TopOrigin != "" {
		return fmt.Errorf("%w: %q", ErrOrigin, cd.Origin)
	}
	return nil
}

// authData is the parsed authenticator data (WebAuthn §6.1).
type authData struct {
	rpIDHash  []byte
	flags     byte
	signCount uint32
	credID    []byte
	key       *publicKey
	keyRaw    []byte
	aaguid    []byte
}

// parseAuthData reads authenticator data. Every byte must be accounted for.
func parseAuthData(b []byte) (*authData, error) {
	if len(b) < 37 {
		return nil, fmt.Errorf("%w: authenticator data too short", ErrMalformed)
	}
	ad := &authData{rpIDHash: b[:32], flags: b[32], signCount: binary.BigEndian.Uint32(b[33:37])}
	rest := b[37:]
	if ad.flags&flagAT != 0 {
		if len(rest) < 18 {
			return nil, fmt.Errorf("%w: credential data too short", ErrMalformed)
		}
		ad.aaguid = rest[:16]
		n := int(binary.BigEndian.Uint16(rest[16:18]))
		rest = rest[18:]
		if n == 0 || n > maxCredentialID || len(rest) < n {
			return nil, fmt.Errorf("%w: credential ID length", ErrMalformed)
		}
		ad.credID, rest = rest[:n], rest[n:]
		key, after, err := parseCOSEKey(rest)
		if err != nil {
			return nil, err
		}
		ad.key, ad.keyRaw, rest = key, rest[:len(rest)-len(after)], after
	}
	if ad.flags&flagED != 0 {
		v, after, err := decodeCBOR(rest)
		if err != nil {
			return nil, err
		}
		if _, ok := v.(cborMap); !ok {
			return nil, fmt.Errorf("%w: extensions are not a map", ErrMalformed)
		}
		rest = after
	}
	if len(rest) != 0 {
		return nil, fmt.Errorf("%w: extra bytes after authenticator data", ErrMalformed)
	}
	if ad.flags&flagBS != 0 && ad.flags&flagBE == 0 {
		return nil, fmt.Errorf("%w: backed up but not backup eligible", ErrMalformed)
	}
	return ad, nil
}

// checkFlags verifies the site the key signed for and that a person was
// present and verified (fingerprint, face or device PIN).
func (rp RP) checkFlags(ad *authData) error {
	want := sha256.Sum256([]byte(rp.ID))
	if !bytes.Equal(ad.rpIDHash, want[:]) {
		return ErrRPID
	}
	if ad.flags&flagUP == 0 || ad.flags&flagUV == 0 {
		return ErrNoUser
	}
	return nil
}

// VerifyRegistration checks a new passkey (navigator.credentials.create) and
// returns what to store. challenge is the one this server issued for it,
// already taken from the one-use list. The attestation statement is not
// checked: the dashboard asks for attestation "none" and trusts the key
// because it was added with the server owner's one-time code or a tap of a
// passkey already added, not because of who made the authenticator.
func (rp RP) VerifyRegistration(challenge, clientDataJSON, attestationObject []byte) (*Credential, error) {
	if err := rp.checkClientData(clientDataJSON, "webauthn.create", challenge); err != nil {
		return nil, err
	}
	v, rest, err := decodeCBOR(attestationObject)
	if err != nil {
		return nil, err
	}
	if len(rest) != 0 {
		return nil, fmt.Errorf("%w: extra bytes after attestation object", ErrMalformed)
	}
	m, ok := v.(cborMap)
	if !ok {
		return nil, fmt.Errorf("%w: attestation object is not a map", ErrMalformed)
	}
	raw, _ := m.get("authData")
	adBytes, ok := raw.([]byte)
	if !ok {
		return nil, fmt.Errorf("%w: no authData", ErrMalformed)
	}
	// The statement itself is not checked (see above), but it must have the
	// shape every format has: a format name and a map.
	f, _ := m.get("fmt")
	st, _ := m.get("attStmt")
	if _, ok := f.(string); !ok {
		return nil, fmt.Errorf("%w: no fmt", ErrMalformed)
	}
	if _, ok := st.(cborMap); !ok || len(m) != 3 {
		return nil, fmt.Errorf("%w: attestation object shape", ErrMalformed)
	}
	ad, err := parseAuthData(adBytes)
	if err != nil {
		return nil, err
	}
	if err := rp.checkFlags(ad); err != nil {
		return nil, err
	}
	if ad.key == nil {
		return nil, fmt.Errorf("%w: no public key", ErrMalformed)
	}
	return &Credential{
		ID:             append([]byte(nil), ad.credID...),
		PublicKey:      append([]byte(nil), ad.keyRaw...),
		Alg:            ad.key.alg,
		SignCount:      ad.signCount,
		BackupEligible: ad.flags&flagBE != 0,
		BackedUp:       ad.flags&flagBS != 0,
		AAGUID:         append([]byte(nil), ad.aaguid...),
	}, nil
}

// Assertion is a sign-in answer from navigator.credentials.get.
type Assertion struct {
	CredentialID      []byte
	ClientDataJSON    []byte
	AuthenticatorData []byte
	Signature         []byte
	UserHandle        []byte // optional; checked when the browser sends it
}

// Use is what a verified sign-in reports, to be stored with the passkey.
type Use struct {
	SignCount      uint32
	BackupEligible bool // as signed; Store.Used checks it against the stored key
	BackedUp       bool // the authenticator's latest word on whether it is backed up
}

// VerifyAssertion checks a sign-in with a registered passkey. challenge is
// the one this server issued, already taken from the one-use list. cred must
// be the stored passkey whose ID the browser sent; the caller looks it up.
func (rp RP) VerifyAssertion(challenge []byte, cred Credential, a Assertion) (Use, error) {
	if !bytes.Equal(a.CredentialID, cred.ID) {
		return Use{}, fmt.Errorf("%w: credential ID", ErrMalformed)
	}
	user := cred.UserID
	if len(user) == 0 {
		user = rp.UserID
	}
	if len(a.UserHandle) > 0 && !bytes.Equal(a.UserHandle, user) {
		return Use{}, ErrUser
	}
	if err := rp.checkClientData(a.ClientDataJSON, "webauthn.get", challenge); err != nil {
		return Use{}, err
	}
	ad, err := parseAuthData(a.AuthenticatorData)
	if err != nil {
		return Use{}, err
	}
	if ad.flags&flagAT != 0 {
		return Use{}, fmt.Errorf("%w: sign-in carries a new key", ErrMalformed)
	}
	if err := rp.checkFlags(ad); err != nil {
		return Use{}, err
	}
	// Whether a key can be backed up never changes (WebAuthn §6.1.3).
	if (ad.flags&flagBE != 0) != cred.BackupEligible {
		return Use{}, fmt.Errorf("%w: backup eligibility changed", ErrMalformed)
	}
	key, rest, err := parseCOSEKey(cred.PublicKey)
	if err != nil || len(rest) != 0 || key.alg != cred.Alg {
		return Use{}, fmt.Errorf("%w: stored key", errKey)
	}
	h := sha256.Sum256(a.ClientDataJSON)
	signed := append(append([]byte(nil), a.AuthenticatorData...), h[:]...)
	if !key.verify(signed, a.Signature) {
		return Use{}, ErrSignature
	}
	if !CounterMovedOn(cred.SignCount, ad.signCount) {
		return Use{}, ErrCounter
	}
	return Use{SignCount: ad.signCount, BackupEligible: ad.flags&flagBE != 0, BackedUp: ad.flags&flagBS != 0}, nil
}

// CounterMovedOn reports whether a sign-in's counter is acceptable after the
// stored one. Synced passkeys always send 0. A key that counts must count up;
// if it went backwards, two copies of the key exist (WebAuthn §6.1.1).
func CounterMovedOn(stored, got uint32) bool {
	return (stored == 0 && got == 0) || got > stored
}
