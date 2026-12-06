// Package passkeytest is a software passkey for tests: it makes the same
// bytes a phone sends when it adds a passkey or signs in with one, with an
// ES256 key the test holds. Never used outside tests.
package passkeytest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
)

// Flags a passkey sets in its answer.
const (
	FlagUP = 0x01 // someone touched it
	FlagUV = 0x04 // fingerprint, face or PIN
	FlagBE = 0x08 // may be synced
	FlagBS = 0x10 // is backed up
	flagAT = 0x40 // a new key follows
)

// Key is one software passkey for the site RPID at Origin.
type Key struct {
	RPID, Origin string
	ID           []byte
	Count        uint32
	Flags        byte // FlagUP|FlagUV unless a test changes it
	ec           *ecdsa.PrivateKey
	cose         []byte
}

// New makes a passkey with credential ID id.
func New(rpID, origin string, id []byte) *Key {
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	x, y := make([]byte, 32), make([]byte, 32)
	ec.X.FillBytes(x)
	ec.Y.FillBytes(y)
	cose := cbor{}.head(5, 5).int(1).int(2).int(3).int(-7).int(-1).int(1).int(-2).bytes(x).int(-3).bytes(y)
	return &Key{RPID: rpID, Origin: origin, ID: id, Flags: FlagUP | FlagUV, ec: ec, cose: cose}
}

// COSE is the public key as WebAuthn sends it.
func (k *Key) COSE() []byte { return k.cose }

var b64 = base64.RawURLEncoding

// Create answers navigator.credentials.create for challenge: clientDataJSON
// and attestationObject, base64url as the dashboard's page sends them.
func (k *Key) Create(challenge []byte) (clientDataJSON, attestationObject string) {
	cd := k.clientData("webauthn.create", challenge)
	att := make([]byte, 16) // AAGUID: zeros
	att = binary.BigEndian.AppendUint16(att, uint16(len(k.ID)))
	att = append(append(att, k.ID...), k.cose...)
	ad := k.authData(k.Flags|flagAT, att)
	ao := cbor{}.head(5, 3).text("fmt").text("none").text("attStmt").head(5, 0).text("authData").bytes(ad)
	return b64.EncodeToString(cd), b64.EncodeToString(ao)
}

// Get answers navigator.credentials.get for challenge, with the counter one
// up. The fields are named with prefix, as the dashboard's forms send them.
func (k *Key) Get(challenge []byte, prefix string) map[string]string {
	k.Count++
	cd := k.clientData("webauthn.get", challenge)
	ad := k.authData(k.Flags, nil)
	h := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte(nil), ad...), h[:]...))
	sig, _ := ecdsa.SignASN1(rand.Reader, k.ec, digest[:])
	return map[string]string{
		prefix + "id": b64.EncodeToString(k.ID), prefix + "clientDataJSON": b64.EncodeToString(cd),
		prefix + "authenticatorData": b64.EncodeToString(ad), prefix + "signature": b64.EncodeToString(sig),
	}
}

func (k *Key) clientData(typ string, challenge []byte) []byte {
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": b64.EncodeToString(challenge), "origin": k.Origin, "crossOrigin": false})
	return b
}

func (k *Key) authData(flags byte, attested []byte) []byte {
	h := sha256.Sum256([]byte(k.RPID))
	b := append(h[:], flags, 0, 0, 0, 0)
	binary.BigEndian.PutUint32(b[33:], k.Count)
	return append(b, attested...)
}

// cbor writes the few CBOR shapes needed here.
type cbor []byte

func (e cbor) head(major byte, n uint64) cbor {
	switch {
	case n < 24:
		return append(e, major<<5|byte(n))
	case n < 256:
		return append(e, major<<5|24, byte(n))
	}
	return append(e, major<<5|25, byte(n>>8), byte(n))
}

func (e cbor) int(v int64) cbor {
	if v >= 0 {
		return e.head(0, uint64(v))
	}
	return e.head(1, uint64(-1-v))
}
func (e cbor) bytes(b []byte) cbor { return append(e.head(2, uint64(len(b))), b...) }
func (e cbor) text(s string) cbor  { return append(e.head(3, uint64(len(s))), s...) }

// saved is a Key on disk, for tests that run the passkey as its own program
// (tests/e2e/fixtures/softpasskey).
type saved struct {
	RPID, Origin string
	ID           []byte
	Count        uint32
	Flags        byte
	Private      []byte // PKCS#8; a throwaway test key
}

// Export writes k as JSON, private key included. Only for throwaway test keys.
func (k *Key) Export() ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(k.ec)
	if err != nil {
		return nil, err
	}
	return json.Marshal(saved{k.RPID, k.Origin, k.ID, k.Count, k.Flags, der})
}

// Import reads a Key written by Export.
func Import(data []byte) (*Key, error) {
	var s saved
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, err
	}
	priv, err := x509.ParsePKCS8PrivateKey(s.Private)
	if err != nil {
		return nil, err
	}
	ec, ok := priv.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("passkeytest: not an ECDSA key")
	}
	x, y := make([]byte, 32), make([]byte, 32)
	ec.X.FillBytes(x)
	ec.Y.FillBytes(y)
	cose := cbor{}.head(5, 5).int(1).int(2).int(3).int(-7).int(-1).int(1).int(-2).bytes(x).int(-3).bytes(y)
	return &Key{RPID: s.RPID, Origin: s.Origin, ID: s.ID, Count: s.Count, Flags: s.Flags, ec: ec, cose: cose}, nil
}
