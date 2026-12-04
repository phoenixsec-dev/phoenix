package passkey

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"fmt"
	"math/big"
)

// COSE algorithm numbers (IANA "COSE Algorithms") the dashboard accepts.
// The registration options list them in this order of preference.
const (
	AlgES256 = -7   // ECDSA P-256 with SHA-256: phones, iCloud, Google, most keys
	AlgEdDSA = -8   // Ed25519: some security keys
	AlgRS256 = -257 // RSA PKCS#1 v1.5 with SHA-256: older Windows Hello
)

// Algs is the list offered to the browser, best first.
var Algs = []int{AlgES256, AlgEdDSA, AlgRS256}

// minRSABits refuses weak RSA keys.
const minRSABits = 2048

var errKey = errors.New("passkey: unsupported or malformed public key")

// publicKey is a parsed COSE key that can check a signature.
type publicKey struct {
	alg int
	ec  *ecdsa.PublicKey
	ed  ed25519.PublicKey
	rsa *rsa.PublicKey
}

// parseCOSEKey reads a COSE_Key map (RFC 9053) and returns the key and the
// bytes after it. Only the three algorithms above, with their one curve each.
func parseCOSEKey(b []byte) (*publicKey, []byte, error) {
	v, rest, err := decodeCBOR(b)
	if err != nil {
		return nil, nil, err
	}
	m, ok := v.(cborMap)
	if !ok {
		return nil, nil, errKey
	}
	kty, _ := m.get(int64(1))
	alg, _ := m.get(int64(3))
	switch {
	case kty == int64(2) && alg == int64(AlgES256):
		crv, _ := m.get(int64(-1))
		x, _ := m.get(int64(-2))
		y, _ := m.get(int64(-3))
		xb, xok := x.([]byte)
		yb, yok := y.([]byte)
		if crv != int64(1) || !xok || !yok || len(xb) != 32 || len(yb) != 32 {
			return nil, nil, errKey
		}
		// ParseUncompressedPublicKey refuses points not on the curve.
		pk, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, xb...), yb...))
		if err != nil {
			return nil, nil, fmt.Errorf("%w: %v", errKey, err)
		}
		return &publicKey{alg: AlgES256, ec: pk}, rest, nil
	case kty == int64(1) && alg == int64(AlgEdDSA):
		crv, _ := m.get(int64(-1))
		x, _ := m.get(int64(-2))
		xb, ok := x.([]byte)
		if crv != int64(6) || !ok || len(xb) != ed25519.PublicKeySize {
			return nil, nil, errKey
		}
		return &publicKey{alg: AlgEdDSA, ed: ed25519.PublicKey(xb)}, rest, nil
	case kty == int64(3) && alg == int64(AlgRS256):
		n, _ := m.get(int64(-1))
		e, _ := m.get(int64(-2))
		nb, nok := n.([]byte)
		eb, eok := e.([]byte)
		if !nok || !eok || len(eb) == 0 || len(eb) > 4 {
			return nil, nil, errKey
		}
		var exp int
		for _, c := range eb {
			exp = exp<<8 | int(c)
		}
		pk := &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: exp}
		if pk.N.BitLen() < minRSABits || exp < 3 || exp%2 == 0 {
			return nil, nil, errKey
		}
		return &publicKey{alg: AlgRS256, rsa: pk}, rest, nil
	}
	return nil, nil, errKey
}

// verify checks sig over data. ES256 signatures are ASN.1 DER, as WebAuthn
// sends them.
func (k *publicKey) verify(data, sig []byte) bool {
	switch k.alg {
	case AlgES256:
		h := sha256.Sum256(data)
		return ecdsa.VerifyASN1(k.ec, h[:], sig)
	case AlgEdDSA:
		return ed25519.Verify(k.ed, data, sig)
	case AlgRS256:
		h := sha256.Sum256(data)
		return rsa.VerifyPKCS1v15(k.rsa, crypto.SHA256, h[:], sig) == nil
	}
	return false
}
