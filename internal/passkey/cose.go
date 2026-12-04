package passkey

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"fmt"
	"math/big"
)

// COSE algorithm numbers (IANA "COSE Algorithms") the dashboard accepts.
// The registration options list them in this order of preference.
// EdDSA (-8) is left out: only some security keys make such keys, and they
// fall back to ES256 when it is not offered.
const (
	AlgES256 = -7   // ECDSA P-256 with SHA-256: phones, iCloud, Google, most keys
	AlgRS256 = -257 // RSA PKCS#1 v1.5 with SHA-256: Windows Hello on Windows 10 and some 11
)

// Algs is the list offered to the browser, best first.
var Algs = []int{AlgES256, AlgRS256}

// RSA key sizes accepted. The upper bound keeps the passkey file small and
// a crafted key cheap to check.
const (
	minRSABits = 2048
	maxRSABits = 4096
)

// coseLabels are the only labels each key type may carry. Anything else
// (a private key part, say) is refused rather than stored.
var coseLabels = map[int64][]int64{
	2: {1, 3, -1, -2, -3}, // EC2: kty, alg, crv, x, y
	3: {1, 3, -1, -2},     // RSA: kty, alg, n, e
}

var errKey = errors.New("passkey: unsupported or malformed public key")

// publicKey is a parsed COSE key that can check a signature.
type publicKey struct {
	alg int
	ec  *ecdsa.PublicKey
	rsa *rsa.PublicKey
}

// parseCOSEKey reads a COSE_Key map (RFC 9053) and returns the key and the
// bytes after it. Only the algorithms above, with exactly their own labels.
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
	allowed, ok := coseLabels[asInt(kty)]
	if !ok || len(m) != len(allowed) {
		return nil, nil, errKey
	}
	for _, l := range allowed {
		if _, ok := m.get(l); !ok {
			return nil, nil, errKey
		}
	}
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
	case kty == int64(3) && alg == int64(AlgRS256):
		n, _ := m.get(int64(-1))
		e, _ := m.get(int64(-2))
		nb, nok := n.([]byte)
		eb, eok := e.([]byte)
		// Length first, so a huge modulus is refused before it is converted.
		if !nok || !eok || len(nb) > maxRSABits/8 || len(eb) == 0 || len(eb) > 4 {
			return nil, nil, errKey
		}
		var exp int64
		for _, c := range eb {
			exp = exp<<8 | int64(c)
		}
		pk := &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: int(exp)}
		if pk.N.BitLen() < minRSABits || pk.N.Bit(0) == 0 || exp < 3 || exp%2 == 0 || exp > 1<<31-1 {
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
	case AlgRS256:
		h := sha256.Sum256(data)
		return rsa.VerifyPKCS1v15(k.rsa, crypto.SHA256, h[:], sig) == nil
	}
	return false
}

// asInt is v as an integer key, or 0.
func asInt(v any) int64 {
	n, _ := v.(int64)
	return n
}
