// Package passkey checks WebAuthn passkeys with Go's standard library only.
//
// SPIKE: this package exists to prove the approach on branch spike/passkeys.
// It is not merged as is.
//
// It covers what the dashboard needs and nothing more: registering a passkey
// with attestation "none" (we never trust who made the authenticator, only
// that the same key signs later), and checking a sign-in (an "assertion").
package passkey

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"unicode/utf8"
)

// A small CBOR reader. CBOR is the binary JSON-like format authenticators
// use for the attestation object and the public key. Only what WebAuthn
// sends is accepted: unsigned and negative integers, byte and text strings,
// arrays, maps, and true/false/null. Floats, tags, and indefinite lengths are
// refused, so the reader stays small enough to read in one sitting.

// maxDepth caps nesting. A WebAuthn object is at most three levels deep
// (attestation object > attStmt > x5c array); the cap stops a crafted input
// from using up the stack.
const maxDepth = 8

// maxItems caps the number of entries in one array or map.
const maxItems = 64

var errCBOR = errors.New("passkey: malformed CBOR")

// cborMap is a decoded map. Keys are int64 or string; order is kept.
type cborMap []cborPair

type cborPair struct {
	key, val any
}

// get returns the value under key (int64 or string).
func (m cborMap) get(key any) (any, bool) {
	for _, p := range m {
		if p.key == key {
			return p.val, true
		}
	}
	return nil, false
}

// decodeCBOR reads one value from the start of b and returns it with the
// bytes after it. Values come back as int64, []byte, string, []any, cborMap,
// bool or nil.
func decodeCBOR(b []byte) (any, []byte, error) {
	return decodeItem(b, 0)
}

// decodeItem reads one value at nesting depth.
func decodeItem(b []byte, depth int) (any, []byte, error) {
	if depth > maxDepth {
		return nil, nil, fmt.Errorf("%w: nested too deep", errCBOR)
	}
	if len(b) == 0 {
		return nil, nil, fmt.Errorf("%w: ends early", errCBOR)
	}
	major, info := b[0]>>5, b[0]&0x1f
	b = b[1:]

	// Major type 7 holds false/true/null as small values, and floats, which
	// WebAuthn never uses.
	if major == 7 {
		switch info {
		case 20:
			return false, b, nil
		case 21:
			return true, b, nil
		case 22:
			return nil, b, nil
		}
		return nil, nil, fmt.Errorf("%w: unsupported simple value or float", errCBOR)
	}

	arg, b, err := readArg(info, b)
	if err != nil {
		return nil, nil, err
	}
	switch major {
	case 0: // unsigned integer
		if arg > math.MaxInt64 {
			return nil, nil, fmt.Errorf("%w: integer too large", errCBOR)
		}
		return int64(arg), b, nil
	case 1: // negative integer: -1 - arg
		if arg > math.MaxInt64 {
			return nil, nil, fmt.Errorf("%w: integer too large", errCBOR)
		}
		return -1 - int64(arg), b, nil
	case 2, 3: // byte string, text string
		if arg > uint64(len(b)) {
			return nil, nil, fmt.Errorf("%w: string longer than input", errCBOR)
		}
		s := b[:arg:arg]
		if major == 3 {
			if !utf8.Valid(s) {
				return nil, nil, fmt.Errorf("%w: text is not UTF-8", errCBOR)
			}
			return string(s), b[arg:], nil
		}
		return append([]byte(nil), s...), b[arg:], nil
	case 4: // array
		if arg > maxItems {
			return nil, nil, fmt.Errorf("%w: array too long", errCBOR)
		}
		out := make([]any, 0, arg)
		for i := uint64(0); i < arg; i++ {
			var v any
			if v, b, err = decodeItem(b, depth+1); err != nil {
				return nil, nil, err
			}
			out = append(out, v)
		}
		return out, b, nil
	case 5: // map
		if arg > maxItems {
			return nil, nil, fmt.Errorf("%w: map too long", errCBOR)
		}
		out := make(cborMap, 0, arg)
		for i := uint64(0); i < arg; i++ {
			var k, v any
			if k, b, err = decodeItem(b, depth+1); err != nil {
				return nil, nil, err
			}
			switch k.(type) {
			case int64, string:
			default:
				return nil, nil, fmt.Errorf("%w: map key is not an integer or text", errCBOR)
			}
			if _, dup := out.get(k); dup {
				return nil, nil, fmt.Errorf("%w: map key repeated", errCBOR)
			}
			if v, b, err = decodeItem(b, depth+1); err != nil {
				return nil, nil, err
			}
			out = append(out, cborPair{k, v})
		}
		return out, b, nil
	}
	return nil, nil, fmt.Errorf("%w: tags are not supported", errCBOR) // major 6
}

// readArg reads the length or value that follows the first byte.
func readArg(info byte, b []byte) (uint64, []byte, error) {
	var n int
	switch {
	case info < 24:
		return uint64(info), b, nil
	case info == 24:
		n = 1
	case info == 25:
		n = 2
	case info == 26:
		n = 4
	case info == 27:
		n = 8
	default: // 28-30 reserved, 31 indefinite length
		return 0, nil, fmt.Errorf("%w: indefinite or reserved length", errCBOR)
	}
	if len(b) < n {
		return 0, nil, fmt.Errorf("%w: ends early", errCBOR)
	}
	var v uint64
	switch n {
	case 1:
		v = uint64(b[0])
	case 2:
		v = uint64(binary.BigEndian.Uint16(b))
	case 4:
		v = uint64(binary.BigEndian.Uint32(b))
	case 8:
		v = binary.BigEndian.Uint64(b)
	}
	return v, b[n:], nil
}
