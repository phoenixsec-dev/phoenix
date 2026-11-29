package crypto

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/nacl/box"
)

const (
	SealKeySize   = 32
	SealNonceSize = 24
	SealAlgorithm = "x25519-xsalsa20-poly1305"
	SealVersion   = 1
)

var (
	ErrSealKeySize         = errors.New("seal key must be exactly 32 bytes")
	ErrSealDecryptFailed   = errors.New("sealed envelope decryption failed")
	ErrSealPathMismatch    = errors.New("inner/outer path mismatch: envelope may be tampered")
	ErrSealRefMismatch     = errors.New("inner/outer ref mismatch: envelope may be tampered")
	ErrSealKeyFileNotFound = errors.New("seal key file not found")
	ErrSealKeyInsecurePerm = errors.New("seal key file has insecure permissions: must not be readable by group or others")
	ErrSealVersionUnsup    = errors.New("unsupported sealed envelope version")
	ErrSealAlgorithmUnsup  = errors.New("unsupported sealed envelope algorithm")
)

// SealKeyPair holds an X25519 key pair for sealed responses.
type SealKeyPair struct {
	PublicKey  [32]byte
	PrivateKey [32]byte
}

// SealedEnvelope is the outer wire format for a sealed secret value.
type SealedEnvelope struct {
	Version      int    `json:"version"`
	Algorithm    string `json:"algorithm"`
	Path         string `json:"path"`
	Ref          string `json:"ref,omitempty"`
	EphemeralKey string `json:"ephemeral_key"`
	Nonce        string `json:"nonce"`
	Ciphertext   string `json:"ciphertext"`
}

// SealedPayload is the inner encrypted payload bound inside the ciphertext.
type SealedPayload struct {
	Path     string `json:"path"`
	Ref      string `json:"ref,omitempty"`
	Value    string `json:"value"`
	IssuedAt string `json:"issued_at"`
}

// ErrSealKeyWeak means a public key that protects nothing: whatever is sealed to
// it, anybody can open.
var ErrSealKeyWeak = errors.New("seal public key is one of the few that protect nothing")

// CheckSealPublicKey refuses the low-order points. A key exchange with one gives
// the same, publicly known result whoever does it.
func CheckSealPublicKey(pub *[32]byte) error {
	scalar := [32]byte{1} // any will do: a low-order point gives zero with all of them
	if _, err := curve25519.X25519(scalar[:], pub[:]); err != nil {
		return ErrSealKeyWeak
	}
	return nil
}

// GenerateSealKeyPair creates a new X25519 key pair for sealed responses.
func GenerateSealKeyPair() (*SealKeyPair, error) {
	pub, priv, err := box.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generating seal key pair: %w", err)
	}
	return &SealKeyPair{
		PublicKey:  *pub,
		PrivateKey: *priv,
	}, nil
}

// SealValue encrypts a secret value for a specific recipient using NaCl box.
// It creates an ephemeral X25519 key pair, encrypts the payload, and discards
// the ephemeral private key.
func SealValue(path, ref, value string, recipientPubKey *[32]byte) (*SealedEnvelope, error) {
	if err := CheckSealPublicKey(recipientPubKey); err != nil {
		return nil, err
	}
	payload := SealedPayload{
		Path:     path,
		Ref:      ref,
		Value:    value,
		IssuedAt: time.Now().UTC().Format(time.RFC3339),
	}

	plaintext, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshaling sealed payload: %w", err)
	}

	ephPub, ephPriv, err := box.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generating ephemeral key: %w", err)
	}
	defer func() {
		ZeroBytes(ephPriv[:])
	}()

	var nonce [SealNonceSize]byte
	if _, err := io.ReadFull(rand.Reader, nonce[:]); err != nil {
		return nil, fmt.Errorf("generating nonce: %w", err)
	}

	ciphertext := box.Seal(nil, plaintext, &nonce, recipientPubKey, ephPriv)

	return &SealedEnvelope{
		Version:      SealVersion,
		Algorithm:    SealAlgorithm,
		Path:         path,
		Ref:          ref,
		EphemeralKey: base64.StdEncoding.EncodeToString(ephPub[:]),
		Nonce:        base64.StdEncoding.EncodeToString(nonce[:]),
		Ciphertext:   base64.StdEncoding.EncodeToString(ciphertext),
	}, nil
}

// OpenSealedEnvelope decrypts a sealed envelope using the recipient's private key.
// After decryption, it verifies that the inner path/ref match the outer envelope
// to prevent relabeling attacks.
func OpenSealedEnvelope(env *SealedEnvelope, recipientPrivKey *[32]byte) (*SealedPayload, error) {
	if env.Version != SealVersion {
		return nil, fmt.Errorf("%w: got %d, want %d", ErrSealVersionUnsup, env.Version, SealVersion)
	}
	if env.Algorithm != SealAlgorithm {
		return nil, fmt.Errorf("%w: got %q", ErrSealAlgorithmUnsup, env.Algorithm)
	}

	ephKeyBytes, err := base64.StdEncoding.DecodeString(env.EphemeralKey)
	if err != nil {
		return nil, fmt.Errorf("decoding ephemeral key: %w", err)
	}
	if len(ephKeyBytes) != SealKeySize {
		return nil, fmt.Errorf("ephemeral key wrong size: got %d, want %d", len(ephKeyBytes), SealKeySize)
	}

	nonceBytes, err := base64.StdEncoding.DecodeString(env.Nonce)
	if err != nil {
		return nil, fmt.Errorf("decoding nonce: %w", err)
	}
	if len(nonceBytes) != SealNonceSize {
		return nil, fmt.Errorf("nonce wrong size: got %d, want %d", len(nonceBytes), SealNonceSize)
	}

	ciphertext, err := base64.StdEncoding.DecodeString(env.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("decoding ciphertext: %w", err)
	}

	var ephPub [32]byte
	copy(ephPub[:], ephKeyBytes)

	var nonce [24]byte
	copy(nonce[:], nonceBytes)

	plaintext, ok := box.Open(nil, ciphertext, &nonce, &ephPub, recipientPrivKey)
	if !ok {
		return nil, ErrSealDecryptFailed
	}

	var payload SealedPayload
	if err := json.Unmarshal(plaintext, &payload); err != nil {
		return nil, fmt.Errorf("unmarshaling sealed payload: %w", err)
	}

	if payload.Path != env.Path {
		return nil, ErrSealPathMismatch
	}
	if payload.Ref != env.Ref {
		return nil, ErrSealRefMismatch
	}

	return &payload, nil
}

// LoadSealPrivateKey reads a base64-encoded 32-byte X25519 private key from a
// file: one keypair generate wrote, or one the CLI keeps (KeptKeyFile).
func LoadSealPrivateKey(path string) (*[32]byte, error) {
	data, err := ReadSealKeyFile(path, nil)
	if err != nil {
		return nil, err
	}
	if _, key, err := ParseKeptKey(data); err == nil {
		return key, nil
	}
	key, err := DecodeSealKey(string(data))
	if err != nil {
		return nil, fmt.Errorf("decoding seal key from %s: %w", path, err)
	}
	return key, nil
}

// keptKeyHeader starts a key file the CLI keeps for an agent.
const keptKeyHeader = "phoenix kept seal key\n"

// KeptKeyFile is the file the CLI keeps agent's private key in: a header line,
// the agent's name, the key. The name is what lets the CLI tell its own file
// from one somebody saved under that name.
func KeptKeyFile(agent string, key *[32]byte) []byte {
	return []byte(keptKeyHeader + "agent " + strconv.Quote(agent) + "\n" + EncodeSealKey(key) + "\n")
}

// ParseKeptKey reads a KeptKeyFile: whose key it is, and the key.
func ParseKeptKey(data []byte) (agent string, key *[32]byte, err error) {
	rest, ok := strings.CutPrefix(string(data), keptKeyHeader)
	if !ok {
		return "", nil, errors.New("not a key file the phoenix CLI keeps")
	}
	line, encoded, _ := strings.Cut(rest, "\n")
	quoted, ok := strings.CutPrefix(line, "agent ")
	if ok {
		agent, err = strconv.Unquote(quoted)
	}
	if !ok || err != nil {
		return "", nil, errors.New("kept key file names no agent")
	}
	key, err = DecodeSealKey(strings.TrimSpace(encoded))
	return agent, key, err
}

// ReadSealKeyFile reads a seal private key file that only its owner can read.
// ok, when set, is one more check made on the very file that is read.
func ReadSealKeyFile(path string, ok func(os.FileInfo) error) ([]byte, error) {
	return ReadSealKeyFileWith(os.Open, path, ok)
}

// ReadSealKeyFileWith is ReadSealKeyFile that opens the file with open.
func ReadSealKeyFileWith(open func(string) (*os.File, error), path string, ok func(os.FileInfo) error) ([]byte, error) {
	f, err := open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrSealKeyFileNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("opening seal key file: %w", err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat seal key file: %w", err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%w: %s has mode %04o", ErrSealKeyInsecurePerm, path, info.Mode().Perm())
	}

	if ok != nil {
		if err := ok(info); err != nil {
			return nil, err
		}
	}

	data, err := io.ReadAll(f)
	if err != nil {
		return nil, fmt.Errorf("reading seal key file: %w", err)
	}
	return data, nil
}

// DeriveSealPublicKey derives the X25519 public key from a private key.
func DeriveSealPublicKey(privKey *[32]byte) *[32]byte {
	pub, _ := curve25519.X25519(privKey[:], curve25519.Basepoint)
	var out [32]byte
	copy(out[:], pub)
	return &out
}

// EncodeSealKey encodes a 32-byte key as base64.
func EncodeSealKey(key *[32]byte) string {
	return base64.StdEncoding.EncodeToString(key[:])
}

// DecodeSealKey decodes a base64-encoded 32-byte key.
func DecodeSealKey(encoded string) (*[32]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("base64 decode: %w", err)
	}
	if len(raw) != SealKeySize {
		return nil, ErrSealKeySize
	}
	var key [32]byte
	copy(key[:], raw)
	return &key, nil
}
