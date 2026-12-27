package crypto

import (
	"crypto/rand"
	"fmt"
	"strings"
)

// Making random secrets (phoenix generate).

const (
	upperChars  = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	lowerChars  = "abcdefghijklmnopqrstuvwxyz"
	digitChars  = "0123456789"
	dashChars   = "-_"
	symbolChars = "!#$%&()*+,-./:;<=>?@[]^_{|}~" // no quotes, backslash or space
)

// charSet is one choice of characters for a generated secret.
type charSet struct {
	groups []string // a secret has at least one character of each
	length int      // when none is asked for
	min    int
}

// charSets are the choices by name. "safe" is what the dashboard's "Generate a
// strong one" button makes: 24 characters, about 143 bits.
var charSets = map[string]charSet{
	"safe":    {groups: []string{upperChars, lowerChars, digitChars, dashChars}, length: 24, min: 16},
	"alnum":   {groups: []string{upperChars, lowerChars, digitChars}, length: 24, min: 16},
	"symbols": {groups: []string{upperChars, lowerChars, digitChars, symbolChars}, length: 24, min: 16},
	"hex":     {groups: []string{"0123456789abcdef"}, length: 64, min: 32},
}

// MaxGeneratedLength is the longest secret GenerateSecret makes.
const MaxGeneratedLength = 1024

// GenerateSecret makes a random secret of length characters (0 = the set's
// usual length) from the named set ("" = safe). Its errors never hold a value.
func GenerateSecret(length int, set string) (string, error) {
	if set == "" {
		set = "safe"
	}
	cs, ok := charSets[set]
	if !ok {
		return "", fmt.Errorf("unknown characters %q: use safe, alnum, symbols or hex", set)
	}
	if length == 0 {
		length = cs.length
	}
	if length < cs.min || length > MaxGeneratedLength {
		return "", fmt.Errorf("length must be between %d and %d for %s", cs.min, MaxGeneratedLength, set)
	}
	all := strings.Join(cs.groups, "")
	for {
		out, err := randomChars(length, all)
		if err != nil {
			return "", err
		}
		// Tried again as a whole, so no position is more predictable.
		if hasEach(out, cs.groups) {
			return out, nil
		}
	}
}

// randomChars picks n characters of set, each equally likely.
func randomChars(n int, set string) (string, error) {
	limit := 256 - 256%len(set) // bytes from here up would favour the first characters
	out := make([]byte, 0, n)
	buf := make([]byte, n)
	for len(out) < n {
		if _, err := rand.Read(buf); err != nil {
			return "", fmt.Errorf("generating a secret: %w", err)
		}
		for _, b := range buf {
			if int(b) < limit && len(out) < n {
				out = append(out, set[int(b)%len(set)])
			}
		}
	}
	return string(out), nil
}

// hasEach reports whether s has a character of every group.
func hasEach(s string, groups []string) bool {
	for _, g := range groups {
		if !strings.ContainsAny(s, g) {
			return false
		}
	}
	return true
}
