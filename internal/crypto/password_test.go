package crypto

import (
	"strings"
	"testing"
)

// Each set gives its usual or the asked length, only its own characters and at
// least one of each kind; other lengths and sets are refused.
func TestGenerateSecret(t *testing.T) {
	for name, cs := range charSets {
		all, seen := strings.Join(cs.groups, ""), map[string]bool{}
		for _, length := range []int{0, cs.min, 100, MaxGeneratedLength} {
			v, err := GenerateSecret(length, name)
			if err != nil {
				t.Fatal(err)
			}
			want := length
			if want == 0 {
				want = cs.length
			}
			if len(v) != want || strings.Trim(v, all) != "" || !hasEach(v, cs.groups) || seen[v] {
				t.Errorf("%s, length %d: wrong length or characters", name, length)
			}
			seen[v] = true
		}
		for _, bad := range []int{-1, 1, cs.min - 1, MaxGeneratedLength + 1} {
			if _, err := GenerateSecret(bad, name); err == nil {
				t.Errorf("%s: length %d accepted", name, bad)
			}
		}
	}
	if v, err := GenerateSecret(0, ""); err != nil || len(v) != 24 {
		t.Errorf("default: %d characters, %v", len(v), err)
	}
	if _, err := GenerateSecret(0, "digits"); err == nil {
		t.Error("an unknown set was accepted")
	}
}
