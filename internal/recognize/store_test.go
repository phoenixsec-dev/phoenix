package recognize

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/phoenixsec/phoenix/internal/fsutil"
)

const nas, box = "mch_0123456789ab", "mch_ba9876543210"

func code(err error) string {
	var e *Error
	errors.As(err, &e)
	if e == nil {
		return ""
	}
	return e.Code
}

func TestStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "caller-rules.json")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	add := func(id string, r Rule, before string) Rule {
		t.Helper()
		got, _, err := s.Add(id, r, before)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	b := add(nas, rule("b", "dev", ""), "")
	a := add(nas, rule("a", "dev", "codex", "/srv/z", "/srv/a", "/srv/a"), b.ID)
	add(box, rule("b", "dev", ""), "")
	before := s.For(nas)

	for name, r := range map[string]Rule{
		"no login": rule("x", "", "codex"), "a pattern as login": rule("x", "*", ""), "a login with a blank": rule("x", "a b", ""),
		"nobody's number": rule("x", "65534", ""), "no number at all": rule("x", "4294967295", ""), "too big a number": rule("x", "9999999999", ""),
		"an unknown program": rule("x", "dev", "vim"), "a relative program": rule("x", "dev", "bin/x"),
		"any file": rule("x", "dev", "/*/x"), "a file in /": rule("x", "dev", "/x"), "a class": rule("x", "dev", "/a/[x]"),
		"a relative folder": rule("x", "dev", "", "srv"), "a slash at the end": rule("x", "dev", "", "/srv/"),
		"a deleted folder": rule("x", "dev", "", "/srv (deleted)"),
		"a scope":          {Login: "dev", Unit: "x.scope", Identity: "x", Serial: "s"},
		"no identity":      {Login: "dev"},
	} {
		if _, _, err := s.Add(nas, r, ""); code(err) != CodeRuleInvalid {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, _, err := s.Add(nas, rule("c", "dev", "codex", "/srv/a", "/srv/z"), ""); code(err) != CodeRuleExists {
		t.Errorf("the same conditions twice: %v", err)
	}
	if _, _, err := s.Add(nas, rule("c", "dev", "opencode"), "00000000"); code(err) != CodeRuleNotFound {
		t.Errorf("in front of nothing: %v", err)
	}

	// What is on disk is what is in use, in order.
	s2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if l := s2.For(nas); len(l) != 2 || l[0].ID != a.ID || l[1].ID != b.ID || len(l[0].Folders) != 2 {
		t.Errorf("read again: %+v", l)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0600 {
		t.Errorf("mode %v", fi.Mode())
	}
	if ids := s.Machines("b", "s-b"); len(ids) != 2 || len(s.Machines("b", "other")) != 0 {
		t.Errorf("machines with a rule for b: %v", ids)
	}
	if _, _, err := s.Forget(nas, a.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Forget(nas, a.ID); code(err) != CodeRuleNotFound {
		t.Errorf("twice: %v", err)
	}
	if len(before) != 2 || before[0].ID != a.ID {
		t.Error("a list a request was reading changed under it")
	}
	if s.Drop(nas) != nil || s.For(nas) != nil || len(s.For(box)) != 1 {
		t.Error("dropping one machine's rules")
	}

	// A change that cannot be saved does not count.
	s.ops = fsutil.AtomicOps{Write: func(*os.File, []byte) error { return errors.New("disk") }}
	if _, _, err := s.Add(box, rule("x", "eve", ""), ""); code(err) != CodeSaveFailed || len(s.For(box)) != 1 {
		t.Errorf("a failed save: %v", err)
	}
}

// A file that could let somebody in by a mistake in it is not used at all.
func TestOpenRefuses(t *testing.T) {
	good := `{"version":1,"machines":{"` + nas + `":[{"id":"0a0b0c0d","login":"dev","identity":"a","serial":"s"}]}}`
	for name, change := range map[string][2]string{
		"as it should be": {"", ""},
		"no login":        {`"login":"dev",`, ``}, "an empty login": {`"dev"`, `""`}, "an unknown condition": {`"login"`, `"host":"x","login"`},
		"a number nobody can have": {`"dev"`, `"65534"`}, "no serial": {`,"serial":"s"`, ``}, "no id": {`"id":"0a0b0c0d",`, ``}, "a later version": {`"version":1`, `"version":2`},
		"no version": {`"version":1,`, ``}, "not a machine": {nas, "nas"}, "more after it": {`]}}`, `]}} {}`},
	} {
		path := filepath.Join(t.TempDir(), "r.json")
		os.WriteFile(path, []byte(strings.Replace(good, change[0], change[1], 1)), 0600)
		if _, err := Open(path); (err == nil) != (name == "as it should be") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
