package policy

import "strings"

// Hidden secrets: a rule with "hidden": true leaves the matching secrets out
// of what agents can list, search and count. People still see them on the
// dashboard. Nothing else changes: an agent that knows the exact path reads or
// requests it as before.

// Hidden reports whether any rule matching secretPath hides it from agents,
// and the most specific such pattern. Every matching rule counts, so a
// narrower rule without the flag does not show the secret again.
func (e *Engine) Hidden(secretPath string) (pattern string, ok bool) {
	if e == nil {
		return "", false
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	return overlayIn(e.rules, secretPath, func(r Rule) bool { return r.Hidden })
}

// HidesAny reports whether any rule hides secrets.
func (e *Engine) HidesAny() bool {
	if e == nil {
		return false
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	for _, r := range e.rules {
		if r.Hidden {
			return true
		}
	}
	return false
}

// jsonPlain undoes what JSON does to characters a path can hold, so a path is
// found in a rule that was logged as JSON too.
var jsonPlain = strings.NewReplacer(`\u0026`, "&", `\u003c`, "<", `\u003e`, ">", `\"`, `"`, `\\`, `\`)

// NamesHidden reports whether text (an audit line's path or details, a rule's
// pattern, a change's summary) names a hidden secret or folder. It is for
// deciding what to leave out of an answer, so it errs towards yes.
func (e *Engine) NamesHidden(text string) bool {
	if e == nil || text == "" {
		return false
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	plain := ""
	for pattern, r := range e.rules {
		if !r.Hidden {
			continue
		}
		if plain == "" {
			plain = jsonPlain.Replace(text)
		}
		base, kind := globForm(pattern)
		if base == "*" || base == "**" {
			if strings.Contains(text, "/") { // every secret's name has one
				return true
			}
			continue
		}
		// Both ways: a name may itself hold what looks like an escape.
		folder := kind != globExact
		if namesPath(text, base, folder) || namesPath(plain, base, folder) {
			return true
		}
	}
	return false
}

// namesPath reports whether path stands in text as a whole name: not as part
// of a longer word, and followed by a slash only when folder is set.
func namesPath(text, path string, folder bool) bool {
	for from := 0; ; {
		i := strings.Index(text[from:], path)
		if i < 0 {
			return false
		}
		start, end := from+i, from+i+len(path)
		if (start == 0 || !nameByte(text[start-1])) &&
			(end == len(text) || !nameByte(text[end]) && (folder || text[end] != '/')) {
			return true
		}
		from = start + 1
	}
}

// nameByte reports whether c would make a name before or after it another one.
func nameByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_'
}
