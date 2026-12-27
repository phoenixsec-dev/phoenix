// Package skill carries the agent guide that matches the installed CLI.
package skill

import _ "embed"

// Guide is the same file shipped in the release archive.
//
//go:embed SKILL.md
var Guide string
