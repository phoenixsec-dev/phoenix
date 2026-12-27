package recognize

import (
	"path"
	"slices"
	"strings"
)

// ListVersion is the version of the program list below. Raise it with every
// change to the list: it is on the audit line of what the list decided.
const ListVersion = 2

// Program is one coding agent and where it is installed.
type Program struct {
	ID   string
	Name string
	// Files are the program's own file; Scripts what an interpreter runs for it.
	// "*" stands for one folder name or a part of it, never for more.
	Files, Scripts []string
}

// Programs is the list. A program is on it by its path and nothing else: names a
// process gives itself are never looked at. Each path is where the kernel says the
// file is, which is behind any link: ~/.local/bin/codex leads to a release folder.
// Where each one comes from, and how to check them all again, is in
// docs/recognizing-programs-design.md ("Where the paths come from").
var Programs = []Program{
	{ID: "claude-code", Name: "Claude Code",
		Files: places(
			"/usr/bin/claude", "/usr/local/bin/claude", // its apt, dnf and apk packages
			"~/.local/share/claude/versions/*", // its own installer
			"~/.vscode*/extensions/anthropic.claude-code-*/resources/native-binary/claude",
			"brew:Caskroom/claude-code/*/claude", "brew:Caskroom/claude-code@latest/*/claude",
			"npm:@anthropic-ai/claude-code/bin/claude.exe", // on Linux too
			"npm:@anthropic-ai/claude-code/node_modules/@anthropic-ai/claude-code-linux-*/claude",
			"npm:@anthropic-ai/claude-code-linux-*/claude"),
		Scripts: places("bin:claude", "npm:@anthropic-ai/claude-code/cli.js")}, // before 2.1.113
	{ID: "codex", Name: "Codex",
		Files: places(
			"/usr/bin/codex", "/usr/local/bin/codex", "~/.local/bin/codex",
			"~/.codex/packages/standalone/releases/*-linux-*/bin/codex",        // its own installer
			"~/.codex/packages/standalone/releases/*-linux-*/codex",            // the same, for older versions
			"~/.codex/packages/app-server-daemon/releases/*-linux-*/bin/codex", // the same, its background service
			"~/.vscode*/extensions/openai.chatgpt-*/bin/linux-*/codex",
			"brew:Caskroom/codex/*/bin/codex",
			"npm:@openai/codex/vendor/*/codex/codex",
			"npm:@openai/codex/node_modules/@openai/codex-linux-*/vendor/*/bin/codex",
			"npm:@openai/codex/node_modules/@openai/codex-linux-*/vendor/*/codex/codex", // before 0.133
			"npm:@openai/codex-linux-*/vendor/*/bin/codex",
			"npm:@openai/codex-linux-*/vendor/*/codex/codex"),
		Scripts: places("bin:codex", "npm:@openai/codex/bin/codex.js")},
	{ID: "gemini-cli", Name: "Gemini CLI",
		Scripts: places("bin:gemini", "npm:@google/gemini-cli/bundle/gemini.js",
			"npm:@google/gemini-cli/dist/index.js")}, // before 0.36
	{ID: "opencode", Name: "OpenCode",
		Files: places(
			"/usr/bin/opencode", "/usr/local/bin/opencode",
			"~/.opencode/bin/opencode", // its own installer
			"brew:Cellar/opencode/*/bin/opencode", "brew:Cellar/opencode-v2/*/bin/opencode",
			"npm:@opencode/cli/bin/opencode.exe", // version 2, on Linux too
			"npm:opencode-ai/bin/opencode.exe",   // version 1
			"npm:opencode-ai/bin/.opencode",      // before 1.15.1
			"npm:opencode-ai/node_modules/opencode-linux-*/bin/opencode",
			"npm:opencode-linux-*/bin/opencode"),
		Scripts: places("bin:opencode", "npm:opencode-ai/bin/opencode")}, // before 1.15.1
}

// places writes out the shorthand of the list: "~" is a home folder, "npm:" a
// folder npm or Bun installs programs into for everybody or one login, "bin:" a
// folder on the path where they link them, and "brew:" Homebrew's folder on Linux.
func places(list ...string) (out []string) {
	const homebrew = "/home/linuxbrew/.linuxbrew/"
	short := map[string][]string{
		"npm:": {"/usr/lib/node_modules/", "/usr/local/lib/node_modules/", "~/.npm-global/lib/node_modules/",
			"~/.local/lib/node_modules/", "~/.nvm/versions/node/*/lib/node_modules/",
			"~/.bun/install/global/node_modules/", homebrew + "lib/node_modules/"},
		"bin:": {"/usr/bin/", "/usr/local/bin/", "~/.npm-global/bin/", "~/.local/bin/", "~/.nvm/versions/node/*/bin/",
			"~/.bun/bin/", homebrew + "bin/"},
		"brew:": {homebrew},
	}
	for _, p := range list {
		full := []string{p}
		for prefix, folders := range short {
			if rest, ok := strings.CutPrefix(p, prefix); ok {
				full = nil
				for _, f := range folders {
					full = append(full, f+rest)
				}
			}
		}
		for _, f := range full {
			if rest, ok := strings.CutPrefix(f, "~/"); ok {
				out = append(out, "/home/*/"+rest, "/root/"+rest)
			} else {
				out = append(out, f)
			}
		}
	}
	return out
}

// interpreters are the programs, by the end of their path, that run a script
// named on their command line. Only theirs is ever read.
var interpreters = []string{"node", "nodejs", "bun", "deno", "python", "python3"}

// Interpreter reports whether a program's path is an interpreter's.
func Interpreter(program string) bool {
	base := path.Base(program)
	return slices.Contains(interpreters, base) || matchAny([]string{"python3.*"}, base)
}

var (
	// valueOptions are interpreter options whose value is the next argument.
	valueOptions = []string{"-r", "--require", "--import", "--loader", "--experimental-loader", "-C", "--conditions",
		"--env-file", "--env-file-if-exists", "--title", "--preload", "--config", "-W", "-X"}
	// codeOptions are followed by a program's text or a module, not a file.
	codeOptions = []string{"-e", "--eval", "-p", "--print", "-pe", "-c", "-m"}
	// scriptEnds tell a relative path of a script from a bare word, which may be
	// anything and so never leaves the machine.
	scriptEnds = []string{".js", ".mjs", ".cjs", ".ts", ".mts", ".py"}
)

// ScriptOf returns the script that an interpreter's arguments name, nil when they
// name none, and Unreadable when they cannot be made sense of: a process can
// replace its command line with any text, and some do so to look tidy in lists.
// A relative one is taken from the process's folder.
func ScriptOf(args []string, folder Path) *Path {
	unclear := &Path{State: Unreadable}
	if len(args) == 0 || !Interpreter(args[0]) {
		return unclear
	}
	for i := 1; i < len(args); i++ {
		a := args[i]
		switch {
		case slices.Contains(codeOptions, a):
			return nil
		case slices.Contains(valueOptions, a):
			i++
			continue
		case strings.HasPrefix(a, "-"), i == 1 && a == "run":
			continue
		case path.IsAbs(a):
			a = path.Clean(a)
		case strings.Contains(a, "/") || slices.Contains(scriptEnds, path.Ext(a)):
			if folder.State != OK {
				return unclear
			}
			a = path.Join(folder.Path, a)
		default:
			return nil
		}
		if !CleanPath(a) {
			return unclear
		}
		return &Path{Path: a, State: OK}
	}
	return nil
}

// matchAny reports whether p matches a pattern.
func matchAny(patterns []string, p string) bool {
	return slices.ContainsFunc(patterns, func(pat string) bool {
		ok, err := path.Match(pat, p)
		return ok && err == nil
	})
}

// validProgram: an ID from the list, or a full path in which "*" stands for one
// folder name or a part of it. The first folder must be written out.
func validProgram(s string) bool {
	if slices.ContainsFunc(Programs, func(p Program) bool { return p.ID == s }) {
		return true
	}
	first, _, more := strings.Cut(strings.TrimPrefix(s, "/"), "/")
	return CleanPath(s) && more && !strings.Contains(first, "*") && !strings.ContainsAny(s, `?[]\`)
}

// ProgramIDs lists the programs a rule can name without a path.
func ProgramIDs() (ids []string) {
	for _, p := range Programs {
		ids = append(ids, p.ID)
	}
	return ids
}
