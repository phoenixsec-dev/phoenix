package recognize

import (
	"strings"
	"testing"
)

// Made-up processes. Everything a test does not say is as it should be.
const (
	claudeFile = "/home/dev/.local/share/claude/versions/2.1.0"
	codexFile  = "/usr/local/bin/codex"
)

func proc(file, folder string, change ...func(*Process)) Process {
	p := Process{Program: Path{file, OK}, Folder: Path{folder, OK}, Normal: true}
	for _, c := range change {
		c(&p)
	}
	return p
}

func program(s State) func(*Process) {
	return func(p *Process) {
		if p.Program.State = s; s == Unreadable {
			p.Program.Path = ""
		}
	}
}
func folder(s State) func(*Process)     { return func(p *Process) { p.Folder.State = s } }
func private(p *Process)                { p.Normal = false }
func script(path string) func(*Process) { return func(p *Process) { p.Script = &Path{path, OK} } }

var (
	cli   = proc("/usr/local/bin/phoenix", "/srv/app")
	shell = proc("/usr/bin/bash", "/srv/app")
)

// from is the caller "dev" (1001) with these processes.
func from(chain ...Process) Facts {
	return Facts{V: 2, UID: 1001, Login: "dev", UnitRead: true, Chain: chain}
}

func rule(identity, login, program string, folders ...string) Rule {
	return Rule{ID: identity, Login: login, Program: program, Folders: folders, Identity: identity, Serial: "s-" + identity}
}

func TestJudge(t *testing.T) {
	claude := proc(claudeFile, "/srv/app")
	codex := proc(codexFile, "/srv/app")
	two := []Rule{rule("claude-app", "dev", "claude-code", "/srv/app"), rule("codex-any", "dev", "codex")}
	loginLast := append(append([]Rule{}, two...), rule("anyone", "dev", ""))
	unit := func(f Facts, u string, read bool) Facts { f.Unit, f.UnitRead = u, read; return f }
	broken := func(f Facts) Facts { f.Broken = true; return f }
	unitRule := Rule{Login: "dev", Unit: "backup.service", Identity: "backup", Serial: "s"}

	for name, c := range map[string]struct {
		facts Facts
		rules []Rule
		want  Outcome
		id    string // the identity when allowed
	}{
		"the program in its folder":              {from(cli, shell, claude), two, Allowed, "claude-app"},
		"below its folder":                       {from(cli, proc(claudeFile, "/srv/app/web")), two, Allowed, "claude-app"},
		"a folder whose name only begins alike":  {from(cli, proc(claudeFile, "/srv/app2")), two, NotRecognized, ""},
		"the shell's folder does not count":      {from(cli, shell, proc(claudeFile, "/srv/other")), two, NotRecognized, ""},
		"no agent program":                       {from(cli, shell), two, NotRecognized, ""},
		"no agent program, a rule for the login": {from(cli, shell), loginLast, Allowed, "anyone"},
		"the first rule that applies":            {from(cli, claude), loginLast, Allowed, "claude-app"},
		"another login":                          {Facts{UID: 1002, Login: "eve", Chain: []Process{cli, claude}}, loginLast, NotRecognized, ""},
		"a login by number":                      {from(cli, claude), []Rule{rule("n", "1001", "claude-code")}, Allowed, "n"},
		"a login by another number":              {from(cli, claude), []Rule{rule("n", "1002", "claude-code")}, NotRecognized, ""},
		"no rules":                               {from(cli, claude), nil, NotRecognized, ""},
		"a number nobody has here":               {Facts{UID: 65534, Login: "nobody", Chain: []Process{cli}}, []Rule{rule("n", "nobody", ""), rule("m", "65534", "")}, NotRecognized, ""},

		// Can't tell is a refusal and never the next rule or the next program.
		"deleted or replaced":             {from(cli, proc(claudeFile, "/srv/app", program(Deleted))), loginLast, Unclear, ""},
		"a private mount namespace":       {from(cli, proc(claudeFile, "/srv/app", program(Foreign), private)), loginLast, Unclear, ""},
		"only the view is private":        {from(cli, proc(claudeFile, "/srv/app", private)), loginLast, Unclear, ""},
		"a foreign file, normal view":     {from(cli, proc(claudeFile, "/srv/app", program(Foreign))), loginLast, Unclear, ""},
		"a foreign file of no known name": {from(proc("/usr/bin/bash", "/", program(Foreign)), claude), loginLast, Unclear, ""},
		"unreadable below a known one":    {from(cli, proc("", "/", program(Unreadable)), claude), two, Unclear, ""},
		"unreadable above a known one":    {from(cli, claude, proc("", "/", program(Unreadable))), two, Unclear, ""},
		"parents that got lost":           {broken(from(cli, claude)), two, Unclear, ""},
		"nothing but lost":                {broken(from()), two, Unclear, ""},
		"its folder is gone":              {from(cli, proc(claudeFile, "/srv/app", folder(Deleted))), loginLast, Unclear, ""},
		"its folder is foreign":           {from(cli, proc(claudeFile, "/srv/app", folder(Foreign))), loginLast, Unclear, ""},
		"no rule asks for the folder":     {from(cli, proc(codexFile, "/x", folder(Deleted))), two, Allowed, "codex-any"},
		// What cannot be told does not matter to a rule that asks for the login only.
		"only the login is asked for": {broken(from(cli, proc("", "/", program(Unreadable)))), []Rule{rule("all", "dev", "")}, Allowed, "all"},
		// An ordinary program that an update replaced is no agent.
		"a replaced shell": {from(cli, proc("/usr/bin/bash", "/", program(Deleted)), claude), two, Allowed, "claude-app"},

		// One agent inside another.
		"different identities":           {from(cli, codex, shell, claude), two, AgentInAgent, ""},
		"the outer one has no rule":      {from(cli, codex, proc(claudeFile, "/tmp")), two, AgentInAgent, ""},
		"the inner one has no rule":      {from(cli, proc(claudeFile, "/tmp"), codex), two, NotRecognized, ""},
		"both the same identity":         {from(cli, claude, shell, proc(claudeFile, "/srv/app/x")), two, Allowed, "claude-app"},
		"both by one rule for the login": {from(cli, codex, claude), []Rule{rule("all", "dev", "")}, Allowed, "all"},
		"same name, other serial": {from(cli, codex, claude), []Rule{{Login: "dev", Program: "codex", Identity: "x", Serial: "1"},
			{Login: "dev", Program: "claude-code", Identity: "x", Serial: "2"}}, AgentInAgent, ""},

		// Interpreters: by the script their command line names.
		"a listed script":                    {from(cli, proc("/usr/bin/node", "/srv", script("/usr/lib/node_modules/@openai/codex/bin/codex.js"))), two, Allowed, "codex-any"},
		"another script":                     {from(cli, proc("/usr/bin/node", "/srv", script("/srv/server.js")), claude), two, Allowed, "claude-app"},
		"an unreadable script":               {from(cli, proc("/usr/bin/node", "/srv", func(p *Process) { p.Script = &Path{State: Unreadable} }), claude), two, Unclear, ""},
		"npm's starter and the real program": {from(cli, codex, proc("/usr/bin/node", "/srv/app", script("/usr/local/bin/codex"))), two, Allowed, "codex-any"},

		"the same as npm installs them": {from(cli, proc("/usr/lib/node_modules/@openai/codex/node_modules/@openai/codex-linux-x64/vendor/x86_64-unknown-linux-musl/bin/codex", "/srv/app"),
			proc("/usr/bin/node", "/srv/app", script("/usr/bin/codex"))), two, Allowed, "codex-any"},

		// A program a rule names by its path.
		"by a path":                       {from(cli, proc("/opt/agents/7/foo", "/")), []Rule{rule("foo", "dev", "/opt/agents/*/foo")}, Allowed, "foo"},
		"a star is one folder":            {from(cli, proc("/opt/agents/7/8/foo", "/")), []Rule{rule("foo", "dev", "/opt/agents/*/foo")}, NotRecognized, ""},
		"another login's rule lists none": {from(cli, proc("/opt/foo", "/"), claude), append([]Rule{rule("foo", "eve", "/opt/foo")}, two...), Allowed, "claude-app"},
		"a listed program by its path":    {from(cli, codex), []Rule{rule("c", "dev", codexFile)}, Allowed, "c"},
		"a folder rule needs an agent":    {from(cli, shell), []Rule{rule("f", "dev", "", "/srv")}, NotRecognized, ""},
		"any agent in a folder":           {from(cli, codex), []Rule{rule("f", "dev", "", "/srv")}, Allowed, "f"},

		"a unit":            {unit(from(cli), "backup.service", true), []Rule{unitRule}, Allowed, "backup"},
		"another unit":      {unit(from(cli), "user@1001.service", true), []Rule{unitRule}, NotRecognized, ""},
		"an unknown unit":   {unit(from(cli), "", false), []Rule{unitRule, rule("all", "dev", "")}, Unclear, ""},
		"no matter for all": {unit(from(cli), "", false), two, NotRecognized, ""},
	} {
		d := Judge(c.facts, c.rules)
		if d.Outcome != c.want || d.Rule.Identity != c.id {
			t.Errorf("%s: outcome %d as %q, want %d as %q", name, d.Outcome, d.Rule.Identity, c.want, c.id)
		}
		if (d.Outcome == Allowed) != (d.Rule.Serial != "") {
			t.Errorf("%s: a rule without an allow, or the reverse", name)
		}
	}
}

// What the audit log and a refusal can say about a match.
func TestDecisionSays(t *testing.T) {
	rules := []Rule{rule("a", "dev", "claude-code"), rule("b", "dev", "codex")}
	node := proc("/usr/bin/node", "/srv/x", script("/usr/bin/codex"))
	d := Judge(from(cli, node), rules)
	if d.Inner.Program != "codex" || d.Inner.How != ByScript || d.Inner.Folder != "/srv/x" || d.Outer.How != "" {
		t.Errorf("a script: %+v", d)
	}
	d = Judge(from(cli, node, shell, proc(claudeFile, "/srv/y")), rules)
	if d.Outcome != AgentInAgent || d.Inner.Program != "codex" || d.Outer.Program != "claude-code" || d.Outer.How != ByFile {
		t.Errorf("nested: %+v", d)
	}
}

// These get past a rule on purpose: the login is the same, and a program and a
// folder are only a name tag there. The docs must not claim more. If one of
// these ever fails, change docs/local-service.md with it.
func TestNotStoppedOnASharedLogin(t *testing.T) {
	rules := []Rule{rule("claude-app", "dev", "claude-code", "/srv/app"), rule("codex-any", "dev", "codex")}
	for name, f := range map[string]Facts{
		"codex starts Claude Code detached, in its folder": from(cli, proc(claudeFile, "/srv/app")),
		"a script that says it is a listed one":            from(cli, proc("/tmp/node", "/", script("/usr/bin/codex"))),
		"Claude Code runs an unlisted copy of codex":       from(cli, proc("/tmp/helper", "/"), proc(claudeFile, "/srv/app")),
		"an own file where the list looks in a home":       from(cli, proc("/home/dev/.local/share/claude/versions/mine", "/srv/app")),
	} {
		if d := Judge(f, rules); d.Outcome != Allowed {
			t.Errorf("%s: outcome %d; if that is stopped now, the docs say too little", name, d.Outcome)
		}
	}
}

func TestScriptOf(t *testing.T) {
	for line, want := range map[string]string{
		"node|/usr/bin/codex|--full-auto": "/usr/bin/codex", "node|--no-warnings|/a/b.js": "/a/b.js", "/usr/bin/python3|/a/x.py": "/a/x.py",
		"node|-r|/pre.js|--import|/pre2.js|/usr/bin/codex": "/usr/bin/codex", "node|--require=/pre.js|/usr/bin/codex": "/usr/bin/codex",
		"node|server.js|/usr/bin/codex": "/srv/server.js", "node|../bin/codex": "/bin/codex", "bun|run|./x.ts": "/srv/x.ts", "node|/a/../b": "/b",
		// None: nothing is sent, also not a word that may be anything.
		"node": "-", "node|-e|x()|/usr/bin/codex": "-", "python3|-m|http.server|/a": "-", "bun|run|build": "-", "node|hunter2": "-",
		// The text is not a command line any more, or cannot be shown.
		"npm exec something": "?", "gemini": "?", "": "?", "/usr/bin/codex|-x": "?", "node|/a\n": "?",
	} {
		got, s := "-", ScriptOf(strings.Split(line, "|"), Path{"/srv", OK})
		if s != nil {
			if got = s.Path; s.State != OK {
				got = "?"
			}
		}
		if got != want {
			t.Errorf("%q: %q, want %q", line, got, want)
		}
	}
	if s := ScriptOf([]string{"node", "x.js"}, Path{State: Unreadable}); s == nil || s.State != Unreadable {
		t.Errorf("a relative script in an unknown folder: %+v", s)
	}
	for p, want := range map[string]bool{"/usr/bin/node": true, "/usr/bin/python3.13": true, "/usr/bin/bash": false, "/x/node.sh": false} {
		if Interpreter(p) != want {
			t.Errorf("%s: %v", p, !want)
		}
	}
}

// Every place in the list is one a rule could name too: a full path, with no
// star that takes in more than a part of one folder name.
func TestPrograms(t *testing.T) {
	seen := map[string]bool{}
	for _, p := range Programs {
		if p.ID == "" || p.Name == "" || seen[p.ID] || len(p.Files)+len(p.Scripts) == 0 {
			t.Errorf("%+v", p)
		}
		seen[p.ID] = true
		for _, f := range append(append([]string{}, p.Files...), p.Scripts...) {
			if !strings.HasPrefix(f, "/") || !validProgram(f) {
				t.Errorf("%s: %q", p.ID, f)
			}
		}
	}
}

// Where the makers' own installers and packages put the program that runs. Taken
// from what they publish; docs/recognizing-programs-design.md says from where.
var realFiles = map[string][]string{
	"claude-code": {
		"/home/dev/.local/share/claude/versions/2.1.352",
		"/usr/bin/claude",
		"/usr/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe",
		"/home/dev/.nvm/versions/node/v22.23.2/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe",
		"/usr/local/lib/node_modules/@anthropic-ai/claude-code/node_modules/@anthropic-ai/claude-code-linux-arm64-musl/claude",
		"/root/.bun/install/global/node_modules/@anthropic-ai/claude-code/bin/claude.exe",
		"/home/linuxbrew/.linuxbrew/Caskroom/claude-code/2.1.352/claude",
		"/home/linuxbrew/.linuxbrew/Caskroom/claude-code@latest/2.1.358/claude",
		"/home/dev/.vscode-server/extensions/anthropic.claude-code-2.1.358-linux-x64/resources/native-binary/claude",
	},
	"codex": {
		"/home/dev/.codex/packages/standalone/releases/0.179.0-x86_64-unknown-linux-musl/bin/codex",
		"/root/.codex/packages/standalone/releases/0.179.0-aarch64-unknown-linux-musl/bin/codex",
		"/home/dev/.codex/packages/standalone/releases/0.132.0-x86_64-unknown-linux-musl/codex",
		"/home/dev/.codex/packages/app-server-daemon/releases/0.179.0-x86_64-unknown-linux-musl/bin/codex",
		"/usr/local/lib/node_modules/@openai/codex/node_modules/@openai/codex-linux-x64/vendor/x86_64-unknown-linux-musl/bin/codex",
		"/usr/lib/node_modules/@openai/codex/node_modules/@openai/codex-linux-arm64/vendor/aarch64-unknown-linux-musl/bin/codex",
		"/usr/lib/node_modules/@openai/codex/node_modules/@openai/codex-linux-x64/vendor/x86_64-unknown-linux-musl/codex/codex",
		"/usr/lib/node_modules/@openai/codex/vendor/x86_64-unknown-linux-musl/codex/codex",
		"/home/dev/.bun/install/global/node_modules/@openai/codex-linux-x64/vendor/x86_64-unknown-linux-musl/bin/codex",
		"/home/linuxbrew/.linuxbrew/Caskroom/codex/0.180.0/bin/codex",
		"/home/dev/.vscode/extensions/openai.chatgpt-26.51218.51550-linux-x64/bin/linux-x86_64/codex",
		"/usr/local/bin/codex",
	},
	"opencode": {
		"/home/dev/.opencode/bin/opencode",
		"/usr/bin/opencode",
		"/usr/local/lib/node_modules/@opencode/cli/bin/opencode.exe",
		"/usr/local/lib/node_modules/opencode-ai/bin/opencode.exe",
		"/usr/local/lib/node_modules/opencode-ai/bin/.opencode",
		"/usr/lib/node_modules/opencode-ai/node_modules/opencode-linux-x64-baseline-musl/bin/opencode",
		"/root/.bun/install/global/node_modules/opencode-ai/bin/opencode.exe",
		"/home/linuxbrew/.linuxbrew/Cellar/opencode/2.5.1/bin/opencode",
		"/home/linuxbrew/.linuxbrew/Cellar/opencode-v2/2.6.7/bin/opencode",
	},
}

// The scripts that node runs for the same programs.
var realScripts = map[string][]string{
	"claude-code": {"/usr/local/bin/claude", "/usr/lib/node_modules/@anthropic-ai/claude-code/cli.js"},
	"codex":       {"/usr/local/bin/codex", "/usr/local/lib/node_modules/@openai/codex/bin/codex.js"},
	"opencode":    {"/usr/local/bin/opencode", "/usr/lib/node_modules/opencode-ai/bin/opencode"},
	"gemini-cli": {
		"/usr/local/bin/gemini",
		"/home/dev/.nvm/versions/node/v22.23.2/bin/gemini",
		"/home/linuxbrew/.linuxbrew/bin/gemini",
		"/usr/local/lib/node_modules/@google/gemini-cli/bundle/gemini.js",
		"/usr/local/lib/node_modules/@google/gemini-cli/dist/index.js",
	},
}

// Paths that look like one on the list and are not: other programs of the same
// packages, one folder more or less, and a listed end under some other folder.
var nearMisses = []string{
	"/home/dev/.local/share/claude/versions/2.1.352/claude",
	"/home/dev/.local/share/claude/2.1.352",
	"/home/dev/work/.local/share/claude/versions/2.1.352",
	"/usr/lib/node_modules/@anthropic-ai/claude-code/bin/claude",
	"/home/linuxbrew/.linuxbrew/Caskroom/claude-code-helper/2.1.352/claude",
	"/home/dev/.codex/packages/standalone/releases/bin/codex",
	"/home/dev/.codex/packages/standalone/releases/0.179.0-x86_64-unknown-linux-musl/x/bin/codex",
	"/home/dev/.codex/packages/standalone/releases/0.179.0-x86_64-unknown-linux-musl/bin/codex-code-mode-host",
	"/home/dev/.codex/packages/standalone/releases/0.179.0-x86_64-unknown-linux-musl/codex-resources/bwrap",
	"/home/dev/.codex/packages/other/releases/0.179.0-x86_64-unknown-linux-musl/bin/codex",
	"/home/dev/work/.codex/packages/standalone/releases/0.179.0-x86_64-unknown-linux-musl/bin/codex",
	"/srv/users/dev/.local/share/claude/versions/2.1.352",
	"/tmp/.codex/packages/standalone/releases/0.179.0-x86_64-unknown-linux-musl/bin/codex",
	"/usr/lib/node_modules/@openai/codex/node_modules/@openai/codex-linux-x64/vendor/x86_64-unknown-linux-musl/bin/codex-code-mode-host",
	"/usr/lib/node_modules/@openai/codex/node_modules/@openai/codex-linux-x64/vendor/bin/codex",
	"/usr/lib/node_modules/@openai/codex/node_modules/@evil/codex-linux-x64/vendor/x86_64-unknown-linux-musl/bin/codex",
	"/srv/app/node_modules/@openai/codex-linux-x64/vendor/x86_64-unknown-linux-musl/bin/codex",
	"/home/linuxbrew/.linuxbrew/Caskroom/codex/0.180.0/codex-path/rg",
	"/home/dev/.vscode/extensions/other.chatgpt-1.0.0/bin/linux-x86_64/codex",
	"/usr/lib/node_modules/opencode-ai/bin/opencode2.exe",
	"/usr/lib/node_modules/opencode-other/bin/opencode.exe",
	"/usr/lib/node_modules/@other/cli/bin/opencode.exe",
	"/srv/app/node_modules/@opencode/cli/bin/opencode.exe",
	"/home/dev/.cache/opencode/bin/opencode-pty/0.6.0/opencode-pty",
	"/home/linuxbrew/.linuxbrew/Cellar/opencode/2.5.1/libexec/bin/opencode",
	"/usr/lib/node_modules/@google/gemini-cli/bundle/other.js",
	"/srv/app/node_modules/@google/gemini-cli/bundle/gemini.js",
}

// What the makers install is recognized, by the strong match where the program is
// a file of its own, and what only looks like it is not.
func TestRealPaths(t *testing.T) {
	for script, real := range map[bool]map[string][]string{false: realFiles, true: realScripts} {
		for id, paths := range real {
			for _, p := range paths {
				if got := namesOf(p, script, nil); len(got) != 1 || got[0] != id {
					t.Errorf("%s is %v, want %s", p, got, id)
				}
			}
		}
	}
	for _, p := range nearMisses {
		if got := append(namesOf(p, false, nil), namesOf(p, true, nil)...); len(got) != 0 {
			t.Errorf("%s is taken for %v", p, got)
		}
	}
	for _, p := range Programs {
		if len(realFiles[p.ID])+len(realScripts[p.ID]) == 0 {
			t.Errorf("no real path of %s is tested", p.ID)
		}
	}
}

func TestFactsRoundTrip(t *testing.T) {
	f := from(cli, proc("/usr/bin/node", "/srv/ü", script("/a")), proc("", "/", program(Unreadable)))
	f.Unit = "a.service"
	got, err := ParseFacts(f.Encode())
	if err != nil || got.Encode() != f.Encode() || len(got.Chain) != 3 || got.Chain[1].Script.Path != "/a" {
		t.Fatalf("%+v %v", got, err)
	}
	// Too long: cut at the far end, and marked so that it is unclear.
	long := from()
	for range MaxChain {
		long.Chain = append(long.Chain, proc("/"+strings.Repeat("x", 3000), "/"))
	}
	got, err = ParseFacts(long.Encode())
	if err != nil || !got.Broken || len(got.Chain) == 0 || len(got.Chain) >= MaxChain {
		t.Errorf("a long chain: %d %v %v", len(got.Chain), got.Broken, err)
	}
	for name, change := range map[string]func(*Facts){
		"nobody's number":   func(f *Facts) { f.UID = 1<<32 - 1 },
		"no processes":      func(f *Facts) { f.Chain = nil },
		"a number as login": func(f *Facts) { f.Login = "1001" },
		"a relative path":   func(f *Facts) { f.Chain[0].Program.Path = "x" },
		"a path with ..":    func(f *Facts) { f.Chain[0].Folder.Path = "/a/../b" },
		"a line break":      func(f *Facts) { f.Chain[0].Folder.Path = "/a\nb" },
		"an unknown state":  func(f *Facts) { f.Chain[0].Program.State = "fine" },
		"no state":          func(f *Facts) { f.Chain[0].Folder.State = "" },
		"a path to nothing": func(f *Facts) { f.Chain[0].Program.State = Unreadable },
		"an unread unit":    func(f *Facts) { f.UnitRead = false },
	} {
		f, _ := ParseFacts(f.Encode())
		change(&f)
		if _, err := ParseFacts(f.Encode()); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	for _, s := range []string{"", "e30", "!", strings.Repeat("A", MaxFacts+1)} {
		if _, err := ParseFacts(s); err == nil {
			t.Errorf("%.10q was accepted", s)
		}
	}
}
