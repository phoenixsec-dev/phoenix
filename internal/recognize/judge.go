package recognize

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/phoenixsec/phoenix/internal/machine"
)

// Rule says that callers with this login, and with the program, folder and unit
// it names if any, are one identity.
type Rule struct {
	ID    string `json:"id"`
	Login string `json:"login"` // a name, or a user number
	// Program is an ID from the list, or a path pattern (validProgram).
	Program string `json:"program,omitempty"`
	// Folders: the program's current folder is one of these or below one.
	Folders  []string `json:"folders,omitempty"`
	Unit     string   `json:"unit,omitempty"`
	Identity string   `json:"identity"`
	Serial   string   `json:"serial"`
}

// problem says what is wrong with a rule's conditions, or "".
func (r Rule) problem() string {
	switch {
	case r.Login == "":
		return "a rule needs a login"
	case !ValidLoginName(r.Login) && !validNumber(r.Login):
		return "that is not a login name or a user number"
	case r.Program != "" && !validProgram(r.Program):
		return "a program is one of " + strings.Join(ProgramIDs(), ", ") + ", or the full path of its file, where * stands for one folder name or a part of it"
	case r.Unit != "" && !unitRE.MatchString(r.Unit):
		return "a unit is the full name of a systemd service, such as backup.service"
	case len(r.Folders) > maxFolders:
		return "a rule takes at most " + strconv.Itoa(maxFolders) + " folders"
	case slices.ContainsFunc(r.Folders, func(f string) bool { return !CleanPath(f) || strings.HasSuffix(f, deletedSuffix) }):
		return "a folder is a full path without a slash at its end; * is not a wildcard there"
	}
	return ""
}

const (
	maxFolders = 50
	// deletedSuffix is what Linux adds to the path of a file that is gone.
	deletedSuffix = " (deleted)"
)

// NameTag reports whether the rule tells callers of one login apart, which a
// program of that login can get around.
func (r Rule) NameTag() bool { return r.Program != "" || len(r.Folders) > 0 }

// How a program was matched, as the audit log says it.
const (
	ByFile    = "program-file" // the running file is on the list
	ByScript  = "script-name"  // weaker: an interpreter whose command line names a listed script
	ByLogin   = "login"        // no known program; the rule asked for none
	ByNothing = "unclear"      // a program that could not be told
)

// Agent is one program that counts in a caller's chain of processes.
type Agent struct {
	Program string // its ID or pattern; "" if there is none or it cannot be told
	How     string
	Folder  string

	names   []string // every way a rule can name it
	folder  Path
	unclear string // what cannot be told about it; "" if it can
}

// Outcome is what came of judging a caller.
type Outcome int

const (
	NotRecognized Outcome = iota // no rule is for it
	Allowed
	// Unclear: a rule asks for something that could not be told. A refusal, not
	// a reason to look at a later rule or at a program further up.
	Unclear
	// AgentInAgent: one agent program runs inside another that is a different
	// identity, or none. Refused; the place where a person could be asked.
	AgentInAgent
)

// Decision is an outcome and what it rests on.
type Decision struct {
	Outcome Outcome
	Rule    Rule   // when Allowed
	Inner   Agent  // the caller's own program: the nearest one that counts
	Outer   Agent  // for AgentInAgent, the one it differs from
	Why     string // when Unclear, what cannot be told
}

// Judge decides who a caller is. Rules are read in order and the first that
// applies counts.
func Judge(f Facts, rules []Rule) Decision {
	mine := []Rule{}
	for _, r := range rules {
		if r.forLogin(f) {
			mine = append(mine, r)
		}
	}
	agents := agentsIn(f, mine)
	d := Decision{Inner: agents[0]}
	first, ok, why := find(f, mine, agents[0])
	d.Why = why
	for _, a := range agents[1:] {
		r, okA, whyA := find(f, mine, a)
		if d.Why == "" {
			d.Why = whyA
		}
		if d.Outer.How == "" && (okA != ok || r.Identity != first.Identity || r.Serial != first.Serial) {
			d.Outer = a
		}
	}
	switch {
	case d.Why != "":
		d.Outcome = Unclear
	case !ok:
		d.Outcome = NotRecognized
	case d.Outer.How != "":
		d.Outcome = AgentInAgent
	default:
		d.Outcome, d.Rule = Allowed, first
	}
	if d.Outcome != AgentInAgent {
		d.Outer = Agent{}
	}
	return d
}

// find returns the first rule that applies to a program. why says what one asks
// for that cannot be told, if that comes first.
func find(f Facts, rules []Rule, a Agent) (r Rule, ok bool, why string) {
	for _, r := range rules {
		switch r.applies(f, a) {
		case yes:
			return r, true, ""
		case cannotTell:
			switch {
			case r.Unit != "" && !f.UnitRead:
				return Rule{}, false, "which systemd unit it belongs to"
			case a.unclear != "":
				return Rule{}, false, a.unclear
			}
			return Rule{}, false, "the folder of " + a.Program + ", which is gone or not one of this machine's"
		}
	}
	return Rule{}, false, ""
}

// answer is what one condition says.
type answer int

const (
	no answer = iota
	cannotTell
	yes
)

// validNumber reports whether s is a user number that a login can have.
func validNumber(s string) bool {
	n, err := strconv.ParseUint(s, 10, 32)
	return numberRE.MatchString(s) && err == nil && n != overflowUID && n != math.MaxUint32
}

// overflowUID is what Linux says for a user number that does not exist here, such
// as one of a container's own. Many different callers look like it.
const overflowUID = 65534

// forLogin compares the login. The kernel vouches for the number; the machine's
// own list of logins gives the name.
func (r Rule) forLogin(f Facts) bool {
	if f.UID == overflowUID {
		return false
	}
	if numberRE.MatchString(r.Login) {
		return r.Login == strconv.FormatUint(uint64(f.UID), 10)
	}
	return r.Login != "" && r.Login == f.Login
}

// applies reports whether every condition holds. One that does not is a no,
// whatever cannot be told about the others.
func (r Rule) applies(f Facts, a Agent) answer {
	all := yes
	and := func(x answer) { all = min(all, x) }
	if !r.forLogin(f) {
		return no
	}
	if r.Unit != "" {
		switch {
		case !f.UnitRead:
			and(cannotTell)
		case f.Unit != r.Unit:
			and(no)
		}
	}
	if !r.NameTag() {
		return all
	}
	switch {
	case a.unclear != "":
		and(cannotTell)
	case len(a.names) == 0:
		and(no)
	default:
		if r.Program != "" && !slices.Contains(a.names, r.Program) {
			and(no)
		}
		if len(r.Folders) > 0 {
			if a.folder.State != OK {
				and(cannotTell)
			} else if !slices.ContainsFunc(r.Folders, func(top string) bool { return within(a.folder.Path, top) }) {
				and(no)
			}
		}
	}
	return all
}

// within reports whether a folder is top or below it.
func within(folder, top string) bool {
	return folder == top || top == "/" || strings.HasPrefix(folder, top+"/")
}

// agentsIn returns the programs that count in the chain, the caller's side
// first; if there are none, one that says so.
func agentsIn(f Facts, rules []Rule) []Agent {
	var out []Agent
	for _, p := range f.Chain {
		if a, counts := classify(p, rules); counts {
			out = append(out, a)
		}
	}
	if f.Broken {
		out = append(out, Agent{How: ByNothing, unclear: "every program it was started from"})
	}
	if len(out) == 0 {
		out = []Agent{{How: ByLogin}}
	}
	return out
}

// classify says what one process is. counts is false for a program that is
// plainly this machine's own and not an agent.
func classify(p Process, rules []Rule) (a Agent, counts bool) {
	unclear := func(what string) (Agent, bool) { return Agent{How: ByNothing, unclear: what}, true }
	switch p.Program.State {
	case Unreadable:
		return unclear("one of the programs it was started from")
	case Foreign:
		return unclear("what " + p.Program.Path + " is: it runs in a sandbox or container with files of its own")
	}
	names, how := namesOf(p.Program.Path, false, rules), ByFile
	if len(names) == 0 && p.Script != nil {
		if p.Script.State != OK {
			return unclear("what " + p.Program.Path + " runs: its command line does not say")
		}
		names, how = namesOf(p.Script.Path, true, rules), ByScript
	}
	switch {
	case len(names) == 0:
		return Agent{}, false
	case p.Program.State != OK:
		return unclear("what " + names[0] + " is: its file was replaced or deleted since it started. Start it again")
	case !p.Normal:
		return unclear("what " + names[0] + " is: it does not see this machine's own files")
	}
	a = Agent{Program: names[0], How: how, names: names, folder: p.Folder}
	if p.Folder.State == OK {
		a.Folder = p.Folder.Path
	}
	return a, true
}

// namesOf returns every way a rule can name the program at a path: its ID in the
// list, then the patterns of this login's own rules.
func namesOf(at string, script bool, rules []Rule) (names []string) {
	for _, p := range Programs {
		if !script && matchAny(p.Files, at) || script && matchAny(p.Scripts, at) {
			names = append(names, p.ID)
		}
	}
	for _, r := range rules {
		if path.IsAbs(r.Program) && matchAny([]string{r.Program}, at) && !slices.Contains(names, r.Program) {
			names = append(names, r.Program)
		}
	}
	return names
}

// Binding ties a request for access, and what is granted on it, to who asked: one
// rule, for one user number, under one enrolment of one machine, for one identity.
// Everything the rule recognizes shares it. It ends with any of them.
func (r Rule) Binding(m machine.Machine, uid uint32) string {
	if m.Active == nil || r.ID == "" || r.Serial == "" {
		return ""
	}
	b, err := json.Marshal([]any{"phoenix/caller/v1", m.ID, m.Active.EnrolmentID, m.Active.KeyHash, uid, r})
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
