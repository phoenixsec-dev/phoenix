package api

import (
	"encoding/json"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/phoenixsec/phoenix/internal/acl"
	"github.com/phoenixsec/phoenix/internal/audit"
	"github.com/phoenixsec/phoenix/internal/change"
	"github.com/phoenixsec/phoenix/internal/policy"
	"github.com/phoenixsec/phoenix/internal/store"
)

// What an agent may learn about a secret without reading it. Two things
// decide it: list permission on the path, and that no policy rule hides it
// ("hidden", for every agent, admin included). Rules about where or how a
// value is read (source_ip, require_sealed) do not count: they guard the
// value, and an agent has to see a name to know what to ask for.
//
// A hidden secret answers like a path with no secret wherever an agent could
// learn that it is there without being allowed to read or change it.

// hidden reports whether a policy rule hides path from agents.
func (s *Server) hidden(path string) bool {
	_, ok := s.policy.Hidden(path) // nil engine: no rules
	return ok
}

// listable reports whether info may be told that a secret is at path, if one is.
func (s *Server) listable(info *authInfo, path string) bool {
	return s.baseAccessReason(info, path, "list", acl.ActionList) == "" && !s.hidden(path)
}

// secretCount is how many secrets the server says it has. Hidden ones are not
// counted, or a changed number would give them away.
func (s *Server) secretCount() int {
	n := s.backend.Count()
	if n <= 0 || !s.policy.HidesAny() {
		return n
	}
	paths, err := s.backend.List("")
	if err != nil {
		return -1 // unknown, as Count says it
	}
	n = 0
	for _, p := range paths {
		if !s.hidden(p) {
			n++
		}
	}
	return n
}

// seesSecret reports whether info can see that a secret is at path. With
// 1Password it always says no: finding out would mean reading the vault.
func (s *Server) seesSecret(info *authInfo, path string) bool {
	if s.onePassword() || !s.listable(info, path) {
		return false
	}
	_, err := s.backend.Metadata(path)
	return err == nil
}

// folderText answers someone who named a folder where a secret's path goes.
const folderText = "you see no secret at exactly this path. If you meant the folder, end the path with a slash to list it: phoenix list <folder>/"

// answerFolder answers a request for the single path that failed, if info can
// see secrets below path and none at it: that is a folder typed without its
// slash, and a denial would read as "no access". It says nothing the caller
// could not list. reason is the refusal for the audit log, "" for not found.
func (s *Server) answerFolder(w http.ResponseWriter, r *http.Request, info *authInfo, action, path, ip, reason string) bool {
	if !s.seesFolder(info, path) || s.loginEnded(info) != "" {
		return false
	}
	if reason != "" {
		s.auditDenied(r, info, action, path, ip, reason)
	}
	jsonError(w, folderText, http.StatusNotFound)
	return true
}

// seesFolder reports whether info can see secrets below path and none at it.
func (s *Server) seesFolder(info *authInfo, path string) bool {
	if s.onePassword() {
		// A refused read must not make Phoenix ask the vault. Every secret
		// there is item/field, so a name without a slash can only be a folder.
		return !strings.Contains(path, "/")
	}
	paths, err := s.backend.List(path)
	if err != nil {
		return false
	}
	below := false
	for _, p := range paths {
		if (p == path || strings.HasPrefix(p, path+"/")) && s.listable(info, p) {
			if p == path {
				return false
			}
			below = true
		}
	}
	return below
}

// Rules, access lists, changes and log lines can name a hidden secret too.
// Who has admin on that area ("policy", "agents", "audit", "status") sees them
// as they are: it runs that area, and an edit made from a list with holes
// would break it. Who may only read or ask there gets the names left out.

// maskedName stands where a hidden secret's name was left out.
const maskedName = "(hidden)"

// shownRules is the rules for secrets in force as info may see them on area.
func (s *Server) shownRules(info *authInfo, area string) map[string]policy.Rule {
	rules := s.policy.Rules()
	if s.authorize(info, area, acl.ActionAdmin) != nil {
		maps.DeleteFunc(rules, func(pattern string, _ policy.Rule) bool { return s.policy.NamesHidden(pattern) })
	}
	return rules
}

// shownProposal is a change as info may see it. A reload's summary names
// whatever the edited file changes, secrets it is about to hide included, so
// only its first words are shown.
func (s *Server) shownProposal(info *authInfo, p change.Proposal) change.Proposal {
	if s.authorize(info, rightPath(p.Kind), acl.ActionAdmin) == nil {
		return p
	}
	if p.Kind == change.ReloadACL || p.Kind == change.ReloadPolicy {
		p.Summary, _, _ = strings.Cut(p.Summary, ":")
	}
	for _, text := range []*string{&p.Target, &p.Summary} {
		if s.policy.NamesHidden(*text) {
			*text = maskedName
		}
	}
	for _, raw := range []*json.RawMessage{&p.Before, &p.After} {
		if s.policy.NamesHidden(string(*raw)) {
			*raw = mustJSON(maskedName)
		}
	}
	return p
}

// shownRequest is shownProposal for a change request, its texts included.
func (s *Server) shownRequest(info *authInfo, rq change.Request) change.Request {
	rq.Proposal = s.shownProposal(info, rq.Proposal)
	if s.authorize(info, rightPath(rq.Kind), acl.ActionAdmin) != nil {
		for _, text := range []*string{&rq.Reason, &rq.Note} {
			if s.policy.NamesHidden(*text) {
				*text = maskedName
			}
		}
		if rq.Status == change.Failed && (rq.Kind == change.ReloadACL || rq.Kind == change.ReloadPolicy) {
			rq.Note = "the edited file could not be loaded" // the note is the full error
		}
	}
	return rq
}

// conflictText is why a request_only rule is refused, for a caller without
// admin on "policy": which path is on the never-ask list is not its to know.
const conflictText = "refused: this rule covers a secret on the server's never-ask list (access_requests.deny_paths), so nobody could ever read it; ask the user"

// reloadError is why an edited file was not loaded, as info may read it. The
// full text can name anything the file does.
func (s *Server) reloadError(info *authInfo, k change.Kind, err error) string {
	if reloadReason(err) != "invalid" || s.authorize(info, rightPath(k), acl.ActionAdmin) == nil {
		return err.Error()
	}
	return "the edited file would not load, so nothing changed. What is wrong with it is shown only to an identity with admin here, or by phoenix-server --check-config on the server; tell the user"
}

// maskHidden is entries without the names of hidden secrets, for info, who may
// only read the log. The lines stay, so the log is still complete. What the
// reader itself sent stays as it was typed: masked, it would tell a right guess
// from a wrong one. That is the path of its own lines and the hints its client
// sent along. An undo's path is not typed (undo_of says it was one), nor is what
// Phoenix wrote down about a change or a rule.
func (s *Server) maskHidden(info *authInfo, entries []audit.Entry) []audit.Entry {
	out := slices.Clone(entries)
	for i := range out {
		e := &out[i]
		e.Metadata = maps.Clone(e.Metadata)
		area, _, _ := strings.Cut(e.Action, ".")
		isChange := area == "policy" || area == "permissions" || area == "acl"
		if strings.HasPrefix(e.Action, "policy.reload") || strings.HasPrefix(e.Action, "acl.reload") {
			// The file may hide secrets the rules in force do not hide yet.
			if v, ok := e.Metadata["summary"]; ok {
				e.Metadata["summary"], _, _ = strings.Cut(v, ":")
			}
			if _, ok := e.Metadata["error"]; ok {
				e.Metadata["error"] = maskedName
			}
		}
		own := e.Agent == info.Agent
		if !(own && e.Metadata["undo_of"] == "") && s.policy.NamesHidden(e.Path) {
			e.Path = maskedName
		}
		for k, v := range e.Metadata {
			typed := own && k != "denial.detail" && (!isChange || isCallerHint(k))
			if !typed && s.policy.NamesHidden(v) {
				e.Metadata[k] = maskedName
			}
		}
	}
	return out
}

// isCallerHint reports whether an audit metadata key holds what a client said
// in a header.
func isCallerHint(key string) bool {
	for _, h := range callerAuditHeaders {
		if h.key == key {
			return true
		}
	}
	return false
}

// listNames is backend.List for a caller that may not learn of hidden
// secrets; the caller still has to leave out hidden names. 1Password fetches
// the items it lists, and an item hidden whole that can't be fetched must not
// fail where a missing one would not, so it is never asked for.
func (s *Server) listNames(path string) ([]string, error) {
	if b, ok := s.backend.(*store.OPBackend); ok {
		return b.ListExcept(path, func(item string) bool {
			return s.hidden(item + "/\x00") // any field: only a wildcard rule matches
		})
	}
	return s.backend.List(path)
}
