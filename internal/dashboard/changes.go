package dashboard

import (
	"encoding/json"
	"log"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/phoenixsec/phoenix/internal/acl"
	"github.com/phoenixsec/phoenix/internal/change"
	"github.com/phoenixsec/phoenix/internal/policy"
)

// Permission changes on the Requests page: an agent with "ask" (or an admin
// whose change needs a person) asked to change permissions or a rule for
// secrets. Each card says exactly what changes, before and after, with
// Approve and No. Approving applies it at once, through the same checks as a
// live change (internal/api/changes.go).

// ChangeApprover is the part of the API server that answers change requests.
// *api.Server implements it.
type ChangeApprover interface {
	PendingChanges() []change.Request
	RecentChangeRequests(n int) []change.Request
	ApproveChange(id, by, ip string) (change.Change, string, error)
	DenyChange(id, by, ip, note string) (change.Request, error)
}

// maxChangeRows is how many answered change requests the page lists.
const maxChangeRows = 20

// changeCard is one waiting change request.
type changeCard struct {
	ID        string
	CSRF      string
	Agent     string
	IP        string
	What      string // "Change courier's permissions" or "Change the rule on app/*"
	Summary   string
	Before    []string // one line each, as it is now
	After     []string // one line each, as it would be
	Reason    string
	UndoOf    string
	AskedAt   time.Time
	ExpiresAt time.Time
	Reload    bool // a hand-edited file: After lists everything it changes
}

// changeRow is one answered change request.
type changeRow struct {
	ID      string
	Agent   string
	Summary string
	Outcome string
	Badge   string
	Asked   time.Time
	Ended   string // see endWord
	When    time.Time
	Note    string
}

// changeRoutes adds the answer route.
func (h *Handler) changeRoutes() {
	// Yes needs a tap once passkeys are in force (tap.go); No never does.
	h.mux.HandleFunc("POST /dashboard/requests/changes/{id}/answer", capBody(answerFormMax, h.requireAuth(h.requireTap(tapRule{target: func(r *http.Request) (tapTarget, bool) {
		return tapTarget{Action: "change.approve", What: r.PathValue("id")}, r.PostFormValue("choice") != "no"
	}}, h.handleChangeAnswer))))
}

// changeCards builds the cards of waiting change requests, oldest first.
func (h *Handler) changeCards(csrf string) []changeCard {
	if h.deps.Changes == nil {
		return nil
	}
	var out []changeCard
	for _, rq := range h.deps.Changes.PendingChanges() {
		c := changeCard{ID: rq.ID, CSRF: csrf, Agent: rq.Agent, IP: rq.IP, Summary: cleanDisplayText(rq.Summary, 600),
			Reason: cleanDisplayText(rq.Reason, maxReasonDisplay), UndoOf: rq.UndoOf, AskedAt: rq.CreatedAt, ExpiresAt: rq.ExpiresAt}
		switch rq.Kind {
		case change.Permissions:
			c.What = "Change " + rq.Target + "'s permissions"
			c.Before, c.After = permLines(rq.Before), permLines(rq.After)
		case change.Policy:
			c.What = "Change the rule for secrets on " + rq.Target
			c.Before, c.After = ruleLines(rq.Before), ruleLines(rq.After)
		case change.ReloadACL, change.ReloadPolicy:
			c.What = "Load the access list file as edited by hand"
			if rq.Kind == change.ReloadPolicy {
				c.What = "Load the policy file as edited by hand"
			}
			// Everything it changes, one per line and never cut short: this
			// is all a person sees before saying yes.
			c.Reload, c.Summary = true, ""
			_, list, _ := strings.Cut(rq.Summary, ": ")
			for _, line := range strings.Split(list, "\n") {
				c.After = append(c.After, cleanDisplayText(line, 1<<20)) // never cut short
			}
		}
		out = append(out, c)
	}
	return out
}

// permLines shows rules one per line, "path: action, action".
func permLines(raw json.RawMessage) []string {
	var perms []acl.Permission
	_ = json.Unmarshal(raw, &perms)
	if len(perms) == 0 {
		return []string{"(nothing)"}
	}
	out := make([]string, len(perms))
	for i, p := range perms {
		acts := make([]string, len(p.Actions))
		for j, a := range p.Actions {
			acts[j] = string(a)
		}
		out[i] = p.Path + ": " + strings.Join(acts, ", ")
	}
	return out
}

// ruleLines shows a rule for secrets one setting per line.
func ruleLines(raw json.RawMessage) []string {
	var r *policy.Rule
	_ = json.Unmarshal(raw, &r)
	if r == nil {
		return []string{"(no rule)"}
	}
	ips := "any"
	if len(r.AllowedIPs) > 0 {
		ips = strings.Join(r.AllowedIPs, ", ")
	}
	return []string{"source_ip: " + ips, "require_sealed: " + yesNo(r.RequireSealed), "allow_unseal: " + yesNo(r.AllowUnseal), "request_only: " + yesNo(r.RequestOnly), "hidden: " + yesNo(r.Hidden)}
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// changeHistory lists answered change requests, newest first.
func (h *Handler) changeHistory() []changeRow {
	if h.deps.Changes == nil {
		return nil
	}
	var out []changeRow
	for _, rq := range h.deps.Changes.RecentChangeRequests(maxChangeRows) {
		row := changeRow{ID: rq.ID, Agent: rq.Agent, Summary: cleanDisplayText(rq.Summary, 600), Asked: rq.CreatedAt, When: rq.DecidedAt, Note: cleanDisplayText(rq.Note, maxReasonDisplay)}
		// Failed with nobody named: another change made it stale before anybody answered.
		row.Ended = endWord(rq.Status == change.Expired || (rq.Status == change.Failed && rq.DecidedBy == ""), rq.Status == change.Expired)
		switch rq.Status {
		case change.Approved:
			row.Outcome, row.Badge = "Approved by "+rq.DecidedBy+", applied as "+rq.ChangeID, "approved"
		case change.Denied:
			row.Outcome, row.Badge = "No, by "+rq.DecidedBy, "denied"
		case change.Failed:
			// The note says why: not applied, interrupted, or made stale by
			// another change before anybody answered.
			row.Outcome, row.Badge = "Not applied", "revoked"
			switch {
			case rq.Note == change.InterruptedNote:
				row.Outcome, row.Badge = "Approved by "+rq.DecidedBy+"; interrupted, check the current rules", "expired"
			case rq.DecidedBy != "":
				row.Outcome = "Approved by " + rq.DecidedBy + ", not applied"
			}
		default:
			row.Outcome, row.Badge = "Expired: nobody answered in time", "expired"
		}
		out = append(out, row)
	}
	return out
}

var changeIDPattern = regexp.MustCompile(`^chr_[0-9a-f]{32}$`)

// handleChangeAnswer: POST /dashboard/requests/changes/{id}/answer with choice
// (yes or no) and, with no, an optional note. JSON for the page's script, a
// redirect back for a plain form.
func (h *Handler) handleChangeAnswer(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if h.deps.Changes == nil || !changeIDPattern.MatchString(id) {
		h.changeAnswered(w, r, false, "No such change request.", "")
		return
	}
	ip := extractClientIP(r)
	by := "dashboard@" + ip
	switch r.PostFormValue("choice") {
	case "yes":
		c, warn, err := h.deps.Changes.ApproveChange(id, by, ip)
		if err != nil {
			log.Printf("dashboard: approving change %s: %v", id, err)
			h.changeAnswered(w, r, false, "Not applied: "+err.Error(), "")
			return
		}
		msg := "Approved and in force: " + c.Summary + " (" + c.ID + ")."
		if warn != "" {
			msg += " But: " + warn
		}
		done := "change-approved"
		if warn != "" {
			done = "change-approved-warning"
		}
		h.changeAnswered(w, r, warn == "", msg, done)
	case "no":
		if _, err := h.deps.Changes.DenyChange(id, by, ip, r.PostFormValue("note")); err != nil {
			h.changeAnswered(w, r, false, err.Error(), "")
			return
		}
		h.changeAnswered(w, r, true, "Answered No. Nothing changed.", "change-denied")
	default:
		h.changeAnswered(w, r, false, "Bad request.", "")
	}
}

// changeAnswered says how an answer went: the message for the page's script,
// or a fixed text for a plain form (a link must not put words on the page).
func (h *Handler) changeAnswered(w http.ResponseWriter, r *http.Request, ok bool, msg, done string) {
	if strings.Contains(r.Header.Get("Accept"), "application/json") {
		answerJSON(w, http.StatusOK, answerReply{OK: ok, Message: msg})
		return
	}
	code := ""
	if !ok && done == "" {
		code = "CHANGE_FAILED"
	}
	backToRequests(w, r, "", done, code)
}
