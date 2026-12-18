package api

import (
	"github.com/phoenixsec/phoenix/internal/grant"
	"github.com/phoenixsec/phoenix/internal/webpush"
)

type pushSender interface {
	Enabled(requests bool) bool
	Notify(webpush.Event) bool
}

// SetPush installs the optional sender before serving requests.
func (s *Server) SetPush(p pushSender) { s.push = p }

// WebhookConfigured distinguishes synchronous webhook results from queued alerts.
func (s *Server) WebhookConfigured() bool { return s.accessSettings().NotifyURL != "" }

// pushSecurity passes only the category, never the text sent to a webhook.
func (s *Server) pushSecurity(action webpush.Action) bool {
	return s.push != nil && s.push.Notify(webpush.Event{Action: action})
}

// pushRequest captures the operator decision at creation and checks the
// request itself again before delivery. Keep only the ID in the closure.
func (s *Server) pushRequest(rq grant.Request) {
	if s.push == nil {
		return
	}
	action := webpush.Access
	if rq.Action == grant.ActionSSHLogin {
		action = webpush.Login
	}
	id := rq.ID
	s.push.Notify(webpush.Event{Action: action, ID: id, Agent: rq.Agent, Expiry: rq.ExpiresAt, Pending: func() bool {
		current, ok := s.grants.GetRequest(id)
		return ok && current.Status == grant.StatusPending
	}})
}
