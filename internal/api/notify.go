package api

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/phoenixsec/phoenix/internal/config"
	"github.com/phoenixsec/phoenix/internal/grant"
	"github.com/phoenixsec/phoenix/internal/ref"
)

// Notify hook for access requests (plan section 12, "Notification leaks"
// in section 11).
//
// When access_requests.notify_url is set, every newly created request (201,
// not a duplicate) triggers one POST in the background: 5 second timeout,
// no retries, no redirects. A failure is logged and never affects the
// request. The message is shaped for ntfy (plain-text body plus Title,
// Tags and Click headers) and works as a plain webhook too.
//
// What is sent: agent name, action, number of paths, request id and, when
// notify_dashboard_url is set, a link to /dashboard/requests/<req_id>.
// Paths only when notify_include_paths is true. The agent's reason is never
// sent, and there are no approve links or tokens. notify_token_ref is
// resolved from the store at send time and sent as "Authorization: Bearer";
// it is never logged.

// defaultNotifyTimeout is the whole-request limit for one notification.
const defaultNotifyTimeout = 5 * time.Second

// notifyClient never follows redirects: a redirect could carry the
// Authorization header somewhere the operator did not configure.
func notifyClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// notifyAccessRequest starts the notification for a new request in the
// background. cfg is the settings snapshot the request was created under,
// switches included (createRequest).
func (s *Server) notifyAccessRequest(cfg config.AccessRequestsSettings, rq grant.Request) {
	if cfg.NotifyURL == "" {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), s.notifyTimeout)
		defer cancel()
		if err := s.sendAccessNotify(ctx, cfg, rq); err != nil {
			log.Printf("access requests: notify for %s failed: %v", rq.ID, err)
		}
	}()
}

// sendAccessNotify notifies about one request. Errors never include the token.
func (s *Server) sendAccessNotify(ctx context.Context, cfg config.AccessRequestsSettings, rq grant.Request) error {
	link := notifyDashboardLink(cfg.NotifyDashboardURL, rq.ID)
	return s.postNotify(ctx, cfg, "Phoenix: access request", "key", link, notifyMessage(cfg, rq, link), true)
}

// postNotify sends one message to notify_url, with the token if one is set.
// title, tags and link become ntfy headers; link may be empty. waits is true
// for a ping about something waiting for a person: ntfy then sends it as high
// priority, which its phone app gives a notification channel (and so a sound)
// of its own. Pings about something already done keep the default.
func (s *Server) postNotify(ctx context.Context, cfg config.AccessRequestsSettings, title, tags, link, body string, waits bool) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.NotifyURL, strings.NewReader(body))
	if err != nil {
		return errors.New("notify_url is not a usable URL")
	}
	req.Header.Set("Content-Type", "text/plain; charset=utf-8")
	req.Header.Set("Title", title)
	req.Header.Set("Tags", tags)
	if waits {
		req.Header.Set("Priority", "high")
	}
	if link != "" {
		req.Header.Set("Click", link)
	}
	if cfg.NotifyTokenRef != "" {
		token, err := s.resolveNotifyToken(cfg.NotifyTokenRef)
		if err != nil {
			// Do not send without the token: an unauthenticated post
			// could land on a public topic.
			return err
		}
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := notifyClient(s.notifyTimeout).Do(req)
	if err != nil {
		return notifySendError(err)
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("notify_url answered HTTP %d", resp.StatusCode)
	}
	return nil
}

// resolveNotifyToken reads notify_token_ref from the server's own store.
// The error names the ref, never the value.
func (s *Server) resolveNotifyToken(tokenRef string) (string, error) {
	path, err := ref.Parse(tokenRef)
	if err != nil {
		return "", fmt.Errorf("notify_token_ref is not a valid reference")
	}
	secret, err := s.backend.Get(path)
	if err != nil {
		return "", fmt.Errorf("resolving notify_token_ref %s: %w", tokenRef, err)
	}
	token := strings.TrimSpace(secret.Value)
	if token == "" || strings.ContainsAny(token, "\r\n") {
		return "", fmt.Errorf("notify_token_ref %s holds an empty or multi-line value", tokenRef)
	}
	return token, nil
}

// notifyDashboardLink is <notify_dashboard_url>/dashboard/requests/<id>,
// or "" when no external dashboard URL is configured. The link is never
// built from a request's Host header, which the caller controls.
func notifyDashboardLink(base, id string) string {
	if base == "" {
		return ""
	}
	return strings.TrimRight(base, "/") + "/dashboard/requests/" + id
}

// notifyMessage is the plain-text body. It never contains the reason.
func notifyMessage(cfg config.AccessRequestsSettings, rq grant.Request, link string) string {
	noun := "secrets"
	if len(rq.Paths) == 1 {
		noun = "secret"
	}
	var b strings.Builder
	switch rq.Action {
	case grant.ActionSSHLogin:
		fmt.Fprintf(&b, "%s asks for a root login on a machine.\n", rq.Agent)
	case grant.ActionLook:
		fmt.Fprintf(&b, "%s asks to see the value of %d %s.\n", rq.Agent, len(rq.Paths), noun)
	default:
		fmt.Fprintf(&b, "%s asks for %s on %d %s.\n", rq.Agent, rq.Action, len(rq.Paths), noun)
	}
	if cfg.NotifyIncludePaths {
		for _, p := range rq.Paths {
			fmt.Fprintf(&b, "- %s\n", p)
		}
	}
	fmt.Fprintf(&b, "Request %s: answer it in the Phoenix dashboard.\n", rq.ID)
	if link != "" {
		b.WriteString(link + "\n")
	}
	return b.String()
}

// notifySendError turns a transport error into a short reason without the
// URL. Go's *url.Error quotes the full URL, and an ntfy topic name works
// like a password, so the raw error must never reach the log.
func notifySendError(err error) error {
	var ne net.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return errors.New("notify_url timed out")
	case errors.Is(err, context.Canceled):
		return errors.New("notify send was cancelled")
	default:
		return errors.New("could not reach notify_url (connection or TLS failure)")
	}
}
