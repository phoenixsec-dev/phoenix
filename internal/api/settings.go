package api

import (
	"context"
	"fmt"
	"log"
	"strings"

	"github.com/phoenixsec/phoenix/internal/settings"
	"github.com/phoenixsec/phoenix/internal/webpush"
)

// What the dashboard's Settings page switched off, and the alert about a change
// there.

// SetSettings installs the switches of the Settings page, and the feature list
// GET /v1/status shows admins.
func (s *Server) SetSettings(st *settings.Store, features func() settings.List) {
	s.switches = st
	s.featureList = features
}

// NotifySetting alerts the owner about a change on the Settings page and waits
// until the alert went out or failed (at most the notify timeout). Whether to
// send it is the dashboard's call: settings alerts have a switch, but an alert
// being turned off always gets its last one.
func (s *Server) NotifySetting(c settings.Change) error {
	cfg := s.accessSettings()
	queued := s.pushSecurity(webpush.Setting)
	if cfg.NotifyURL == "" {
		if !queued {
			return webpush.ErrBusy
		}
		return nil
	}
	link := ""
	if cfg.NotifyDashboardURL != "" {
		link = strings.TrimRight(cfg.NotifyDashboardURL, "/") + "/dashboard/settings"
	}
	body := fmt.Sprintf("%s\nDevice: %s\nAddress: %s\nLogin: %s\nNot you? Sign that login out on the Sessions page and change the dashboard password.\n",
		c.Text, notifyText(c.Device, 60), notifyText(c.IP, 60), c.Login)
	if link != "" {
		body += link + "\n"
	}
	ctx, cancel := context.WithTimeout(context.Background(), s.notifyTimeout)
	defer cancel()
	err := s.postNotify(ctx, cfg, "Phoenix: setting changed", "gear", link, body, false)
	if err != nil {
		log.Printf("dashboard: notify about a settings change failed: %v", err)
	}
	return err
}

// NotifyPasskey pings the owner about the dashboard's passkeys: one added or
// removed, a one-time code made, the password used instead of a passkey. It
// does not wait; a failure is logged.
func (s *Server) NotifyPasskey(text string, c settings.Change) {
	cfg := s.accessSettings()
	s.pushSecurity(webpush.Passkey)
	if cfg.NotifyURL == "" {
		return
	}
	link := ""
	if cfg.NotifyDashboardURL != "" {
		link = strings.TrimRight(cfg.NotifyDashboardURL, "/") + "/dashboard/passkeys"
	}
	body := notifyText(text, 400) + "\n" // names in it came from a person or an agent
	if c.Login != "" {
		body += fmt.Sprintf("Device: %s\nAddress: %s\nLogin: %s\nNot you? Sign that login out on the Sessions page, change the dashboard password and check your passkeys.\n",
			notifyText(c.Device, 60), notifyText(c.IP, 60), c.Login)
	} else {
		body += "Not you? Someone with root or the server's own account made it. Remove it from the data folder.\n"
	}
	if link != "" {
		body += link + "\n"
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), s.notifyTimeout)
		defer cancel()
		if err := s.postNotify(ctx, cfg, "Phoenix: passkeys", "key", link, body, false); err != nil {
			log.Printf("dashboard: passkey notification failed: %v", err)
		}
	}()
}
