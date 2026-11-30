package api

import (
	"context"
	"fmt"
	"log"
	"strings"

	"github.com/phoenixsec/phoenix/internal/settings"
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
