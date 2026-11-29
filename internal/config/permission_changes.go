package config

import (
	"fmt"
	"path/filepath"
)

// PermissionChangesConfig is the "permission_changes" block. Agents with the
// right (admin or ask on "agents" or "policy" in the ACL) change permissions
// and policy rules while the server runs; see docs/permission-changes.md.
type PermissionChangesConfig struct {
	// SelfWiden says how an agent that may change permissions live widens its
	// own: "ask" (a person approves it, the default) or "live". The Settings
	// page can turn "live" back to ask, never the other way.
	SelfWiden string `json:"self_widen,omitempty"`
}

// Self-widening modes.
const (
	SelfWidenAsk  = "ask"
	SelfWidenLive = "live"
)

// SelfWidenLive reports whether the config lets an agent widen its own
// permissions without a person.
func (p PermissionChangesConfig) SelfWidenLive() bool { return p.SelfWiden == SelfWidenLive }

func (p PermissionChangesConfig) validate() error {
	switch p.SelfWiden {
	case "", SelfWidenAsk, SelfWidenLive:
		return nil
	}
	return fmt.Errorf("permission_changes.self_widen: %q is not \"ask\" or \"live\"", p.SelfWiden)
}

// NewInstallPermissionChanges is the block --init writes: the safe default,
// written out so the owner sees the setting.
func NewInstallPermissionChanges() PermissionChangesConfig {
	return PermissionChangesConfig{SelfWiden: SelfWidenAsk}
}

// changesFileName is the change record, kept next to the ACL file.
const changesFileName = "changes.json"

// ChangesStorePath is where the server keeps the change record: requests to
// change permissions or rules, and the changes that can be undone.
func (c *Config) ChangesStorePath() string {
	return parentResolved(rawDir(c.ACL.Path) + "/" + changesFileName)
}

// newInstallPolicyFile is the policy file --init makes next to the ACL file,
// so rules can be changed live from the first start.
const newInstallPolicyFile = "policy.json"

// NewInstallPolicyPath is that file in dir.
func NewInstallPolicyPath(dir string) string { return filepath.Join(dir, newInstallPolicyFile) }
