package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/phoenixsec/phoenix/internal/audit"
	"github.com/phoenixsec/phoenix/internal/config"
)

// dataThere tells which data files were there.
type dataThere struct{ acl, machines bool }

// refuseMissingData stops a start that would begin an empty access list, an
// empty store or empty machine records where there were real ones: a volume not
// mounted, a wrong path, a deleted file. The next write would take the real
// file's place.
//
// --init creates both the access list and the file store. A missing audit
// history cannot rule out losing the store on the very same volume.
// Machine records are optional on older installs until the first machine.
//
// Check again after opening the files in case one disappeared while waiting
// for a passphrase or reading the audit log.
func refuseMissingData(cfg *config.Config) (there dataThere, err error) {
	var aclErr, machinesErr error
	if missing(cfg.ACL.Path) {
		aclErr = fmt.Errorf("acl.path: %[1]s is not there, so no agent could log in. Check that its disk is mounted and the path is right, "+
			"or put the file back from a backup. For a new install run phoenix-server --init <directory>. "+
			`To start without agents on purpose, make that file with this text in it: {"agents":{}}`, cfg.ACL.Path)
	} else {
		there.acl = true
	}
	there.machines, machinesErr = machinesThere(cfg)
	var storeErr error
	if cfg.Backend() == "file" {
		if info, err := os.Stat(cfg.Store.Path); errors.Is(err, os.ErrNotExist) {
			storeErr = missingStore(cfg.Store.Path, err)
		} else if err != nil {
			storeErr = fmt.Errorf("checking store.path: %w", err)
		} else if info.IsDir() {
			storeErr = fmt.Errorf("store.path: %s is a directory. Set store.path to the store file", cfg.Store.Path)
		}
	}
	return there, errors.Join(aclErr, storeErr, machinesErr)
}

// missingStore gives the same recovery steps if the store disappears during startup.
func missingStore(path string, cause error) error {
	return fmt.Errorf("store.path: %s is not there. Check that the right disk is mounted and the path is correct, or restore the store from a backup. "+
		"For a new installation run phoenix-server --init <new directory>. "+
		"Only to start empty on purpose (including a hand-built setup or an unused installation from before v0.25.0), "+
		`create the missing file as the server user with mode 0600 and this content: {"version":1,"secrets":{},"namespaces":{}}`+
		"\nCause: %w", path, cause)
}

// machinesThere reports whether the machine records are there. Ones that are
// gone are an error: every machine key would be refused, and the next machine
// added would take the place of all of them.
func machinesThere(cfg *config.Config) (bool, error) {
	path := cfg.MachineStorePath()
	if !missing(path) {
		return true, nil
	}
	const next = "Check that its disk is mounted and the path is right, or put the file back from a backup. " +
		`To start without machines on purpose, make that file with this text in it: {"machines":{}}`
	used, err := audit.MentionsMachines(cfg.Audit.Path)
	if err != nil {
		return false, fmt.Errorf("machines file: %[1]s is not there, and the audit log cannot be read to see if it ever was (%[2]w). %[3]s", path, err, next)
	}
	if used {
		return false, fmt.Errorf("machines file: %[1]s is not there, but the audit log %[2]s says machines were kept here. "+
			"Starting would forget them. %[3]s", path, cfg.Audit.Path, next)
	}
	return false, nil
}

// missing reports whether there is nothing at path, or only a link to nothing.
func missing(path string) bool {
	_, err := os.Stat(path)
	return errors.Is(err, os.ErrNotExist)
}
