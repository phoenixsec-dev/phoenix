package main

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"time"

	"github.com/phoenixsec/phoenix/internal/config"
	"github.com/phoenixsec/phoenix/internal/fsutil"
	"github.com/phoenixsec/phoenix/internal/passkey"
)

// --passkey-code prints a one-time code for adding a dashboard passkey: the
// first one, or a new one after losing them all (docs/passkeys.md). Only root
// or the account the server runs as may make one. They can already read the
// master key, so this gives nobody new power; an ordinary login, an agent's
// included, is refused.

// runPasskeyCode makes the code and prints it with what to do next.
func runPasskeyCode(cfg *config.Config) error {
	// The checks the server makes first: a config whose files collide with
	// the code file must never have one of them replaced by it.
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("the config is not one the server would start with, so no code was made: %w", err)
	}
	path := cfg.PasskeyCodePath()
	dir := fsutil.RealPath(filepath.Dir(path))
	owner, err := mayMakeCode(dir, os.Geteuid())
	if err != nil {
		return err
	}
	code, err := passkey.MakeCode(path, accountName(os.Geteuid()), time.Now())
	if err != nil {
		return fmt.Errorf("writing the code file: %w", err)
	}
	// Made by root: the server's own account must be able to read and
	// remove it.
	if os.Geteuid() == 0 && owner != 0 {
		if err := os.Lchown(path, owner, -1); err != nil {
			os.Remove(path)
			return fmt.Errorf("handing the code file to the server's account: %w", err)
		}
	}
	fmt.Printf("One-time code: %s\n", code)
	fmt.Printf("It works once, for %d minutes. On the dashboard's Passkeys page, type it with a name for the device, then confirm with your fingerprint, face or PIN.\n", int(passkey.CodeTTL/time.Minute))
	if origin, _, _ := cfg.Dashboard.PasskeyOriginParts(); origin == "" {
		fmt.Println("Passkeys are off on this server: set \"passkey_origin\" inside \"dashboard\" in the config to the https address you open the dashboard at, and restart, first.")
	} else {
		fmt.Printf("Open it at %s/dashboard/passkeys\n", origin)
	}
	fmt.Println("The server logs it and pings you within a minute. Never give this code to an agent.")
	return nil
}

// mayMakeCode refuses unless euid is root or owns the data folder dir, and
// nobody else can write there. It returns the folder's owner.
func mayMakeCode(dir string, euid int) (int, error) {
	fi, err := os.Stat(dir)
	if err != nil {
		return 0, fmt.Errorf("the data folder: %w", err)
	}
	uid, _, ok := fsutil.OwnerOf(dir)
	if !ok {
		return 0, errors.New("this system can't say who owns the data folder, so a one-time code can't be made safely here")
	}
	if fi.Mode().Perm()&0022 != 0 {
		return 0, fmt.Errorf("%s can be written by other accounts; make it the server's own (chmod 700) first", dir)
	}
	if euid != 0 && euid != uid {
		return 0, fmt.Errorf("only root or the account Phoenix runs as (%s) can make a one-time code, not %s. Agents run under other accounts, so they never can. Run it as root, for example: sudo phoenix-server --passkey-code --config <config>",
			accountName(uid), accountName(euid))
	}
	return uid, nil
}

// accountName is "name (uid)", or the number alone.
func accountName(uid int) string {
	if u, err := user.LookupId(strconv.Itoa(uid)); err == nil {
		return fmt.Sprintf("%s (%d)", u.Username, uid)
	}
	return strconv.Itoa(uid)
}
