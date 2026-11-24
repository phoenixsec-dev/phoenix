//go:build linux

package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
)

const serviceName = "phoenix-local"

// installedBinary is where the program is. Not looked up: that would read /proc.
const installedBinary = "/usr/local/bin/phoenix-local"

// paths are where everything is.
type paths struct {
	machine string // machine.json
	state   string // the state folder
	strict  bool   // check who owns the system paths
}

func (p paths) staged() string    { return p.machine + ".new" }
func (p paths) settings() string  { return filepath.Dir(p.machine) }
func (p paths) lock() string      { return filepath.Join(p.settings(), ".lock") }
func (p paths) endpoints() string { return filepath.Join(p.state, "endpoints") }
func (p paths) cache() string     { return filepath.Join(p.state, "sockets.json") }

// owners is who must own what. Tests inject themselves.
type owners struct {
	root       int // owner of the binary, the settings folder and the key file
	serviceUID int
	serviceGID int
}

// serviceOwners looks the service's login up.
func serviceOwners() (owners, error) {
	u, err := user.Lookup(serviceName)
	if err != nil {
		return owners{}, fmt.Errorf("there is no %s login; run scripts/install-local.sh", serviceName)
	}
	uid, e1 := strconv.Atoi(u.Uid)
	gid, e2 := strconv.Atoi(u.Gid)
	return owners{0, uid, gid}, errors.Join(e1, e2)
}

// ownerOf is a file's owner and group.
func ownerOf(fi fs.FileInfo) (uid, gid int) {
	st := fi.Sys().(*syscall.Stat_t)
	return int(st.Uid), int(st.Gid)
}

// modeBits are the permission bits, the special ones included.
func modeBits(fi fs.FileInfo) fs.FileMode {
	return fi.Mode() & (fs.ModePerm | fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky)
}

// checkRootOwned: a real file or folder, owned by root, and nobody else can
// write it.
func checkRootOwned(path string, o owners) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !fi.IsDir() && !fi.Mode().IsRegular() {
		return fmt.Errorf("%s must be real, not a link", path)
	}
	if uid, _ := ownerOf(fi); uid != o.root {
		return fmt.Errorf("%s must be owned by root", path)
	}
	if fi.Mode().Perm()&0022 != 0 {
		return fmt.Errorf("%s must not be writable by its group or others", path)
	}
	return nil
}

// checkKeyFile checks a machine file's owner, group and mode. A missing one is
// fine: it means not enrolled.
func checkKeyFile(path string, o owners) error {
	fi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s must be a regular file", path)
	}
	if uid, gid := ownerOf(fi); uid != o.root || gid != o.serviceGID {
		return fmt.Errorf("%s must be owned by root, group %s", path, serviceName)
	}
	if modeBits(fi)&^0640 != 0 {
		return fmt.Errorf("%s must have mode 0640 or stricter", path)
	}
	return nil
}

// checkOwnDir: a real folder of the service's login with exactly this mode.
func checkOwnDir(path string, uid int, mode fs.FileMode) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if got, _ := ownerOf(fi); !fi.IsDir() || got != uid || modeBits(fi) != mode {
		return fmt.Errorf("%s must be a folder owned by %s with mode %04o; it is %s", path, serviceName, mode, describe(fi))
	}
	return nil
}

// describe says what is at a path, for a person.
func describe(fi fs.FileInfo) string {
	kind := "a file"
	switch {
	case fi.IsDir():
		kind = "a folder"
	case fi.Mode()&fs.ModeSymlink != 0:
		return "a symlink"
	case fi.Mode()&fs.ModeSocket != 0:
		kind = "a socket"
	}
	uid, _ := ownerOf(fi)
	name := "user number " + strconv.Itoa(uid)
	if u, err := user.LookupId(strconv.Itoa(uid)); err == nil {
		name = u.Username
	}
	return fmt.Sprintf("%s owned by %s with mode %04o", kind, name, uint32(fi.Mode().Perm()))
}

// check is one line of doctor.
type check struct {
	what string
	err  error
}

// startChecks are the checks the service makes before it starts.
func startChecks(p paths, o owners, binary string) []check {
	return []check{
		{"the program " + binary, checkRootOwned(binary, o)},
		{"the settings folder " + p.settings(), checkRootOwned(p.settings(), o)},
		{"the machine file " + p.machine, checkKeyFile(p.machine, o)},
		{"the state folder " + p.state, checkOwnDir(p.state, o.serviceUID, 0700)},
	}
}

// accounts is the machine's logins and groups; tests inject text.
type accounts struct {
	passwd, group func() (string, error)
	// groups is which groups each login really has, by number, one line each.
	groups func(logins []string) (string, error)
}

var systemAccounts = accounts{
	passwd: func() (string, error) { return getent("passwd") },
	group:  func() (string, error) { return getent("group") },
	groups: func(logins []string) (string, error) {
		var all strings.Builder
		for some := range slices.Chunk(logins, 500) {
			out, err := exec.Command("id", append([]string{"-G", "--"}, some...)...).Output()
			if err != nil {
				return "", errors.New("the groups of the logins cannot be read (id -G failed)")
			}
			all.Write(out)
		}
		return all.String(), nil
	},
}

// getent lists a database the way the system sees it. Its local file alone is
// no substitute: logins may come from elsewhere.
func getent(db string) (string, error) {
	out, err := exec.Command("getent", db).Output()
	if err != nil {
		return "", fmt.Errorf("the list of logins and groups cannot be read (getent %s failed)", db)
	}
	return string(out), nil
}

// noLoginShells are the programs that let nobody in.
var noLoginShells = []string{"/usr/sbin/nologin", "/sbin/nologin", "/usr/bin/nologin", "/bin/nologin", "/bin/false", "/usr/bin/false"}

// checkGroup makes sure that nobody else is in the service's group. That group
// can read the machine's key, so being in it is having the key.
func checkGroup(a accounts) error {
	passwd, err := a.passwd()
	if err != nil {
		return err
	}
	group, err := a.group()
	if err != nil {
		return err
	}
	gid := ""
	for _, f := range colonLines(group, 4) {
		if f[0] == serviceName {
			gid = f[2]
		}
	}
	if gid == "" {
		return fmt.Errorf("there is no group %s", serviceName)
	}
	for _, f := range colonLines(group, 4) {
		if f[2] == gid && strings.TrimSpace(f[3]) != "" {
			return fmt.Errorf("group %s must have no members; it has %s", f[0], f[3])
		}
		if f[2] != gid && slices.Contains(strings.Split(f[3], ","), serviceName) {
			return fmt.Errorf("the login %s must be in no other group; it is in %s", serviceName, f[0])
		}
	}
	found, uid := false, ""
	for _, f := range colonLines(passwd, 7) {
		if f[0] == serviceName {
			uid = f[2]
		}
	}
	if uid == "0" {
		return fmt.Errorf("the login %s must not be root", serviceName)
	}
	for _, f := range colonLines(passwd, 7) {
		switch {
		case f[0] == serviceName:
			found = true
			if f[3] != gid {
				return fmt.Errorf("the primary group of the login %s must be %s", serviceName, serviceName)
			}
			if !slices.Contains(noLoginShells, f[6]) {
				return fmt.Errorf("the login %s must have no login shell; it has %s", serviceName, f[6])
			}
		case f[2] == uid:
			return fmt.Errorf("the login %s must not have the same number as %s", f[0], serviceName)
		case f[3] == gid:
			return fmt.Errorf("the login %s must not have %s as its primary group", f[0], serviceName)
		}
	}
	if !found {
		return fmt.Errorf("there is no login %s", serviceName)
	}
	// A directory can give a login groups that list no members.
	var logins []string
	for _, f := range colonLines(passwd, 7) {
		logins = append(logins, f[0])
	}
	text, err := a.groups(logins)
	if err != nil {
		return err
	}
	lines := strings.Split(strings.TrimSpace(text), "\n")
	if len(lines) != len(logins) {
		return errors.New("the groups of the logins cannot be read")
	}
	for i, l := range logins {
		switch has := strings.Fields(lines[i]); {
		case l == serviceName && !slices.Equal(has, []string{gid}):
			return fmt.Errorf("the login %s must be in no other group; it has the groups %s", l, strings.Join(has, " "))
		case l != serviceName && slices.Contains(has, gid):
			return fmt.Errorf("the login %s must not be in the group %s", l, serviceName)
		}
	}
	return nil
}

// colonLines splits lines of at least n fields.
func colonLines(text string, n int) (out [][]string) {
	for _, l := range strings.Split(text, "\n") {
		if f := strings.Split(strings.TrimRight(l, "\r"), ":"); len(f) >= n {
			out = append(out, f)
		}
	}
	return out
}
