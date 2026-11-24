//go:build linux

package main

import (
	"errors"
	"os"
	"strings"
	"testing"
)

// me makes this test's user everybody.
func me() owners {
	return owners{root: os.Geteuid(), serviceUID: os.Geteuid(), serviceGID: os.Getegid()}
}

// T-K-18, A-ID-8: each thing that is wrong stops the start with one line.
func TestStartChecks(t *testing.T) {
	setup := func(t *testing.T) *rig {
		r := newRig(t)
		r.p.strict = true
		r.opt.paths, r.opt.owners = r.p, me()
		r.opt.binary = r.p.machine + ".bin"
		os.WriteFile(r.opt.binary, nil, 0755)
		os.Chmod(r.opt.binary, 0755)
		r.write(r.p.machine, deadServer(t))
		os.Chown(r.p.machine, -1, os.Getegid())
		return r
	}
	r := setup(t)
	if err := newKeeper(r.opt, r.newLog()).start(); err != nil {
		t.Fatalf("a good setup: %v", err)
	}
	for name, c := range map[string]struct {
		do   func(r *rig)
		says string
	}{
		"key file 0644":    {func(r *rig) { os.Chmod(r.p.machine, 0644) }, "0640"},
		"key file 0660":    {func(r *rig) { os.Chmod(r.p.machine, 0660) }, "0640"},
		"key file symlink": {func(r *rig) { os.Rename(r.p.machine, r.p.machine+"x"); os.Symlink(r.p.machine+"x", r.p.machine) }, "regular file"},
		"program group":    {func(r *rig) { os.Chmod(r.opt.binary, 0775) }, "must not be writable"},
		"settings group":   {func(r *rig) { os.Chmod(r.p.settings(), 0775) }, "must not be writable"},
		"settings a link": {func(r *rig) {
			os.Rename(r.p.settings(), r.p.settings()+"x")
			os.Symlink(r.p.settings()+"x", r.p.settings())
		}, "not a link"},
		"settings others":     {func(r *rig) { os.Chmod(r.p.settings(), 0757) }, "must not be writable"},
		"state 0755":          {func(r *rig) { os.Chmod(r.p.state, 0755) }, "0700"},
		"program not root's":  {func(r *rig) { r.opt.owners.root = os.Geteuid() + 1 }, ".bin must be owned by root"},
		"program a link":      {func(r *rig) { os.Rename(r.opt.binary, r.opt.binary+"x"); os.Symlink(r.opt.binary+"x", r.opt.binary) }, "not a link"},
		"settings not root's": {func(r *rig) { r.opt.owners.root, r.opt.binary = 0, "/etc/passwd" }, "etc must be owned by root"},
		"state another's":     {func(r *rig) { r.opt.owners.serviceUID = os.Geteuid() + 1 }, "owned by phoenix-local"},
		"key group another's": {func(r *rig) { r.opt.owners.serviceGID = os.Getegid() + 1 }, "group phoenix-local"},
		"endpoints 0755":      {func(r *rig) { os.Mkdir(r.p.endpoints(), 0755); os.Chmod(r.p.endpoints(), 0755) }, "0700"},
		"endpoints symlink":   {func(r *rig) { os.Symlink(r.p.settings(), r.p.endpoints()) }, "symlink"},
	} {
		r := setup(t)
		c.do(r)
		err := newKeeper(r.opt, r.newLog()).start()
		if !errors.As(err, new(checkError)) || !strings.Contains(err.Error(), c.says) || strings.Contains(err.Error(), "\n") {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A staged file with the wrong mode is not used; it does not stop the start.
	f := newFake(t)
	r = setup(t)
	os.Remove(r.p.machine)
	r.write(r.p.staged(), f.enrolment(testID))
	os.Chmod(r.p.staged(), 0644)
	r.start(true)
	if r.k.admitting() || f.total() != 0 || !strings.Contains(r.logs.String(), "not used") {
		t.Error("a staged file with mode 0644 was used")
	}
	os.Chmod(r.p.staged(), 0640)
	r.reload()
	if !r.k.admitting() {
		t.Errorf("a good staged file is not used:\n%s", r.logs.String())
	}
}

// Exit status 78 for a failed check.
func TestExitCode(t *testing.T) {
	r := newRig(t)
	os.Mkdir(r.p.endpoints(), 0755)
	os.Chmod(r.p.endpoints(), 0755)
	var out, errOut strings.Builder
	args := []string{"run", "--machine-file", r.p.machine, "--state-dir", r.p.state, "--strict-paths=false"}
	if code := command(args, nil, &out, &errOut); code != exitConfig || strings.Count(errOut.String(), "\n") != 1 {
		t.Errorf("%d %q", code, errOut.String())
	}
}

const (
	goodPasswd = "root:x:0:0::/root:/bin/sh\nphoenix-local:x:990:990::/:/usr/sbin/nologin\nalex:x:1000:1000::/home/alex:/bin/sh\n"
	goodGroup  = "root:x:0:\nphoenix-local:x:990:\nalex:x:1000:alex\n"
)

// T-K-18b: being in the service's group is having the key, so nobody else is.
func TestGroupCheck(t *testing.T) {
	with := func(passwd, group string) accounts {
		return accounts{passwd: func() (string, error) { return passwd, nil }, group: func() (string, error) { return group, nil }}
	}
	if err := checkGroup(with(goodPasswd, goodGroup)); err != nil {
		t.Fatalf("good: %v", err)
	}
	for name, c := range map[string][3]string{
		"another login":       {strings.Replace(goodPasswd, "alex:x:1000:1000", "alex:x:1000:990", 1), goodGroup, "alex"},
		"a member":            {goodPasswd, strings.Replace(goodGroup, "990:", "990:alex", 1), "alex"},
		"a twin group":        {goodPasswd, goodGroup + "twin:x:990:alex\n", "twin"},
		"wrong primary group": {strings.Replace(goodPasswd, "990:990", "990:1000", 1), goodGroup, "primary group"},
		"a login shell":       {strings.Replace(goodPasswd, "/usr/sbin/nologin", "/bin/bash", 1), goodGroup, "/bin/bash"},
		"a shell so called":   {strings.Replace(goodPasswd, "/usr/sbin/nologin", "/opt/x/nologin", 1), goodGroup, "/opt/x/nologin"},
		"another group":       {goodPasswd, strings.Replace(goodGroup, "alex:x:1000:alex", "alex:x:1000:alex,phoenix-local", 1), "no other group"},
		"same number":         {goodPasswd + "twin:x:990:1000::/:/usr/sbin/nologin\n", goodGroup, "same number"},
		"root":                {strings.Replace(goodPasswd, "990:990", "0:990", 1), goodGroup, "must not be root"},
		"no login":            {"root:x:0:0::/root:/bin/sh\n", goodGroup, "no login"},
		"no group":            {goodPasswd, "root:x:0:\n", "no group"},
	} {
		err := checkGroup(with(c[0], c[1]))
		if err == nil || !strings.Contains(err.Error(), c[2]) {
			t.Errorf("%s: %v", name, err)
		}
		r := newRig(t)
		r.p.strict = true
		lookup := func() (owners, error) { return me(), nil }
		var out strings.Builder
		if cmdEnroll(r.p, with(c[0], c[1]), lookup, "https://127.0.0.1:1", "system", true, false, true, strings.NewReader(codeA), &out) == nil {
			t.Errorf("%s: enroll goes ahead", name)
		}
		if entries, _ := os.ReadDir(r.p.settings()); len(entries) != 0 {
			t.Errorf("%s: something was written", name)
		}
		out.Reset()
		if derr := cmdDoctor(r.p, with(c[0], c[1]), lookup, r.p.settings(), &out); !errors.As(derr, new(checkError)) || !strings.HasPrefix(out.String(), "FAIL: the group phoenix-local: "+err.Error()) {
			t.Errorf("%s: doctor prints %q", name, out.String())
		}
	}
	broken := accounts{passwd: func() (string, error) { return "", errors.New("x") }, group: func() (string, error) { return goodGroup, nil }}
	if checkGroup(broken) == nil {
		t.Error("an unreadable list is fine")
	}
	if _, err := getent("no-such-database"); err == nil {
		t.Error("a list that cannot be read is fine")
	}
}

// doctor also sees what would stop the start or a socket later.
func TestDoctor(t *testing.T) {
	good := accounts{passwd: func() (string, error) { return goodPasswd, nil }, group: func() (string, error) { return goodGroup, nil }}
	lookup := func() (owners, error) { return me(), nil }
	run := func(strict bool, do func(r *rig)) (string, error) {
		r := newRig(t)
		r.p.strict = strict
		r.write(r.p.machine, deadServer(t))
		os.Chown(r.p.machine, -1, os.Getegid())
		bin := r.p.machine + ".bin"
		os.WriteFile(bin, nil, 0755)
		os.Chmod(bin, 0755)
		os.Mkdir(r.p.endpoints(), 0700)
		r.cache(testID, "a")
		do(r)
		var out strings.Builder
		err := cmdDoctor(r.p, good, lookup, bin, &out)
		return out.String(), err
	}
	for _, strict := range []bool{true, false} {
		if out, err := run(strict, func(*rig) {}); err != nil {
			t.Errorf("strict %v, good: %s", strict, out)
		}
		for name, c := range map[string]struct {
			do   func(r *rig)
			says string
		}{
			"endpoints":    {func(r *rig) { os.Chmod(r.p.endpoints(), 0755) }, "FAIL: the socket folders"},
			"leaf":         {func(r *rig) { os.Mkdir(r.p.leaf("a"), 0700) }, "FAIL: socket a: its folder is"},
			"machine file": {func(r *rig) { os.WriteFile(r.p.machine, []byte("{"), 0640) }, "FAIL: what the machine file holds"},
		} {
			if out, err := run(strict, c.do); err == nil || !strings.Contains(out, c.says) {
				t.Errorf("strict %v, %s: %s", strict, name, out)
			}
		}
	}
	if out, err := run(true, func(r *rig) { os.Chmod(r.p.machine, 0600) }); err == nil || !strings.Contains(out, "FAIL: reading the machine file") {
		t.Errorf("0600: %s", out)
	}
}
