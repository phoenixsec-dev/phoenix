package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// --check-config reports removed settings in both the config and the policy
// file it names, and passes a clean pair. It never needs the master key.
func TestRunCheckConfig(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	policyPath := filepath.Join(dir, "policy.json")
	write := func(p, s string) {
		t.Helper()
		if err := os.WriteFile(p, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
	}
	base := `"server": {"listen": "127.0.0.1:9090"},
		"store": {"path": "` + dir + `/store.json", "master_key": "` + dir + `/missing.key"},
		"auth": {"bearer": {"enabled": true}},
		"acl": {"path": "` + dir + `/acl.json"},
		"audit": {"path": "` + dir + `/audit.log"},
		"policy": {"path": "` + policyPath + `"}`

	write(cfgPath, `{`+base+`, "auth_extra_ignored": 1, "tls": {"enabled": true}}`)
	write(policyPath, `{"attestation": {"a/*": {"source_ip": ["10.0.0.1"]}}}`)
	if err := runCheckConfig(cfgPath); err == nil || !strings.Contains(err.Error(), "tls: removed") {
		t.Fatalf("config with tls block: %v", err)
	}

	write(cfgPath, `{`+base+`}`)
	write(policyPath, `{"attestation": {"a/*": {"deny_bearer": true}}}`)
	if err := runCheckConfig(cfgPath); err == nil || !strings.Contains(err.Error(), "attestation.a/*.deny_bearer: removed") {
		t.Fatalf("policy with deny_bearer: %v", err)
	}

	write(policyPath, `{"attestation": {"a/*": {"source_ip": ["10.0.0.1"]}}}`)
	if err := runCheckConfig(cfgPath); err == nil || !strings.Contains(err.Error(), "acl.json is not there") {
		t.Fatalf("no ACL file: %v", err)
	}
	// The missing access list must not hide other missing data.
	write(filepath.Join(dir, "audit.log"), `{"action":"machine.add","status":"allowed"}`+"\n")
	err := runCheckConfig(cfgPath)
	for _, name := range []string{"acl.json", "store.json", "machines.json"} {
		if err == nil || !strings.Contains(err.Error(), name+" is not there") {
			t.Errorf("missing %s not reported: %v", name, err)
		}
	}
	write(filepath.Join(dir, "audit.log"), "")
	write(filepath.Join(dir, "acl.json"), `{"agents": {}}`)
	write(filepath.Join(dir, "store.json"), `{"version":1,"secrets":{},"namespaces":{}}`)
	if err := runCheckConfig(cfgPath); err != nil {
		t.Fatalf("clean config: %v", err)
	}
	if err := runCheckConfig(filepath.Join(dir, "nope.json")); err == nil {
		t.Fatal("missing config file passed")
	}
}

// Second cuts: dashboard pin, a role attestation list, the old policy "rules"
// list and the ACL "read" shorthand are all reported in one run.
func TestRunCheckConfigSecondPass(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	policyPath := filepath.Join(dir, "policy.json")
	aclPath := filepath.Join(dir, "acl.json")
	write := func(p, s string) {
		t.Helper()
		if err := os.WriteFile(p, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(cfgPath, `{"server": {"listen": "127.0.0.1:9090"},
		"store": {"path": "`+dir+`/store.json", "master_key": "`+dir+`/missing.key"},
		"auth": {"bearer": {"enabled": true}},
		"acl": {"path": "`+aclPath+`"},
		"audit": {"path": "`+dir+`/audit.log"},
		"policy": {"path": "`+policyPath+`"},
		"dashboard": {"enabled": true, "pin": "1234"},
		"session": {"enabled": true, "roles": {"r": {"namespaces": ["a/*"], "bootstrap_trust": ["bearer"], "attestation": ["source_ip"]}}}}`)
	write(policyPath, `{"rules": [{"path": "a/*", "allowed_ips": ["10.0.0.1"]}]}`)
	write(aclPath, `{"agents": {"old": {"name": "old", "token_hash": "x", "permissions": [{"path": "a/*", "actions": ["read"]}]}}}`)
	err := runCheckConfig(cfgPath)
	if err == nil {
		t.Fatal("second-pass removals passed")
	}
	for _, want := range []string{"dashboard.pin: removed", "session.roles.r.attestation: removed", "rules: removed", `agent "old" path "a/*"`} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error lacks %q:\n%v", want, err)
		}
	}
}

// An access list that goes away during the check, here while the audit log is
// read, is not an OK.
func TestCheckConfigACLGoneMeanwhile(t *testing.T) {
	dir := t.TempDir()
	if err := quietInit(t, dir); err != nil {
		t.Fatal(err)
	}
	aclPath := filepath.Join(dir, "acl.json")
	if err := os.Remove(filepath.Join(dir, "machines.json")); err != nil { // so that the log is read
		t.Fatal(err)
	}
	duringAuditScan(t, dir, func() error { return os.Remove(aclPath) })
	if err := runCheckConfig(filepath.Join(dir, "config.json")); err == nil || !strings.Contains(err.Error(), aclPath) {
		t.Errorf("got %v, want an error naming acl.json", err)
	}
}

// The same for a machines file, here while the access list is read.
func TestCheckConfigMachinesGoneMeanwhile(t *testing.T) {
	dir := t.TempDir()
	if err := quietInit(t, dir); err != nil {
		t.Fatal(err)
	}
	aclPath, machinesPath := filepath.Join(dir, "acl.json"), filepath.Join(dir, "machines.json")
	if err := os.Remove(aclPath); err != nil {
		t.Fatal(err)
	}
	if err := makeFIFO(aclPath); err != nil {
		t.Skip(err)
	}
	go func() {
		f, err := os.OpenFile(aclPath, os.O_WRONLY, 0) // waits for the reader
		if err != nil {
			return
		}
		defer f.Close()
		os.Remove(machinesPath)
		f.WriteString(`{"agents":{}}`)
	}()
	if err := runCheckConfig(filepath.Join(dir, "config.json")); err == nil || !strings.Contains(err.Error(), "machines.json") {
		t.Errorf("got %v, want an error naming machines.json", err)
	}
}

// --print-listen reads server.listen as the server does: an escaped or
// differently cased key, and the default when it is left out.
func TestListenAddress(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	for body, want := range map[string]string{
		`{"\u0073erver": {"\u006cisten": "127.0.0.1:9191"}, "https_listener": {"listen": "0.0.0.0:9443"}}`: "127.0.0.1:9191",
		`{"Server": {"LISTEN": "0.0.0.0:9292"}}`:                                                           "0.0.0.0:9292",
		`{"server": {}}`:                                                                                   "127.0.0.1:9090",
	} {
		if err := os.WriteFile(cfgPath, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		if got, err := listenAddress(cfgPath); got != want || err != nil {
			t.Errorf("%s: %q %v, want %q", body, got, err, want)
		}
	}
	if _, err := listenAddress(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Error("a missing config gave an address")
	}
}

// A request-only rule on a path deny_paths keeps anyone from asking for is a
// dead end, refused when the config and policy load together.
func TestRunCheckConfigRequestOnlyDeadEnd(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	policyPath := filepath.Join(dir, "policy.json")
	write := func(p, s string) {
		t.Helper()
		if err := os.WriteFile(p, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(dir, "acl.json"), `{"agents": {}}`)
	write(filepath.Join(dir, "store.json"), `{"version":1,"secrets":{},"namespaces":{}}`)
	write(cfgPath, `{"server": {"listen": "127.0.0.1:9090"},
		"store": {"path": "`+dir+`/store.json", "master_key": "`+dir+`/missing.key"},
		"auth": {"bearer": {"enabled": true}},
		"acl": {"path": "`+dir+`/acl.json"},
		"audit": {"path": "`+dir+`/audit.log"},
		"policy": {"path": "`+policyPath+`"},
		"access_requests": {"enabled": true, "approvers": [], "deny_paths": ["vault/**"]}}`)
	write(policyPath, `{"attestation": {"vault/root": {"request_only": true}}}`)
	if err := runCheckConfig(cfgPath); err == nil || !strings.Contains(err.Error(), "deny_paths") {
		t.Fatalf("dead end: %v", err)
	}
	write(policyPath, `{"attestation": {"cloud/root": {"request_only": true}}}`)
	if err := runCheckConfig(cfgPath); err != nil {
		t.Fatalf("no overlap: %v", err)
	}
}
