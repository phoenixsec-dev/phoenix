package main

import (
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
)

// withStdin gives the CLI text on stdin.
func withStdin(t *testing.T, text string) {
	t.Helper()
	r, w, _ := os.Pipe()
	w.WriteString(text)
	w.Close()
	old := os.Stdin
	os.Stdin = r
	t.Cleanup(func() { os.Stdin = old })
}

// T-C-11: identities without a token, and tokens taken and given. A token is
// never an argument.
func TestAgentTokenCommands(t *testing.T) {
	answer := `{}`
	log := identityServer(t, func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, answer) })
	runMain(t, "agent", "create", "app", "--no-token", "--acl", "a/*:read_value")
	if s := log.String(); !strings.Contains(s, `"no_token":true`) || strings.Contains(s, `"token"`) {
		t.Errorf("no_token sent %v, token sent %v", strings.Contains(s, `"no_token":true`), strings.Contains(s, `"token"`))
	}
	for _, extra := range [][]string{{"-t", "fake"}, {"--force"}} {
		if err := cmdAgentCreate(append([]string{"app", "--no-token"}, extra...)); err == nil || !strings.Contains(err.Error(), "--no-token") {
			t.Errorf("with %s: %v", extra[0], err)
		}
	}
	answer = `{"removed":true,"always":["other/b"]}`
	_, out, _ := runMain(t, "agent", "remove-token", "a/token")
	if !strings.HasSuffix(log.String(), `POST /v1/agent-tokens/remove {"name":"a/token"}`) {
		t.Error("remove-token did not send the name alone in the body")
	}
	if !strings.Contains(out, "Always: other/b") || !strings.Contains(out, "socket") {
		t.Errorf("output %s", out)
	}
	withStdin(t, "fake-token\n")
	runMain(t, "agent", "set-token", "app", "--token-stdin")
	if !strings.HasSuffix(log.String(), `POST /v1/agent-tokens/set {"name":"app","token":"fake-token"}`) {
		t.Error("set-token did not send the token from stdin")
	}
	if code, _, _ := runMain(t, "agent", "set-token", "app", "--token", "x"); code != 2 {
		t.Errorf("a token argument: exit %d", code)
	}
	answer = `{"agents":["app","svc"],"identities":[{"name":"app","has_token":false},{"name":"svc","has_token":true}]}`
	if _, out, _ := runMain(t, "agent", "list"); out != "app  (no token)\nsvc\n" {
		t.Errorf("list %q", out)
	}
}

// What each machine command sends.
func TestMachineCommandsSend(t *testing.T) {
	log := identityServer(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"name":"nas","status":"active","warning":"disk trouble"}`)
	})
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"add", "nas"}, `POST /v1/machines {"again":false,"name":"nas"}`},
		{[]string{"add", "nas", "--again"}, `POST /v1/machines {"again":true,"name":"nas"}`},
		{[]string{"confirm", "nas", "E7C1-90ab-4f2a-91c3-07be"}, `POST /v1/machines/nas/confirm {"accept_address":false,"enrolment_id":"e7c190ab","fingerprint":"4f2a91c307be"}`},
		{[]string{"confirm", "nas", "e7c190ab4f2a91c307be", "--new-address"}, `POST /v1/machines/nas/confirm {"accept_address":true,"enrolment_id":"e7c190ab","fingerprint":"4f2a91c307be"}`},
		{[]string{"addresses", "nas", "192.0.2.7", "192.0.2.8"}, `PUT /v1/machines/nas/addresses {"addresses":["192.0.2.7","192.0.2.8"]}`},
		{[]string{"addresses", "nas", "any"}, `PUT /v1/machines/nas/addresses {"any":true}`},
		{[]string{"allow", "nas", "--socket", "app", "--as", "a/b"}, `PUT /v1/machines/nas/sockets/app {"identity":"a/b"}`},
		{[]string{"disallow", "nas", "--socket", "app"}, `DELETE /v1/machines/nas/sockets/app`},
		{[]string{"recognize", "nas", "--login", "dev", "--program", "codex", "--folder", "/srv/a", "--folder=/srv/b", "--as", "coder"},
			`POST /v1/machines/nas/rules {"before":"","folders":["/srv/a","/srv/b"],"identity":"coder","login":"dev","program":"codex","unit":""}`},
		{[]string{"recognize", "nas", "--login", "1001", "--unit", "backup.service", "--before", "0a0b0c0d", "--as", "nightly"},
			`POST /v1/machines/nas/rules {"before":"0a0b0c0d","folders":[],"identity":"nightly","login":"1001","program":"","unit":"backup.service"}`},
		{[]string{"forget", "nas", "--rule", "0a0b0c0d"}, `DELETE /v1/machines/nas/rules/0a0b0c0d`},
		{[]string{"list"}, `GET /v1/machines`},
	} {
		_, _, errOut := runMain(t, append([]string{"machine"}, c.args...)...)
		if !strings.HasSuffix(log.String(), c.want) {
			t.Errorf("%v sent %s\nwant %s\n%s", c.args, log, c.want, errOut)
		}
		if c.args[0] != "list" && !strings.Contains(errOut, "disk trouble") {
			t.Errorf("%v did not show the warning", c.args)
		}
	}
	for _, bad := range [][]string{{"add"}, {"confirm", "nas", "x"}, {"addresses", "nas"}, {"allow", "nas"}, {"disallow", "nas"}, {"recognize", "nas", "--as", "x"}, {"recognize", "nas", "--login", "dev"}, {"forget", "nas"}, {"nope"}} {
		n := len(log.String())
		if err := cmdMachine(bad); err == nil || len(log.String()) != n {
			t.Errorf("%v: %v", bad, err)
		}
	}
}

// T-MS-14, T-C-13: remove names the machine by id, and a failure prints the
// exact command that repeats it.
func TestMachineRemoveUsesID(t *testing.T) {
	const id = "mch_0123456789ab"
	var dropped atomic.Bool
	log := identityServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "GET":
			fmt.Fprintf(w, `{"machines":[{"id":"mch_ffffffffffff","name":"box"},{"id":%q,"name":"nas"}]}`, id)
		case !dropped.Load():
			panic(http.ErrAbortHandler)
		default:
			w.WriteHeader(http.StatusConflict)
			fmt.Fprint(w, `{"code":"MACHINE_ID_MISMATCH","detail":"another machine"}`)
		}
	})
	err := cmdMachineRemove([]string{"nas"})
	if err == nil || !strings.Contains(err.Error(), "phoenix machine remove nas --id "+id) {
		t.Errorf("no answer: %v", err)
	}
	dropped.Store(true)
	if err := cmdMachineRemove([]string{"nas", "--id", id}); err == nil || !strings.Contains(err.Error(), "MACHINE_ID_MISMATCH") {
		t.Errorf("mismatch: %v", err)
	}
	if !strings.HasSuffix(log.String(), "DELETE /v1/machines/nas?id="+id) {
		t.Errorf("sent %s", log)
	}
	if err := cmdMachineRemove([]string{"ghost"}); err == nil || !strings.Contains(err.Error(), "no machine") {
		t.Errorf("unknown: %v", err)
	}
}

// Rules are listed in order, with what one by program is worth.
func TestMachineListRules(t *testing.T) {
	identityServer(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"machines":[{"id":"mch_0123456789ab","name":"box","status":"active","rules":[
			{"id":"0a0b0c0d","login":"dev","program":"codex","folders":["/srv/a","/srv/b"],"identity":"coder","identity_ok":true,"name_tag":true},
			{"id":"0a0b0c0e","login":"svc","unit":"backup.service","identity":"nightly","identity_ok":false}]}]}`)
	})
	_, out, _ := runMain(t, "machine", "list")
	for _, want := range []string{"Rule:      0a0b0c0d  login dev, program codex, in /srv/a or /srv/b -> coder\n", "0a0b0c0e  login svc, unit backup.service -> nightly   (this identity was removed", "the first that applies counts", nameTagNote} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in\n%s", want, out)
		}
	}
}
