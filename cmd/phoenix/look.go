package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
)

// Client side of "agents use secrets without seeing them" (internal/api/look.go
// on the server): what USE_OR_ASK means, and fetching a look a person approved.

// lookInfo is what a USE_OR_ASK refusal says about a look.
type lookInfo struct {
	LookApproved    bool `json:"look_approved"`
	LookRequestable bool `json:"look_requestable"`
}

// hint is the client-authored next step for a denial: denialHintForPath, or for
// USE_OR_ASK how to use the secret and how to ask to see it.
func (l lookInfo) hint(code, step, path string) string {
	if code != "USE_OR_ASK" {
		return denialHintForPath(code, step, path)
	}
	p := hintPath(path)
	if p == "" {
		p = "<path>"
	}
	use := "use it without seeing it: phoenix exec --redact-output --env NAME=phoenix://" + p + " -- <command>"
	switch {
	case l.LookApproved:
		return "a human approved one look, but it could not be fetched here; run " + lookCommand(p) + " with the identity that asked"
	case l.LookRequestable:
		return use + ". Only if you must see the value, ask for one look: phoenix request " + p + ` --look --reason "why"`
	}
	return use + ". If you must see the value, ask the user; it can't be requested from here"
}

// lookCommand shows the value at p. phoenix get needs a token.
func lookCommand(p string) string {
	if usesSocket() {
		return "phoenix resolve phoenix://" + p
	}
	return "phoenix get " + p
}

// lookHint says how to read what an approved look request allows.
func lookHint(rq accessRequestView) string {
	p := hintPath(usablePath(rq))
	if p == "" {
		p = "<path>"
	}
	return lookCommand(p) + " shows the value, once; it will then be in this conversation"
}

// errNoLooks is a server without /v1/resolve-look.
var errNoLooks = errors.New("this server has no approved looks")

// lookSend asks for approved looks as the agent itself: like any approval, they
// belong to the agent and not to a role session.
func lookSend(ctx context.Context, body string, headers map[string]string) (*http.Response, error) {
	resp, err := ownIdentityRequest("POST", "/v1/resolve-look", []byte(body), headers)
	if err != nil {
		return nil, err
	}
	data, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if isMissingRoute(resp, data) {
		return nil, errNoLooks
	}
	resp.Body = io.NopCloser(strings.NewReader(string(data)))
	return resp, nil
}

// mayHaveLook reports whether a refused read is worth asking about at
// /v1/resolve-look. The server says so when a look is waiting for this identity.
// Under a role it can't know, so any refusal a look could answer counts.
func mayHaveLook(code string, l lookInfo) bool {
	if l.LookApproved {
		return true
	}
	return ownToken() != "" && slices.Contains([]string{"USE_OR_ASK", "SCOPE_EXCEEDED", "ACTION_DENIED", "ACL_DENIED", "REQUEST_ONLY"}, code)
}

// resolveLooks fetches the values of refs a person approved to be seen and
// spends each one's single look; the refs that were refused are in errs. With
// all, one refusal means none is handed over or spent.
func resolveLooks(refs []string, all bool) (execResolved, error) {
	loadKey := ownSealKey
	if usesSocket() {
		loadKey = loadSealKeyForRequest // only one an admin set up counts there
	}
	key, err := loadKey()
	if err != nil {
		return execResolved{}, fmt.Errorf("loading seal key: %w", err)
	}
	return resolveBatch(context.Background(), lookSend, "look", all, refs, key)
}

// approvedLook fetches one secret's value if a person approved a look at it. ok
// is false when nobody did: the refusal the caller already has is the answer.
func approvedLook(path string) (value string, ok bool, err error) {
	ref := "phoenix://" + path
	res, err := resolveLooks([]string{ref}, true)
	switch {
	case errors.Is(err, errNoLooks):
		return "", false, nil
	case err != nil:
		return "", false, err
	}
	if msg, refused := res.errs[ref]; refused {
		if noLook(res.codes[ref].Code) {
			return "", false, nil
		}
		return "", false, errors.New(formatRefError(ref, msg, res.codes))
	}
	value, ok = res.values[ref]
	return value, ok, nil
}

// noLook reports whether a refusal at /v1/resolve-look only means that no look
// is approved now.
func noLook(code string) bool {
	return code == "USE_OR_ASK" || code == "GRANT_EXPIRED" || code == "GRANT_REVOKED"
}

// addApprovedLooks moves each refused ref that a person approved a look at from
// errs to values. One request for all of them, and a look that fails is an error
// of its own ref: the others are spent by then and must still be shown.
func addApprovedLooks(refs []string, values, errs map[string]string, codes map[string]refDenial) {
	var ask []string
	for _, ref := range refs {
		if errs[ref] != "" && mayHaveLook(codes[ref].Code, codes[ref].lookInfo) && !slices.Contains(ask, ref) {
			ask = append(ask, ref)
		}
	}
	if len(ask) == 0 {
		return
	}
	res, err := resolveLooks(ask, false)
	if errors.Is(err, errNoLooks) {
		return
	}
	for _, ref := range ask {
		value, shown := res.values[ref]
		switch {
		case shown:
			values[ref] = value
			delete(errs, ref)
			delete(codes, ref)
		case err != nil:
			errs[ref] = "fetching the approved look: " + err.Error()
			delete(codes, ref)
		case res.errs[ref] != "" && !noLook(res.codes[ref].Code):
			errs[ref], codes[ref] = res.errs[ref], res.codes[ref]
		}
	}
}

// refusedLater finds which of paths would be refused too, by a dry run, which
// spends nothing. Anything but a refusal a look could answer ends the export
// here, before a look is spent on it.
func refusedLater(paths []string, sealKey *[32]byte) ([]string, error) {
	if len(paths) == 0 {
		return nil, nil
	}
	refs := make([]string, len(paths))
	for i, p := range paths {
		refs[i] = "phoenix://" + p
	}
	body, _ := json.Marshal(map[string]any{"refs": refs, "purpose": "look"})
	resp, err := apiRequestWithHeaders("POST", "/v1/resolve?dry_run=true", strings.NewReader(string(body)), sealHeaders(sealKey))
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, handleError(resp)
	}
	var result struct {
		Errors     map[string]string    `json:"errors"`
		ErrorCodes map[string]refDenial `json:"error_codes"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("decoding response: %w", err)
	}
	var refused []string
	for i, ref := range refs {
		d := result.ErrorCodes[ref]
		switch {
		case result.Errors[ref] == "" || d.Code == "INVALID_REF":
			// Read in its turn. (A stored name can be one no reference can spell.)
		case d.Code == "USE_OR_ASK" || mayHaveLook(d.Code, d.lookInfo):
			refused = append(refused, paths[i])
		default:
			return nil, fmt.Errorf("exporting %q: %s", paths[i], formatRefError(ref, result.Errors[ref], result.ErrorCodes))
		}
	}
	return refused, nil
}

// approvedExport fetches what an export was refused, if a person approved a look
// at every one of paths; a missing approval spends none. code and refusal are
// what the first of them was refused with: the answer when nothing about looks
// applies.
func approvedExport(paths []string, code string, refusal error) (map[string]string, error) {
	refs := make([]string, len(paths))
	for i, p := range paths {
		refs[i] = "phoenix://" + p
	}
	ordinary := fmt.Errorf("exporting %q: %w", paths[0], refusal)
	res, err := resolveLooks(refs, true)
	if errors.Is(err, errNoLooks) {
		return nil, ordinary
	}
	if err != nil {
		return nil, err
	}
	var ask, cannot []string
	for i, ref := range refs {
		d, msg := res.codes[ref], res.errs[ref]
		_, shown := res.values[ref]
		switch {
		case msg == "" && (shown || len(res.errs) > 0): // held back while others are refused
		case msg == "":
			return nil, fmt.Errorf("exporting %q: the server's answer has no value", paths[i])
		case !noLook(d.Code):
			return nil, fmt.Errorf("exporting %q: %s", paths[i], formatRefError(ref, msg, res.codes))
		case (d.LookRequestable || d.NextStep == "request_use") && hintPath(paths[i]) != "":
			ask = append(ask, paths[i])
		default:
			cannot = append(cannot, cleanPath(paths[i]))
		}
	}
	missing := len(ask) + len(cannot)
	if missing == 0 {
		return res.values, nil
	}
	if len(cannot) == len(refs) && code != "USE_OR_ASK" {
		return nil, ordinary
	}
	msg := fmt.Sprintf("[%s] exporting %q: a person must approve a look at each secret you may not see. %d of %d are not approved, so the export stopped.\n"+
		"  next: use them without seeing them: phoenix exec --redact-output --env NAME=phoenix://<path> -- <command>", cleanCode(code), paths[0], missing, len(refs))
	if len(ask) > 0 {
		msg += "\n  or ask, then run this export again:"
	}
	for chunk := range slices.Chunk(ask, 10) { // the most one request takes
		msg += "\n    phoenix request " + strings.Join(chunk, " ") + ` --look --reason "why"`
	}
	if len(cannot) > 0 {
		msg += "\n  a look at these can't be requested from here; ask the user: " + strings.Join(cannot, ", ")
	}
	return nil, errors.New(msg)
}

// wouldRefuse is one identity's reads that go through only while agents may
// still see values.
type wouldRefuse struct {
	reads              int
	lastTime, lastPath string
}

// printWouldRefuse is phoenix audit --would-refuse.
func printWouldRefuse(w io.Writer, readers map[string]*wouldRefuse) {
	if len(readers) == 0 {
		fmt.Fprintln(w, "No identity in the searched log would be refused.")
		return
	}
	names := make([]string, 0, len(readers))
	for n := range readers {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		r := readers[n]
		fmt.Fprintf(w, "%-20s %d reads, last %s  %s\n", cleanServerText(n), r.reads, auditTime(r.lastTime), cleanPath(r.lastPath))
	}
	fmt.Fprintln(w, "\nThese count as agents. For a person or a script, record that first:\n  phoenix agent set <name> --kind person   (or --kind service)")
}
